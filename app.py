"""
app.py - API Monitoring with advanced latency and TLS certificate capture.

Features added / fixed:
    - FINAL VERSION: Uses pycurl for stable, detailed latency breakdown.
    - Uses cryptography for robust TLS certificate parsing (Subject, Issuer, SANs, Validity).
    - Captures and displays the negotiated TLS cipher suite.
    - Automatically determines URL type (API, Website, etc.).
    - Database schema upgraded for new certificate and URL type fields.
    - Safe schema migration: adds missing columns if needed.
    - UTC timestamps used consistently (ISO + "Z")
    - FIX: The /api/advanced/monitors route has been rewritten for robustness to prevent server crashes and the "invalid JSON" error on the frontend.
"""

import sqlite3
import threading
import time
import os
import json
import math
import io
import socket
import pycurl
import idna
import ssl
from cryptography import x509
from cryptography.hazmat.backends import default_backend
from urllib.parse import urlparse
from datetime import datetime, timedelta
from flask import Flask, jsonify, request, send_from_directory
from flask_cors import CORS


# --- Configuration ---
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
SIMPLE_STATIC_DIR = os.path.join(BASE_DIR, "static")
ADVANCED_STATIC_DIR = os.path.join(BASE_DIR, "static_advanced")
app = Flask(__name__, static_folder=SIMPLE_STATIC_DIR)
CORS(app)

# --- Data File Configuration ---
DATA_FILE = os.path.join(BASE_DIR, "api_logs.json")
DATABASE_FILE = os.path.join(BASE_DIR, "monitoring.db")


# --- Database Setup & Migration Helpers ---
def _connect_db():
    try:
        if not os.path.exists(DATABASE_FILE):
            print(f"[DB] monitoring.db not found at {DATABASE_FILE}, creating new database.")
        return sqlite3.connect(DATABASE_FILE, check_same_thread=False, timeout=10)
    except Exception as e:
        print(f"[DB ERROR] Could not connect to database: {e}")
        raise


def init_db():
    """Initializes the SQLite database and creates/migrates tables."""
    conn = _connect_db()
    cursor = conn.cursor()

    # Main tables
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS monitored_apis (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            url TEXT NOT NULL UNIQUE,
            header_name TEXT,
            header_value TEXT,
            check_frequency_minutes INTEGER NOT NULL DEFAULT 1,
            category TEXT,
            notification_email TEXT,
            is_active INTEGER DEFAULT 1,
            last_checked_at TEXT,
            last_status TEXT DEFAULT 'Pending'
        )
    ''')
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS monitoring_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            api_id INTEGER,
            timestamp TEXT,
            status_code INTEGER,
            is_up INTEGER,
            total_latency_ms REAL,
            error_message TEXT,
            FOREIGN KEY(api_id) REFERENCES monitored_apis(id) ON DELETE CASCADE
        )
    ''')
    conn.commit()

    # Safe column migrations
    ensure_column_exists(conn, "monitoring_logs", "content_type", "TEXT")
    ensure_column_exists(conn, "monitoring_logs", "body_snippet", "TEXT")
    ensure_column_exists(conn, "monitoring_logs", "server_processing_latency_ms", "REAL")
    ensure_column_exists(conn, "monitoring_logs", "content_download_latency_ms", "REAL")
    ensure_column_exists(conn, "monitoring_logs", "dns_latency_ms", "REAL")
    ensure_column_exists(conn, "monitoring_logs", "tcp_latency_ms", "REAL")
    ensure_column_exists(conn, "monitoring_logs", "tls_latency_ms", "REAL")
    ensure_column_exists(conn, "monitoring_logs", "url_type", "TEXT") # New field
    # New fields for advanced certificate info
    ensure_column_exists(conn, "monitoring_logs", "tls_cert_subject", "TEXT")
    ensure_column_exists(conn, "monitoring_logs", "tls_cert_issuer", "TEXT")
    ensure_column_exists(conn, "monitoring_logs", "tls_cert_sans", "TEXT")
    ensure_column_exists(conn, "monitoring_logs", "tls_cert_valid_from", "TEXT")
    ensure_column_exists(conn, "monitoring_logs", "tls_cert_valid_until", "TEXT")
    ensure_column_exists(conn, "monitoring_logs", "tls_cipher", "TEXT")

    conn.commit()
    conn.close()


def ensure_column_exists(conn, table_name, column_name, column_type):
    """Adds a column to table if it doesn't exist (SQLite safe add)."""
    cursor = conn.cursor()
    cursor.execute(f"PRAGMA table_info({table_name})")
    cols = [row[1] for row in cursor.fetchall()]
    if column_name not in cols:
        cursor.execute(f"ALTER TABLE {table_name} ADD COLUMN {column_name} {column_type}")


# --- Utility Functions ---
def now_isoutc():
    return datetime.utcnow().isoformat() + "Z"


def is_valid_url(url):
    try:
        parsed = urlparse(url)
        return parsed.scheme in ("http", "https") and parsed.netloc != ""
    except Exception:
        return False

# --- Advanced TLS Certificate Fetcher ---
def get_certificate_details_crypto(url):
    """Fetches and parses TLS certificate details using the cryptography library."""
    try:
        parsed_url = urlparse(url)
        hostname = parsed_url.hostname
        port = parsed_url.port or 443
        if parsed_url.scheme != 'https':
            return None

        server_hostname = idna.encode(hostname).decode()
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE

        with socket.create_connection((hostname, port), timeout=5) as sock:
            with context.wrap_socket(sock, server_hostname=server_hostname) as ssock:
                der_cert = ssock.getpeercert(binary_form=True)
                cipher = ssock.cipher()
                cert = x509.load_der_x509_certificate(der_cert, default_backend())

                sans_ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
                san_list = [name.value for name in sans_ext.value]

                return {
                    "subject": cert.subject.rfc4514_string(),
                    "issuer": cert.issuer.rfc4514_string(),
                    "sans": ", ".join(san_list),
                    "valid_from": cert.not_valid_before_utc.isoformat().replace('+00:00', 'Z'),
                    "valid_until": cert.not_valid_after_utc.isoformat().replace('+00:00', 'Z'),
                    "cipher": f"{cipher[0]} ({cipher[1]}, {cipher[2]} bits)"
                }
    except Exception as e:
        return {"error": f"Cert check failed: {str(e)}"}

# --- URL Type Determination ---
def determine_url_type(content_type):
    """Determines the type of URL based on its Content-Type header."""
    if not content_type:
        return "Unknown"
    ct = content_type.lower()
    if 'application/json' in ct or 'application/vnd.api+json' in ct:
        return "API"
    if 'text/html' in ct:
        return "Website"
    if 'application/xml' in ct or 'text/xml' in ct:
        return "XML Endpoint"
    if 'application/javascript' in ct or 'text/javascript' in ct:
        return "JavaScript File"
    if 'image/' in ct:
        return "Image"
    return "Resource"


# --- FINAL VERSION: Core Latency Check using pycurl ---
def perform_latency_check(url, headers=None, timeout=10, body_snippet_len=500, required_body_substring=None):
    if headers is None: headers = {}
    
    result = {
        "status_code": None, "up": False, "total_latency_ms": None,
        "dns_latency_ms": None, "tcp_latency_ms": None, "tls_latency_ms": None,
        "server_processing_latency_ms": None, "content_download_latency_ms": None,
        "content_type": None, "body_snippet": None, "certificate_details": None,
        "error": None, "timestamp": now_isoutc(), "url_type": "Unknown"
    }
    
    buffer = io.BytesIO()
    c = pycurl.Curl()
    c.setopt(c.URL, url)
    c.setopt(c.WRITEDATA, buffer)
    c.setopt(c.TIMEOUT, timeout)
    c.setopt(c.FOLLOWLOCATION, 1)
    if headers: c.setopt(c.HTTPHEADER, [f"{key}: {value}" for key, value in headers.items()])

    try:
        result['certificate_details'] = get_certificate_details_crypto(url)
        c.perform()

        # Latency
        dns_ms = c.getinfo(c.NAMELOOKUP_TIME) * 1000
        tcp_ms = (c.getinfo(c.CONNECT_TIME) - c.getinfo(c.NAMELOOKUP_TIME)) * 1000
        tls_ms = (c.getinfo(c.APPCONNECT_TIME) - c.getinfo(c.CONNECT_TIME)) * 1000 if url.startswith("https") else 0
        server_ms = (c.getinfo(c.PRETRANSFER_TIME) - c.getinfo(c.APPCONNECT_TIME)) * 1000 if url.startswith("https") else (c.getinfo(c.PRETRANSFER_TIME) - c.getinfo(c.CONNECT_TIME)) * 1000
        download_ms = (c.getinfo(c.TOTAL_TIME) - c.getinfo(c.PRETRANSFER_TIME)) * 1000
        total_ms = c.getinfo(c.TOTAL_TIME) * 1000

        # Response
        status_code = c.getinfo(c.RESPONSE_CODE)
        content_type = c.getinfo(c.CONTENT_TYPE)
        body = buffer.getvalue().decode('utf-8', errors='replace')
        snippet = body[:body_snippet_len]

        up = 200 <= status_code < 300
        if required_body_substring and not (snippet and required_body_substring in snippet):
            up = False
            result["error"] = "Required text not found in response body."

        result.update({
            "status_code": status_code, "up": up,
            "total_latency_ms": round(total_ms, 2),
            "dns_latency_ms": round(dns_ms, 2),
            "tcp_latency_ms": round(max(0, tcp_ms), 2),
            "tls_latency_ms": round(max(0, tls_ms), 2),
            "server_processing_latency_ms": round(max(0, server_ms), 2),
            "content_download_latency_ms": round(max(0, download_ms), 2),
            "content_type": content_type, "body_snippet": snippet,
            "url_type": determine_url_type(content_type),
        })

    except pycurl.error as e:
        result.update({ "error": str(e), "up": False })
    finally:
        c.close()

    return result


# --- JSON File Helpers (Legacy Simple UI) ---
def read_logs_safely():
    if not os.path.exists(DATA_FILE):
        with open(DATA_FILE, "w", encoding="utf-8") as f: json.dump([], f)
        return []
    try:
        with open(DATA_FILE, "r", encoding="utf-8") as f: return json.load(f)
    except (json.JSONDecodeError, IOError):
        backup = f"{DATA_FILE}.bak_{int(time.time())}"
        try: os.rename(DATA_FILE, backup)
        except Exception: pass
        with open(DATA_FILE, "w", encoding="utf-8") as f: json.dump([], f)
        return []

def save_to_json(data):
    logs = read_logs_safely()
    logs.append(data)
    with open(DATA_FILE, "w", encoding="utf-8") as f: json.dump(logs, f, indent=2)

# --- Background Worker for Advanced Monitoring (uses SQLite) ---
def monitor_worker(sleep_seconds=30):
    print("🚀 Advanced Monitoring worker started.")
    while True:
        conn = None
        try:
            conn = _connect_db()
            conn.row_factory = sqlite3.Row
            cursor = conn.cursor()
            cursor.execute("SELECT * FROM monitored_apis WHERE is_active = 1")
            apis = [dict(r) for r in cursor.fetchall()]

            for api in apis:
                try:
                    now = datetime.utcnow()
                    should_check = True
                    last_checked = api.get("last_checked_at")
                    freq = int(api.get("check_frequency_minutes") or 1)

                    if last_checked:
                        try:
                            last_checked_time = datetime.fromisoformat(last_checked.replace("Z", ""))
                            if now < last_checked_time + timedelta(minutes=freq):
                                should_check = False
                        except Exception:
                            should_check = True

                    if not should_check:
                        continue

                    h_name = api.get("header_name") or ""
                    h_val = api.get("header_value") or ""
                    headers = {h_name: h_val} if h_name and h_val else {}

                    res = perform_latency_check(api["url"], headers=headers)
                    ts = res.get("timestamp", now_isoutc())
                    cert = res.get("certificate_details") or {}

                    cursor.execute("""
                        INSERT INTO monitoring_logs
                        (api_id, timestamp, status_code, is_up, total_latency_ms,
                         dns_latency_ms, tcp_latency_ms, tls_latency_ms,
                         server_processing_latency_ms, content_download_latency_ms,
                         error_message, content_type, body_snippet, url_type,
                         tls_cert_subject, tls_cert_issuer, tls_cert_sans,
                         tls_cert_valid_from, tls_cert_valid_until, tls_cipher)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """, (
                        api["id"], ts, res.get("status_code"),
                        1 if res.get("up") else 0, res.get("total_latency_ms"),
                        res.get("dns_latency_ms"), res.get("tcp_latency_ms"), res.get("tls_latency_ms"),
                        res.get("server_processing_latency_ms"), res.get("content_download_latency_ms"),
                        res.get("error"), res.get("content_type"),
                        (res.get("body_snippet")[:1000] if res.get("body_snippet") else None),
                        res.get("url_type"),
                        cert.get("subject"), cert.get("issuer"), cert.get("sans"),
                        cert.get("valid_from"), cert.get("valid_until"), cert.get("cipher")
                    ))

                    new_status = "Up" if res.get("up") else ("Error" if res.get("error") else "Down")
                    cursor.execute("UPDATE monitored_apis SET last_checked_at = ?, last_status = ? WHERE id = ?",
                                   (ts, new_status, api["id"]))
                    conn.commit()

                except Exception as e_inner:
                    print(f"Error checking API ID {api.get('id')}: {e_inner}")

        except Exception as e:
            print("Monitor worker outer error:", e)
        finally:
            if conn:
                conn.close()

        time.sleep(sleep_seconds)

# --- ROUTING AND ENDPOINTS ---
@app.route("/")
def serve_index(): return send_from_directory(SIMPLE_STATIC_DIR, "index.html")
@app.route("/static/<path:filename>")
def serve_static(filename): return send_from_directory(SIMPLE_STATIC_DIR, filename)

@app.route("/advanced_monitor")
def serve_advanced_monitor(): return send_from_directory(ADVANCED_STATIC_DIR, "monitor.html")

@app.route('/advanced_monitor/<path:text>', methods=['GET'])
def serve_advanced_proxy(text): return send_from_directory(ADVANCED_STATIC_DIR, "monitor.html")

@app.route("/static_advanced/<path:filename>")
def serve_static_advanced(filename): return send_from_directory(ADVANCED_STATIC_DIR, filename)

@app.route("/check_api", methods=["POST"])
def check_api():
    data = request.json or {}
    api_url = data.get("api_url") or data.get("url")
    if not api_url: return jsonify({"error": "API URL is required"}), 400
    if not is_valid_url(api_url): return jsonify({"error": "Invalid URL"}), 400
    h_name = data.get("header_name")
    h_val = data.get("header_value")
    headers = {h_name: h_val} if h_name and h_val else {}
    required_body_substring = data.get("required_body_substring")
    
    res = perform_latency_check(
        api_url,
        headers=headers,
        required_body_substring=required_body_substring
    )

    res.update({"api_url": api_url, "header_name": h_name or "", "header_value": h_val or ""})
    save_to_json(res)
    return jsonify(res)


@app.route("/last_logs", methods=["GET"])
def last_logs():
    page = request.args.get("page", 1, type=int)
    per_page = 10
    logs = read_logs_safely()
    total_items = len(logs)
    start = (page - 1) * per_page
    end = start + per_page
    paginated = sorted(logs, key=lambda x: x.get("timestamp", ""), reverse=True)[start:end]
    return jsonify({
        "logs": paginated,
        "total_pages": math.ceil(total_items / per_page) if per_page else 0,
        "current_page": page
    })

@app.route("/monitored_urls")
def monitored_urls():
    logs = read_logs_safely()
    latest = {}
    for l in logs:
        key = l.get("api_url")
        if not key: continue
        if key not in latest or (l.get("timestamp") or "") > (latest[key].get("timestamp") or ""):
            latest[key] = l
    return jsonify({"urls_data": list(latest.values())})

@app.route("/chart_data", methods=["GET"])
def chart_data():
    api_url = request.args.get("url")
    logs = read_logs_safely()
    url_logs = sorted([log for log in logs if log.get("api_url") == api_url], key=lambda x: x.get("timestamp", ""))[-50:]
    return jsonify({
        "labels": [log.get("timestamp") for log in url_logs],
        "data": [log.get("total_latency_ms") for log in url_logs]
    })

# --- ADVANCED MONITOR API ---

@app.route("/api/advanced/monitors")
def get_monitors():
    """
    FIXED: This function is now more robust.
    It fetches all monitors and then calculates stats for each one individually.
    This prevents a single failing monitor from crashing the entire API call and
    causing the "invalid JSON" error on the frontend.
    """
    conn = _connect_db()
    conn.row_factory = sqlite3.Row
    cur = conn.cursor()
    
    try:
        # Step 1: Get all the monitors from the main table.
        cur.execute("SELECT * FROM monitored_apis ORDER BY category, url")
        monitors = [dict(row) for row in cur.fetchall()]
        
        twenty_four_hours_ago = (datetime.utcnow() - timedelta(hours=24)).isoformat() + "Z"

        # Step 2: For each monitor, calculate its 24-hour stats.
        for monitor in monitors:
            cur.execute("""
                SELECT
                    ROUND(AVG(total_latency_ms), 2) AS avg_latency_24h,
                    ROUND(SUM(is_up) * 100.0 / COUNT(id), 2) AS uptime_pct_24h
                FROM monitoring_logs
                WHERE api_id = ? AND timestamp >= ?
            """, (monitor['id'], twenty_four_hours_ago))
            
            stats = cur.fetchone()
            
            # Step 3: Combine the data. Use defaults if no stats exist.
            if stats and stats['avg_latency_24h'] is not None:
                monitor['avg_latency_24h'] = stats['avg_latency_24h']
                monitor['uptime_pct_24h'] = stats['uptime_pct_24h']
            else:
                # Default values for monitors with no recent logs
                monitor['avg_latency_24h'] = 0
                monitor['uptime_pct_24h'] = 100.0

        return jsonify(monitors)

    except Exception as e:
        print(f"[DB ERROR] Failed to fetch dashboard monitors: {e}")
        return jsonify({"error": "Failed to retrieve monitor data from server."}), 500
    finally:
        if conn:
            conn.close()


@app.route("/api/advanced/add_monitor", methods=["POST"])
def add_monitor():
    data = request.json or {}
    url = data.get("url") or data.get("api_url")
    
    if not url or not is_valid_url(url):
        return jsonify({"error": "Valid 'url' is required"}), 400
        
    freq = data.get("check_frequency_minutes", 1)
    try:
        freq = int(freq)
        if freq <= 0: freq = 1
    except (ValueError, TypeError):
        freq = 1
        
    conn = _connect_db()
    try:
        cur = conn.cursor()
        cur.execute("""
            INSERT INTO monitored_apis (url, category, header_name, header_value, check_frequency_minutes, notification_email)
            VALUES (?, ?, ?, ?, ?, ?) """,
            (url, data.get("category"), data.get("header_name"), data.get("header_value"), freq, data.get("notification_email")))
        conn.commit()
    except sqlite3.IntegrityError:
        return jsonify({"error": "This URL is already monitored."}), 409
    finally:
        if conn:
            conn.close()
            
    return jsonify({"success": True, "message": "Monitor added successfully."})


@app.route("/api/advanced/update_monitor", methods=["POST"])
def update_monitor():
    data = request.json or {}
    if "id" not in data:
        return jsonify({"error": "'id' is required"}), 400

    url = data.get("url") or data.get("api_url")
    if not url or not is_valid_url(url):
        return jsonify({"error": "A valid 'url' is required for updating."}), 400

    freq = data.get("check_frequency_minutes", 1)
    try:
        freq = int(freq)
        if freq <= 0: freq = 1
    except (ValueError, TypeError):
        freq = 1
        
    conn = _connect_db()
    try:
        cur = conn.cursor()
        cur.execute("""
            UPDATE monitored_apis 
            SET url = ?, category = ?, header_name = ?, header_value = ?, 
                check_frequency_minutes = ?, notification_email = ?
            WHERE id = ? """,
            (url, data.get("category"), data.get("header_name"), 
             data.get("header_value"), freq, data.get("notification_email"), data["id"]))
        conn.commit()
    finally:
        if conn:
            conn.close()
            
    return jsonify({"success": True, "message": "Monitor updated successfully."})


@app.route("/api/advanced/delete_monitor", methods=["POST"])
def delete_monitor():
    data = request.json or {}
    if "id" not in data: return jsonify({"error": "'id' is required"}), 400
    conn = _connect_db()
    cur = conn.cursor()
    cur.execute("DELETE FROM monitored_apis WHERE id = ?", (data["id"],))
    conn.commit()
    conn.close()
    return jsonify({"success": True})

@app.route("/api/advanced/history")
def get_history():
    api_id = request.args.get("id", type=int)
    if not api_id: return jsonify({"error": "'id' (api_id) is required"}), 400
    page = request.args.get("page", 1, type=int)
    per_page = 15
    conn = _connect_db()
    conn.row_factory = sqlite3.Row
    cur = conn.cursor()
    cur.execute("SELECT COUNT(id) FROM monitoring_logs WHERE api_id = ?", (api_id,))
    total_items = cur.fetchone()[0] or 0
    offset = (page - 1) * per_page
    cur.execute("SELECT * FROM monitoring_logs WHERE api_id = ? ORDER BY timestamp DESC LIMIT ? OFFSET ?", (api_id, per_page, offset))
    rows = [dict(r) for r in cur.fetchall()]
    conn.close()
    return jsonify({"history": rows, "total_pages": math.ceil(total_items / per_page) if per_page else 0, "current_page": page})

@app.route("/api/advanced/last_checks/<int:api_id>")
def get_last_checks(api_id):
    conn = _connect_db()
    conn.row_factory = sqlite3.Row
    cur = conn.cursor()
    cur.execute("SELECT is_up FROM monitoring_logs WHERE api_id = ? ORDER BY timestamp DESC LIMIT 15", (api_id,))
    rows = [dict(r) for r in cur.fetchall()]
    conn.close()
    for r in rows: r["is_up"] = bool(r.get("is_up"))
    return jsonify(rows)

@app.route("/api/advanced/log_details/<int:log_id>")
def get_log_details(log_id):
    conn = _connect_db()
    conn.row_factory = sqlite3.Row
    cur = conn.cursor()
    cur.execute("SELECT * FROM monitoring_logs WHERE id = ?", (log_id,))
    row = cur.fetchone()
    conn.close()
    if not row: return jsonify({"error": "Log not found"}), 404
    data = dict(row)
    if "is_up" in data: data["is_up"] = bool(data["is_up"])
    return jsonify(data)

# --- Main Execution ---
if __name__ == "__main__":
    try:
        init_db()
        print(f"[DB] Database initialized at {DATABASE_FILE}")
    except Exception as e:
        print(f"[DB ERROR] Database initialization failed: {e}")
        exit(1)
    try:
        monitor_thread = threading.Thread(target=monitor_worker, daemon=True)
        monitor_thread.start()
        print("[Monitor] Background thread started.")
    except Exception as e:
        print(f"[Monitor ERROR] Could not start monitor thread: {e}")
    try:
        app.run(port=5000, debug=True, use_reloader=False)
    except Exception as e:
        print(f"[Flask ERROR] Could not start Flask app: {e}")
