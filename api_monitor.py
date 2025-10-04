import os
import json
import time
import threading
import tkinter as tk
from tkinter import scrolledtext
from scapy.all import sniff, DNS, DNSQR
from urllib.parse import urlparse
from datetime import datetime, timedelta

# latency & TLS check imports (from your app.py)
import io, socket, ssl, pycurl, idna
from cryptography import x509
from cryptography.hazmat.backends import default_backend
from plyer import notification   # pip install plyer

DATA_FILE = "dns_api_logs.json"
CHECK_INTERVAL = 10  # seconds
LATENCY_LIMIT = 3000  # ms, adjust as needed

# ---------------- TLS & Latency Checker ----------------
def get_certificate_details_crypto(url):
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

                sans = []
                try:
                    san_ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
                    sans = [name.value for name in san_ext]
                except Exception:
                    pass

                return {
                    "subject": cert.subject.rfc4514_string(),
                    "issuer": cert.issuer.rfc4514_string(),
                    "sans": ", ".join(sans),
                    "valid_from": cert.not_valid_before.isoformat(),
                    "valid_until": cert.not_valid_after.isoformat(),
                    "cipher": f"{cipher[0]} ({cipher[1]}, {cipher[2]} bits)"
                }
    except Exception as e:
        return {"error": str(e)}

def perform_latency_check(url, timeout=10):
    result = {"url": url, "timestamp": datetime.utcnow().isoformat()+"Z"}
    buffer = io.BytesIO()
    c = pycurl.Curl()
    c.setopt(c.URL, url)
    c.setopt(c.WRITEDATA, buffer)
    c.setopt(c.TIMEOUT, timeout)
    c.setopt(c.FOLLOWLOCATION, 1)

    try:
        result['certificate'] = get_certificate_details_crypto(url)
        c.perform()

        total_ms = c.getinfo(c.TOTAL_TIME) * 1000
        result.update({
            "status_code": c.getinfo(c.RESPONSE_CODE),
            "total_latency_ms": round(total_ms, 2),
            "content_type": c.getinfo(c.CONTENT_TYPE),
        })
        result["up"] = 200 <= result["status_code"] < 300
    except Exception as e:
        result.update({"error": str(e), "up": False})
    finally:
        c.close()
    return result

# ---------------- JSON Helpers ----------------
def read_logs():
    if not os.path.exists(DATA_FILE):
        return []
    try:
        with open(DATA_FILE, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return []

def save_logs(logs):
    with open(DATA_FILE, "w", encoding="utf-8") as f:
        json.dump(logs, f, indent=2)

# ---------------- Background Checker ----------------
last_seen = {}

def check_recent_apis(text_widget):
    while True:
        now = datetime.utcnow()
        # keep only last 30s
        active = {k:v for k,v in last_seen.items() if (now-v).total_seconds() <= 30}
        last_seen.clear()
        last_seen.update(active)

        results = []
        for domain in list(active.keys()):
            url = f"https://{domain}"
            res = perform_latency_check(url)
            results.append(res)

            if (not res.get("up")) or (res.get("total_latency_ms", 0) > LATENCY_LIMIT):
                notification.notify(
                    title="API Alert 🚨",
                    message=f"{domain} might be DOWN or slow!",
                    timeout=5
                )
                text_widget.insert(tk.END, f"[ALERT] {domain} issue detected!\n")
                text_widget.see(tk.END)

        if results:
            logs = read_logs()
            logs.extend(results)
            save_logs(logs)

        time.sleep(CHECK_INTERVAL)

# ---------------- Packet Sniffer ----------------
def dns_callback(packet, text_widget):
    if packet.haslayer(DNS) and packet.getlayer(DNS).qr == 0:  # query
        domain = packet[DNSQR].qname.decode().strip(".")
        if domain not in last_seen:
            last_seen[domain] = datetime.utcnow()
            text_widget.insert(tk.END, f"[DNS] {domain}\n")
            text_widget.see(tk.END)

def start_sniffing(text_widget):
    sniff(filter="udp port 53", prn=lambda pkt: dns_callback(pkt, text_widget), store=False)

# ---------------- GUI ----------------
def run_gui():
    root = tk.Tk()
    root.title("API Domain Monitor")
    root.geometry("600x400")

    lbl = tk.Label(root, text="Live Accessed Domains & Alerts", font=("Arial", 14))
    lbl.pack(pady=5)

    text_area = scrolledtext.ScrolledText(root, width=80, height=20)
    text_area.pack(padx=10, pady=10)

    # Threads
    threading.Thread(target=start_sniffing, args=(text_area,), daemon=True).start()
    threading.Thread(target=check_recent_apis, args=(text_area,), daemon=True).start()

    root.mainloop()

if __name__ == "__main__":
    run_gui()
