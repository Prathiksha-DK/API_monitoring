import threading
import socket
import datetime
import tkinter as tk
from flask import Flask, request, jsonify
from tkinter import messagebox

# ---------------- API Setup ----------------
app = Flask(__name__)
traffic_log = []  # store visitor logs

@app.route("/")
def home():
    log_request("/")
    return jsonify({"service": "monitoring-api", "message": "API is running"})

@app.route("/ping")
def ping():
    log_request("/ping")
    return jsonify({"status": "ok", "time": datetime.datetime.now().isoformat()})

@app.route("/health")
def health():
    log_request("/health")
    return jsonify({
        "service": "monitoring-api",
        "status": "healthy",
        "uptime": datetime.datetime.now().isoformat()
    })

@app.route("/traffic")
def traffic():
    return jsonify({"visitors": traffic_log})

def log_request(endpoint):
    visitor = {
        "endpoint": endpoint,
        "ip": request.remote_addr,
        "time": datetime.datetime.now().isoformat()
    }
    traffic_log.append(visitor)

# ---------------- Flask Server Thread ----------------
server_thread = None
def run_api():
    app.run(host="0.0.0.0", port=5000, debug=False, use_reloader=False)

def start_api():
    global server_thread
    if server_thread and server_thread.is_alive():
        messagebox.showinfo("Info", "API is already running!")
        return
    server_thread = threading.Thread(target=run_api, daemon=True)
    server_thread.start()
    messagebox.showinfo("Started", f"API running at: http://{get_local_ip()}:5000")

def stop_api():
    # Flask doesn't support direct stop, so workaround:
    messagebox.showwarning("Stop", "Please close the app to stop the API.")

# ---------------- Utility ----------------
def get_local_ip():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
    except Exception:
        ip = "127.0.0.1"
    finally:
        s.close()
    return ip

def copy_api_url():
    root.clipboard_clear()
    root.clipboard_append(f"http://{get_local_ip()}:5000")
    messagebox.showinfo("Copied", "API URL copied to clipboard!")

# ---------------- Tkinter UI ----------------
root = tk.Tk()
root.title("API Manager")
root.geometry("300x200")

tk.Button(root, text="Start API", command=start_api, width=20, height=2).pack(pady=10)
tk.Button(root, text="Stop API", command=stop_api, width=20, height=2).pack(pady=10)
tk.Button(root, text="Copy API URL", command=copy_api_url, width=20, height=2).pack(pady=10)

root.mainloop()
