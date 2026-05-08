import time
import os
import requests
import re
import socket
import urllib3
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
# --- AGENT CONFIGURATION ---
SOC_URL = "https://192.168.137.91:8443/api/v1/agent/ingest"  # Change to your Kali IP for your friend!
API_KEY = "super-secret-soc-key-2026"
LOG_FILE = "/var/log/auth.log"

print("🛡️ AI Blue Team - Universal Remote Agent v1.0")
print(f"📡 Connecting to Central SOC at {SOC_URL}...")

def send_to_soc(event_type, ip, message):
    """Securely transmits data to the central SOC"""
    payload = {
        "timestamp": time.time(),
        "source_ip": ip,
        "event_type": event_type,
        "message": message
    }
    
    headers = {
        "X-SOC-API-KEY": API_KEY,
        "Content-Type": "application/json"
    }
    
    try:
        res = requests.post(SOC_URL, json=payload, headers=headers, timeout=3, verify=False)
        if res.status_code == 200:
            print(f"✅ Transmitted to SOC: {event_type} from {ip}")
        else:
            print(f"❌ SOC Rejected Payload: {res.status_code} - {res.text}")
    except Exception as e:
        print(f"⚠️ Connection to Central SOC failed: {e}")

def monitor_logs():
    """Tails the local log file and streams to the SOC"""
    if not os.path.exists(LOG_FILE):
        print(f"❌ Log file not found: {LOG_FILE}")
        return

    print(f"👀 Agent monitoring local file: {LOG_FILE}")
    
    with open(LOG_FILE, "r") as f:
        f.seek(0, os.SEEK_END)
        while True:
            line = f.readline()
            if not line:
                time.sleep(0.5)
                continue
            
            line = line.strip()
            
            # Catch SSH Brute Force
            if "Failed password" in line:
                ip_match = re.search(r'from (\S+)', line)
                if ip_match:
                    send_to_soc("ssh_failed_login", ip_match.group(1), line)

if __name__ == "__main__":
    try:
        # Send a startup heartbeat
        send_to_soc("agent_heartbeat", socket.gethostbyname(socket.gethostname()), "Remote Agent Started")
        monitor_logs()
    except KeyboardInterrupt:
        print("\n👋 Agent shutting down.")
