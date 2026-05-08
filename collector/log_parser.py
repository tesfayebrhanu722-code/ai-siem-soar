import re
import time
import ipaddress

def is_valid_ip(ip: str) -> bool:
    try:
        ipaddress.ip_address(ip)
        return True
    except ValueError:
        return False

def parse_log_line(line: str):
    """Parses both SSH Auth logs AND Web Server (Nginx/Apache) logs"""
    line = line.strip()
    if not line:
        return None

    # 1. SSH FAILED LOGIN PARSER
    if "Failed password" in line:
        ip_match = re.search(r'from (\S+)', line)
        ip = ip_match.group(1) if ip_match else ""
        if ip and is_valid_ip(ip):
            return {
                "timestamp": time.time(),
                "source_ip": ip,
                "event_type": "ssh_failed_login",
                "message": line
            }

    # 2. WEB SERVER LOG PARSER (Nginx/Apache Format)
    # Example: 192.168.1.5 - - [10/Oct/2023:13:55:36 -0700] "GET /index.php?id=1' OR 1=1 HTTP/1.1" 404
    web_match = re.match(r'^(\S+) \S+ \S+ \[.*?\] "(.*?)"', line)
    if web_match:
        ip = web_match.group(1)
        request = web_match.group(2) # The actual HTTP request
        if is_valid_ip(ip):
            return {
                "timestamp": time.time(),
                "source_ip": ip,
                "event_type": "web_access",
                "message": request
            }
# 3. KERNEL TRIPWIRE / PORT SCAN PARSER
    # Example: kernel: [123.45] AI-SOC-TRIPWIRE: IN=eth0 OUT= MAC=... SRC=192.168.1.100 DST=... DPT=23
    if "AI-SOC-TRIPWIRE:" in line:
        # Extract IP using regex looking for SRC=
        ip_match = re.search(r'SRC=(\S+)', line)
        port_match = re.search(r'DPT=(\d+)', line)
        
        ip = ip_match.group(1) if ip_match else ""
        port = port_match.group(1) if port_match else "unknown"
        
        if ip and is_valid_ip(ip):
            return {
                "timestamp": time.time(),
                "source_ip": ip,
                "event_type": "port_scan_tripwire",
                "message": f"Touched restricted Honey-Port: {port}"
            }
# 4. PRIVILEGE ESCALATION PARSER (su root)
    if "FAILED SU (to root)" in line or ("su: pam_unix" in line and "authentication failure" in line and "user=root" in line):
        return {
            "timestamp": time.time(),
            "source_ip": "127.0.0.1",
            "event_type": "privilege_escalation",
            "message": line
        }
    return None
