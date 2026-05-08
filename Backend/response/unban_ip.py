import subprocess
import os
import time

BANS_FILE = "/tmp/ai_blue_team_bans.txt"

def unban_ip(ip: str):
    """Manually unban a specific IP from the Tarpit"""
    try:
        # Delete the Tarpit REDIRECT rule
        command = ["sudo", "iptables", "-t", "nat", "-D", "PREROUTING", "-s", ip, "-p", "tcp", "-j", "REDIRECT", "--to-ports", "9999"]
        result = subprocess.run(command, capture_output=True, text=True)
        
        # Also try to delete old DROP rules just in case
        subprocess.run(["sudo", "iptables", "-D", "INPUT", "-s", ip, "-j", "DROP"], capture_output=True)
        
        if result.returncode == 0:
            print(f"✅ Successfully released IP from Tarpit: {ip}")
            return True
        else:
            return False
    except Exception as e:
        print(f"❌ Error unblocking {ip}: {e}")
        return False

def list_blocked_ips():
    """Show currently trapped IPs in the NAT table"""
    try:
        # Look in the NAT PREROUTING table now!
        result = subprocess.run(["sudo", "iptables", "-t", "nat", "-L", "PREROUTING", "-v", "-n"], capture_output=True, text=True)
        return result.stdout
    except Exception as e:
        print(f"Error listing trapped IPs: {e}")
        return None

def unban_expired_ips():
    """Auto-remove expired bans"""
    if not os.path.exists(BANS_FILE):
        return

    try:
        current_time = time.time()
        active_bans = []

        with open(BANS_FILE, "r") as f:
            for line in f:
                line = line.strip()
                if not line: continue
                try:
                    ip, expiry_str = line.split("|")
                    if current_time < float(expiry_str):
                        active_bans.append(line)
                    else:
                        unban_ip(ip) # Unban expired IP
                except:
                    continue

        with open(BANS_FILE, "w") as f:
            for ban in active_bans:
                f.write(ban + "\n")

    except Exception as e:
        print(f"Auto-unban error: {e}")

