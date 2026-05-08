import time
import subprocess
from database.connection import SessionLocal
from database.models import FirewallRule
from config import config

def apply_iptables(ip, action):
    """Executes the actual Linux commands safely"""
    try:
        if action == "block":
            # Remove old rule, then add Tarpit rule
            subprocess.run(["sudo", "iptables", "-t", "nat", "-D", "PREROUTING", "-s", ip, "-p", "tcp", "-j", "REDIRECT", "--to-ports", "9999"], capture_output=True, check=False)
            res = subprocess.run(["sudo", "iptables", "-t", "nat", "-A", "PREROUTING", "-s", ip, "-p", "tcp", "-j", "REDIRECT", "--to-ports", "9999"], capture_output=True)
            
            # Save to text file for the auto-unban timer
            if res.returncode == 0:
                expiry = time.time() + config.BAN_DURATION_SECONDS
                with open(config.BANS_FILE, "a") as f:
                    f.write(f"{ip}|{expiry}\n")
            return res.returncode == 0
            
        elif action == "unban":
            # Delete Tarpit and Drop rules
            res1 = subprocess.run(["sudo", "iptables", "-t", "nat", "-D", "PREROUTING", "-s", ip, "-p", "tcp", "-j", "REDIRECT", "--to-ports", "9999"], capture_output=True)
            res2 = subprocess.run(["sudo", "iptables", "-D", "INPUT", "-s", ip, "-j", "DROP"], capture_output=True)
            return (res1.returncode == 0 or res2.returncode == 0)
            
    except Exception as e:
        print(f"❌ Daemon execution error: {e}")
        return False

def run_firewall_daemon():
    """Background loop that reads the database tickets"""
    print("🛡️ Privilege Separation: Firewall Daemon running in background...")
    while True:
        db = SessionLocal()
        try:
            # Find any tickets that the Web Server created
            pending_rules = db.query(FirewallRule).filter(FirewallRule.status == "pending").all()
            
            for rule in pending_rules:
                print(f"🔧 DAEMON: Executing {rule.action} for {rule.ip_address}...")
                
                success = apply_iptables(rule.ip_address, rule.action)
                
                # Mark the ticket as finished so we don't run it again
                rule.status = "applied" if success else "failed"
                db.commit()
                
                if success:
                    print(f"✅ DAEMON: Successfully applied {rule.action} to firewall.")
                    
        except Exception as e:
            pass
        finally:
            db.close()
            
        time.sleep(2) # Check the database every 2 seconds
