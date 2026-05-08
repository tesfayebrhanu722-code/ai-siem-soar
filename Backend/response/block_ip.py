import ipaddress
import time
from database.connection import SessionLocal
from database.models import FirewallRule
from config import config

def is_valid_ip(ip: str) -> bool:
    try:
        ipaddress.ip_address(ip)
        return True
    except ValueError:
        return False

def block_ip(ip: str):
    """Securely requests a block by writing a ticket to the database"""
    if not is_valid_ip(ip):
        return False

    # Whitelist Check
    for prefix in config.WHITELIST:
        if ip.startswith(prefix):
            print(f"[SAFE] Skipping block for whitelisted IP: {ip}")
            return False

    db = SessionLocal()
    try:
        # Check if we already wrote a ticket for this IP
        existing = db.query(FirewallRule).filter(
            FirewallRule.ip_address == ip, 
            FirewallRule.status == "pending"
        ).first()
        
        if not existing:
            # 📝 WRITE THE TICKET TO THE DATABASE
            rule = FirewallRule(
                ip_address=ip, 
                action="block", 
                status="pending", 
                timestamp=time.time()
            )
            db.add(rule)
            db.commit()
            print(f"📝 WEB SERVER: Queued firewall block for {ip} in Database. Awaiting Daemon.")
            return True
            
    finally:
        db.close()
    return False
