from database.models import Alert
from response.notifier import send_telegram_alert
from response.block_ip import block_ip
import time

def detect_port_scans(db, log_entry):
    if log_entry.event_type != "port_scan_tripwire":
        return []

    # If they hit the tripwire, it's an immediate critical offense. No warnings.
    ip = log_entry.source_ip

    exists = db.query(Alert).filter(
        Alert.source_ip == ip, 
        Alert.alert_type == "Reconnaissance Scan"
    ).first()

    if not exists:
        # 1. Create the Database Alert
        alert = Alert(
            alert_type="Reconnaissance Scan",
            source_ip=ip,
            message=log_entry.message,
            severity="critical",
            timestamp=time.time()
        )
        db.add(alert)
        db.commit()

        # 2. Instantly Ban the IP (Active Response)
        block_ip(ip)

        # 3. Send Telegram Alert
        send_telegram_alert(
            attack_type="Reconnaissance / Port Scan",
            ip=ip,
            severity="critical",
            message=f"Hacker hit a tripwire! {log_entry.message}"
        )
        
        print(f"🚨 PROACTIVE DEFENSE: Blocked {ip} for Port Scanning!")
        return [ip]
        
    return []

