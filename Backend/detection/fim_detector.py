from database.models import Alert
from response.notifier import send_telegram_alert
import time

def detect_fim_violations(db, log_entry):
    if log_entry.event_type not in ["fim_alert", "yara_malware_alert"]:
        return []

    ip = log_entry.source_ip
    
    # Check if it is a standard file change or a YARA Malware catch
    attack_type = "YARA Malware Detected" if log_entry.event_type == "yara_malware_alert" else "File Integrity Violation"

    alert = Alert(
        alert_type=attack_type,
        source_ip=ip,
        message=log_entry.message,
        severity="critical",
        timestamp=time.time()
    )
    db.add(alert)
    db.commit()

    send_telegram_alert(
        attack_type=attack_type,
        ip=ip,
        severity="critical",
        message=log_entry.message
    )
    
    print(f"🚨 {attack_type}: {log_entry.message}")
    return [ip]
