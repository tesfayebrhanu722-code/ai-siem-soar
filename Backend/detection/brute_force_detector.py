from sqlalchemy.orm import Session
from database.models import Log, Alert
from response.block_ip import block_ip
from response.notifier import send_telegram_alert
from datetime import datetime, timedelta

THRESHOLD = 6
TIME_WINDOW_MINUTES = 5

def detect_brute_force(db: Session):
    logs = db.query(Log).all()
    failed_attempts = {}

    for log in logs:
        if "Failed password" in log.message:
            ip = log.source_ip
            ts = datetime.fromtimestamp(log.timestamp)
            failed_attempts.setdefault(ip, []).append(ts)

    alerts = []
    for ip, timestamps in failed_attempts.items():
        timestamps.sort()
        for i in range(len(timestamps)):
            window_start = timestamps[i]
            window_end = window_start + timedelta(minutes=TIME_WINDOW_MINUTES)
            count = sum(1 for t in timestamps if window_start <= t <= window_end)

            if count >= THRESHOLD:
                exists = db.query(Alert).filter(
                    Alert.source_ip == ip,
                    Alert.alert_type == "SSH Brute Force"
                ).first()

                if not exists:
                    alert = Alert(
                        alert_type="SSH Brute Force",
                        source_ip=ip,
                        message=f"{count} failed login attempts in {TIME_WINDOW_MINUTES} minutes",
                        severity="high",
                        timestamp=datetime.now().timestamp()
                    )
                    db.add(alert)
                    db.commit()
                    alerts.append(ip)
                    block_ip(ip)

                    # Send Telegram Alert
                    send_telegram_alert(
                        attack_type="SSH Brute Force",
                        ip=ip,
                        severity="high",
                        message=f"{count} failed logins in {TIME_WINDOW_MINUTES} minutes"
                    )
                break  # avoid multiple alerts for same IP

    return alerts
