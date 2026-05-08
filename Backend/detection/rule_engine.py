import os
import yaml
import re
import time
from database.models import Alert
from response.notifier import send_telegram_alert
from response.block_ip import block_ip

RULES_DIR = os.path.join(os.path.dirname(os.path.dirname(__file__)), "rules")

def load_rules():
    """Loads all standard YAML rules from the rules directory."""
    rules = []
    if not os.path.exists(RULES_DIR):
        return rules
        
    for filename in os.listdir(RULES_DIR):
        if filename.endswith(".yml") or filename.endswith(".yaml"):
            with open(os.path.join(RULES_DIR, filename), "r") as f:
                try:
                    rule = yaml.safe_load(f)
                    rules.append(rule)
                except Exception as e:
                    print(f"Error loading rule {filename}: {e}")
    return rules

# Load rules into memory once when the backend starts
SIEM_RULES = load_rules()

def run_standard_rules(db, log_entry):
    """Scans the log against all loaded SIEM YAML rules."""
    alerts_triggered = []
    
    for rule in SIEM_RULES:
        # Check if the log matches the rule's Regex condition
        if re.search(rule.get("condition", ""), log_entry.message, re.IGNORECASE):
            
            # Anti-Spam Check
            exists = db.query(Alert).filter(
                Alert.source_ip == log_entry.source_ip,
                Alert.alert_type == rule["title"]
            ).first()
            
            if not exists:
                # 1. Save to Database
                alert = Alert(
                    alert_type=rule["title"],
                    source_ip=log_entry.source_ip,
                    message=f"Standard Rule Match [{rule['id']}]: {log_entry.message[:80]}",
                    severity=rule["severity"],
                    timestamp=time.time()
                )
                db.add(alert)
                db.commit()
                
                # 2. Active Response (If the rule demands it)
                if rule.get("action") == "block":
                    block_ip(log_entry.source_ip)
                    
                # 3. Telegram Notification
                send_telegram_alert(
                    attack_type=rule["title"],
                    ip=log_entry.source_ip,
                    severity=rule["severity"],
                    message=f"Rule {rule['id']} Triggered: {log_entry.message[:50]}"
                )
                
                print(f"🎯 SIEM RULE TRIGGERED: {rule['title']} from {log_entry.source_ip}")
                alerts_triggered.append(log_entry.source_ip)
                
    return alerts_triggered
