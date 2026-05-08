import os
import time
import urllib.parse
import joblib
from database.models import Alert
from response.notifier import send_telegram_alert
from response.block_ip import block_ip

# --- INDESTRUCTIBLE PATH ---
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
MODEL_PATH = os.path.join(BASE_DIR, "models", "nlp_web_model.pkl")
# Keep the regex as a fallback/classifier, but let AI make the main decision
SQLI_SIGNATURES = ["union", "select", "1=1", "' or '"]
XSS_SIGNATURES = ["<script>", "javascript:", "onerror="]

def detect_web_attacks(db, log_entry):
    if log_entry.event_type != "web_access":
        return []

    # If the AI model isn't trained yet, skip detection
    if not os.path.exists(MODEL_PATH):
        return []

    # Load the NLP Model
    model = joblib.load(MODEL_PATH)

    # Decode the payload
    payload = urllib.parse.unquote(log_entry.message).lower()
    
    # --- AI INFERENCE ---
    # The AI calculates the probability (0.0 to 1.0) that this is a hacker
    probabilities = model.predict_proba([payload])[0]
    attack_probability = probabilities[1] # Probability of Class 1 (Malicious)

    # 🚨 DEBUG PRINT: See exactly what the AI thinks!
    print(f"🤖 AI Evaluated Payload. Malicious Confidence: {attack_probability*100:.1f}% -> {payload[:40]}")
# If AI is more than 65% sure this is an attack
    if attack_probability > 0.50:
        
        # Figure out the exact type of attack for the report
        attack_type = "AI Detected Web Anomaly"
        if any(sig in payload for sig in SQLI_SIGNATURES):
            attack_type = "AI Detected SQL Injection"
        elif any(sig in payload for sig in XSS_SIGNATURES):
            attack_type = "AI Detected XSS"

        exists = db.query(Alert).filter(
            Alert.source_ip == log_entry.source_ip, 
            Alert.alert_type == attack_type
        ).first()

        if not exists:
            # 1. Save to DB
            alert = Alert(
                alert_type=attack_type,
                source_ip=log_entry.source_ip,
                message=f"AI Confidence: {attack_probability*100:.1f}% | Payload: {log_entry.message[:50]}...",
                severity="critical",
                timestamp=time.time()
            )
            db.add(alert)
            db.commit()

            # 2. Telegram Alert
            send_telegram_alert(
                attack_type=attack_type,
                ip=log_entry.source_ip,
                severity="critical",
                message=f"NLP Model Confidence: {attack_probability*100:.1f}%\nPayload: `{log_entry.message[:50]}`"
            )
            # 3. Drop them into the Tarpit!
            block_ip(log_entry.source_ip)            
            print(f"🧠 NLP AI ALERT: {attack_type} from {log_entry.source_ip} (Confidence: {attack_probability*100:.1f}%)")
            return [log_entry.source_ip]
            
    return []
