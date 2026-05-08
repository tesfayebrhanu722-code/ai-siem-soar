from response.firewall_daemon import run_firewall_daemon
from detection.rule_engine import run_standard_rules
from fastapi import Security, HTTPException, Depends
from fastapi.security.api_key import APIKeyHeader
from config import config
from detection.fim_detector import detect_fim_violations
from response.tarpit import run_tarpit
from detection.recon_detector import detect_port_scans
from detection.web_threat_detector import detect_web_attacks
import schedule
from detection.ai_behavior_detector import train_behavior_model, run_behavior_detection
from detection.ai_anomaly_detector import train_anomaly_model, run_anomaly_detection
import json
from kafka import KafkaConsumer
from fastapi.middleware.cors import CORSMiddleware
from fastapi import FastAPI, BackgroundTasks  # <-- Added BackgroundTasks
from pydantic import BaseModel
from typing import Union
from database.connection import engine, SessionLocal
from database.models import Log, Base, Alert
from detection.brute_force_detector import detect_brute_force
from detection.ai_anomaly_detector import run_anomaly_detection
from detection.ai_behavior_detector import run_behavior_detection
from detection.threat_intel_detector import detect_malicious_ips
from response.block_ip import block_ip
from response.unban_ip import unban_expired_ips
import time
import threading

app = FastAPI(title="AI Blue Team Platform", version="1.4.0") # Version bump!

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

Base.metadata.create_all(bind=engine)
import os
from fastapi.staticfiles import StaticFiles

# Find the frontend folder and host it on the /ui URL!
frontend_path = os.path.join(os.path.dirname(os.path.dirname(__file__)), "frontend")
app.mount("/ui", StaticFiles(directory=frontend_path, html=True), name="frontend")

class LogEvent(BaseModel):
    timestamp: Union[float, str]
    source_ip: str
    event_type: str
    message: str
    
    # --- SECURE AGENT GATEWAY ---
api_key_header = APIKeyHeader(name="X-SOC-API-KEY", auto_error=False)

async def verify_agent_key(api_key: str = Security(api_key_header)):
    if api_key == config.AGENT_API_KEY:
        return api_key
    print("🛑 WARNING: Unauthorized Agent tried to connect!")

    raise HTTPException(status_code=403, detail="Invalid Agent API Key")
# --- BACKGROUND WORKER FUNCTION ---
def process_log_background(log_data: dict):
    """Handles DB writing and AI Detection without blocking the API"""
    db = SessionLocal()
    try:
        try:
            ts = float(log_data["timestamp"])
        except (ValueError, TypeError):
            ts = time.time()

        new_log = Log(
            timestamp=ts,
            source_ip=log_data["source_ip"],
            event_type=log_data["event_type"],
            message=log_data["message"],
            processed=False
        )
        db.add(new_log)
        db.commit()
        
        print(f"⚙️ Processing detectors for {log_data['source_ip']}...")
# --- NEW DETECTION INFERENCE ---
        try: detect_brute_force(db)
        except Exception as e: print("Brute force failed:", e)

        try: run_anomaly_detection(db, new_log) # Pass the log object!
        except Exception as e: print("Anomaly failed:", e)

        try: run_behavior_detection(db, log_data["source_ip"]) # Pass the IP!
        except Exception as e: print("Behavior failed:", e)

        try: detect_malicious_ips(db, log_data["source_ip"]) # Pass the IP!
        except Exception as e: print("Threat intel failed:", e)

        # --- STANDARD SIEM RULE ENGINE ---
        try: run_standard_rules(db, new_log)
        except Exception as e: print("Rule Engine failed:", e)
   
        try: detect_web_attacks(db, new_log)
        except Exception as e: print("Web threat failed:", e)
         # --- NEW FIM DETECTOR ---
        try: detect_fim_violations(db, new_log)
        except Exception as e: print("FIM detect failed:", e)
       
 # --- PROACTIVE RECON DETECTOR ---
        try: detect_port_scans(db, new_log)
        except Exception as e: print("Recon detect failed:", e)

        new_log.processed = True
        db.commit()
    finally:
        db.close()

# --- REWRITTEN ASYNC ENDPOINT ---
# --- SECURE DISTRIBUTED INGESTION ENDPOINT ---
@app.post("/api/v1/agent/ingest")
def agent_ingest(log: LogEvent, background_tasks: BackgroundTasks, api_key: str = Depends(verify_agent_key)):
    log_dict = log.dict()
    
    # Process the remote log in the background
    background_tasks.add_task(process_log_background, log_dict)
    
    print(f"🌍 REMOTE AGENT ACCEPTED: Log from {log.source_ip}")
    return {"status": "success", "message": "Log ingested securely"}
# ... Keep the rest of your main.py code the same below this point (/alerts, /blocked, startup_event, etc) ...
# --- MITRE ATT&CK INTELLIGENCE MAPPING ---
MITRE_MAPPING = {
    "SSH Brute Force": {"id": "T1110", "tactic": "Credential Access"},
    "Reconnaissance Scan": {"id": "T1046", "tactic": "Discovery"},
    "File Integrity Violation": {"id": "T1565", "tactic": "Impact"},
    "AI Detected SQL Injection": {"id": "T1190", "tactic": "Initial Access"},
    "AI Detected XSS": {"id": "T1190", "tactic": "Initial Access"},
    "AI Detected Web Anomaly": {"id": "T1505", "tactic": "Execution"},
    "AI Bot Behavior": {"id": "T1078", "tactic": "Defense Evasion"},
    "AI Time Anomaly": {"id": "T1078", "tactic": "Valid Accounts"},
    "Global Threat Intel": {"id": "T1071", "tactic": "Command and Control"}
}

@app.get("/alerts")
def get_alerts():
    db = SessionLocal()
    try:
        alerts = db.query(Alert).order_by(Alert.timestamp.desc()).all()
        results = []
        for a in alerts:
            # Look up the MITRE info, default to T1000 (Unknown) if not mapped
            mitre_info = MITRE_MAPPING.get(a.alert_type, {"id": "T1000", "tactic": "Unknown"})
            
            results.append({
                "type": a.alert_type, 
                "ip": a.source_ip, 
                "severity": a.severity,
                "message": a.message, 
                "timestamp": a.timestamp,
                "mitre_id": mitre_info["id"],
                "mitre_tactic": mitre_info["tactic"]
            })
        return {"alerts": results}
    finally:
        db.close()
@app.delete("/alerts")
def clear_all_alerts():
    db = SessionLocal()
    try:
        deleted = db.query(Alert).delete()
        db.commit()
        return {"status": "success", "deleted": deleted}
    finally:
        db.close()

# Auto unban thread
def auto_unban_thread():
    print("🕒 Auto-unban thread started (checks every 60 seconds)")
    while True:
        try:
            unban_expired_ips()
        except Exception as e:
            print(f"Auto-unban error: {e}")
        time.sleep(60)
def kafka_consumer_thread():
    print("🎧 Kafka Consumer thread started (Listening for logs...)")
    while True: # <--- THIS IS THE MAGIC LINE WE MISSED
        try:
            # We explicitly use 127.0.0.1 to avoid Docker IPv6 confusion
            consumer = KafkaConsumer(
                'security_logs',
                bootstrap_servers=['127.0.0.1:9092'], 
                value_deserializer=lambda x: json.loads(x.decode('utf-8')),
                auto_offset_reset='earliest'
            )
            
            print("✅ Backend successfully connected to Kafka!")
            for message in consumer:
                log_data = message.value
                print(f"📨 KAFKA RECEIVED: Log from {log_data.get('source_ip')}")
                process_log_background(log_data)
                
        except Exception as e:
            print(f"❌ Kafka Consumer Error: {e}")
            print("Waiting 10 seconds before retrying...")
            time.sleep(10)
# --- STARTUP EVENTS ---
@app.on_event("startup")
def startup_event():
    # 1. Start Auto-Unban Thread
    unban_thread = threading.Thread(target=auto_unban_thread, daemon=True)
    unban_thread.start()
    
    # 2. Start Kafka Consumer Thread
    kafka_thread = threading.Thread(target=kafka_consumer_thread, daemon=True)
    kafka_thread.start()

    # 3. Start AI Background Training Thread (NEW!)
    ai_thread = threading.Thread(target=ai_training_thread, daemon=True)
    ai_thread.start()

    # --- NEW: START THE TARPIT ---
    tarpit_thread = threading.Thread(target=run_tarpit, daemon=True)
    tarpit_thread.start()

    # --- START PRIVILEGE SEPARATION DAEMON ---
    fw_thread = threading.Thread(target=run_firewall_daemon, daemon=True)
    fw_thread.start()
    
    print("✅ AI Blue Team Platform started successfully!")
    print("🛡️ Temporary blocking and Kafka ingestion enabled.")

def ai_training_thread():
    """Background thread that trains the AI models every 5 minutes"""
    print("🧠 AI Training thread started (Runs every 5 minutes)")
    
    def job():
        db = SessionLocal()
        try:
            train_anomaly_model(db)
            train_behavior_model(db)
        finally:
            db.close()

    # Run it once immediately on startup
    job() 
    
    # Then schedule it
    schedule.every(5).minutes.do(job)
    while True:
        schedule.run_pending()
        time.sleep(10)

@app.get("/blocked")
def get_blocked_ips():
    from response.unban_ip import list_blocked_ips
    output = list_blocked_ips() or ""

    blocked = []
    for line in output.splitlines():
        line = line.strip()
        if "REDIRECT" in line and "0.0.0.0/0" in line:
            parts = line.split()
            # Look for valid IP in the source column (usually index 3 or 4)
            for part in parts:
                if part.count('.') == 3 and not part.startswith("0.0.0.0"):
                    if part not in blocked:
                        blocked.append(part)
                    break

    return {"blocked_ips": blocked, "count": len(blocked)}
