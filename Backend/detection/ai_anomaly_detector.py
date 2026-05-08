import os
import joblib
import pandas as pd
import time
from sklearn.ensemble import IsolationForest
from database.models import Log, Alert

MODEL_PATH = "detection/models/anomaly_model.pkl"

def train_anomaly_model(db):
    logs = db.query(Log).all()
    if len(logs) < 10: return

    data = []
    for log in logs:
        failed_login = 1 if "Failed password" in log.message else 0
        hour = int(float(log.timestamp) % 86400 // 3600)
        data.append([failed_login, hour])

    df = pd.DataFrame(data, columns=["failed_login", "hour"])
    model = IsolationForest(contamination=0.05, random_state=42, max_samples="auto")
    model.fit(df)

    os.makedirs(os.path.dirname(MODEL_PATH), exist_ok=True)
    joblib.dump(model, MODEL_PATH)
    print("🧠 [AI] Time Anomaly Model successfully trained & saved!")

def run_anomaly_detection(db, log_entry):
    if not os.path.exists(MODEL_PATH): return []

    model = joblib.load(MODEL_PATH)
    
    failed_login = 1 if "Failed password" in log_entry.message else 0
    hour = int(float(log_entry.timestamp) % 86400 // 3600)
    
    df_current = pd.DataFrame([[failed_login, hour]], columns=["failed_login", "hour"])
    prediction = model.predict(df_current)

    alerts = []
    if prediction[0] == -1:
        exists = db.query(Alert).filter(Alert.source_ip == log_entry.source_ip, Alert.alert_type == "AI Time Anomaly").first()
        if not exists:
            alert = Alert(alert_type="AI Time Anomaly", source_ip=log_entry.source_ip, message=f"Suspicious login hour ({hour}:00 UTC)", severity="medium", timestamp=time.time())
            db.add(alert)
            db.commit()
            alerts.append(log_entry.source_ip)
    return alerts
