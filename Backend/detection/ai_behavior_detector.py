import os
import joblib
import time
from sklearn.ensemble import IsolationForest
from database.models import Log, Alert

MODEL_PATH = "detection/models/behavior_model.pkl"

def train_behavior_model(db):
    """Background Task: Trains AI on historical login timing patterns."""
    logs = db.query(Log).all()
    ip_data = {}
    
    for log in logs:
        ip_data.setdefault(log.source_ip, []).append(float(log.timestamp))

    features = []
    for ip, times in ip_data.items():
        if len(times) < 2: continue
        times.sort()
        # Calculate time difference between login attempts
        time_diffs = [times[i+1] - times[i] for i in range(len(times)-1)]
        avg_time = sum(time_diffs) / len(time_diffs)
        features.append([len(times), avg_time])

    if len(features) < 5:
        return # Not enough data to train yet

    model = IsolationForest(contamination=0.1, random_state=42)
    model.fit(features)
    
    os.makedirs(os.path.dirname(MODEL_PATH), exist_ok=True)
    joblib.dump(model, MODEL_PATH)
    print("🧠 [AI] Behavior Model successfully trained & saved!")

def run_behavior_detection(db, current_ip):
    """Real-time Task: Predicts if current IP acts like a bot."""
    if not os.path.exists(MODEL_PATH):
        return [] # Skip if brain isn't trained yet
        
    model = joblib.load(MODEL_PATH)
    
    # Get history for THIS IP only
    logs = db.query(Log).filter(Log.source_ip == current_ip).all()
    if len(logs) < 2: return []
    
    times = sorted([float(log.timestamp) for log in logs])
    time_diffs = [times[i+1] - times[i] for i in range(len(times)-1)]
    avg_time = sum(time_diffs) / len(time_diffs)
    
    # AI Prediction
    feature_vector = [[len(times), avg_time]]
    prediction = model.predict(feature_vector)
    
    alerts = []
    if prediction[0] == -1:
        exists = db.query(Alert).filter(Alert.source_ip == current_ip, Alert.alert_type == "AI Bot Behavior").first()
        if not exists:
            alert = Alert(alert_type="AI Bot Behavior", source_ip=current_ip, message="AI detected non-human attack speed", severity="high", timestamp=time.time())
            db.add(alert)
            db.commit()
            alerts.append(current_ip)
            
    return alerts
