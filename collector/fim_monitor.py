import os
import hashlib
import time
import json
import yara
from kafka import KafkaProducer
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler

# --- CONFIGURATION ---
MONITORED_DIRECTORIES = ["./secure_files"]
BASELINE_FILE = "./fim_baseline.json"
YARA_RULES_FILE = "./malware.yar"
KAFKA_TOPIC = "security_logs"
KAFKA_SERVER = "127.0.0.1:9092"

# --- KAFKA & YARA SETUP ---
producer = KafkaProducer(bootstrap_servers=[KAFKA_SERVER], value_serializer=lambda v: json.dumps(v).encode('utf-8'))
yara_rules = yara.compile(filepath=YARA_RULES_FILE)
print("✅ FIM Connected to Kafka & YARA Engine Loaded!")

def calculate_sha256(file_path):
    sha256_hash = hashlib.sha256()
    try:
        with open(file_path, "rb") as f:
            for byte_block in iter(lambda: f.read(4096), b""):
                sha256_hash.update(byte_block)
        return sha256_hash.hexdigest()
    except Exception:
        return None

def alert_soc(event_type, filepath, message):
    print(f"🚨 ALERT: {message}")
    payload = {
        "timestamp": time.time(), "source_ip": "127.0.0.1", 
        "event_type": event_type, "message": message
    }
    producer.send(KAFKA_TOPIC, payload)
    producer.flush()

def scan_file_with_yara(filepath):
    """Scans the file with YARA. If malware is found, QUARANTINE IT."""
    try:
        matches = yara_rules.match(filepath)
        if matches:
            malware_name = matches[0].rule
            
            # ACTIVE DEFENSE: QUARANTINE THE FILE
            quarantine_path = filepath + ".QUARANTINED"
            os.chmod(filepath, 0o000) # Strip all permissions so it can't be executed
            os.rename(filepath, quarantine_path)
            
            alert_soc("yara_malware_alert", quarantine_path, f"YARA matched [{malware_name}] in {filepath}. FILE QUARANTINED.")
            return True
    except Exception as e:
        pass
    return False

class FIMEventHandler(FileSystemEventHandler):
    def __init__(self, baseline):
        self.baseline = baseline

    def on_modified(self, event):
        if event.is_directory or event.src_path.endswith(".QUARANTINED"): return
        new_hash = calculate_sha256(event.src_path)
        if new_hash and new_hash != self.baseline.get(event.src_path):
            # 1. YARA SCAN FIRST
            if scan_file_with_yara(event.src_path):
                return # Stop processing if quarantined
            
            # 2. STANDARD FIM ALERT
            alert_soc("fim_alert", event.src_path, f"File Integrity Violation: [MODIFIED] {event.src_path}")
            self.baseline[event.src_path] = new_hash

    def on_created(self, event):
        if event.is_directory or event.src_path.endswith(".QUARANTINED"): return
        # 1. YARA SCAN
        if scan_file_with_yara(event.src_path):
            return

        new_hash = calculate_sha256(event.src_path)
        if new_hash:
            alert_soc("fim_alert", event.src_path, f"File Integrity Violation: [CREATED] {event.src_path}")
            self.baseline[event.src_path] = new_hash

if __name__ == "__main__":
    baseline = {}
    event_handler = FIMEventHandler(baseline)
    observer = Observer()
    for directory in MONITORED_DIRECTORIES:
        if not os.path.exists(directory): os.makedirs(directory)
        observer.schedule(event_handler, directory, recursive=True)
    observer.start()
    print("🕵️ FIM + YARA Threat Hunter actively watching (0% CPU)...")
    try:
        while True: time.sleep(1)
    except KeyboardInterrupt:
        observer.stop()
    observer.join()
