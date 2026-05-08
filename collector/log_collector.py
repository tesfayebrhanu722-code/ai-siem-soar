import time
import os
import sys
import json
from kafka import KafkaProducer
from log_parser import parse_log_line

# Allow passing a file via command line, default to auth.log
LOG_FILE = sys.argv[1] if len(sys.argv) > 1 else "/var/log/auth.log"
KAFKA_TOPIC = "security_logs"
KAFKA_SERVER = "localhost:9092"

print("🚀 AI Blue Team Kafka Log Collector - STARTED")
print(f"📁 Monitoring: {LOG_FILE}")
# Initialize Kafka Producer
try:
    producer = KafkaProducer(
        bootstrap_servers=[KAFKA_SERVER],
        value_serializer=lambda v: json.dumps(v).encode('utf-8')
    )
    print("✅ Successfully connected to Kafka Server!")
except Exception as e:
    print(f"❌ Failed to connect to Kafka: {e}")
    print("Make sure your Kafka server is running.")
    exit(1)

def tail_file():
    try:
        with open(LOG_FILE, "r") as f:
            f.seek(0, os.SEEK_END)
            
            
            while True:
                line = f.readline()
                if not line:
                    time.sleep(0.5)
                    continue
                
                line_stripped = line.strip()
                # THIS SHOWS US IF LINUX IS ACTUALLY WRITING THE LOG
                print(f"👀 RAW LOG SEEN: {line_stripped}") 
                
                parsed = parse_log_line(line_stripped)
                
                if parsed:
                    ip = parsed["source_ip"]
                    print(f"✅ Threat Detected from {ip} -> Sending to Kafka...")
                    try:
                        producer.send(KAFKA_TOPIC, parsed)
                        producer.flush()
                    except Exception as e:
                        print(f"❌ Kafka send failed: {e}")
    except KeyboardInterrupt:
        print("\n👋 Collector stopped by user.")
    except Exception as e:
        print(f"⚠️ Critical error: {e}")

if __name__ == "__main__":
    if not os.path.exists(LOG_FILE):
        print(f"❌ Log file not found: {LOG_FILE}")
    else:
        tail_file()
