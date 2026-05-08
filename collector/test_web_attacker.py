from kafka import KafkaProducer
import json

producer = KafkaProducer(
    bootstrap_servers=['127.0.0.1:9092'],
    value_serializer=lambda v: json.dumps(v).encode('utf-8')
)

# Fake Nginx Log with an SQL Injection Attack
sqli_log = {
    "timestamp": 1700000000.0,
    "source_ip": "192.168.7.99",
    "event_type": "web_access",
    "message" : "GET /login?user=admin' OR 1=1-- HTTP/1.1"
}

# Fake Nginx Log with a Path Traversal Attack
traversal_log = {
    "timestamp": 1700000005.0,
    "source_ip": "156.102.21.90",
    "event_type": "web_access",
    "message": "GET /images/../../../../etc/passwd HTTP/1.1"
}

print("Firing Web Attacks into Kafka...")
producer.send("security_logs", sqli_log)
producer.send("security_logs", traversal_log)
producer.flush()
print("Attacks sent!")
