from kafka import KafkaProducer
import time

producer = KafkaProducer(
    bootstrap_servers='localhost:9092'
)

LOG_FILE = "test.log"

def read_logs():
    with open(LOG_FILE,"r") as f:
        return f.readlines()

while True:

    logs = read_logs()

    for log in logs:
        producer.send(
            'security_logs',
            log.encode('utf-8')
        )

    time.sleep(5)
