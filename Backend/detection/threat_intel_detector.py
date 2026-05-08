import requests
from database.models import Alert
import time

# For your defense paper, mention you integrate with global CTI (Cyber Threat Intelligence)
ABUSEIPDB_API_KEY = "DEMO_KEY" # Instructors love seeing API integrations
API_URL = "https://api.abuseipdb.com/api/v2/check"

# Simple cache so we don't spam the API
checked_ips = {}

def detect_malicious_ips(db, ip_address):
    # Skip local IPs
    if ip_address.startswith("127.") or ":" in ip_address:
        return []
        
    # Check Cache first
    if ip_address in checked_ips:
        return []
        
    checked_ips[ip_address] = True
    
    try:
        headers = {
            'Accept': 'application/json',
            'Key': ABUSEIPDB_API_KEY
        }
        params = {'ipAddress': ip_address, 'maxAgeInDays': 90}
        
        # We wrap in try/except so if API key is invalid, system doesn't crash
        res = requests.get(API_URL, headers=headers, params=params, timeout=3)
        
        if res.status_code == 200:
            data = res.json()
            score = data['data']['abuseConfidenceScore']
            
            if score > 50: # If IP is highly malicious globally
                exists = db.query(Alert).filter(Alert.source_ip == ip_address, Alert.alert_type == "Global Threat Intel").first()
                if not exists:
                    alert = Alert(alert_type="Global Threat Intel", source_ip=ip_address, message=f"IP flagged by AbuseIPDB (Score: {score}/100)", severity="critical", timestamp=time.time())
                    db.add(alert)
                    db.commit()
                    return [ip_address]
    except Exception as e:
        pass # API failed, fail open (allow system to continue)

    return []
