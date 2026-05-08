import os
import joblib
import pandas as pd
import requests
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import make_pipeline
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score

# --- INDESTRUCTIBLE PATH ---
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
MODEL_PATH = os.path.join(BASE_DIR, "models", "nlp_web_model.pkl")

DATASET_URL = "https://raw.githubusercontent.com/payloadbox/sql-injection-payload-list/master/Intruder/exploit/sqli.txt"

# Emergency backup dataset formatted exactly like real network traffic!
FALLBACK_HACKER_DATA = [
    "GET /login?user=admin' OR 1=1-- HTTP/1.1",
    "POST /auth HTTP/1.1 user=1' OR '1'='1",
    "GET /api/data?id=1; DROP TABLE users HTTP/1.1",
    "GET /index.php?id=UNION SELECT username, password FROM users HTTP/1.1",
    "POST /comment HTTP/1.1 body=<script>alert(1)</script>",
    "GET /search?q=javascript:alert(document.cookie) HTTP/1.1",
    "GET /images/../../../../etc/passwd HTTP/1.1",
    "GET /download?file=../../windows/system32/cmd.exe HTTP/1.1",
    "GET /items?id=\" OR 1=1 -- HTTP/1.1",
    "GET /users?sort=' UNION ALL SELECT NULL,NULL,NULL-- HTTP/1.1",
    "POST /login HTTP/1.1 user=admin' #",
    "GET /query?val=' OR 'x'='x HTTP/1.1",
    "GET /search?q=1=1; EXEC xp_cmdshell 'dir' HTTP/1.1"
] * 40  # Multiply to give the AI enough data to study
def train_nlp_model():
    print("🧠 Downloading Real-World Cyber Threat Dataset...")
    
    hacker_payloads = []
    try:
        response = requests.get(DATASET_URL, timeout=5)
        if response.status_code == 200:
            lines = response.text.split('\n')
            hacker_payloads = [p.strip() for p in lines if len(p.strip()) > 2]
    except Exception:
        pass

    # If download failed or got a 404 page, use the fallback data!
    if len(hacker_payloads) < 50:
        print("⚠️ Download failed or blocked. Using emergency fallback dataset.")
        hacker_payloads = FALLBACK_HACKER_DATA
    else:
        print(f"✅ Downloaded {len(hacker_payloads)} malicious payloads from GitHub.")

    safe_payloads = [
        "GET /index.html HTTP/1.1", "GET /about-us HTTP/1.1", "POST /login HTTP/1.1",
        "GET /images/logo.png HTTP/1.1", "GET /style.css HTTP/1.1",
        "GET /api/users?id=123 HTTP/1.1", "GET /contact?msg=hello HTTP/1.1",
        "GET /search?q=shoes HTTP/1.1", "GET /blog/post-1 HTTP/1.1",
        "GET /favicon.ico HTTP/1.1", "GET /api/data?sort=asc HTTP/1.1"
    ] * (len(hacker_payloads) // 10 + 1) # Auto-balance the dataset

    texts = hacker_payloads + safe_payloads
    labels = [1] * len(hacker_payloads) + [0] * len(safe_payloads) 
    
    df = pd.DataFrame({"payload": texts, "label": labels})
    
    X_train, X_test, y_train, y_test = train_test_split(df['payload'], df['label'], test_size=0.2, random_state=42)

    print("🧠 Training NLP Pipeline (TF-IDF + Logistic Regression)...")
    
    pipeline = make_pipeline(
        TfidfVectorizer(analyzer='char_wb', ngram_range=(3, 5)), 
        LogisticRegression(max_iter=1000)
    )

    pipeline.fit(X_train, y_train)

    predictions = pipeline.predict(X_test)
    accuracy = accuracy_score(y_test, predictions)
    print(f"📊 AI Accuracy Score: {accuracy * 100:.2f}%")

    os.makedirs(os.path.dirname(MODEL_PATH), exist_ok=True)
    joblib.dump(pipeline, MODEL_PATH)
    print("✅ High-Fidelity NLP Web Threat Model successfully trained and saved!")

if __name__ == "__main__":
    train_nlp_model()
