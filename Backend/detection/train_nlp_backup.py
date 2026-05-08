import os
import joblib
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import make_pipeline

# --- INDESTRUCTIBLE PATH ---
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
MODEL_PATH = os.path.join(BASE_DIR, "models", "nlp_web_model.pkl")
# --- 1. BOOTSTRAP DATASET ---
# 0 = Normal Web Traffic (Safe)
# 1 = Malicious Payload (SQLi, XSS, Path Traversal)

data = [
    # SAFE PAYLOADS (0)
    ("GET /index.html HTTP/1.1", 0),
    ("GET /about-us HTTP/1.1", 0),
    ("POST /login HTTP/1.1 user=john", 0),
    ("GET /images/logo.png HTTP/1.1", 0),
    ("GET /style.css HTTP/1.1", 0),
    ("GET /api/users?id=123 HTTP/1.1", 0),
    ("GET /contact?msg=hello HTTP/1.1", 0),
    
    # MALICIOUS PAYLOADS (1)
    ("GET /login?user=admin' OR 1=1-- HTTP/1.1", 1),
    ("GET /index.php?id=1 UNION SELECT null, password FROM users", 1),
    ("POST /comment HTTP/1.1 msg=<script>alert(1)</script>", 1),
    ("GET /images/../../../../etc/passwd HTTP/1.1", 1),
    ("GET /search?q=javascript:eval(atob('base64')) HTTP/1.1", 1),
    ("GET /api/data?id=1; DROP TABLE users;", 1),
    ("GET /profile?name=<img src=x onerror=alert('xss')>", 1)
]

def train_nlp_model():
    print("🧠 Initializing NLP Text Analysis Training...")
    
    # Separate text and labels
    texts = [item[0] for item in data]
    labels = [item[1] for item in data]

    # Create an AI Pipeline:
    # 1. TF-IDF turns text into mathematics (word importance)
    # 2. Logistic Regression learns the pattern
    pipeline = make_pipeline(
        TfidfVectorizer(analyzer='char_wb', ngram_range=(3, 5)), # Looks at character clusters
        LogisticRegression()
    )

    # Train the AI
    pipeline.fit(texts, labels)

    # Save the AI Brain to disk
    os.makedirs(os.path.dirname(MODEL_PATH), exist_ok=True)
    joblib.dump(pipeline, MODEL_PATH)
    
    print("✅ NLP Web Threat Model successfully trained and saved!")

if __name__ == "__main__":
    train_nlp_model()
