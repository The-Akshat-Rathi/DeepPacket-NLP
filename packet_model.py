# packet_model.py
import joblib
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
import os

MODEL_PATH = "models/ip_classifier.pkl"

# --------- Helper: Determine class of an IP ---------
def get_ip_class(ip):
    try:
        first_octet = int(ip.split(".")[0])
        if   1 <= first_octet <= 126: return "A"
        elif 128 <= first_octet <= 191: return "B"
        elif 192 <= first_octet <= 223: return "C"
        elif 224 <= first_octet <= 239: return "D"
        elif 240 <= first_octet <= 254: return "E"
        else: return "Other"
    except:
        return "Other"

# --------- Train & Save Model (only if not already saved) ---------
def train_model():
    ips, labels = [], []
    for i in range(1, 255):
        ip = f"{i}.0.0.1"
        ips.append(ip)
        labels.append(get_ip_class(ip))

    vectorizer = TfidfVectorizer(analyzer="char", ngram_range=(1,3))
    X = vectorizer.fit_transform(ips)

    clf = LogisticRegression(max_iter=500)
    clf.fit(X, labels)

    os.makedirs("models", exist_ok=True)
    joblib.dump((vectorizer, clf), MODEL_PATH)

if not os.path.exists(MODEL_PATH):
    train_model()

# --------- Prediction Function ---------
def classify_ip(ip: str) -> str:
    """Classify a single IP into its network class."""
    vectorizer, clf = joblib.load(MODEL_PATH)
    X = vectorizer.transform([ip])
    pred = clf.predict(X)[0]
    return pred

# --------- Manual Test ---------
if __name__ == "__main__":
    test_ips = ["10.0.0.5", "172.16.0.1", "192.168.1.1", "230.0.0.1", "250.0.0.1"]
    for ip in test_ips:
        print(ip, "->", classify_ip(ip))
