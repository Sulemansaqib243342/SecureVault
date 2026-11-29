"""
SecureVault On-Device Phishing / Smishing ML Pipeline
-----------------------------------------------------
1. Loads synthetic Pakistani/Roman Urdu/English dataset (`ml/data/synthetic_smishing_pk.csv`)
   and optionally downloads UCI SMS Spam Collection (CC BY 4.0) if internet is available.
2. Trains:
   - Text model: char_wb (3, 5) TF-IDF (max_features=800) + LogisticRegression
   - URL lexical model: 9 lexical features + LogisticRegression
3. Evaluates on a stratified 20% test split and prints real precision/recall/F1 & confusion matrix.
4. Exports weights/vocabulary to `mobile/assets/config/ml_phishing_model.json` for pure-Dart inference.
"""

import csv
import io
import json
import os
import re
import urllib.request
import zipfile
from pathlib import Path

from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import classification_report, confusion_matrix, precision_recall_fscore_support
from sklearn.model_selection import train_test_split

ROOT = Path(__file__).resolve().parent.parent
SYNTHETIC_CSV = ROOT / "ml" / "data" / "synthetic_smishing_pk.csv"
UCI_CACHE = ROOT / "ml" / "data" / "SMSSpamCollection"
OUT_JSON = ROOT / "mobile" / "assets" / "config" / "ml_phishing_model.json"

SUSPICIOUS_TLDS = {
    "xyz", "top", "tk", "ml", "ga", "cf", "gq", "work", "click", "buzz",
    "fit", "link", "rest", "country", "stream", "kim", "surf", "support",
}
SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd",
    "buff.ly", "rebrand.ly", "cutt.ly", "rb.gy", "shorturl.at", "tiny.cc",
}
URL_RE = re.compile(r"https?://[^\s/$.?#].[^\s]*", re.IGNORECASE)
IPV4_RE = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")


def maybe_load_uci_sms():
    """Downloads UCI SMS Spam Collection (CC BY 4.0) if not cached; skips gracefully if offline."""
    if not UCI_CACHE.exists():
        url = "https://archive.ics.uci.edu/static/public/228/sms+spam+collection.zip"
        try:
            print(f"Downloading UCI SMS Spam Collection from {url}...")
            req = urllib.request.Request(url, headers={"User-Agent": "SecureVault-ML/1.0"})
            with urllib.request.urlopen(req, timeout=10) as resp:
                data = resp.read()
            with zipfile.ZipFile(io.BytesIO(data)) as zf:
                for name in zf.namelist():
                    if name.endswith("SMSSpamCollection"):
                        UCI_CACHE.write_bytes(zf.read(name))
                        break
        except Exception as exc:
            print(f"Note: Could not download UCI dataset ({exc}); training on synthetic_smishing_pk.csv only.")
            return [], []

    texts, labels = [], []
    if UCI_CACHE.exists():
        with open(UCI_CACHE, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                parts = line.rstrip("\n").split("\t", 1)
                if len(parts) == 2:
                    lbl = 1 if parts[0].strip().lower() == "spam" else 0
                    texts.append(parts[1].strip())
                    labels.append(lbl)
    return texts, labels


def load_synthetic():
    texts, labels = [], []
    with open(SYNTHETIC_CSV, "r", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        for row in reader:
            texts.append(row["text"].strip())
            labels.append(int(row["label"]))
    return texts, labels


def extract_url_features(url: str):
    u = url.strip()
    lower = u.lower()
    host = ""
    scheme = ""
    if "://" in lower:
        scheme, rest = lower.split("://", 1)
        host = rest.split("/", 1)[0].split("?", 1)[0].split("@")[-1].split(":")[0]
    digits = sum(c.isdigit() for c in u)
    tld = host.split(".")[-1] if "." in host else ""
    return [
        min(len(u) / 100.0, 2.0),
        min(host.count(".") / 4.0, 2.0),
        min(host.count("-") / 3.0, 2.0),
        digits / max(len(u), 1),
        1.0 if "@" in u else 0.0,
        1.0 if IPV4_RE.match(host) else 0.0,
        1.0 if tld in SUSPICIOUS_TLDS else 0.0,
        1.0 if scheme == "http" else 0.0,
        1.0 if host in SHORTENERS else 0.0,
    ]


def main():
    syn_texts, syn_labels = load_synthetic()
    uci_texts, uci_labels = maybe_load_uci_sms()

    # Upweight synthetic Pakistani/Roman Urdu samples 3x so local smishing patterns are well represented
    all_texts = uci_texts + (syn_texts * 3)
    all_labels = uci_labels + (syn_labels * 3)

    X_train, X_test, y_train, y_test = train_test_split(
        all_texts, all_labels, test_size=0.2, random_state=42, stratify=all_labels
    )

    vectorizer = TfidfVectorizer(
        analyzer="char_wb",
        ngram_range=(3, 5),
        max_features=800,
        lowercase=True,
        sublinear_tf=True,
    )
    X_train_vec = vectorizer.fit_transform(X_train)
    X_test_vec = vectorizer.transform(X_test)

    text_clf = LogisticRegression(max_iter=1000, class_weight="balanced", C=1.5, random_state=42)
    text_clf.fit(X_train_vec, y_train)

    # Evaluate at recall-favoring threshold 0.45
    probs = text_clf.predict_proba(X_test_vec)[:, 1]
    preds = (probs >= 0.45).astype(int)
    p, r, f1, _ = precision_recall_fscore_support(y_test, preds, average="binary", zero_division=0)
    cm = confusion_matrix(y_test, preds)

    print("=== Text Classifier Evaluation (Threshold = 0.45) ===")
    print(f"Total samples: {len(all_texts)} (UCI={len(uci_texts)}, Synthetic PK x3={len(syn_texts)*3})")
    print(f"Test set size: {len(X_test)}")
    print(f"Precision: {p:.4f} | Recall: {r:.4f} | F1: {f1:.4f}")
    print("Confusion Matrix [[TN, FP], [FN, TP]]:")
    print(cm)
    print(classification_report(y_test, preds, digits=4))

    # Train lightweight URL lexical model on URLs extracted from dataset
    url_X, url_y = [], []
    for txt, lbl in zip(all_texts, all_labels):
        for m in URL_RE.findall(txt):
            url_X.append(extract_url_features(m))
            url_y.append(lbl)

    url_clf = LogisticRegression(max_iter=500, class_weight="balanced", random_state=42)
    url_clf.fit(url_X, url_y)
    url_preds = url_clf.predict(url_X)
    up, ur, uf1, _ = precision_recall_fscore_support(url_y, url_preds, average="binary", zero_division=0)
    print(f"=== URL Lexical Model (n={len(url_X)} URLs) ===")
    print(f"Precision: {up:.4f} | Recall: {ur:.4f} | F1: {uf1:.4f}")

    # Export compact JSON for pure-Dart inference
    vocab = {term: int(idx) for term, idx in vectorizer.vocabulary_.items()}
    model_payload = {
        "version": 1,
        "text_model": {
            "ngram_min": 3,
            "ngram_max": 5,
            "vocab": vocab,
            "idf": [round(float(v), 6) for v in vectorizer.idf_],
            "coef": [round(float(v), 6) for v in text_clf.coef_[0]],
            "intercept": round(float(text_clf.intercept_[0]), 6),
            "threshold_suspicious": 0.45,
            "threshold_dangerous": 0.70,
        },
        "url_model": {
            "coef": [round(float(v), 6) for v in url_clf.coef_[0]],
            "intercept": round(float(url_clf.intercept_[0]), 6),
        },
    }

    OUT_JSON.parent.mkdir(parents=True, exist_ok=True)
    OUT_JSON.write_text(json.dumps(model_payload), encoding="utf-8")
    print(f"✅ Exported pure-Dart ML model to {OUT_JSON} ({OUT_JSON.stat().st_size / 1024:.1f} KB)")


if __name__ == "__main__":
    main()
