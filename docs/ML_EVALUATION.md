# SecureVault On-Device ML Phishing & Smishing Evaluation

## 1. Training Pipeline
- **Script:** `ml/prepare_and_train.py`
- **Architecture:**
  - **Text Classifier:** Character n-gram (`char_wb`, 3–5 grams, `max_features=800`, `sublinear_tf=True`, L2-normalized) TF-IDF + `LogisticRegression(class_weight='balanced', C=1.5)`.
  - **URL Lexical Classifier:** 9 lexical features (URL length, dot count, hyphen count, digit ratio, `@` present, IPv4 host, suspicious TLD, `http://` scheme, URL shortener) + `LogisticRegression`.
  - **Exported Pure-Dart Model:** `mobile/assets/config/ml_phishing_model.json` (`25.7 KB`), executed 100% offline in `MlClassifier` (`mobile/lib/features/phishing/services/ml_classifier.dart`).

## 2. Dataset & Honest Availability Note
- **Synthetic Pakistani / Roman Urdu / English Dataset (`ml/data/synthetic_smishing_pk.csv`):** 160 hand-authored synthetic samples (80 scam/smishing, 80 legitimate bank/telco/personal messages; no real people's data), upweighted `3x` (`480` total samples, `96` stratified holdout test samples).
- **UCI SMS Spam Collection:** `prepare_and_train.py` attempted to fetch `https://archive.ics.uci.edu/static/public/228/sms+spam+collection.zip`, which returned `HTTP Error 502: Bad Gateway` during this run, so the model was trained on the synthetic dataset only.

## 3. Observed Evaluation Metrics (Threshold = 0.45)

### Text Classifier (`n = 96` test samples)
- **Precision:** `1.0000`
- **Recall:** `0.9792`
- **F1-Score:** `0.9895`
- **Accuracy:** `0.9896`
- **Confusion Matrix `[[TN, FP], [FN, TP]]`:**
  ```text
  [[48  0]
   [ 1 47]]
  ```

### URL Lexical Classifier (`n = 186` extracted URLs)
- **Precision:** `1.0000` | **Recall:** `1.0000` | **F1-Score:** `1.0000`

## 4. Rule + ML Combination Policy
- `MlClassifier.combineRulesAndMl(...)` merges rules and ML probabilities.
- **Safety Invariant:** ML alone can **raise** a `Low risk` / `Unknown` verdict to `Suspicious` or `Dangerous`, but ML can **never lower** a rules-based `Dangerous` verdict.

## 5. Honest Limitations
1. **Small Synthetic Dataset:** Because UCI returned HTTP 502, the exported weights reflect only the 160 synthetic Pakistani/Roman Urdu/English templates; real-world generalization on unseen slang or long conversational spam is narrower than a multi-thousand-sample corpus.
2. **Adversarial Obfuscation:** Heavy whitespace splitting, zero-width characters, or novel homoglyphs not seen in training n-grams can reduce ML confidence, which is why the rules engine remains the primary floor.
