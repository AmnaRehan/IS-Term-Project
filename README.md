# 🛡️ PhishGuard: AI-Based Phishing URL Classifier

PhishGuard estimates whether a URL is legitimate or potentially phishing, using machine learning on features taken from the URL text. The model does not visit the website. Rule-based brand warnings, an optional page scan and QR code input support the model's result.

**Live website:** https://phishguard-cyber.streamlit.app

## Problem statement
Phishing links imitate trusted services to steal passwords and personal information. Given a URL, PhishGuard estimates the probability that it is a phishing link (binary classification).

## Dataset
| | |
|---|---|
| Name | PhiUSIIL Phishing URL (Website), Prasad & Chandra (2024) |
| Source | [UCI Machine Learning Repository, ID 967](https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset) |
| Size | 235,795 URLs: 134,850 legitimate and 100,945 phishing (before duplicate removal) |
| Columns used | `URL` and `label` (0 = phishing, 1 = legitimate) |
| Licence | CC BY 4.0 |
| Location | `data/phishing_urls.csv` (downloaded by `train.py` if missing) |

The dataset's precomputed features are not used. PhishGuard extracts its own from the URL.

## How it works
```
URL ──► normalise ──► (domain-only mode: reduce to domain) ──► 33 features ──► model ──► verdict
```

### Features (`features.py`)
| Group | Examples |
|---|---|
| Lengths | URL, hostname, path, query, longest token |
| Character counts and ratios | dots, hyphens, slashes, `@`, digits, letters, special characters |
| Host | IP address, subdomains, TLD length, port, punycode, URL shortener |
| Content and randomness | suspicious words (login, verify, secure...), URL and host entropy |

**Domain-only mode** (`--origin-only`) reduces each URL to `http://<registered-domain>`, so the model cannot rely on dataset shortcuts such as the scheme, `www` or path style.

### Verdicts
| Condition | Result |
|---|---|
| Host is on the trusted list | ✅ Well-known domain (overrides the model) |
| Phishing probability 70% or more | ⚠️ Likely phishing |
| 40% to below 70% | ❓ Uncertain |
| Below 40% | ✅ Appears legitimate |

Extra domains can be added to `trusted_domains.txt`, one per line.

## App features
- Check a URL by typing it, choosing an example or uploading a **QR code** image.
- See phishing and legitimate probabilities and the extracted features.
- See rule-of-thumb warning signals from the full URL.
- **Brand warnings** for lookalike names (`paypa1.com`), brands combined with other words (`paypal-secure.xyz`) and brands placed outside the real domain (`paypal.com.evil.xyz`).
- **Optional page scan** for password fields, forms sending data to another domain, brand and title mismatches, hidden frames and redirects to another domain.
- View recent checks, test metrics, ROC curves, confusion matrices and feature importance.

Signals, brand warnings and page scan results are rule-based. They do not change the model's score.

### Page scan safety
Scanning is off by default. When ticked, the server requests the page. It accepts only HTTP and HTTPS on standard ports, refuses local and private network addresses (also after redirects), limits redirects, time and download size, and does not run page scripts.

## Training
- Duplicate and missing rows are removed.
- 80 / 20 train-test split **grouped by hostname**, so the same hostname is never in both.
- `GridSearchCV` with stratified 5-fold cross-validation, scored on F1.
- The model with the best test F1 is saved as `outputs/phishguard_model.joblib`.

## Results
Test set: 47,514 URLs (20,492 phishing). Phishing is the positive class.

| Model | Accuracy | Precision | Recall | F1 | ROC-AUC | CV F1 |
|---|---|---|---|---|---|---|
| **Decision Tree** (used by the app) | 0.740 | 0.768 | **0.568** | **0.653** | 0.775 | 0.683 ± 0.003 |
| Random Forest | **0.743** | **0.786** | 0.555 | 0.651 | **0.806** | **0.689 ± 0.003** |

Best parameters:
- Decision Tree: `max_depth=None`, `min_samples_leaf=1`
- Random Forest: `n_estimators=250`, `max_depth=None`, `min_samples_leaf=3`

### Analysis
- The two models are very close. Decision Tree has a slightly higher test F1, while Random Forest has better ROC-AUC, precision and cross-validation F1.
- **Recall is the main weakness:** about 43% of phishing URLs are missed by the Decision Tree (8,857 of 20,492).
- For comparison, always predicting "legitimate" would give about 57% accuracy.
- URL entropy and hostname entropy are the most important features in the Random Forest.

![Confusion matrix - Decision Tree](outputs/confusion_decision_tree.png)
![Confusion matrix - Random Forest](outputs/confusion_random_forest.png)
![ROC curves](outputs/roc_curves.png)
![Feature importance](outputs/feature_importance.png)

## How to run
```bash
git clone https://github.com/AmnaRehan/IS-Term-Project.git
cd IS-Term-Project
python -m venv .venv
# Windows
.venv\Scripts\activate
# macOS / Linux
source .venv/bin/activate

pip install -r requirements.txt     # includes opencv-python-headless for QR codes
python train.py --origin-only    # only needed if outputs/phishguard_model.joblib is missing
streamlit run app.py
```
Open http://localhost:8501.

The Random Forest model file (`outputs/model_random_forest.joblib`, about 243 MB) is not in the repository because of GitHub's file size limit.

## Project structure
```
├── app.py          Streamlit app
├── features.py     URL feature extraction
├── checks.py       brand warnings and page scan
├── train.py        model training and evaluation
├── data/           dataset
├── outputs/        models, metrics and plots
└── requirements.txt
```

## Limitations
- Many phishing URLs are missed, so a "legitimate" result is not proof of safety.
- Only the URL is analysed, not page content, certificates or domain age.
- In domain-only mode, the model ignores the path, query, subdomains and HTTPS.
- Phishing pages hosted on trusted or compromised domains can be missed.
- The page scan reads only the downloaded HTML, so content created by JavaScript is not seen. A failed scan or no findings does not mean a page is safe.
- Brand warnings cover a short list of brands and can give false alarms.
- QR reading needs a clear image.
- The trusted list is small and manually maintained.

## Disclaimer
Educational prototype. It cannot guarantee that a site is safe or malicious.