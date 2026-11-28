import base64
from pathlib import Path
from urllib.parse import urlparse

import joblib
import pandas as pd
import streamlit as st

from checks import brand_warnings, scan_page
from features import extract_features, normalize_url, to_origin

OUT = Path("outputs")
MODEL_PATH = OUT / "phishguard_model.joblib"   # best model, chosen by train.py
BG_IMAGE = "bg.jpg"        # put your image next to app.py (jpg/png/webp); optional
BG_OVERLAY = 0.75          # 0 = image fully visible, 1 = fully dark

st.set_page_config(page_title="PhishGuard", page_icon="🛡️", layout="centered")

# ---------------------------------------------------------------- trusted domains
TRUSTED = {
    "google.com", "youtube.com", "facebook.com", "instagram.com", "wikipedia.org",
    "en.wikipedia.org", "amazon.com", "microsoft.com", "apple.com", "github.com",
    "linkedin.com", "twitter.com", "x.com", "netflix.com", "paypal.com", "bbc.com",
    "nu.edu.pk", "isb.nu.edu.pk", "lhr.nu.edu.pk", "stackoverflow.com", "reddit.com",
}
_extra = Path("trusted_domains.txt")        # optional: one domain per line
if _extra.exists():
    for line in _extra.read_text().splitlines():
        d = line.strip().lower().split(",")[-1]   # also accepts Tranco "rank,domain" rows
        if d and not d.startswith("#"):
            TRUSTED.add(d)


def is_trusted(url: str) -> bool:
    """Exact hostname match only (after removing 'www.'), so google.com.evil.xyz is not trusted."""
    try:
        host = (urlparse(normalize_url(url)).hostname or "").lower()
    except ValueError:
        return False
    return host.removeprefix("www.") in TRUSTED


# ---------------------------------------------------------------- styling
st.markdown("""
<style>
@import url('https://fonts.googleapis.com/css2?family=Share+Tech+Mono&family=Orbitron:wght@600;800&display=swap');

html, body, [class*="css"], .stApp { font-family:'Share Tech Mono',monospace; }

/* default cyber background (used when there is no bg image) */
.stApp{
  background:
    repeating-linear-gradient(0deg, rgba(0,255,156,.03) 0 1px, transparent 1px 3px),
    linear-gradient(rgba(0,255,156,.07) 1px, transparent 1px),
    linear-gradient(90deg, rgba(0,255,156,.07) 1px, transparent 1px),
    radial-gradient(ellipse at top, #0b2a2f 0%, #050b12 60%);
  background-size: auto, 40px 40px, 40px 40px, auto;
}
[data-testid="stHeader"]{background:transparent;}
[data-testid="stSidebar"]{background:rgba(5,15,22,.92);border-right:1px solid #00ff9c55;}

h1{font-family:'Orbitron',sans-serif !important;color:#00ff9c !important;
   text-shadow:0 0 8px #00ff9c,0 0 22px #00ff9c88;letter-spacing:2px;}
h2,h3{color:#00e5ff !important;text-shadow:0 0 6px #00e5ff66;}

.stTextInput input{background:#07141c !important;color:#00ff9c !important;
  border:1px solid #00ff9c88 !important;border-radius:6px;
  font-family:'Share Tech Mono',monospace;}
.stTextInput input:focus{box-shadow:0 0 12px #00ff9c88 !important;}
.stButton>button,.stFormSubmitButton>button{background:#07141c;color:#00ff9c;
  border:1px solid #00ff9c;border-radius:6px;font-family:'Share Tech Mono',monospace;
  transition:all .15s;}
.stButton>button:hover,.stFormSubmitButton>button:hover{background:#00ff9c;
  color:#050b12;box-shadow:0 0 16px #00ff9c;}

.result-card{padding:1.2rem 1.5rem;border-radius:8px;margin:1rem 0;border:1px solid;
  backdrop-filter:blur(4px);}
.result-card h2{margin:0;font-size:1.5rem;}
.result-card p{margin:.3rem 0 0 0;opacity:.85;}
.safe{background:rgba(0,255,156,.08);border-color:#00ff9c;box-shadow:0 0 18px #00ff9c44;}
.warn{background:rgba(255,196,0,.08);border-color:#ffc400;box-shadow:0 0 18px #ffc40044;}
.bad {background:rgba(255,40,80,.10);border-color:#ff2850;box-shadow:0 0 18px #ff285066;}

.stTabs [data-baseweb="tab"]{color:#7fffd4;}
.stTabs [aria-selected="true"]{color:#00ff9c !important;}
</style>
""", unsafe_allow_html=True)


def set_background(path: str, overlay: float = 0.75):
    p = Path(path)
    if not p.exists():
        return
    b64 = base64.b64encode(p.read_bytes()).decode()
    ext = p.suffix.lstrip(".").lower()
    ext = "jpeg" if ext == "jpg" else ext
    st.markdown(f"""
    <style>
    .stApp {{
        background-image:
            linear-gradient(rgba(5,11,18,{overlay}), rgba(5,11,18,{overlay})),
            url("data:image/{ext};base64,{b64}");
        background-size: cover;
        background-position: center;
        background-attachment: fixed;
    }}
    </style>
    """, unsafe_allow_html=True)


set_background(BG_IMAGE, BG_OVERLAY)

# ---------------------------------------------------------------- model (single, best one)
@st.cache_resource
def load_model(path: str):
    return joblib.load(path)


if not MODEL_PATH.exists():
    st.error("No trained model found in `outputs/`. Run `python train.py --origin-only` first.")
    st.stop()

bundle = load_model(str(MODEL_PATH))
choice = bundle.get("name", "Model")

if "history" not in st.session_state:
    st.session_state.history = []

EXAMPLES = {
    "Google": "https://www.google.com",
    "Wikipedia": "https://en.wikipedia.org/wiki/Phishing",
    "IP address": "http://192.168.45.12/secure-login/verify-account.php",
    "Fake PayPal": "http://paypal-secure-login.account-verify.xyz/webscr?cmd=login",
    "Punycode": "http://xn--pypal-4ve.com/login",
}


def set_url(u):
    st.session_state.url_input = u


def signals(url):
    """Rule-of-thumb hints on the full URL (not the model's own reasoning)."""
    f = extract_features(normalize_url(url))
    out = []
    if f["has_ip_host"]: out.append("Uses an IP address instead of a domain name")
    if f["num_at"]: out.append("Contains an '@' symbol")
    if f["hostname_hyphens"] >= 2: out.append("Many hyphens in the domain")
    if f["suspicious_word_count"] >= 2: out.append("Several words like login/verify/secure")
    if f["has_punycode"]: out.append("Punycode (possible lookalike characters)")
    if f["is_shortener"]: out.append("URL shortener hides the real destination")
    if f["num_subdomains"] >= 3: out.append("Many subdomains")
    if f["url_length"] > 75: out.append("Unusually long URL")
    if not f["is_https"]: out.append("Not using HTTPS")
    return out


def show_image(path, caption):
    try:
        st.image(str(path), caption=caption, width="stretch")
    except Exception:
        st.image(str(path), caption=caption, use_container_width=True)


# ---------------------------------------------------------------- sidebar
with st.sidebar:
    st.header("About")
    st.write("PhishGuard classifies a URL as legitimate or potentially phishing "
             "using machine learning.")
    st.markdown(f"**Model:** {choice}  \n"
                f"**Analysis mode:** {'domain only' if bundle.get('origin_only') else 'full URL'}")
    if (OUT / "metrics.csv").exists():
        m = pd.read_csv(OUT / "metrics.csv")
        cols_wanted = [c for c in ["model", "accuracy", "precision", "recall", "f1"] if c in m.columns]
        st.subheader("Test metrics")
        st.dataframe(m[cols_wanted].set_index("model").round(3))
    st.caption("Educational prototype. It cannot guarantee a site is safe or malicious.")

# ---------------------------------------------------------------- main
st.title("🛡️ PhishGuard")
st.caption("AI-based phishing URL classifier")

tab_check, tab_perf = st.tabs(["🔍 Check a URL", "📊 Model performance"])

with tab_check:
    st.write("Try an example:")
    cols = st.columns(len(EXAMPLES))
    for col, (name, u) in zip(cols, EXAMPLES.items()):
        col.button(name, on_click=set_url, args=(u,))

    qr = st.file_uploader("Or upload a QR code image", type=["png", "jpg", "jpeg"])
    if qr is not None and st.session_state.get("last_qr") != qr.file_id:
        import cv2
        import numpy as np
        st.session_state.last_qr = qr.file_id
        img = cv2.imdecode(np.frombuffer(qr.getvalue(), np.uint8), cv2.IMREAD_COLOR)
        data = cv2.QRCodeDetector().detectAndDecode(img)[0] if img is not None else ""
        if data:
            st.session_state.url_input = data
            st.success("QR code read. Press Check URL below.")
        else:
            st.warning("No readable QR code found.")
    with st.form("check_form"):
        url = st.text_input("Enter a URL", key="url_input",
                            placeholder="https://example.com/login")
        scan = st.checkbox("Also scan the page (the server will visit the link)")
        submitted = st.form_submit_button("Check URL", type="primary")

    if submitted and url.strip():
        used = to_origin(url) if bundle.get("origin_only") else normalize_url(url)
        feats = extract_features(used)
        X = pd.DataFrame([feats], columns=bundle["features"])
        p = float(bundle["model"].predict_proba(X)[0][1])  # P(phishing)

        if is_trusted(url):
            cls, title, note = "safe", "✅ Well-known domain", "On the trusted-domain list. Model score shown for reference."
        elif p >= 0.7:
            cls, title, note = "bad", "⚠️ Likely PHISHING", "Avoid entering any personal information."
        elif p >= 0.4:
            cls, title, note = "warn", "❓ Uncertain", "Check the site manually before trusting it."
        else:
            cls, title, note = "safe", "✅ Appears legitimate", "No strong phishing indicators in the URL."
        st.markdown(f'<div class="result-card {cls}"><h2>{title}</h2><p>{note}</p></div>',
                    unsafe_allow_html=True)

        c1, c2, c3 = st.columns(3)
        c1.metric("Phishing probability", f"{p:.1%}")
        c2.metric("Legitimate probability", f"{1 - p:.1%}")
        c3.metric("HTTPS", "Yes" if normalize_url(url).startswith("https") else "No")
        st.progress(p)
        st.caption(f"Analysed as: `{used}`  |  Model: {choice}")

        sig = signals(url)
        if sig:
            st.subheader("Signals noticed")
            for s in sig:
                st.markdown(f"- {s}")

        warnings = brand_warnings(url)
        if warnings:
            st.subheader("Brand warnings")
            for w in warnings:
                st.warning(w)

        if scan:
            st.subheader("Page scan")
            with st.spinner("Scanning page..."):
                findings, error = scan_page(url)
            if error:
                st.info(f"Could not scan: {error}. This does not mean the link is safe.")
            elif findings:
                for item in findings:
                    st.warning(item)
            else:
                st.info("The basic scan found no warning signs. This does not prove the page is safe.")
        st.caption("Brand warnings and page scan are rule-based and do not change the model score.")

        with st.expander("Extracted features"):
            st.dataframe(pd.Series(feats, name="value"))

        st.session_state.history.insert(0, {"URL": url,
                                            "Phishing probability": round(p, 3),
                                            "Verdict": title})

    if st.session_state.history:
        st.subheader("Recent checks")
        st.dataframe(pd.DataFrame(st.session_state.history[:10]), hide_index=True)
        if st.button("Clear history"):
            st.session_state.history = []
            st.rerun()

with tab_perf:
    for fname, cap in [("roc_curves.png", "ROC curves"),
                       ("confusion_random_forest.png", "Confusion matrix - Random Forest"),
                       ("confusion_decision_tree.png", "Confusion matrix - Decision Tree"),
                       ("feature_importance.png", "Feature importance")]:
        if (OUT / fname).exists():
            show_image(OUT / fname, cap)