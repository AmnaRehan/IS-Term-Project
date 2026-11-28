import math
import re
from urllib.parse import urlparse

SUSPICIOUS_WORDS = [
    "login", "signin", "verify", "update", "secure", "account", "banking",
    "confirm", "password", "paypal", "ebay", "webscr", "support", "wallet",
    "suspend", "billing", "free", "bonus", "lucky", "invoice",
]
SHORTENERS = ("bit.ly", "tinyurl.com", "goo.gl", "t.co", "ow.ly", "is.gd",
              "buff.ly", "rebrand.ly", "cutt.ly", "shorturl.at")
IP_RE = re.compile(r"^(\d{1,3}\.){3}\d{1,3}$")
_SLD = {"co", "com", "org", "net", "edu", "gov", "ac", "or", "ne", "go"}


def _entropy(s: str) -> float:
    if not s:
        return 0.0
    probs = [s.count(c) / len(s) for c in set(s)]
    return -sum(p * math.log2(p) for p in probs)


def normalize_url(url: str) -> str:
    url = url.strip()
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", url):
        url = "http://" + url
    return url


def to_origin(url: str) -> str:
    """Reduce a URL to http://<registered-domain> (no scheme / www / subdomain / path).
    Removes dataset shortcuts such as 'legitimate URLs are bare www.domain.tld'."""
    try:
        host = urlparse(normalize_url(url)).hostname or ""
    except ValueError:
        host = ""
    host = host.lower()
    if host and not IP_RE.match(host):
        parts = host.split(".")
        if len(parts) > 2:
            keep = 3 if (len(parts[-1]) == 2 and parts[-2] in _SLD) else 2
            host = ".".join(parts[-keep:])
    return "http://" + host


def extract_features(url: str) -> dict:
    url = normalize_url(str(url))
    try:
        p = urlparse(url)
        host = (p.hostname or "").lower()
        port = p.port
    except ValueError:
        p = urlparse("http://invalid")
        host, port = "", None
    path, query = p.path or "", p.query or ""
    parts = [x for x in host.split(".") if x]
    tld = parts[-1] if len(parts) > 1 else ""
    low = url.lower()
    n_letters = sum(c.isalpha() for c in url)
    n_digits = sum(c.isdigit() for c in url)
    n = max(len(url), 1)

    return {
        "url_length": len(url),
        "hostname_length": len(host),
        "path_length": len(path),
        "query_length": len(query),
        "num_dots": url.count("."),
        "num_hyphens": url.count("-"),
        "num_underscores": url.count("_"),
        "num_slashes": url.count("/"),
        "num_at": url.count("@"),
        "num_question": url.count("?"),
        "num_equals": url.count("="),
        "num_ampersand": url.count("&"),
        "num_percent": url.count("%"),
        "num_digits": n_digits,
        "num_letters": n_letters,
        "digit_ratio": n_digits / n,
        "letter_ratio": n_letters / n,
        "special_char_ratio": (n - n_letters - n_digits) / n,
        "has_ip_host": int(bool(IP_RE.match(host))),
        "is_https": int(p.scheme == "https"),
        "num_subdomains": max(len(parts) - 2, 0),
        "tld_length": len(tld),
        "hostname_digits": sum(c.isdigit() for c in host),
        "hostname_hyphens": host.count("-"),
        "path_depth": len([x for x in path.split("/") if x]),
        "has_port": int(port is not None),
        "is_shortener": int(host in SHORTENERS),
        "has_punycode": int("xn--" in host),
        "double_slash_in_path": int("//" in path),
        "suspicious_word_count": sum(w in low for w in SUSPICIOUS_WORDS),
        "url_entropy": _entropy(url),
        "host_entropy": _entropy(host),
        "longest_token_len": max((len(t) for t in re.split(r"[\W_]+", low) if t), default=0),
    }


FEATURE_NAMES = list(extract_features("http://example.com").keys())