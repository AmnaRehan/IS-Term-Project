"""Rule-based checks shown beside the model score. Standard library only."""
import http.client
import ipaddress
import socket
import ssl
import time
from html.parser import HTMLParser
from urllib.parse import urljoin, urlparse

from features import normalize_url, to_origin

BRANDS = {
    "paypal": {"paypal.com"}, "google": {"google.com"}, "facebook": {"facebook.com"},
    "instagram": {"instagram.com"}, "microsoft": {"microsoft.com", "live.com", "microsoftonline.com"},
    "apple": {"apple.com", "icloud.com"}, "amazon": {"amazon.com"}, "netflix": {"netflix.com"},
    "linkedin": {"linkedin.com"}, "whatsapp": {"whatsapp.com"}, "github": {"github.com"},
}
SWAPS = str.maketrans("013457", "oleast")
MAX_BYTES = 1_000_000


def _host(url):
    return (urlparse(normalize_url(url)).hostname or "").lower()


def _site(url):
    return to_origin(url).removeprefix("http://")


def _one_edit(a, b):
    """True if b is one insert, delete or replacement away from a."""
    if a == b or abs(len(a) - len(b)) > 1:
        return False
    i = 0
    while i < min(len(a), len(b)) and a[i] == b[i]:
        i += 1
    return a[i + 1:] == b[i + 1:] or a[i:] == b[i + 1:] or a[i + 1:] == b[i:]


def brand_warnings(url):
    try:
        p = urlparse(normalize_url(url))
        host, site = _host(url), _site(url)
    except ValueError:
        return ["The URL could not be read"]
    name = site.split(".")[0]
    tokens = name.split("-")
    elsewhere = host.removesuffix(site) + p.path.lower()
    out = []
    for brand, official in BRANDS.items():
        if site in official:
            continue
        fixed = [t.translate(SWAPS).replace("rn", "m") for t in tokens]
        if name == brand:
            out.append(f"Uses the name '{brand}' on a domain not in our official list ({site})")
        elif brand in tokens:
            out.append(f"'{brand}' is combined with other words in the domain ({site})")
        elif brand in fixed or any(len(brand) >= 5 and _one_edit(brand, t) for t in tokens):
            out.append(f"Domain looks similar to '{brand}' ({site})")
        elif brand in elsewhere:
            out.append(f"'{brand}' appears in the address, but the real domain is {site}")
    return out


# ------------------------------------------------------------ page scan
def _public_ip(host, port):
    ips = [i[4][0] for i in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)]
    if not ips or any(not ipaddress.ip_address(ip.split("%")[0]).is_global for ip in ips):
        raise ValueError("local or private addresses are not scanned")
    return ips[0]


def fetch(url, redirects=3):
    """Download HTML from public addresses only. Returns (final_url, html)."""
    for _ in range(redirects + 1):
        p = urlparse(url)
        if p.scheme not in ("http", "https") or not p.hostname:
            raise ValueError("only http and https pages are scanned")
        default = 443 if p.scheme == "https" else 80
        if (p.port or default) != default:
            raise ValueError("unusual ports are not scanned")
        ip = _public_ip(p.hostname, default)
        sock = socket.create_connection((ip, default), timeout=5)   # connect to the checked IP
        conn = http.client.HTTPConnection(p.hostname, default, timeout=5)
        try:
            if p.scheme == "https":
                sock = ssl.create_default_context().wrap_socket(sock, server_hostname=p.hostname)
            conn.sock = sock
            path = (p.path or "/") + (f"?{p.query}" if p.query else "")
            host_header = p.hostname.encode("idna").decode()
            conn.request("GET", path, headers={"Host": host_header, "User-Agent": "PhishGuard-student-project",
                                              "Accept-Encoding": "identity"})
            r = conn.getresponse()
            if r.status in (301, 302, 303, 307, 308) and r.getheader("Location"):
                url = urljoin(url, r.getheader("Location"))
                continue
            if r.status >= 400:
                raise ValueError(f"the site returned error {r.status}")
            if "html" not in (r.getheader("Content-Type") or "").lower():
                raise ValueError("this is not an HTML page")
            body, end = b"", time.monotonic() + 8
            while len(body) < MAX_BYTES and time.monotonic() < end:
                chunk = r.read1(65536)
                if not chunk:
                    break
                body += chunk
            return url, body.decode("utf-8", errors="replace")
        finally:
            conn.close()
            sock.close()
    raise ValueError("too many redirects")


class _Page(HTMLParser):
    def __init__(self):
        super().__init__()
        self.passwords, self.hidden_frames = 0, 0
        self.actions, self.title, self._in_title = [], "", False

    def handle_starttag(self, tag, attrs):
        a = {k: (v or "") for k, v in attrs}
        if tag == "input" and a.get("type", "").lower() == "password":
            self.passwords += 1
        elif tag == "form" and a.get("action"):
            self.actions.append(a["action"])
        elif tag == "iframe":
            style = a.get("style", "").replace(" ", "").lower()
            if a.get("width") == "0" or a.get("height") == "0" or "display:none" in style:
                self.hidden_frames += 1
        elif tag == "title":
            self._in_title = True

    def handle_endtag(self, tag):
        if tag == "title":
            self._in_title = False

    def handle_data(self, data):
        if self._in_title:
            self.title += data


def analyse_html(start_url, final_url, html):
    page = _Page()
    page.feed(html)
    site, out = _site(final_url), []
    if _site(start_url) != site:
        out.append(f"Redirects to a different domain: {site}")
    if page.passwords:
        out.append("Page asks for a password (normal on real login pages)")
        if urlparse(final_url).scheme != "https":
            out.append("Password page is not using HTTPS")
    for action in page.actions:
        try:
            target = _site(urljoin(final_url, action)) if urlparse(urljoin(final_url, action)).hostname else ""
        except ValueError:
            continue
        if target and target != site:
            out.append(f"A form sends data to another domain: {target}")
    for brand, official in BRANDS.items():
        if brand in page.title.lower() and site not in official:
            out.append(f"Page title mentions '{brand}', but the domain is {site}")
    if page.hidden_frames:
        out.append("Page contains hidden frames")
    return list(dict.fromkeys(out))


def scan_page(url):
    """Returns (findings, error). An error means 'not scanned', not 'safe'."""
    try:
        start = normalize_url(url)
        final, html = fetch(start)
        return analyse_html(start, final, html), None
    except (OSError, ValueError, http.client.HTTPException) as e:
        return [], str(e)