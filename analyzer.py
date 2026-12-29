"""Offline heuristics. Submitted URLs are parsed as text and never visited."""
import ipaddress
import re
from urllib.parse import urlsplit

BRANDS = {"paypal": "paypal.com", "google": "google.com", "microsoft": "microsoft.com",
          "amazon": "amazon.com", "apple": "apple.com", "netflix": "netflix.com",
          "sbi": "sbi.co.in"}
OFFICIAL = set(BRANDS.values()) | {"amazon.in"}
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "cutt.ly", "rb.gy"}
BAIT = ("login", "verify", "secure", "update", "account", "password", "kyc", "reward")
TWO_PART = {"co.in", "co.uk", "com.au", "org.in", "net.in", "ac.in", "gov.in"}


def base_domain(host):
    parts = host.split(".")
    n = 3 if ".".join(parts[-2:]) in TWO_PART else 2
    return ".".join(parts[-n:])


def verdict(findings):
    score = min(100, sum(f["points"] for f in findings))
    level = "High risk" if score >= 50 else "Suspicious" if score >= 20 else "Few warning signs"
    return {"score": score, "level": level, "findings": findings}


def analyze_url(raw):
    raw = (raw or "").strip()
    if not raw or len(raw) > 2048 or any(c.isspace() or c == "\\" or ord(c) < 32 for c in raw):
        raise ValueError("Enter one URL without spaces or backslashes (2048 characters at most).")
    if "://" not in raw:
        raw = "http://" + raw
    parts = urlsplit(raw)
    port = parts.port  # raises ValueError if invalid
    host = (parts.hostname or "").rstrip(".")
    if parts.scheme not in ("http", "https") or "." not in host and ":" not in host:
        raise ValueError("Only complete http or https web addresses can be checked.")
    found = []

    def add(points, text):
        found.append({"points": points, "text": text})

    try:
        ipaddress.ip_address(host)
        is_ip = True
    except ValueError:
        is_ip = False
    domain = host if is_ip else base_domain(host)
    if is_ip:
        add(40, "Uses a raw IP address instead of a domain name.")
    if "@" in parts.netloc:
        add(40, "Contains '@': the real destination is the part after it.")
    if not host.isascii() or "xn--" in host:
        add(35, "Internationalised characters can imitate familiar letters.")
    if parts.scheme == "http":
        add(15, "No HTTPS (or none typed), so the connection may not be encrypted.")
    if port not in (None, 80, 443):
        add(15, "Uses an unusual port.")
    if domain in SHORTENERS:
        add(25, "Shortened link hides the destination.")
    if not is_ip and domain not in OFFICIAL:
        lookalike = host.translate(str.maketrans("0135", "oles"))
        tokens = re.split(r"[.-]", lookalike)
        for brand in BRANDS:
            if brand in tokens or (len(brand) > 4 and brand in lookalike):
                add(40, f"Mentions '{brand}' but the registered domain is {domain}.")
                break
        if host.count(".") - domain.count(".") >= 3:
            add(15, "Many subdomains can bury the real domain.")
        if host.count("-") >= 2:
            add(10, "Several hyphens in the host name.")
        if any(w in (host + parts.path).lower() for w in BAIT):
            add(15, "Uses pressure or login words such as 'verify' or 'account'.")
        if host.endswith((".zip", ".top", ".xyz", ".click", ".tk")):
            add(15, "Domain ending that is often abused.")
    return {"host": host, "domain": domain, **verdict(found)}


PATTERNS = [
    (20, r"urgent|immediately|within \d+ hours|suspended|locked", "Creates urgency or fear."),
    (30, r"\b(otp|password|pin|cvv)\b", "Mentions secrets such as a password or OTP."),
    (20, r"you(’|'| ha)ve won|prize|lottery|refund|reward", "Offers unexpected money or a prize."),
    (15, r"dear (customer|user|sir|member)", "Generic greeting."),
    (20, r"gift ?cards?|wire transfer|processing fee", "Asks for an unusual payment."),
    (10, r"click (here|below)|open the attach", "Pushes you to click or open something."),
]


def analyze_email(sender, subject, body):
    text = f"{subject}\n{body}"
    found = [{"points": p, "text": t} for p, rx, t in PATTERNS if re.search(rx, text, re.I)]
    sender = (sender or "").strip().strip(">").lower()
    if "@" in sender:
        domain = sender.rsplit("@", 1)[1]
        for brand, real in BRANDS.items():
            if brand in domain.replace("1", "l").replace("0", "o") and base_domain(domain) not in OFFICIAL:
                found.append({"points": 35, "text": f"Sender {domain} is not {real}."})
                break
    for url in re.findall(r"https?://[^\s<>\"']+", body)[:5]:
        try:
            result = analyze_url(url.rstrip(".,)"))
        except ValueError:
            continue
        if result["score"] >= 20:
            found.append({"points": 30, "text": f"Risky link to {result['host']}."})
    return verdict(found)
