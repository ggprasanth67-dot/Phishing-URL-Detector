import re
from urllib.parse import urlparse

def check_url(url):

    print("\n===== PHISHING URL DETECTOR =====")

    if not url.startswith(("http://", "https://")):
        url = "https://" + url

    parsed = urlparse(url)
    domain = parsed.netloc.lower()

    score = 0
    reasons = []

    # Check HTTPS
    if parsed.scheme != "https":
        score += 1
        reasons.append("Website does not use HTTPS")

    # Check IP address
    if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", domain):
        score += 2
        reasons.append("Uses IP address instead of domain")

    # Check suspicious words
    keywords = [
        "login", "verify", "free",
        "update", "secure", "account"
    ]

    for word in keywords:
        if word in url.lower():
            score += 1
            reasons.append("Suspicious keyword: " + word)

    # Check URL length
    if len(url) > 75:
        score += 1
        reasons.append("Unusually long URL")

    # Check @ symbol
    if "@" in url:
        score += 2
        reasons.append("Contains @ symbol")

    # Check hyphens
    if domain.count("-") >= 2:
        score += 1
        reasons.append("Multiple hyphens in domain")

    print("\nURL:", url)

    if score >= 4:
        print("\nRESULT: POTENTIALLY PHISHING")
    elif score >= 2:
        print("\nRESULT: SUSPICIOUS")
    else:
        print("\nRESULT: NO OBVIOUS WARNING SIGNS")

    print("\nRisk Score:", score)

    print("\nReasons:")
    if reasons:
        for reason in reasons:
            print("-", reason)
    else:
        print("- No suspicious patterns detected")

    print("\n================================")


while True:

    website = input("\nEnter Website URL (or exit): ")

    if website.lower() == "exit":
        print("Scanner Closed!")
        break

    check_url(website)
