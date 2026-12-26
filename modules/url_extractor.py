
import re
from urllib.parse import urlsplit

# Find HTTP and HTTPS URLs in email content
URL_PATTERN = re.compile(
    r'https?://[^\s<>"\']+',
    re.IGNORECASE
)

def extract_urls(email_body):
    """
    Extract unique HTTP and HTTPS URLs from an email body.
    """

    if not email_body:
        return []

    matches = URL_PATTERN.findall(email_body)

    urls = []

    for url in matches:

        # Remove common punctuation at the end of a URL
        url = url.rstrip(".,;:!?)\]}")

        if url not in urls:
            urls.append(url)

    return urls

def analyze_url(url):
    """
    Extract domain information and identify basic suspicious patterns.
    This is heuristic analysis, not a verdict that a URL is malicious.
    """

    findings = []

    try:
        parsed_url = urlsplit(url)

        hostname = parsed_url.hostname

        if not hostname:
            return {
                "url": url,
                "domain": None,
                "scheme": parsed_url.scheme,
                "findings": ["Invalid or missing hostname"]
            }

        domain = hostname.lower().rstrip(".")

        # Check for IP address instead of a domain name
        try:
            import ipaddress
            ipaddress.ip_address(domain)
            is_ip_address = True
        except ValueError:
            is_ip_address = False

        if is_ip_address:
            findings.append("URL uses an IP address instead of a domain")

        # Check for URL shortener services
        shortener_domains = {
            "bit.ly",
            "tinyurl.com",
            "t.co",
            "is.gd",
            "cutt.ly",
            "ow.ly"
        }

        if domain in shortener_domains:
            findings.append("URL uses a known URL shortener")

        # Check for unusually long URLs
        if len(url) > 200:
            findings.append("Unusually long URL")

        # Check for suspicious keywords in the URL
        suspicious_keywords = [
            "login",
            "verify",
            "password",
            "account",
            "secure",
            "update",
            "payment"
        ]

        url_lower = url.lower()

        matched_keywords = [
            keyword for keyword in suspicious_keywords
            if keyword in url_lower
        ]

        if matched_keywords:
            findings.append(
                "Contains sensitive-action keywords: "
                + ", ".join(matched_keywords)
            )

        return {
            "url": url,
            "domain": domain,
            "scheme": parsed_url.scheme,
            "findings": findings
        }

    except ValueError:
        return {
            "url": url,
            "domain": None,
            "scheme": None,
            "findings": ["Unable to parse URL"]
        }

def analyze_email_urls(email_body):
    """
    Extract and analyze all URLs found in an email body.
    """

    extracted_urls = extract_urls(email_body)

    results = []

    for url in extracted_urls:
        results.append(analyze_url(url))

    return results