
import ipaddress
import re
from urllib.parse import urlsplit

IP_PATTERN = re.compile(
    r'(?<![0-9A-Fa-f:.])'
    r'(?:\d{1,3}\.){3}\d{1,3}'
    r'|'
    r'(?<![0-9A-Fa-f:])'
    r'[0-9A-Fa-f:]*:[0-9A-Fa-f:]+'
    r'(?![0-9A-Fa-f:])'
)

def is_public_ip(value):
    """Return True only for globally routable IP addresses."""

    try:
        address = ipaddress.ip_address(value)
        return address.is_global
    except ValueError:
        return False

def extract_ip_addresses(email_data, url_analysis):
    """
    Extract IP addresses from URL hosts and Received headers.
    """

    candidates = set()

    # Extract IP addresses from URL hostnames
    for item in url_analysis:

        url = item.get("url", "")

        try:
            hostname = urlsplit(url).hostname

            if hostname:
                candidates.add(hostname)

        except ValueError:
            continue

    # Extract IP candidates from Received headers
    for header in email_data.get("received", []):

        matches = IP_PATTERN.findall(header)

        for match in matches:
            candidates.add(match.strip("[]"))

    # Validate candidates and remove duplicates
    valid_ips = set()

    for candidate in candidates:

        try:
            address = ipaddress.ip_address(candidate)
            valid_ips.add(str(address))
        except ValueError:
            continue

    return sorted(valid_ips)