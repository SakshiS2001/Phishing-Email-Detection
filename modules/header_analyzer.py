
from email.utils import parseaddr


def extract_email_address(value):
    """
    Extract the email address from a header value.
    Example: Security Team <security@example.com>
    """

    if not value:
        return None

    return parseaddr(str(value))[1].lower() or None


def analyze_headers(email_data):
    """
    Analyze email headers and identify suspicious indicators.
    """

    findings = []

    sender = extract_email_address(email_data.get("from"))
    reply_to = extract_email_address(email_data.get("reply_to"))
    return_path = extract_email_address(email_data.get("return_path"))

    # Check whether sender and Reply-To addresses differ
    if sender and reply_to and sender != reply_to:

        findings.append({
            "indicator": "Sender and Reply-To mismatch",
            "severity": "Medium",
            "description": (
                f"Sender address is {sender}, but replies are directed "
                f"to {reply_to}."
            )
        })

    # Check whether Return-Path and sender addresses differ
    if sender and return_path and sender != return_path:

        findings.append({
            "indicator": "Sender and Return-Path mismatch",
            "severity": "Low",
            "description": (
                f"Sender address is {sender}, but Return-Path is "
                f"{return_path}."
            )
        })

    return {
        "sender": sender,
        "reply_to": reply_to,
        "return_path": return_path,
        "findings": findings
    }
