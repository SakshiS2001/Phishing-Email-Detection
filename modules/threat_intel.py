
import os
import base64
import ipaddress
import requests
import pycountry

from dotenv import load_dotenv

load_dotenv()

VT_API_KEY = os.getenv("VIRUSTOTAL_API_KEY")
URLHAUS_AUTH_KEY = os.getenv("URLHAUS_AUTH_KEY")
ABUSEIPDB_API_KEY = os.getenv("ABUSEIPDB_API_KEY")
IPWHO_API_KEY = os.getenv("IPWHO_API_KEY")

TIMEOUT = 15


def api_error(service, message):
    return {
        "status": "API Error",
        "message": f"{service}: {message}"
    }

def get_country_name(country_code):
    """Convert ISO country code into a full country name."""

    if not country_code:
        return None

    country = pycountry.countries.get(
        alpha_2=country_code.upper()
    )

    return country.name if country else country_code

# -------------------------------------------------
# 1. VIRUSTOTAL - URL REPUTATION
# -------------------------------------------------

def check_virustotal_url(url):

    if not VT_API_KEY:
        return api_error("VirusTotal", "API key is missing.")

    url_id = base64.urlsafe_b64encode(
        url.encode("utf-8")
    ).decode("utf-8").rstrip("=")

    endpoint = f"https://www.virustotal.com/api/v3/urls/{url_id}"

    headers = {
        "x-apikey": VT_API_KEY
    }

    try:

        response = requests.get(
            endpoint,
            headers=headers,
            timeout=TIMEOUT
        )

        if response.status_code == 404:
            return {
                "status": "Not Found",
                "message": "No existing URL report found."
            }

        if response.status_code == 429:
            return {
                "status": "Rate Limited",
                "message": "VirusTotal API limit reached."
            }

        response.raise_for_status()

        data = response.json()

        stats = data["data"]["attributes"]["last_analysis_stats"]

        malicious = stats.get("malicious", 0)
        suspicious = stats.get("suspicious", 0)

        if malicious > 0:
            status = "Malicious"
        elif suspicious > 0:
            status = "Suspicious"
        else:
            status = "No Malicious Detections"

        return {
            "status": status,
            "malicious": malicious,
            "suspicious": suspicious,
            "harmless": stats.get("harmless", 0),
            "undetected": stats.get("undetected", 0),
            "message": "Existing report retrieved."
        }

    except requests.exceptions.Timeout:
        return api_error("VirusTotal", "Request timed out.")

    except requests.exceptions.HTTPError as error:
        return api_error("VirusTotal", str(error))

    except requests.exceptions.RequestException as error:
        return api_error("VirusTotal", str(error))

    except (KeyError, TypeError, ValueError):
        return api_error("VirusTotal", "Invalid API response.")


# -------------------------------------------------
# 2. URLHAUS - MALWARE URL LOOKUP
# -------------------------------------------------

def check_urlhaus(url):

    if not URLHAUS_AUTH_KEY:
        return api_error("URLhaus", "Auth-Key is missing.")

    endpoint = "https://urlhaus-api.abuse.ch/v1/url/"

    headers = {
        "Auth-Key": URLHAUS_AUTH_KEY
    }

    try:

        response = requests.post(
            endpoint,
            headers=headers,
            data={"url": url},
            timeout=TIMEOUT
        )

        if response.status_code == 429:
            return {
                "status": "Rate Limited",
                "message": "URLhaus request limit reached."
            }

        response.raise_for_status()

        data = response.json()
        query_status = data.get("query_status")

        if query_status == "no_results":
            return {
                "status": "Not Listed",
                "message": "URL not found in URLhaus."
            }

        if query_status == "ok":
            return {
                "status": "Listed",
                "threat": data.get("threat"),
                "url_status": data.get("url_status"),
                "date_added": data.get("date_added"),
                "tags": data.get("tags", []),
                "reference": data.get("urlhaus_reference"),
                "message": "URL found in URLhaus."
            }

        return api_error(
            "URLhaus",
            f"Unexpected query status: {query_status}"
        )

    except requests.exceptions.Timeout:
        return api_error("URLhaus", "Request timed out.")

    except requests.exceptions.HTTPError as error:
        return api_error("URLhaus", str(error))

    except requests.exceptions.RequestException as error:
        return api_error("URLhaus", str(error))

    except (KeyError, TypeError, ValueError):
        return api_error("URLhaus", "Invalid API response.")


# -------------------------------------------------
# 3. ABUSEIPDB - IP REPUTATION
# -------------------------------------------------

def check_abuseipdb(ip):

    if not ABUSEIPDB_API_KEY:
        return api_error("AbuseIPDB", "API key is missing.")

    try:
        address = ipaddress.ip_address(ip)

        if not address.is_global:
            return {
                "status": "Skipped",
                "message": "Non-public IP address."
            }

    except ValueError:
        return {
            "status": "Invalid IP",
            "message": "Invalid IP address."
        }

    endpoint = "https://api.abuseipdb.com/api/v2/check"

    headers = {
        "Key": ABUSEIPDB_API_KEY,
        "Accept": "application/json"
    }

    params = {
        "ipAddress": ip,
        "maxAgeInDays": 90
    }

    try:

        response = requests.get(
            endpoint,
            headers=headers,
            params=params,
            timeout=TIMEOUT
        )

        if response.status_code == 429:
            return {
                "status": "Rate Limited",
                "message": "AbuseIPDB daily limit reached."
            }

        response.raise_for_status()

        data = response.json()["data"]

        # Retrieve confidence score and report count separately
        score = data.get("abuseConfidenceScore") or 0
        total_reports = data.get("totalReports") or 0

        # Determine status using BOTH values
        if total_reports > 0 and score == 0:
            status = "Reports Found"

        elif score >= 75:
            status = "High Risk"

        elif score >= 25:
            status = "Medium Risk"

        elif score > 0:
            status = "Low Risk"

        else:
            status = "No Reports Found"

        return {
            "status": status,
            "ip": data.get("ipAddress"),
            "confidence_score": score,
            "country": get_country_name(data.get("countryCode")),
            "isp": data.get("isp"),
            "domain": data.get("domain"),
            "usage_type": data.get("usageType"),
            "total_reports": total_reports,
            "last_reported": data.get("lastReportedAt"),
            "is_tor": data.get("isTor"),
            "message": "IP reputation retrieved."
        }

    except requests.exceptions.Timeout:
        return api_error("AbuseIPDB", "Request timed out.")

    except requests.exceptions.HTTPError as error:
        return api_error("AbuseIPDB", str(error))

    except requests.exceptions.RequestException as error:
        return api_error("AbuseIPDB", str(error))

    except (KeyError, TypeError, ValueError):
        return api_error("AbuseIPDB", "Invalid API response.")


# -------------------------------------------------
# 4. IPWHO - IP GEOLOCATION
# -------------------------------------------------

def check_ip_geolocation(ip):

    if not IPWHO_API_KEY:
        return api_error("IPWho", "API key is missing.")

    try:
        address = ipaddress.ip_address(ip)

        if not address.is_global:
            return {
                "status": "Skipped",
                "message": "Non-public IP address."
            }

    except ValueError:
        return {
            "status": "Invalid IP",
            "message": "Invalid IP address."
        }

    endpoint = f"https://api.ipwho.org/ip/{ip}"

    headers = {
        "Authorization": f"Bearer {IPWHO_API_KEY}"
    }

    try:

        response = requests.get(
            endpoint,
            headers=headers,
            timeout=TIMEOUT
        )

        if response.status_code == 429:
            return {
                "status": "Rate Limited",
                "message": "IPWho request limit reached."
            }

        response.raise_for_status()

        result = response.json()

        if not result.get("success"):
            return {
                "status": "Lookup Failed",
                "message": "Geolocation lookup was unsuccessful."
            }

        data = result.get("data", {})
        geo = data.get("geoLocation", {})
        connection = data.get("connection", {})

        return {
            "status": "Success",
            "ip": data.get("ip", ip),
            "country": geo.get("country"),
            "country_code": geo.get("countryCode"),
            "region": geo.get("region"),
            "city": geo.get("city"),
            "latitude": geo.get("latitude"),
            "longitude": geo.get("longitude"),
            "accuracy_radius_km": geo.get("accuracy_radius"),
            "isp": connection.get("isp"),
            "organization": connection.get("org"),
            "asn": connection.get("asn_number"),
            "message": "IP geolocation retrieved."
        }

    except requests.exceptions.Timeout:
        return api_error("IPWho", "Request timed out.")

    except requests.exceptions.HTTPError as error:
        return api_error("IPWho", str(error))

    except requests.exceptions.RequestException as error:
        return api_error("IPWho", str(error))

    except (KeyError, TypeError, ValueError):
        return api_error("IPWho", "Invalid API response.")
