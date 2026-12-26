
import os
import uuid
import logging

from pathlib import Path

from flask import (
    Flask,
    render_template,
    request,
    redirect,
    url_for,
    flash
)

from werkzeug.utils import secure_filename
from dotenv import load_dotenv

# Load environment variables from .env
load_dotenv()

# Email processing modules
from modules.email_parser import parse_email
from modules.header_analyzer import analyze_headers
from modules.url_extractor import analyze_email_urls
from modules.ip_extractor import extract_ip_addresses

# Threat intelligence modules
from modules.threat_intel import (
    check_virustotal_url,
    check_urlhaus,
    check_abuseipdb,
    check_ip_geolocation
)


# --------------------------------------------------
# APPLICATION CONFIGURATION
# --------------------------------------------------

app = Flask(__name__)

app.secret_key = os.getenv(
    "FLASK_SECRET_KEY",
    "development-only-change-this-secret"
)

app.config["MAX_CONTENT_LENGTH"] = 5 * 1024 * 1024

# Upload directory
UPLOAD_FOLDER = Path(app.instance_path) / "uploads"
UPLOAD_FOLDER.mkdir(parents=True, exist_ok=True)

app.config["UPLOAD_FOLDER"] = str(UPLOAD_FOLDER)

ALLOWED_EXTENSIONS = {".eml"}

logging.basicConfig(level=logging.INFO)


# --------------------------------------------------
# FILE VALIDATION
# --------------------------------------------------

def allowed_file(filename):
    """Check whether the uploaded file has an .eml extension."""

    return Path(filename).suffix.lower() in ALLOWED_EXTENSIONS


# --------------------------------------------------
# DASHBOARD ROUTE
# --------------------------------------------------

@app.route("/")
def home():

    return render_template("index.html")


# --------------------------------------------------
# EMAIL UPLOAD AND ANALYSIS
# --------------------------------------------------

@app.route("/upload", methods=["GET", "POST"])
def upload_email():

    if request.method == "GET":
        return render_template("email_upload.html")

    # Check whether a file was submitted
    if "email_file" not in request.files:

        flash("No file was selected.", "danger")
        return redirect(url_for("upload_email"))

    file = request.files["email_file"]

    # Check empty filename
    if not file.filename:

        flash("Please select an email file.", "warning")
        return redirect(url_for("upload_email"))

    # Validate extension
    if not allowed_file(file.filename):

        flash("Only .eml files are allowed.", "danger")
        return redirect(url_for("upload_email"))

    # Sanitize original filename
    safe_name = secure_filename(file.filename)

    if not safe_name:

        flash("Invalid filename.", "danger")
        return redirect(url_for("upload_email"))

    # Generate a unique stored filename
    stored_name = f"{uuid.uuid4().hex}.eml"

    file_path = Path(app.config["UPLOAD_FOLDER"]) / stored_name

    file.save(file_path)

    try:

        # ------------------------------------------
        # STEP 1: EMAIL PARSING
        # ------------------------------------------

        email_data = parse_email(file_path)

        app.logger.info("Email parsing completed.")

        # ------------------------------------------
        # STEP 2: HEADER ANALYSIS
        # ------------------------------------------

        header_analysis = analyze_headers(email_data)

        app.logger.info("Header analysis completed.")

        # ------------------------------------------
        # STEP 3: URL EXTRACTION
        # ------------------------------------------

        url_analysis = analyze_email_urls(
            email_data.get("body", "")
        )

        app.logger.info(
            "Extracted %s URLs.",
            len(url_analysis)
        )

        # ------------------------------------------
        # STEP 4: VIRUSTOTAL AND URLHAUS
        # ------------------------------------------

        for item in url_analysis:

            url = item.get("url")

            # VirusTotal URL reputation
            try:

                item["virustotal"] = check_virustotal_url(url)

            except Exception:

                app.logger.exception(
                    "VirusTotal lookup failed."
                )

                item["virustotal"] = {
                    "status": "Lookup Error",
                    "message": "Unable to retrieve VirusTotal results."
                }

            # URLhaus malware URL lookup
            try:

                item["urlhaus"] = check_urlhaus(url)

            except Exception:

                app.logger.exception(
                    "URLhaus lookup failed."
                )

                item["urlhaus"] = {
                    "status": "Lookup Error",
                    "message": "Unable to retrieve URLhaus results."
                }

        # ------------------------------------------
        # STEP 5: IP ADDRESS EXTRACTION
        # ------------------------------------------

        ip_addresses = extract_ip_addresses(
            email_data,
            url_analysis
        )

        app.logger.info(
            "Extracted %s IP addresses.",
            len(ip_addresses)
        )

        # ------------------------------------------
        # STEP 6: IP REPUTATION AND GEOLOCATION
        # ------------------------------------------

        ip_analysis = []

        reserved_ip_count = 0

        for ip in ip_addresses:

            # --------------------------------------
            # STEP 6A: ABUSEIPDB REPUTATION LOOKUP
            # --------------------------------------

            try:

                abuse_result = check_abuseipdb(ip)

            except Exception:

                app.logger.exception(
                    "AbuseIPDB lookup failed for %s.",
                    ip
                )

                abuse_result = {
                    "status": "Lookup Error",
                    "message": "Unable to retrieve AbuseIPDB results."
                }

            # --------------------------------------
            # STEP 6B: EXCLUDE RESERVED IP ADDRESSES
            # --------------------------------------

            usage_type = str(
                abuse_result.get("usage_type") or ""
            ).strip()

            if usage_type.casefold() == "reserved":

                reserved_ip_count += 1

                app.logger.info(
                    "Skipping reserved IP address: %s",
                    ip
                )

                continue

            # --------------------------------------
            # STEP 6C: IP GEOLOCATION LOOKUP
            # --------------------------------------

            try:

                geo_result = check_ip_geolocation(ip)

            except Exception:

                app.logger.exception(
                    "IP geolocation lookup failed for %s.",
                    ip
                )

                geo_result = {
                    "status": "Lookup Error",
                    "message": "Unable to retrieve geolocation results."
                }

            # --------------------------------------
            # STEP 6D: STORE DISPLAYABLE IP RESULTS
            # --------------------------------------

            ip_analysis.append({

                "ip": ip,

                "abuseipdb": abuse_result,

                "geolocation": geo_result

            })

        app.logger.info(
            "Excluded %s reserved IP addresses.",
            reserved_ip_count
        )

        app.logger.info(
            "Displaying %s IP addresses.",
            len(ip_analysis)
        )

        # ------------------------------------------
        # STEP 7: DISPLAY RESULTS IN TERMINAL
        # ------------------------------------------

        app.logger.info("========== EMAIL ANALYSIS ==========")

        app.logger.info("Email data: %s", email_data)

        app.logger.info("Header analysis: %s", header_analysis)

        app.logger.info("URL analysis: %s", url_analysis)

        app.logger.info("IP analysis: %s", ip_analysis)

        # ------------------------------------------
        # STEP 8: DISPLAY RESULTS IN BROWSER
        # ------------------------------------------

        return render_template(

            "email_results.html",

            email_data=email_data,

            header_analysis=header_analysis,

            url_analysis=url_analysis,

            ip_analysis=ip_analysis,

            reserved_ip_count=reserved_ip_count

        )

    except Exception:

        app.logger.exception("Email analysis failed.")

        # Remove the uploaded file if analysis fails
        file_path.unlink(missing_ok=True)

        flash(
            "Unable to analyze this email. Please check the application logs.",
            "danger"
        )

        return redirect(url_for("upload_email"))


# --------------------------------------------------
# APPLICATION ENTRY POINT
# --------------------------------------------------

if __name__ == "__main__":

    app.run(debug=True)
