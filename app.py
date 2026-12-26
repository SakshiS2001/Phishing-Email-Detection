
from flask import Flask, render_template, request, redirect, url_for, flash
from werkzeug.utils import secure_filename
from modules.email_parser import parse_email
from pathlib import Path
import uuid
from modules.header_analyzer import analyze_headers
from modules.url_extractor import analyze_email_urls


app = Flask(__name__)

# Application configuration
app.secret_key = "replace-this-with-a-random-secret"

# Upload configuration
UPLOAD_FOLDER = Path(app.instance_path) / "uploads"
UPLOAD_FOLDER.mkdir(parents=True, exist_ok=True)

app.config["UPLOAD_FOLDER"] = str(UPLOAD_FOLDER)
app.config["MAX_CONTENT_LENGTH"] = 5 * 1024 * 1024

ALLOWED_EXTENSIONS = {".eml"}


# Check allowed file extension
def allowed_file(filename):
    return Path(filename).suffix.lower() in ALLOWED_EXTENSIONS


# Dashboard route
@app.route("/")
def home():
    return render_template("index.html")


# Email upload page


@app.route("/upload", methods=["GET", "POST"])
def upload_email():

    if request.method == "POST":

        if "email_file" not in request.files:
            flash("No file was selected.", "danger")
            return redirect(url_for("upload_email"))

        file = request.files["email_file"]

        if file.filename == "":
            flash("Please select an email file.", "warning")
            return redirect(url_for("upload_email"))

        if not allowed_file(file.filename):
            flash("Only .eml files are allowed.", "danger")
            return redirect(url_for("upload_email"))

        safe_name = secure_filename(file.filename)

        if not safe_name:
            flash("Invalid filename.", "danger")
            return redirect(url_for("upload_email"))

        # Generate a unique filename
        stored_name = f"{uuid.uuid4().hex}.eml"

        file_path = Path(app.config["UPLOAD_FOLDER"]) / stored_name

        file.save(file_path)

        try:
            # Step 1: Parse the uploaded email
            email_data = parse_email(file_path)

            # Step 2: Analyze email headers
            header_analysis = analyze_headers(email_data)

            # Step 3: Extract and analyze URLs
            url_analysis = analyze_email_urls(
                email_data.get("body", "")
            )

        except Exception:
            app.logger.exception("Email analysis failed")
            file_path.unlink(missing_ok=True)
            flash("Unable to analyze this email file.", "danger")
            return redirect(url_for("upload_email"))

        # Display analysis in terminal
        print("\n========== EMAIL ANALYSIS ==========")

        for key, value in email_data.items():
            print(f"{key}: {value}")

        print("\n========== HEADER ANALYSIS ==========")
        print(header_analysis)

        print("\n========== URL ANALYSIS ==========")
        print(url_analysis)

        print("====================================")

        # Display results in browser
        return render_template(
            "email_results.html",
            email_data=email_data,
            header_analysis=header_analysis,
            url_analysis=url_analysis
        )

    return render_template("email_upload.html")

if __name__ == "__main__":
    app.run(debug=True)
