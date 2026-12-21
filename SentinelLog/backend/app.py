"""
app.py
------
SentinelLog Flask application entry point.

Run with:
    python backend/app.py
Dashboard will be served at http://localhost:5000/
"""

import os
import sys

sys.path.insert(0, os.path.dirname(__file__))  # allow `services.X` / `routes.X` imports

from flask import Flask, render_template

from services.database import init_db
from routes.logs import logs_bp
from routes.dashboard import dashboard_bp
from routes.lists import lists_bp
from routes.reports import reports_bp

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
UPLOAD_DIR = os.path.join(BASE_DIR, "uploads")
REPORT_DIR = os.path.join(BASE_DIR, "reports")

os.makedirs(UPLOAD_DIR, exist_ok=True)
os.makedirs(REPORT_DIR, exist_ok=True)

app = Flask(
    __name__,
    template_folder=os.path.join(BASE_DIR, "frontend", "templates"),
    static_folder=os.path.join(BASE_DIR, "frontend", "static"),
)
app.config["UPLOAD_DIR"] = UPLOAD_DIR
app.config["REPORT_DIR"] = REPORT_DIR
app.config["MAX_CONTENT_LENGTH"] = 200 * 1024 * 1024  # 200 MB, generous for "large file support"

app.register_blueprint(logs_bp, url_prefix="/api/logs")
app.register_blueprint(dashboard_bp, url_prefix="/api/dashboard")
app.register_blueprint(lists_bp, url_prefix="/api/lists")
app.register_blueprint(reports_bp, url_prefix="/api/reports")


@app.route("/")
def index():
    return render_template("index.html")


@app.errorhandler(413)
def too_large(e):
    return {"error": "File too large. Maximum upload size is 200MB."}, 413


@app.errorhandler(500)
def server_error(e):
    app.logger.exception("Unhandled server error")
    return {"error": "Internal server error. Check server logs for details."}, 500


if __name__ == "__main__":
    init_db()
    app.run(debug=os.environ.get("SENTINELLOG_DEBUG") == "1", host="127.0.0.1", port=5000)
