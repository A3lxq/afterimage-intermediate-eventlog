"""
afterimage-intermediate-eventlog -- artifact-download web app.

No live target here. The "service" on port 5000 only hands players
security.evtx, generated fresh at container start by
generate_artifacts.py. All 10 flags live inside that one real,
spec-valid Windows Event Log file; this app never computes or serves
a flag value itself.
"""
import os

from flask import Flask, render_template, send_from_directory

ARTIFACT_DIR = "/opt/app/static/artifacts"

app = Flask(__name__)


@app.route("/")
def index():
    return render_template("index.html", flag_prefix=os.environ.get("FLAG_PREFIX", "HLC"))


@app.route("/artifacts/<path:filename>")
def artifacts(filename):
    return send_from_directory(ARTIFACT_DIR, filename, as_attachment=True)


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)
