"""Flask backend for the ML-powered malware and intrusion detection system.

Three detectors are exposed:

* ``/predict_file``  - static PE executable analysis
* ``/predict_api``   - API-call behaviour analysis
* ``/predict_traffic`` - network flow intrusion analysis

Models are trained lazily on the bundled compact samples the first time a
detector is used, then cached for the lifetime of the process.
"""

from __future__ import annotations

import os
import sys
import tempfile
import traceback
import uuid
from typing import Any

import pandas as pd
from flask import Flask, jsonify, request
from werkzeug.utils import secure_filename

current_dir = os.path.dirname(os.path.abspath(__file__))
root_dir = os.path.dirname(current_dir)
if root_dir not in sys.path:
    sys.path.append(root_dir)

from backend.models.api_model import APIModel
from backend.models.intrusion_model import IntrusionModel
from backend.models.malware_model import MalwareModel
from backend.utils.live_scanner import scan_directory_live
from backend.utils.packet_sniffer import PacketSniffer
import backend.database as database

database.init_db()

app = Flask(__name__)
# Vercel caps request bodies at ~4.5 MB, so keep the default below that there.
_default_upload_mb = "4" if os.getenv("VERCEL") else "80"
app.config["MAX_CONTENT_LENGTH"] = (
    int(os.getenv("IDS_MAX_UPLOAD_MB", _default_upload_mb)) * 1024 * 1024
)

malware_model = MalwareModel()
intrusion_model = IntrusionModel()
api_model = APIModel()
sniffer = PacketSniffer()

ADMIN_PASSWORD = os.getenv("IDS_ADMIN_PASSWORD", "admin123")


def _save_upload(file_storage: Any) -> tuple[str, str]:
    original = secure_filename(file_storage.filename or "upload.bin") or "upload.bin"
    unique = f"{uuid.uuid4().hex}_{original}"
    path = os.path.join(tempfile.gettempdir(), unique)
    file_storage.save(path)
    return path, original


def _log(action: str, target: str, threat: str, details: str) -> None:
    database.add_log(action, target, threat, details)


@app.route("/", methods=["GET"])
def health_check() -> Any:
    return jsonify(
        {
            "status": "running",
            "message": "ML-Powered IDS/Malware Detection API is live.",
            "detectors": ["pe", "api", "network"],
            "docs": {
                "pe": "POST /predict_file (multipart 'file')",
                "api": "POST /predict_api (multipart 'file', optional)",
                "network": "POST /predict_traffic (multipart 'file', optional)",
            },
        }
    )


@app.route("/model_info", methods=["GET"])
def model_info() -> Any:
    return jsonify(
        {
            "status": "success",
            "detectors": {
                "pe": malware_model.info(),
                "api": api_model.info(),
                "network": intrusion_model.info(),
            },
            "sample_rows": {
                "pe": 5000,
                "api": 1999,
                "network": 6000,
            },
        }
    )


@app.route("/predict_file", methods=["POST"])
def predict_file() -> Any:
    """Static PE malware prediction. Expects multipart field ``file``."""
    try:
        if "file" not in request.files:
            return jsonify({"error": "No file part in the request", "status": "failed"}), 400
        file = request.files["file"]
        if not file.filename:
            return jsonify({"error": "No selected file", "status": "failed"}), 400

        temp_path, original_filename = _save_upload(file)
        try:
            result = malware_model.predict(temp_path)
            if "error" in result:
                result["status"] = "failed"
                return jsonify(result), 400
            result["status"] = "success"
            _log(
                "Predict File",
                original_filename,
                result.get("prediction", "Unknown"),
                f"Malicious prob: {result.get('probability_malicious', 0):.2f}",
            )
            return jsonify(result), 200
        finally:
            if os.path.exists(temp_path):
                try:
                    os.remove(temp_path)
                except OSError:
                    pass
    except Exception as exc:  # pragma: no cover - defensive
        traceback.print_exc()
        return jsonify({"error": str(exc), "status": "error"}), 500


@app.route("/predict_pe_sample", methods=["POST"])
def predict_pe_sample() -> Any:
    """Score one held-out PE row so the demo works without uploading a binary."""
    try:
        result = malware_model.predict_sample()
        if "error" in result:
            return jsonify(result), 400
        result["status"] = "success"
        _log("PE demo sample", "bundled test row", result.get("prediction", "Unknown"), "Demo")
        return jsonify(result), 200
    except Exception as exc:  # pragma: no cover
        traceback.print_exc()
        return jsonify({"error": str(exc), "status": "error"}), 500


@app.route("/predict_api", methods=["POST"])
def predict_api() -> Any:
    """API-call malware prediction from a CSV, or the bundled test sample."""
    try:
        file = request.files.get("file")
        if file is not None and file.filename:
            temp_path, original_filename = _save_upload(file)
            try:
                result = api_model.predict_csv(temp_path)
            finally:
                if os.path.exists(temp_path):
                    try:
                        os.remove(temp_path)
                    except OSError:
                        pass
        else:
            original_filename = "bundled API-call sample"
            result = api_model.predict_sample(limit=60)

        if "error" in result:
            result["status"] = "failed"
            return jsonify(result), 400
        result["status"] = "success"
        _log(
            "Predict API Calls",
            original_filename,
            result.get("overall_threat_level", "Unknown"),
            f"Malicious: {result.get('malicious_detected', 0)} / {result.get('total_rows', 0)}",
        )
        return jsonify(result), 200
    except Exception as exc:  # pragma: no cover
        traceback.print_exc()
        return jsonify({"error": str(exc), "status": "error"}), 500


@app.route("/predict_traffic", methods=["POST"])
def predict_traffic() -> Any:
    """Network intrusion prediction from a flow CSV, or the bundled sample."""
    try:
        file = request.files.get("file")
        if file is not None and file.filename:
            temp_path, original_filename = _save_upload(file)
            try:
                result = intrusion_model.predict(temp_path)
            finally:
                if os.path.exists(temp_path):
                    try:
                        os.remove(temp_path)
                    except OSError:
                        pass
        else:
            original_filename = "bundled network sample"
            result = intrusion_model.predict_sample(limit=60)

        if "error" in result:
            result["status"] = "failed"
            return jsonify(result), 400
        result["status"] = "success"
        _log(
            "Predict Traffic",
            original_filename,
            result.get("overall_threat_level", "Unknown"),
            f"Intrusions: {result.get('intrusions_detected', 0)} / {result.get('total_flows', 0)}",
        )
        return jsonify(result), 200
    except Exception as exc:  # pragma: no cover
        traceback.print_exc()
        return jsonify({"error": str(exc), "status": "error"}), 500


@app.route("/scan_directory", methods=["POST"])
def scan_directory() -> Any:
    """Recursively scan a server-side directory. Local use only."""
    try:
        data = request.get_json(silent=True)
        if not data or "directory" not in data:
            return jsonify({"error": "Missing 'directory' in request body.", "status": "failed"}), 400
        directory_path = str(data["directory"]).strip()
        if not directory_path:
            return jsonify({"error": "Directory path cannot be empty.", "status": "failed"}), 400

        result = scan_directory_live(directory_path, malware_model)
        if "error" in result:
            result["status"] = "failed"
            return jsonify(result), 400
        result["status"] = "success"
        _log(
            "System Sweep",
            directory_path,
            "Scan",
            f"Total: {result.get('total_scanned', 0)}, Malware: {result.get('malware_found', 0)}",
        )
        return jsonify(result), 200
    except Exception as exc:  # pragma: no cover
        traceback.print_exc()
        return jsonify({"error": str(exc), "status": "error"}), 500


@app.route("/start_sniffing", methods=["POST"])
def start_sniffing() -> Any:
    """Start a local packet capture (falls back to simulated traffic)."""
    try:
        data = request.get_json(silent=True)
        duration = 10
        if data and "duration" in data:
            try:
                duration = int(data["duration"])
            except (TypeError, ValueError):
                return jsonify({"error": "Invalid duration provided.", "status": "failed"}), 400
        if sniffer.is_sniffing():
            return jsonify({"status": "running", "message": "Already sniffing on an interface."}), 200
        sniffer.start_sniffing(duration=duration)
        return jsonify({"status": "started", "message": f"Sniffing started for {duration} seconds."}), 200
    except Exception as exc:  # pragma: no cover
        traceback.print_exc()
        return jsonify({"error": str(exc), "status": "error"}), 500


@app.route("/get_sniff_results", methods=["GET"])
def get_sniff_results() -> Any:
    try:
        if sniffer.is_sniffing():
            return jsonify({"status": "running", "message": "Still sniffing..."}), 200
        df = sniffer.get_sniffed_data()
        if df is None or df.empty:
            return jsonify({"status": "completed", "message": "No packets captured."}), 200

        result = intrusion_model.predict_dataframe(df, limit=100)
        if "error" in result:
            return jsonify({"error": result["error"], "status": "failed"}), 400
        _log(
            "Live Sniffer",
            "Live Interface Capture",
            result.get("overall_threat_level", "Unknown"),
            f"Intrusions: {result.get('intrusions_detected', 0)} / {result.get('total_flows', 0)}",
        )
        return jsonify({"status": "completed", "results": result}), 200
    except Exception as exc:  # pragma: no cover
        traceback.print_exc()
        return jsonify({"error": str(exc), "status": "error"}), 500


@app.route("/admin_login", methods=["POST"])
def admin_login() -> Any:
    data = request.get_json(silent=True)
    if data and data.get("password") == ADMIN_PASSWORD:
        return jsonify({"status": "success", "token": "valid"}), 200
    return jsonify({"status": "failed", "error": "Invalid password"}), 401


@app.route("/admin_logs", methods=["GET"])
def admin_logs() -> Any:
    return jsonify({"status": "success", "logs": database.get_logs()}), 200


@app.errorhandler(413)
def too_large(_error: Any) -> Any:
    limit = app.config["MAX_CONTENT_LENGTH"] // (1024 * 1024)
    return jsonify({"error": f"File is larger than {limit} MB.", "status": "failed"}), 413


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.getenv("IDS_API_PORT", "5000")), debug=False)
