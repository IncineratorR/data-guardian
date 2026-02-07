"""
DataGuardian - PII Detection & Data Anonymization Tool
Detects personally identifiable information and provides anonymization strategies.
GDPR/HIPAA compliance helper.
"""

from flask import Flask, render_template, request, jsonify
from utils.pii_detector import PIIDetector
from utils.anonymizer import Anonymizer

app = Flask(__name__)
detector = PIIDetector()
anonymizer = Anonymizer()


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/api/detect", methods=["POST"])
def detect_pii():
    data = request.get_json()
    text = data.get("text", "")
    if not text.strip():
        return jsonify({"error": "No text provided"}), 400
    
    findings = detector.detect(text)
    return jsonify(findings)


@app.route("/api/anonymize", methods=["POST"])
def anonymize_text():
    data = request.get_json()
    text = data.get("text", "")
    strategy = data.get("strategy", "mask")
    
    if not text.strip():
        return jsonify({"error": "No text provided"}), 400
    
    findings = detector.detect(text)
    result = anonymizer.anonymize(text, findings["entities"], strategy)
    
    return jsonify({
        "original": text,
        "anonymized": result["text"],
        "strategy": strategy,
        "entities_processed": result["count"],
        "compliance_notes": anonymizer.get_compliance_notes(findings["entities"])
    })


if __name__ == "__main__":
    app.run(debug=True, port=5005)
