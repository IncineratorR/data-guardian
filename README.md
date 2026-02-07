# 🔐 DataGuardian - PII Detection & Data Anonymization Tool

[![Python](https://img.shields.io/badge/Python-3.9+-blue.svg)](https://python.org)
[![Flask](https://img.shields.io/badge/Flask-3.0-green.svg)](https://flask.palletsprojects.com)

> **Detect and anonymize personally identifiable information with GDPR/HIPAA compliance guidance.**

## 🎯 Problem It Solves

Data privacy is a fundamental right. DataGuardian helps:
- **Data Engineers** identify PII in datasets before processing
- **Compliance Teams** audit data for GDPR/HIPAA violations
- **Developers** build privacy-aware applications
- **Organizations** protect customer data and avoid regulatory fines

## 🚀 Features

- **12+ PII Types**: Email, Phone, SSN, Credit Card, IP, DOB, Passport, IBAN, Medical Records, Addresses, Names, URLs
- **5 Anonymization Strategies**: Mask, Redact, Hash, Synthetic, Generalize
- **Compliance Engine**: GDPR articles & HIPAA guidance per entity type
- **Risk Scoring**: Sensitivity-weighted risk assessment
- **Batch Processing**: Handle large text documents

## 📦 Installation

```bash
git clone https://github.com/IncineratorR/data-guardian.git
cd data-guardian
pip install -r requirements.txt
python app.py
```

Open `http://localhost:5005`

## 📄 License

MIT License
