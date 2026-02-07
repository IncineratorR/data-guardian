"""
PIIDetector - Detects Personally Identifiable Information in text.
Supports emails, phones, SSNs, credit cards, IPs, dates, names, addresses.
"""

import re
from typing import Dict, List, Any


class PIIDetector:
    """Multi-pattern PII detection engine."""
    
    PII_PATTERNS = {
        "email": {
            "pattern": r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b',
            "category": "contact",
            "sensitivity": "high",
            "gdpr_article": "Art. 4(1) - Personal Data",
            "hipaa": False
        },
        "phone_us": {
            "pattern": r'\b(?:\+?1[-.\s]?)?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}\b',
            "category": "contact",
            "sensitivity": "high",
            "gdpr_article": "Art. 4(1) - Personal Data",
            "hipaa": True
        },
        "phone_international": {
            "pattern": r'\b\+\d{1,3}[-.\s]?\d{1,4}[-.\s]?\d{3,4}[-.\s]?\d{3,4}\b',
            "category": "contact",
            "sensitivity": "high",
            "gdpr_article": "Art. 4(1)",
            "hipaa": True
        },
        "ssn": {
            "pattern": r'\b\d{3}[-]?\d{2}[-]?\d{4}\b',
            "category": "government_id",
            "sensitivity": "critical",
            "gdpr_article": "Art. 87 - National ID",
            "hipaa": True
        },
        "credit_card": {
            "pattern": r'\b(?:4\d{3}|5[1-5]\d{2}|3[47]\d{2}|6(?:011|5\d{2}))[- ]?\d{4}[- ]?\d{4}[- ]?\d{4}\b',
            "category": "financial",
            "sensitivity": "critical",
            "gdpr_article": "Art. 4(1) - Personal Data",
            "hipaa": False
        },
        "ip_address": {
            "pattern": r'\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b',
            "category": "technical",
            "sensitivity": "medium",
            "gdpr_article": "Art. 4(1) - Online Identifiers",
            "hipaa": False
        },
        "date_of_birth": {
            "pattern": r'\b(?:born\s+(?:on\s+)?|DOB[:\s]+|date\s+of\s+birth[:\s]+)(\d{1,2}[/-]\d{1,2}[/-]\d{2,4}|\w+\s+\d{1,2},?\s+\d{4})\b',
            "category": "demographic",
            "sensitivity": "high",
            "gdpr_article": "Art. 9 - Special Categories",
            "hipaa": True
        },
        "passport": {
            "pattern": r'\b[A-Z]{1,2}\d{6,9}\b',
            "category": "government_id",
            "sensitivity": "critical",
            "gdpr_article": "Art. 87 - National ID",
            "hipaa": False
        },
        "iban": {
            "pattern": r'\b[A-Z]{2}\d{2}[A-Z0-9]{4}\d{7}(?:[A-Z0-9]?\d{0,16})?\b',
            "category": "financial",
            "sensitivity": "critical",
            "gdpr_article": "Art. 4(1)",
            "hipaa": False
        },
        "medical_record": {
            "pattern": r'\b(?:MRN|medical\s+record|patient\s+(?:ID|number))[:\s#]+\w+\b',
            "category": "health",
            "sensitivity": "critical",
            "gdpr_article": "Art. 9 - Health Data",
            "hipaa": True
        },
        "url": {
            "pattern": r'https?://[^\s<>"\']+',
            "category": "technical",
            "sensitivity": "low",
            "gdpr_article": "Art. 4(1)",
            "hipaa": False
        },
        "street_address": {
            "pattern": r'\b\d{1,5}\s+(?:[A-Z][a-z]+\s+){1,3}(?:Street|St|Avenue|Ave|Road|Rd|Boulevard|Blvd|Drive|Dr|Lane|Ln|Court|Ct|Way|Place|Pl)\.?\b',
            "category": "location",
            "sensitivity": "high",
            "gdpr_article": "Art. 4(1)",
            "hipaa": True
        },
        "zip_code": {
            "pattern": r'\b\d{5}(?:-\d{4})?\b',
            "category": "location",
            "sensitivity": "medium",
            "gdpr_article": "Art. 4(1)",
            "hipaa": True
        }
    }
    
    # Common name patterns (simplified)
    NAME_INDICATORS = [
        r'\b(?:Mr|Mrs|Ms|Dr|Prof)\.?\s+([A-Z][a-z]+(?:\s+[A-Z][a-z]+){1,2})\b',
        r'\b(?:name\s+is|called|signed\s+by|contact|from)[:\s]+([A-Z][a-z]+(?:\s+[A-Z][a-z]+){1,2})\b',
    ]
    
    def detect(self, text: str) -> Dict[str, Any]:
        """Detect all PII in text."""
        entities = []
        
        for pii_type, info in self.PII_PATTERNS.items():
            matches = list(re.finditer(info["pattern"], text, re.IGNORECASE if pii_type not in ["passport", "iban"] else 0))
            for match in matches:
                entities.append({
                    "type": pii_type,
                    "value": match.group(),
                    "start": match.start(),
                    "end": match.end(),
                    "category": info["category"],
                    "sensitivity": info["sensitivity"],
                    "gdpr_article": info["gdpr_article"],
                    "hipaa_relevant": info["hipaa"]
                })
        
        # Detect names
        for pattern in self.NAME_INDICATORS:
            for match in re.finditer(pattern, text):
                name = match.group(1) if match.groups() else match.group()
                entities.append({
                    "type": "person_name",
                    "value": name,
                    "start": match.start(),
                    "end": match.end(),
                    "category": "identity",
                    "sensitivity": "high",
                    "gdpr_article": "Art. 4(1) - Personal Data",
                    "hipaa_relevant": True
                })
        
        # Sort by position
        entities.sort(key=lambda e: e["start"])
        
        # Compute summary
        categories = {}
        for e in entities:
            cat = e["category"]
            if cat not in categories:
                categories[cat] = 0
            categories[cat] += 1
        
        sensitivity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        for e in entities:
            sensitivity_counts[e["sensitivity"]] += 1
        
        gdpr_risk = any(e["sensitivity"] in ("critical", "high") for e in entities)
        hipaa_risk = any(e["hipaa_relevant"] for e in entities)
        
        return {
            "entities": entities,
            "total_found": len(entities),
            "categories": categories,
            "sensitivity_breakdown": sensitivity_counts,
            "gdpr_risk": gdpr_risk,
            "hipaa_risk": hipaa_risk,
            "risk_score": self._compute_risk(entities)
        }
    
    def _compute_risk(self, entities: List[Dict]) -> float:
        weights = {"critical": 25, "high": 15, "medium": 8, "low": 3}
        score = sum(weights.get(e["sensitivity"], 5) for e in entities)
        return min(score, 100)
