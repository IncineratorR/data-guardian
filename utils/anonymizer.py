"""
Anonymizer - Provides multiple strategies for anonymizing detected PII.
"""

import re
import hashlib
import random
import string
from typing import Dict, List


class Anonymizer:
    """Multi-strategy PII anonymization engine."""
    
    STRATEGIES = {
        "mask": "Replace PII with asterisks (e.g., j***@***.com)",
        "redact": "Replace PII with [REDACTED] labels",
        "hash": "Replace PII with irreversible hashes",
        "synthetic": "Replace PII with realistic fake data",
        "generalize": "Replace specific values with general categories"
    }
    
    FAKE_NAMES = ["John Smith", "Jane Doe", "Alex Johnson", "Sam Williams", "Pat Brown", "Morgan Davis"]
    FAKE_EMAILS = ["user1@example.com", "user2@example.com", "contact@example.org"]
    FAKE_PHONES = ["(555) 000-0001", "(555) 000-0002", "(555) 000-0003"]
    
    def anonymize(self, text: str, entities: List[Dict], strategy: str = "mask") -> Dict:
        """Anonymize PII in text using the specified strategy."""
        if not entities:
            return {"text": text, "count": 0}
        
        # Sort entities by position (reverse) to avoid index shifting
        sorted_entities = sorted(entities, key=lambda e: e["start"], reverse=True)
        result = text
        count = 0
        
        for entity in sorted_entities:
            original = entity["value"]
            replacement = self._get_replacement(entity, strategy, count)
            result = result[:entity["start"]] + replacement + result[entity["end"]:]
            count += 1
        
        return {"text": result, "count": count}
    
    def _get_replacement(self, entity: Dict, strategy: str, index: int) -> str:
        """Get replacement string based on strategy."""
        value = entity["value"]
        pii_type = entity["type"]
        
        if strategy == "mask":
            return self._mask(value, pii_type)
        elif strategy == "redact":
            return f"[{pii_type.upper().replace('_', ' ')}]"
        elif strategy == "hash":
            return hashlib.sha256(value.encode()).hexdigest()[:12]
        elif strategy == "synthetic":
            return self._synthetic(pii_type, index)
        elif strategy == "generalize":
            return self._generalize(pii_type)
        else:
            return "[ANONYMIZED]"
    
    def _mask(self, value: str, pii_type: str) -> str:
        if pii_type == "email":
            parts = value.split("@")
            if len(parts) == 2:
                return f"{parts[0][0]}{'*' * (len(parts[0])-1)}@{'*' * len(parts[1])}"
        elif pii_type in ("phone_us", "phone_international"):
            return re.sub(r'\d', '*', value[:-4]) + value[-4:]
        elif pii_type == "ssn":
            return "***-**-" + value[-4:]
        elif pii_type == "credit_card":
            return "**** **** **** " + value[-4:]
        elif pii_type == "ip_address":
            parts = value.split(".")
            return f"{parts[0]}.***.***.***"
        elif pii_type == "person_name":
            words = value.split()
            return " ".join(w[0] + "*" * (len(w)-1) for w in words)
        return "*" * len(value)
    
    def _synthetic(self, pii_type: str, index: int) -> str:
        if pii_type == "person_name":
            return self.FAKE_NAMES[index % len(self.FAKE_NAMES)]
        elif pii_type == "email":
            return self.FAKE_EMAILS[index % len(self.FAKE_EMAILS)]
        elif pii_type in ("phone_us", "phone_international"):
            return self.FAKE_PHONES[index % len(self.FAKE_PHONES)]
        elif pii_type == "ssn":
            return "000-00-0000"
        elif pii_type == "credit_card":
            return "0000 0000 0000 0000"
        elif pii_type == "ip_address":
            return "0.0.0.0"
        return f"[SYNTHETIC_{pii_type.upper()}]"
    
    def _generalize(self, pii_type: str) -> str:
        generalizations = {
            "email": "[EMAIL ADDRESS]",
            "person_name": "[PERSON]",
            "phone_us": "[PHONE NUMBER]",
            "phone_international": "[PHONE NUMBER]",
            "ssn": "[GOVERNMENT ID]",
            "credit_card": "[FINANCIAL ACCOUNT]",
            "ip_address": "[IP ADDRESS]",
            "street_address": "[ADDRESS]",
            "zip_code": "[LOCATION]",
            "date_of_birth": "[DATE]",
            "passport": "[GOVERNMENT ID]",
            "medical_record": "[MEDICAL ID]",
            "url": "[URL]",
            "iban": "[FINANCIAL ACCOUNT]",
        }
        return generalizations.get(pii_type, f"[{pii_type.upper()}]")
    
    def get_compliance_notes(self, entities: List[Dict]) -> List[Dict]:
        notes = []
        has_gdpr = any(e["sensitivity"] in ("critical", "high") for e in entities)
        has_hipaa = any(e.get("hipaa_relevant") for e in entities)
        
        if has_gdpr:
            notes.append({
                "regulation": "GDPR",
                "severity": "high",
                "note": "Text contains personal data as defined by GDPR Art. 4(1). Processing requires a lawful basis under Art. 6.",
                "actions": ["Identify lawful basis for processing", "Implement data minimization", "Ensure right to erasure capability"]
            })
        
        if has_hipaa:
            notes.append({
                "regulation": "HIPAA",
                "severity": "critical",
                "note": "Text contains Protected Health Information (PHI). HIPAA Safe Harbor requires removal of 18 identifier types.",
                "actions": ["Apply Safe Harbor de-identification", "Implement access controls", "Maintain audit trails"]
            })
        
        critical = sum(1 for e in entities if e["sensitivity"] == "critical")
        if critical > 0:
            notes.append({
                "regulation": "General",
                "severity": "critical",
                "note": f"Found {critical} critical-sensitivity PII items. Immediate anonymization recommended.",
                "actions": ["Encrypt data at rest", "Limit access to authorized personnel", "Implement data retention policies"]
            })
        
        return notes
