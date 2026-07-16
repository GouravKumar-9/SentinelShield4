"""
SentinelShield3
Log Categorizer

Heuristically categorizes raw logs to identify the event_type (category) and severity.
"""

from typing import Dict
import re

# Simple heuristic rules for categorization
CATEGORIES = [
    {
        "name": "Authentication",
        "keywords": ["login", "logout", "failed password", "authentication failure", "session opened", "session closed", "auth", "pam_unix", "invalid user", "accepted publickey", "accepted password"],
        "default_severity": "low",
        "high_severity_keywords": ["failed password", "authentication failure", "invalid user"],
    },
    {
        "name": "Network Traffic",
        "keywords": ["connection", "port", "tcp", "udp", "http", "firewall", "blocked", "dropped", "dns", "query"],
        "default_severity": "low",
        "high_severity_keywords": ["blocked", "dropped", "denied"],
    },
    {
        "name": "Malware",
        "keywords": ["malware", "virus", "trojan", "ransomware", "infection", "quarantine", "malicious", "eicar"],
        "default_severity": "high",
        "high_severity_keywords": ["malware", "virus", "trojan", "ransomware"],
    },
    {
        "name": "System Security",
        "keywords": ["sudo", "root", "unauthorized", "permission denied", "segfault", "core dumped"],
        "default_severity": "medium",
        "high_severity_keywords": ["unauthorized", "permission denied", "segfault"],
    }
]

def categorize_log(log_text: str) -> Dict[str, str]:
    """
    Analyzes log text and returns a dictionary with 'category' and 'severity'.
    """
    if not log_text:
        return {"category": "Unknown", "severity": "low"}
        
    log_lower = log_text.lower()
    
    matched_category = "System Security"
    matched_severity = "low"
    
    for category in CATEGORIES:
        for keyword in category["keywords"]:
            if keyword in log_lower:
                matched_category = category["name"]
                matched_severity = category["default_severity"]
                
                # Check for high severity indicators within this category
                for high_keyword in category["high_severity_keywords"]:
                    if high_keyword in log_lower:
                        matched_severity = "high"
                        if category["name"] == "Malware":
                            matched_severity = "critical"
                        break
                break
        
        # If we matched a category, we can stop searching (simple first-match logic)
        # Note: In a real system, you might want to score matches and pick the highest.
        if matched_category != "System Security" or matched_severity != "low":
            break
            
    return {
        "category": matched_category,
        "severity": matched_severity
    }
