"""
SentinelShield3
AI Summarizer

Simulates LLM-based incident summaries.
"""

from app.database.models import Incident, Alert

class AISummarizer:
    @staticmethod
    def generate_summary(incident: Incident, alerts: list[Alert]) -> str:
        """
        Generates a natural-language narrative for an incident.
        """
        if not alerts:
            return "This incident was created manually and currently contains no automated alert context."

        critical_alerts = [a for a in alerts if a.severity == "critical"]
        high_alerts = [a for a in alerts if a.severity == "high"]
        
        unique_ips = list(set([a.source_ip for a in alerts if a.source_ip]))
        
        narrative = f"### AI Incident Analysis: {incident.title}\n\n"
        narrative += f"**Overview**: The SentinelShield3 AI engine has analyzed {len(alerts)} alerts associated with this incident. "
        
        if critical_alerts:
            narrative += f"The threat is considered **CRITICAL** due to {len(critical_alerts)} high-severity indicators. "
        elif high_alerts:
            narrative += f"The threat is considered **HIGH** severity. "
        else:
            narrative += "This appears to be a medium/low severity anomaly. "
            
        narrative += "\n\n**Attack Vector & Tactics**:\n"
        
        rule_counts = {}
        for a in alerts:
            rule_counts[a.rule_name] = rule_counts.get(a.rule_name, 0) + 1
            
        for rule, count in rule_counts.items():
            narrative += f"- Detected **{count}x** instances of `{rule}`.\n"
            
        if unique_ips:
            narrative += f"\n**Source Origins**:\n"
            narrative += f"The primary attacking IP(s) appear to be: {', '.join(unique_ips[:3])}."
            if len(unique_ips) > 3:
                narrative += f" and {len(unique_ips) - 3} others."
                
        narrative += "\n\n**Recommendation**: Analysts should immediately quarantine affected assets and block the source IPs at the perimeter firewall."
        
        return narrative

ai_summarizer = AISummarizer()
