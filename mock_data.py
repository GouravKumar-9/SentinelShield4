from app.database.database import db_session
from app.database.models import IOCEntry, Asset, Incident, Alert
import random

with db_session() as db:
    # 1. Seed Intelligence (IOCEntry)
    if db.query(IOCEntry).count() == 0:
        iocs = [
            IOCEntry(ioc_type="ip", value="185.15.58.22", description="Known Trickbot C2 server", source="OSINT", confidence=95, tags="malware,c2"),
            IOCEntry(ioc_type="ip", value="91.214.65.34", description="Suspicious scanning activity", source="AbuseIPDB", confidence=70, tags="scanner"),
            IOCEntry(ioc_type="domain", value="malicious-download-site.com", description="Malware distribution domain", source="ThreatIntel", confidence=100, tags="malware,phishing"),
            IOCEntry(ioc_type="hash_sha256", value="e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", description="Empty file hash (placeholder)", source="Internal", confidence=10, tags="test")
        ]
        db.add_all(iocs)
        print("Seeded IOCs")

    # 2. Seed Assets
    if db.query(Asset).count() == 0:
        assets = [
            Asset(hostname="WIN-SRV-01", operating_system="Windows Server 2022", ip_address="192.168.1.10", mac_address="00:1A:2B:3C:4D:5E", asset_type="server", tags="critical,db", risk_score=80, is_critical=True),
            Asset(hostname="LINUX-WEB-01", operating_system="Ubuntu 22.04", ip_address="192.168.1.20", mac_address="00:1A:2B:3C:4D:5F", asset_type="server", tags="web,public", risk_score=50, is_critical=True),
            Asset(hostname="DEV-MAC-01", operating_system="macOS 14", ip_address="192.168.1.105", mac_address="00:1A:2B:3C:4D:60", asset_type="workstation", tags="dev", risk_score=20, is_critical=False)
        ]
        db.add_all(assets)
        print("Seeded Assets")
    
    # 3. Seed Incidents
    if db.query(Incident).count() == 0:
        # Get an alert to link if any exist
        alert = db.query(Alert).first()
        incidents = [
            Incident(title="Multiple Failed Logins on WIN-SRV-01", description="Brute force attack detected against critical database server.", severity="high", status="open", assigned_to="analyst"),
            Incident(title="Suspicious Outbound Traffic to Known C2", description="Workstation DEV-MAC-01 is beaconing to 185.15.58.22.", severity="critical", status="investigating", assigned_to="admin")
        ]
        db.add_all(incidents)
        db.commit() # Commit to get IDs
        
        if alert:
            alert.incident_id = incidents[0].id
            db.add(alert)
        print("Seeded Incidents")

    db.commit()
    print("Mock data seeded successfully!")
