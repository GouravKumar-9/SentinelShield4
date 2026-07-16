import sys
from datetime import UTC, datetime

# Setup paths and environment so imports work
from app.core.event_bus import event_bus
from app.core.engine import engine
from app.database.database import db_session
from app.database.models import Alert
from app.core.logger import setup_logging

def main():
    setup_logging(level="INFO")
    
    # Initialize the engine to register the detectors and hook up event_bus
    engine.initialize()
    engine.load_plugins()

    print("\n[+] Triggering SQL Injection Event...")
    event_bus.publish("web.access", {
        "event_type": "web.access",
        "source_ip": "10.0.0.55",
        "url": "/api/users",
        "query_string": "id=1 UNION SELECT username, password FROM users",
        "method": "GET"
    })

    print("[+] Triggering SSH Brute Force Events...")
    # Brute force detector needs 10 failed logins within 60s
    for i in range(12):
        event_bus.publish("syslog.auth", {
            "event_type": "auth_failure",
            "source_ip": "192.168.1.100",
            "service": "ssh",
            "username": "root"
        })

    print("[+] Triggering Malware Detection Event (EICAR)...")
    event_bus.publish("file_changed", {
        "event_type": "file_changed",
        "source": "file_monitor",
        "file_path": "/tmp/test.exe",
        "file_hash": "44d88612fea8a8f36de82e1278abb02f",
        "process_id": 1234
    })
    
    # Let event bus process async events if any, but it's synchronous here mostly.
    # Check the database for created alerts
    with db_session() as db:
        alerts = db.query(Alert).all()
        print(f"\n[+] Total Alerts in Database: {len(alerts)}")
        for a in alerts:
            print(f"  - [{a.severity.upper()}] {a.rule_name} (IP: {a.source_ip})")

if __name__ == "__main__":
    main()
