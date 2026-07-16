import requests
import json
from reportlab.pdfgen import canvas

# 1. Test JSON Log categorization
print("Testing JSON Ingestion...")
payload = {
    "message": "User admin failed password attempt from 192.168.1.100",
    "source": "auth.log"
}
r = requests.post(
    "http://localhost:8000/api/v1/ingest/logs",
    headers={"X-API-Key": "test_ingestion_key_123"},
    json=payload
)
print("JSON Response:", r.status_code, r.text)

# 2. Test PDF Upload
print("\nTesting PDF Upload...")
pdf_path = "test_log.pdf"
c = canvas.Canvas(pdf_path)
c.drawString(100, 750, "2026-07-16 10:00:00 - malware detected in /tmp/eicar.com")
c.drawString(100, 730, "2026-07-16 10:05:00 - firewall dropped connection from 10.0.0.5")
c.save()

# Login to get JWT
res = requests.post("http://localhost:8000/api/v1/auth/login", json={"username": "analyst", "password": "Analyst@1234!"})
token = res.json().get("access_token")

with open(pdf_path, "rb") as f:
    r = requests.post(
        "http://localhost:8000/api/v1/ingest/upload",
        headers={"Authorization": f"Bearer {token}"},
        files={"file": (pdf_path, f, "application/pdf")}
    )
print("PDF Response:", r.status_code, r.text)
