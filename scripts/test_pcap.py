from scapy.all import IP, ICMP, send, Ether, sniff, wrpcap
import requests
import time

print("Generating dummy PCAP...")
# Create a dummy packet
pkt = Ether()/IP(dst="8.8.8.8")/ICMP()
wrpcap("test_traffic.pcap", [pkt])

print("Uploading PCAP...")
res = requests.post("http://localhost:8000/api/v1/auth/login", json={"username": "analyst", "password": "Analyst@1234!"})
token = res.json().get("access_token")

with open("test_traffic.pcap", "rb") as f:
    r = requests.post(
        "http://localhost:8000/api/v1/ingest/upload",
        headers={"Authorization": f"Bearer {token}"},
        files={"file": ("test_traffic.pcap", f, "application/vnd.tcpdump.pcap")}
    )
print("PCAP Response:", r.status_code, r.text)
