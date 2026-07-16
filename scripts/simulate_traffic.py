#!/usr/bin/env python3
"""
SentinelShield3 - Data Simulator
Continuously sends mock alerts and metrics to the API to simulate live traffic.
"""

import time
import random
import requests
import sys

API_URL = "http://localhost:8000/api/v1"

# We know the seed admin user credentials
USERNAME = "admin"
PASSWORD = "Admin@1234!"

# Mock Data Templates
CATEGORIES = ["Brute Force", "Malware", "Port Scan", "SQL Injection", "Data Exfiltration"]
SEVERITIES = ["low", "medium", "high", "critical"]
RULE_NAMES = [
    "Failed SSH Logins", "Suspicious File Drop", 
    "NMAP Scan Detected", "SQLi Attempt on /login",
    "Large Outbound Transfer", "Ransomware Encrypted Files"
]

def login():
    """Authenticate to get a JWT token."""
    print(f"Logging in as {USERNAME}...")
    try:
        res = requests.post(
            f"{API_URL}/auth/login",
            data={"username": USERNAME, "password": PASSWORD},
            timeout=5
        )
        if res.status_code == 200:
            token = res.json().get("access_token")
            print("Login successful.")
            return token
        else:
            print(f"Login failed: {res.status_code} {res.text}")
    except requests.exceptions.RequestException as e:
        print(f"Connection error: {e}")
    return None

def push_alert(token):
    """Generate and push a random alert."""
    severity = random.choices(SEVERITIES, weights=[10, 5, 2, 1])[0]
    category = random.choice(CATEGORIES)
    rule_name = random.choice(RULE_NAMES)
    
    payload = {
        "rule_name": rule_name,
        "description": f"Simulated {category} alert triggered.",
        "severity": severity,
        "source_ip": f"{random.randint(1,223)}.{random.randint(0,255)}.{random.randint(0,255)}.{random.randint(1,254)}",
        "category": category,
        "status": "new",
        "mitre_technique_id": f"T10{random.randint(10,99)}"
    }
    
    headers = {"Authorization": f"Bearer {token}"}
    try:
        res = requests.post(f"{API_URL}/alerts", json=payload, headers=headers, timeout=2)
        if res.status_code == 201:
            print(f"Successfully simulated alert: {rule_name} [{severity}]")
        else:
            print(f"Failed to post alert: {res.status_code} {res.text}")
    except requests.exceptions.RequestException as e:
        print(f"Error pushing alert: {e}")

def main():
    print("Starting SentinelShield3 Data Simulator...")
    print("Waiting for server to be ready...")
    
    # Wait until the API is up
    while True:
        try:
            res = requests.get(f"{API_URL}/health", timeout=2)
            if res.status_code == 200:
                break
        except Exception:
            pass
        time.sleep(2)
        
    token = login()
    if not token:
        print("Simulator aborting due to login failure.")
        sys.exit(1)
        
    print("Simulator running... Press Ctrl+C to stop.")
    try:
        while True:
            # Wait a random interval between 2 and 10 seconds before generating the next alert
            time.sleep(random.uniform(2, 10))
            push_alert(token)
    except KeyboardInterrupt:
        print("Simulator stopped.")

if __name__ == "__main__":
    main()
