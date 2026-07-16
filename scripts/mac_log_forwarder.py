#!/usr/bin/env python3
"""
SentinelShield3 - macOS Log Forwarder
Acts like a lightweight Splunk Universal Forwarder.
Tails the local macOS system log and pushes it to the SentinelShield3 Ingestion API.

Usage:
    sudo python3 scripts/mac_log_forwarder.py
"""

import time
import subprocess
import requests
import json
import os
import sys

API_URL = "http://localhost:8000/api/v1/ingest/logs"
API_KEY = "test_ingestion_key_123"  # Must match INGESTION_API_KEY in .env

# Typical macOS log stream command for authentication and security events
# Note: macOS no longer heavily uses /var/log/system.log for everything; 
# the `log` command is the modern way to stream unified logs.
LOG_CMD = [
    "log", "stream",
    "--predicate", 'process == "sshd" or process == "sudo" or process == "login"',
    "--style", "syslog"
]

def forward_logs():
    print(f"Starting macOS Log Forwarder to {API_URL}...")
    print("Streaming live security events (sshd, sudo, login)...")
    
    try:
        # Start the log stream process
        process = subprocess.Popen(
            LOG_CMD,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True
        )

        batch = []
        last_flush = time.time()

        for line in iter(process.stdout.readline, ""):
            line = line.strip()
            if not line or "Filtering the log data using" in line:
                continue

            print(f"[FORWARDING] {line[:80]}...")
            
            # Construct a structured payload
            payload = {
                "message": line,
                "source": "macOS_Unified_Log",
                "severity": "medium",  # You could parse this dynamically
                "category": "System Security",
                "timestamp": time.time()
            }
            batch.append(payload)

            # Flush batch every 5 items or every 2 seconds
            if len(batch) >= 5 or (time.time() - last_flush) > 2:
                try:
                    headers = {
                        "X-API-Key": API_KEY,
                        "Content-Type": "application/json"
                    }
                    res = requests.post(API_URL, json=batch, headers=headers, timeout=3)
                    if res.status_code != 202:
                        print(f"Failed to ingest: {res.status_code} - {res.text}")
                except Exception as e:
                    print(f"Error sending to API: {e}")
                finally:
                    batch = []
                    last_flush = time.time()

    except KeyboardInterrupt:
        print("\nStopping forwarder...")
    except FileNotFoundError:
        print("Error: The 'log' command was not found. Are you on macOS?")
    finally:
        if 'process' in locals():
            process.terminate()

if __name__ == "__main__":
    if os.geteuid() != 0:
        print("WARNING: You are not running as root. You might miss some privileged logs.")
        print("Recommendation: Run with 'sudo python3 scripts/mac_log_forwarder.py'")
    
    forward_logs()
