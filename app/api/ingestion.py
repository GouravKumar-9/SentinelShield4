"""
SentinelShield3
Log Ingestion API

Provides a secure endpoint for external agents to push logs to the system.
Protected by a static INGESTION_API_KEY.
"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Security, Request, UploadFile, File
from fastapi.security.api_key import APIKeyHeader
from sqlalchemy.orm import Session
import json

from app.config.settings import settings
from app.core.event_bus import event_bus
from app.core.logger import get_logger
from app.database.database import get_db
from app.database.models import Event, User
from app.models.event import EventResponse
from app.core.categorizer import categorize_log
from app.api.auth import get_current_user

logger = get_logger(__name__)

router = APIRouter(prefix="/ingest", tags=["Ingestion"])

api_key_header = APIKeyHeader(name="X-API-Key", auto_error=False)

def get_api_key(api_key_header: str = Security(api_key_header)) -> str:
    if not settings.INGESTION_API_KEY:
        raise HTTPException(
            status_code=503,
            detail="Ingestion is disabled (no API key configured)."
        )
    if api_key_header == settings.INGESTION_API_KEY:
        return api_key_header
    raise HTTPException(status_code=403, detail="Invalid INGESTION_API_KEY.")

def _save_and_publish_event(db: Session, item: dict, request: Request, source_name: str = "macOS_Unified_Log"):
    source_ip = request.client.host if request.client else "unknown"
    item["_ingest_source"] = source_ip
    
    # Categorize log if not already categorized
    cat_result = categorize_log(item.get("message", json.dumps(item)))
    item["category"] = item.get("category") or cat_result["category"]
    item["severity"] = item.get("severity") or cat_result["severity"]
    
    # Save to database
    db_event = Event(
        event_type=item["category"],
        source=item.get("source", source_name),
        source_ip=source_ip,
        details=json.dumps(item)
    )
    db.add(db_event)
    db.commit()
    db.refresh(db_event)
    
    # Publish to event bus for collectors/engine to process
    event_bus.publish("log_event", item)
    # Also broadcast the new event via websocket
    event_bus.publish("event_created", EventResponse.model_validate(db_event).model_dump(mode="json"))

@router.post("/logs", summary="Ingest External Logs", status_code=202)
async def ingest_logs(
    request: Request,
    payload: dict[str, Any] | list[dict[str, Any]],
    api_key: str = Depends(get_api_key),
    db: Session = Depends(get_db)
) -> dict:
    """
    Ingest a single log dictionary or a list of log dictionaries.
    """
    if isinstance(payload, dict):
        payloads = [payload]
    else:
        payloads = payload

    for item in payloads:
        if not isinstance(item, dict):
            continue
        item["_ingest_type"] = "external"
        _save_and_publish_event(db, item, request)
        
    return {"status": "accepted", "count": len(payloads)}


@router.post("/upload", summary="Upload Log File (PDF/PCAP)", status_code=202)
async def upload_log_file(
    request: Request,
    file: UploadFile = File(...),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
) -> dict:
    """
    Upload a log file (PDF or PCAP) from the UI.
    Requires standard user authentication.
    """
    filename = file.filename.lower()
    content = await file.read()
    
    events_created = 0
    
    if filename.endswith(".pdf"):
        import io
        from pypdf import PdfReader
        
        pdf = PdfReader(io.BytesIO(content))
        for i, page in enumerate(pdf.pages):
            text = page.extract_text()
            if not text:
                continue
            
            # Treat each line or paragraph as a potential log event
            lines = [line.strip() for line in text.split('\n') if line.strip()]
            for line in lines:
                item = {
                    "message": line,
                    "source": filename,
                    "_ingest_type": "file_upload"
                }
                _save_and_publish_event(db, item, request, source_name=filename)
                events_created += 1
                
    elif filename.endswith(".pcap") or filename.endswith(".pcapng"):
        import tempfile
        import os
        
        # Scapy generally reads from a file path
        with tempfile.NamedTemporaryFile(delete=False, suffix=".pcap") as tmp:
            tmp.write(content)
            tmp_path = tmp.name
            
        try:
            import scapy.all as scapy
            packets = scapy.rdpcap(tmp_path)
            for pkt in packets:
                # Basic summary of the packet as a log
                pkt_summary = pkt.summary()
                item = {
                    "message": pkt_summary,
                    "source": filename,
                    "_ingest_type": "file_upload",
                    "packet_length": len(pkt)
                }
                # If IP layer is present, extract IPs
                if pkt.haslayer(scapy.IP):
                    item["src_ip"] = pkt[scapy.IP].src
                    item["dst_ip"] = pkt[scapy.IP].dst
                    
                _save_and_publish_event(db, item, request, source_name=filename)
                events_created += 1
                
                # Limit to first 100 packets for performance reasons in this prototype
                if events_created >= 100:
                    break
        finally:
            os.remove(tmp_path)
            
    elif filename.endswith(".csv"):
        import csv
        import io
        
        # Decode CSV content
        csv_text = content.decode('utf-8', errors='replace')
        reader = csv.DictReader(io.StringIO(csv_text))
        
        for row in reader:
            # Convert the entire row to a JSON string or descriptive text
            # Or if there is a specific 'message' column, use that.
            msg = row.get('message') or row.get('log') or str(row)
            
            item = {
                "message": msg,
                "source": filename,
                "_ingest_type": "file_upload"
            }
            # Optional: Extract IPs if they exist in the CSV columns
            src_ip = row.get('src_ip') or row.get('source_ip')
            dst_ip = row.get('dst_ip') or row.get('destination_ip')
            if src_ip: item['src_ip'] = src_ip
            if dst_ip: item['dst_ip'] = dst_ip
                
            _save_and_publish_event(db, item, request, source_name=filename)
            events_created += 1

    else:
        raise HTTPException(status_code=400, detail="Unsupported file format. Please upload a PDF, PCAP, or CSV file.")
        
    return {"status": "accepted", "events_extracted": events_created}
