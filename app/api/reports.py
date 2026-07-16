"""
SentinelShield3
Reports API Router

Generates PDF reports of the system's current threat landscape.
"""

from fastapi import APIRouter, Depends, HTTPException, Response
from sqlalchemy.orm import Session
from datetime import datetime

from app.database.database import get_db
from app.api.auth import get_current_user
from app.database.models import User, Alert

router = APIRouter()

@router.get("/generate", summary="Generate PDF Report")
def generate_pdf_report(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """
    Generate a PDF summary report.
    """
    try:
        from fpdf import FPDF
    except ImportError:
        raise HTTPException(status_code=500, detail="fpdf2 is not installed.")

    # Gather data
    total_alerts = db.query(Alert).count()
    critical_alerts = db.query(Alert).filter(Alert.severity == "critical").count()
    open_alerts = db.query(Alert).filter(Alert.status == "new").count()

    # Create PDF
    pdf = FPDF()
    pdf.add_page()
    
    # Title
    pdf.set_font("helvetica", "B", 24)
    pdf.cell(0, 20, "SentinelShield3 Security Report", ln=True, align="C")
    
    # Subtitle
    pdf.set_font("helvetica", "I", 12)
    pdf.cell(0, 10, f"Generated on: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')} by {current_user.username}", ln=True, align="C")
    
    pdf.ln(10)
    
    # Executive Summary
    pdf.set_font("helvetica", "B", 16)
    pdf.cell(0, 10, "Executive Summary", ln=True)
    pdf.set_font("helvetica", "", 12)
    pdf.multi_cell(0, 10, 
        f"This report provides a high-level overview of the current threat landscape detected by SentinelShield3. "
        f"Currently, there are {total_alerts} total alerts recorded in the system, of which {open_alerts} require attention."
    )
    
    pdf.ln(10)
    
    # Key Metrics
    pdf.set_font("helvetica", "B", 16)
    pdf.cell(0, 10, "Key Metrics", ln=True)
    pdf.set_font("helvetica", "", 12)
    
    pdf.cell(0, 10, f"- Total Alerts: {total_alerts}", ln=True)
    pdf.cell(0, 10, f"- Open Alerts: {open_alerts}", ln=True)
    
    # Add Critical if any
    if critical_alerts > 0:
        pdf.set_text_color(255, 0, 0) # Red
        pdf.cell(0, 10, f"- Critical Alerts: {critical_alerts} (URGENT ATTENTION REQUIRED)", ln=True)
        pdf.set_text_color(0, 0, 0)
    else:
        pdf.set_text_color(0, 150, 0) # Green
        pdf.cell(0, 10, f"- Critical Alerts: 0 (System is stable)", ln=True)
        pdf.set_text_color(0, 0, 0)
        
    pdf.ln(10)

    # Top Recent Alerts
    pdf.set_font("helvetica", "B", 16)
    pdf.cell(0, 10, "Recent Critical Threats", ln=True)
    pdf.set_font("helvetica", "", 10)
    
    recent_critical = db.query(Alert).filter(Alert.severity == "critical").order_by(Alert.created_at.desc()).limit(5).all()
    
    if recent_critical:
        for a in recent_critical:
            pdf.multi_cell(0, 8, f"[{a.created_at.strftime('%Y-%m-%d %H:%M')}] {a.rule_name} (IP: {a.source_ip or 'Unknown'})")
    else:
        pdf.cell(0, 10, "No critical threats detected recently.", ln=True)

    # Output to bytes
    pdf_bytes = pdf.output(dest="S").encode("latin-1")
    
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f"attachment; filename=Sentinel_Report_{datetime.now().strftime('%Y%m%d')}.pdf"}
    )
