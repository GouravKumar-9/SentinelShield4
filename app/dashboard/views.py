from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse
from fastapi.templating import Jinja2Templates
import os

router = APIRouter()

templates_dir = os.path.join(os.path.dirname(__file__), "templates")
templates = Jinja2Templates(directory=templates_dir)

@router.get("/", response_class=HTMLResponse)
@router.get("/dashboard", response_class=HTMLResponse)
async def dashboard_home(request: Request):
    return templates.TemplateResponse(request=request, name="dashboard.html", context={"active_page": "dashboard"})

@router.get("/alerts", response_class=HTMLResponse)
async def dashboard_alerts(request: Request):
    return templates.TemplateResponse(request=request, name="alerts.html", context={"active_page": "alerts"})

@router.get("/incidents", response_class=HTMLResponse)
async def dashboard_incidents(request: Request):
    return templates.TemplateResponse(request=request, name="incidents.html", context={"active_page": "incidents"})

@router.get("/events", response_class=HTMLResponse)
async def dashboard_events(request: Request):
    return templates.TemplateResponse(request=request, name="events.html", context={"active_page": "events"})

@router.get("/intelligence", response_class=HTMLResponse)
async def dashboard_intelligence(request: Request):
    return templates.TemplateResponse(request=request, name="intelligence.html", context={"active_page": "intelligence"})

@router.get("/assets", response_class=HTMLResponse)
async def dashboard_assets(request: Request):
    return templates.TemplateResponse(request=request, name="assets.html", context={"active_page": "assets"})

@router.get("/login", response_class=HTMLResponse)
async def login_page(request: Request):
    return templates.TemplateResponse(request=request, name="login.html")

@router.get("/mitre", response_class=HTMLResponse)
async def dashboard_mitre(request: Request):
    return templates.TemplateResponse(request=request, name="mitre.html", context={"active_page": "mitre"})

@router.get("/users", response_class=HTMLResponse)
async def dashboard_users(request: Request):
    return templates.TemplateResponse(request=request, name="users.html", context={"active_page": "users"})
