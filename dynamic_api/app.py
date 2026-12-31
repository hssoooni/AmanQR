"""
AmanQR - Dynamic Analyzer API
FastAPI service that runs Playwright in isolated browser.
"""
from fastapi import FastAPI
from pydantic import BaseModel
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from src.dynamic_analyzer import analyze_dynamic_sync

app = FastAPI(title="AmanQR Dynamic Analyzer API")


class AnalyzeRequest(BaseModel):
    url: str
    client_id: str = "default"


class AnalyzeResponse(BaseModel):
    url: str
    behavior_score: int
    behavior_indicators: list
    is_safe_to_visit: bool
    ssrf_reason: str
    timed_out: bool
    error: str | None
    title: str
    redirects: list
    domains: list
    forms: list
    downloads: list
    screenshot_size: int


@app.get("/")
def root():
    return {"service": "AmanQR Dynamic Analyzer", "status": "ok"}


@app.post("/analyze", response_model=AnalyzeResponse)
def analyze(request: AnalyzeRequest):
    result = analyze_dynamic_sync(request.url, timeout=30000, client_id=request.client_id)
    
    return AnalyzeResponse(
        url=result.get('url', request.url),
        behavior_score=result.get('behavior_score', 0),
        behavior_indicators=result.get('behavior_indicators', []),
        is_safe_to_visit=result.get('is_safe_to_visit', False),
        ssrf_reason=result.get('ssrf_reason', ''),
        timed_out=result.get('timed_out', False),
        error=result.get('error'),
        title=result.get('title', ''),
        redirects=result.get('redirects', []),
        domains=result.get('domains', []),
        forms=result.get('forms', []),
        downloads=result.get('downloads', []),
        screenshot_size=result.get('screenshot_size', 0),
    )
