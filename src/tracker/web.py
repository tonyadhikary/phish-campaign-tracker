"""Local read-only pages for suspected sites and system health."""

import contextlib
import os
import uuid
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Annotated

import psycopg
from fastapi import FastAPI, Query, Request
from fastapi import Path as PathParam
from fastapi.responses import HTMLResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from starlette.middleware.trustedhost import TrustedHostMiddleware

from tracker.config import load_brands
from tracker.db import Store
from tracker.domains import defang
from tracker.health import assess

HERE = Path(__file__).parent
PAGE_SIZE = 50
DB_WARN_MB = 400
DB_LIMIT_MB = 500
INVESTIGATOR_SILENT = timedelta(minutes=2)
INDIA = timedelta(hours=5, minutes=30)
HEADERS = {
    "Content-Security-Policy": (
        "default-src 'none'; style-src 'self'; img-src 'self'; base-uri 'none'; "
        "form-action 'self'; frame-ancestors 'none'"
    ),
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
}


def _show_time(value: datetime | None) -> str:
    return (value.astimezone(UTC) + INDIA).strftime("%d %b %Y, %H:%M IST") if value else "never"


def _show_age(seconds: int | None) -> str:
    if seconds is None:
        return "no entries yet"
    if seconds < 120:
        return "up to date"
    if seconds < 7200:
        return f"{seconds // 60} minutes behind"
    return f"{seconds / 3600:.1f} hours behind"


def _disable(name: str) -> str:
    return name.replace(".", "[.]")


def _show_day(value: str | None) -> str:
    try:
        return datetime.fromisoformat(value).strftime("%d %b %Y")
    except (TypeError, ValueError):
        return "not given"


def _scan_link(value: object) -> str | None:
    """Only a genuine scan number may become a link."""
    try:
        return f"https://urlscan.io/result/{uuid.UUID(str(value))}/"
    except ValueError:
        return None


def _investigator_status(row: dict, now: datetime) -> str:
    if row["updated_at"] is None or now - row["updated_at"] > INVESTIGATOR_SILENT:
        return "Not running"
    return "Investigating is switched off" if row["mode"] == "off" else "Running"


def create_app(store: Store, clock: Callable[[], datetime]) -> FastAPI:
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    # Refusing other names stops websites from reaching this page through the browser.
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=["127.0.0.1", "localhost"])
    app.mount("/static", StaticFiles(directory=HERE / "static"))
    templates = Jinja2Templates(directory=HERE / "templates")
    templates.env.filters.update(defang=defang, when=_show_time, age=_show_age)
    templates.env.filters.update(
        day=_show_day, bare=lambda name: name.replace(".", "[.]"), scan_link=_scan_link
    )
    config = Path(os.environ.get("CONFIG_DIR", "config"))
    brands = [b.name for b in load_brands(config / "brands.yaml")]

    @app.middleware("http")
    async def add_headers(request: Request, call_next):
        response = await call_next(request)
        response.headers.update(HEADERS)
        return response

    @app.exception_handler(psycopg.OperationalError)
    @app.exception_handler(psycopg.InterfaceError)
    def database_lost(request: Request, error: Exception):
        with contextlib.suppress(psycopg.Error):
            store.reconnect()
        return PlainTextResponse("The database is not available. Try again shortly.", 503)

    @app.get("/", response_class=HTMLResponse)
    def sites(
        request: Request,
        min_score: Annotated[int, Query(ge=0, le=100)] = 40,
        brand: str = "",
        unregistered: bool = False,
        page: Annotated[int, Query(ge=1, le=10_000)] = 1,
    ):
        start = (page - 1) * PAGE_SIZE
        rows = store.sites(min_score, brand or None, PAGE_SIZE + 1, start, unregistered)
        return templates.TemplateResponse(
            request,
            "sites.html",
            {
                "sites": rows[:PAGE_SIZE],
                "more": len(rows) > PAGE_SIZE,
                "brands": brands,
                "brand": brand,
                "min_score": min_score,
                "unregistered": unregistered,
                "page": page,
            },
        )

    @app.get("/sites/{site_id}", response_class=HTMLResponse)
    def site(request: Request, site_id: Annotated[int, PathParam(ge=1, le=2**63 - 1)]):
        row = store.site(site_id)
        if row is None:
            return PlainTextResponse("No such site.", 404)
        return templates.TemplateResponse(
            request,
            "site.html",
            {
                "site": row,
                "evidence": store.evidence(site_id),
                "blocklist": store.blocklist(site_id),
                "google_key": store.investigation()["services"].get("safe_browsing"),
            },
        )

    @app.get("/health", response_class=HTMLResponse)
    def health(request: Request):
        rows = store.health_rows()
        investigation = store.investigation()
        size_mb = rows["size_bytes"] / 1_000_000
        return templates.TemplateResponse(
            request,
            "health.html",
            {
                "families": assess(rows, clock()),
                "investigation": investigation,
                "investigator": _investigator_status(investigation, clock()),
                "state": rows["state"],
                "gaps": rows["gaps"],
                "counts": rows["counts"],
                "size_mb": size_mb,
                "limit_mb": DB_LIMIT_MB,
                "size_warning": size_mb >= DB_WARN_MB,
            },
        )

    @app.get("/healthz")
    def healthz():
        store.size_bytes()
        return {"ok": True}

    return app


def app() -> FastAPI:
    return create_app(Store(os.environ["DATABASE_URL"]), lambda: datetime.now(UTC))
