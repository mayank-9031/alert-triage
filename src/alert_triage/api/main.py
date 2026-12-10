"""The web API.

Run it:   uv run uvicorn alert_triage.api.main:app --reload
Then open http://127.0.0.1:8000 for the interactive documentation page.
"""

from typing import Annotated

from fastapi import Depends, FastAPI, status
from fastapi.openapi.docs import get_swagger_ui_html
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from alert_triage.api import scans
from alert_triage.api.deps import get_session
from alert_triage.api.schemas import HealthOut

# FastAPI's default docs page loads "the latest Swagger UI 5.x" from a CDN, so the code
# running in the browser could change at any time. We pin an exact version instead,
# following the project's rule of exact versions and a 14-day cooldown.
SWAGGER_UI_VERSION = "5.36.0"
SWAGGER_UI_CDN = f"https://cdn.jsdelivr.net/npm/swagger-ui-dist@{SWAGGER_UI_VERSION}"

app = FastAPI(
    title="alert-triage",
    version="0.1.0",
    description="Upload security scanner reports. They are stored, converted to one "
    "common format and, in later versions, merged and triaged.",
    docs_url=None,  # replaced by the pinned page below
    redoc_url=None,  # not used
)
app.include_router(scans.router)


@app.get("/docs", include_in_schema=False)
def docs() -> HTMLResponse:
    return get_swagger_ui_html(
        openapi_url=app.openapi_url,
        title=f"{app.title} - API docs",
        swagger_js_url=f"{SWAGGER_UI_CDN}/swagger-ui-bundle.js",
        swagger_css_url=f"{SWAGGER_UI_CDN}/swagger-ui.css",
    )


@app.get("/", include_in_schema=False)
def home() -> RedirectResponse:
    return RedirectResponse("/docs")


@app.get("/health", response_model=HealthOut, tags=["health"], summary="Is the service up?")
def health(session: Annotated[Session, Depends(get_session)]):
    try:
        session.execute(text("SELECT 1"))
    except SQLAlchemyError:
        return JSONResponse(
            {"status": "degraded", "database": "unreachable"},
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
        )
    return HealthOut(status="ok", database="ok")
