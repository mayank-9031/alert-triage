"""The web API.

Run it:   uv run uvicorn alert_triage.api.main:app --reload
Then open http://127.0.0.1:8000 for the interactive documentation page.
"""

from typing import Annotated

from fastapi import Depends, FastAPI, status
from fastapi.responses import JSONResponse, RedirectResponse
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from alert_triage.api import scans
from alert_triage.api.deps import get_session
from alert_triage.api.schemas import HealthOut

app = FastAPI(
    title="alert-triage",
    version="0.1.0",
    description="Upload security scanner reports. They are stored, converted to one "
    "common format and, in later versions, merged and triaged.",
)
app.include_router(scans.router)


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
