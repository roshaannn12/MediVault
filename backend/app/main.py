from fastapi import FastAPI, Depends, Request
from fastapi.encoders import jsonable_encoder
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.database import get_db
from app.api.v1.router import api_router

SENSITIVE_INPUT_FIELDS = {"password", "current_password", "new_password", "token"}

app = FastAPI(
    title=settings.PROJECT_NAME,
    description=settings.PROJECT_DESCRIPTION,
    version=settings.VERSION,
)


@app.exception_handler(RequestValidationError)
async def sanitized_validation_exception_handler(
    request: Request,
    exc: RequestValidationError,
) -> JSONResponse:
    """Strip sensitive input values (such as passwords/tokens) from 422 responses."""
    sanitized_errors = []
    for err in exc.errors():
        cleaned = dict(err)
        loc_parts = {str(part) for part in cleaned.get("loc", ())}
        if loc_parts & SENSITIVE_INPUT_FIELDS:
            cleaned.pop("input", None)
        sanitized_errors.append(cleaned)
    return JSONResponse(status_code=422, content={"detail": jsonable_encoder(sanitized_errors)})


# Configure CORS for frontend development
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.CORS_ORIGINS,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Register versioned API router
app.include_router(api_router, prefix=settings.API_V1_STR)


@app.get("/")
def home():
    """Preserved root welcome endpoint."""
    return {
        "message": "Welcome to MediVault!",
        "status": "Backend is running successfully"
    }


@app.get("/health")
def health_check(db: Session = Depends(get_db)):
    """Health check endpoint with active database connectivity verification."""
    try:
        db.execute(text("SELECT 1"))
        db_status = "connected"
    except Exception:
        return {
            "status": "unhealthy",
            "database": "disconnected"
        }

    return {
        "status": "healthy",
        "database": db_status
    }
