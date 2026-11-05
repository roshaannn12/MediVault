from fastapi import FastAPI, Depends
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.database import get_db
from app.api.v1.router import api_router

app = FastAPI(
    title=settings.PROJECT_NAME,
    description=settings.PROJECT_DESCRIPTION,
    version=settings.VERSION,
)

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

