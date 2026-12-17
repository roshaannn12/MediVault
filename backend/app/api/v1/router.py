from fastapi import APIRouter

from app.api.v1.auth import router as auth_router

api_router = APIRouter()
api_router.include_router(auth_router)


@api_router.get("/status")
def v1_status():
    """Basic v1 API status check."""
    return {
        "api_version": "v1",
        "status": "operational"
    }
