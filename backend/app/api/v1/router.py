from fastapi import APIRouter

api_router = APIRouter()


@api_router.get("/status")
def v1_status():
    """Basic v1 API status check."""
    return {
        "api_version": "v1",
        "status": "operational"
    }

