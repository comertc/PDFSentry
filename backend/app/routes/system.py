from fastapi import APIRouter

from app.scanner import ping

router = APIRouter(prefix="/api/health", tags=["system"])


@router.get("/clamav")
def clamav_health() -> dict[str, str]:
    return {"status": "available" if ping() else "unavailable"}
