from fastapi import APIRouter
from sqlalchemy import select

from app.dependencies import CurrentUser, Database
from app.models import AuditEvent

router = APIRouter(prefix="/api/audit", tags=["audit"])


@router.get("/events")
def audit_events(user: CurrentUser, db: Database) -> list[dict]:
    events = db.scalars(
        select(AuditEvent)
        .where(AuditEvent.user_id == user.id)
        .order_by(AuditEvent.created_at.desc())
        .limit(100)
    )
    return [
        {
            "id": event.id,
            "upload_id": event.upload_id,
            "event_type": event.event_type,
            "details": event.details,
            "created_at": event.created_at,
        }
        for event in events
    ]
