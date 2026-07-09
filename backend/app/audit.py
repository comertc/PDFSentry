import uuid

from fastapi import Request
from sqlalchemy.orm import Session

from app.models import AuditEvent


def record_event(
    db: Session,
    event_type: str,
    request: Request | None = None,
    user_id: uuid.UUID | None = None,
    upload_id: uuid.UUID | None = None,
    details: dict | None = None,
) -> None:
    db.add(
        AuditEvent(
            event_type=event_type,
            user_id=user_id,
            upload_id=upload_id,
            ip_address=request.client.host if request and request.client else None,
            user_agent=request.headers.get("user-agent", "")[:255] if request else None,
            details=details or {},
        )
    )
