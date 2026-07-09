import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated

from fastapi import APIRouter, File, HTTPException, Query, Request, UploadFile, status
from sqlalchemy import func, select

from app.audit import record_event
from app.config import get_settings
from app.dependencies import CurrentUser, Database
from app.models import (
    AnalysisJob,
    Finding,
    JobStatus,
    PdfUpload,
    Severity,
    UploadStatus,
)
from app.schemas import UploadResponse
from app.security import client_key, rate_limiter
from app.upload_validation import validate_and_store

router = APIRouter(prefix="/api/uploads", tags=["uploads"])
settings = get_settings()


def owned_upload(db: Database, upload_id: uuid.UUID, user_id: uuid.UUID) -> PdfUpload:
    upload = db.scalar(
        select(PdfUpload).where(
            PdfUpload.id == upload_id,
            PdfUpload.user_id == user_id,
            PdfUpload.status != UploadStatus.DELETED,
        )
    )
    if not upload:
        raise HTTPException(status_code=404, detail="Upload not found")
    return upload


@router.post("", response_model=UploadResponse, status_code=status.HTTP_202_ACCEPTED)
async def create_upload(
    request: Request,
    user: CurrentUser,
    db: Database,
    file: Annotated[UploadFile, File(description="PDF document")],
) -> PdfUpload:
    rate_limiter.check(f"upload:{user.id}:{client_key(request, 'ip')}", 10, 60)
    stored_filename = f"{uuid.uuid4()}.pdf"
    path = settings.quarantine_dir / stored_filename
    try:
        validated = await validate_and_store(file, path, settings.max_upload_bytes)
    except HTTPException as exc:
        record_event(
            db,
            "VALIDATION_FAILED",
            request,
            user_id=user.id,
            details={"reason": str(exc.detail)},
        )
        db.commit()
        raise

    previous = db.scalar(
        select(PdfUpload).where(
            PdfUpload.sha256 == validated.sha256,
            PdfUpload.status != UploadStatus.DELETED,
        )
    )
    upload = PdfUpload(
        user_id=user.id,
        original_filename=validated.original_filename,
        stored_filename=stored_filename,
        sha256=validated.sha256,
        size_bytes=validated.size_bytes,
        client_mime_type=file.content_type,
        detected_mime_type="application/pdf",
        pdf_version=validated.pdf_version,
        status=UploadStatus.UPLOADED,
        is_duplicate=previous is not None,
        duplicate_of_id=previous.id if previous and previous.user_id == user.id else None,
    )
    db.add(upload)
    db.flush()
    if validated.mime_mismatch:
        db.add(
            Finding(
                upload_id=upload.id,
                rule_code="UPLOAD_MIME_MISMATCH",
                category="FORMAT",
                title="Client MIME type does not match PDF",
                severity=Severity.MEDIUM,
                score=15,
                description="The client-provided MIME type was not a recognized PDF type.",
                evidence_summary=f"Client MIME: {file.content_type or 'missing'}",
                recommendation="Confirm the document source before relying on the result.",
            )
        )
    if validated.has_double_extension or validated.has_bidi_control:
        flags = [
            name
            for enabled, name in (
                (validated.has_double_extension, "double extension"),
                (validated.has_bidi_control, "Unicode direction control"),
            )
            if enabled
        ]
        db.add(
            Finding(
                upload_id=upload.id,
                rule_code="UPLOAD_SUSPICIOUS_FILENAME",
                category="FILENAME",
                title="Suspicious filename characteristics",
                severity=Severity.MEDIUM,
                score=10,
                description="The original filename used a potentially misleading pattern.",
                evidence_summary=", ".join(flags),
                recommendation="Treat the original filename as untrusted metadata.",
            )
        )
    db.add(AnalysisJob(upload_id=upload.id, status=JobStatus.PENDING))
    record_event(db, "PDF_UPLOADED", request, user.id, upload.id)
    db.commit()
    db.refresh(upload)
    return upload


@router.get("", response_model=list[UploadResponse])
def list_uploads(
    user: CurrentUser,
    db: Database,
    upload_status: Annotated[UploadStatus | None, Query(alias="status")] = None,
    severity: Severity | None = None,
    filename: str | None = None,
    sha256: str | None = None,
    limit: Annotated[int, Query(ge=1, le=100)] = 50,
) -> list[PdfUpload]:
    query = select(PdfUpload).where(
        PdfUpload.user_id == user.id, PdfUpload.status != UploadStatus.DELETED
    )
    if upload_status:
        query = query.where(PdfUpload.status == upload_status)
    if severity:
        query = query.where(PdfUpload.severity == severity)
    if filename:
        query = query.where(func.lower(PdfUpload.original_filename).contains(filename.lower()))
    if sha256:
        query = query.where(PdfUpload.sha256.startswith(sha256.lower()))
    return list(db.scalars(query.order_by(PdfUpload.uploaded_at.desc()).limit(limit)))


@router.get("/{upload_id}", response_model=UploadResponse)
def get_upload(upload_id: uuid.UUID, user: CurrentUser, db: Database) -> PdfUpload:
    return owned_upload(db, upload_id, user.id)


@router.delete("/{upload_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_upload(upload_id: uuid.UUID, request: Request, user: CurrentUser, db: Database) -> None:
    upload = owned_upload(db, upload_id, user.id)
    Path(settings.quarantine_dir / upload.stored_filename).unlink(missing_ok=True)
    upload.status = UploadStatus.DELETED
    upload.deleted_at = datetime.now(UTC)
    record_event(db, "FILE_DELETED", request, user.id, upload.id)
    db.commit()
