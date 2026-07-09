import uuid
from collections import Counter
from datetime import UTC, datetime

from fastapi import APIRouter, HTTPException, Request, status
from sqlalchemy import delete, func, select
from sqlalchemy.orm import selectinload

from app.audit import record_event
from app.dependencies import CurrentUser, Database
from app.models import (
    AnalysisJob,
    Finding,
    JobStatus,
    PdfUpload,
    ScanStatus,
    UploadStatus,
)
from app.routes.uploads import owned_upload
from app.scanner import ping
from app.schemas import FindingResponse, UploadResponse
from app.security import client_key, rate_limiter

router = APIRouter(tags=["reports"])


def _report(upload: PdfUpload) -> dict:
    return {
        "upload": UploadResponse.model_validate(upload),
        "metadata": {
            "pdf_version": upload.pdf_version,
            "page_count": upload.page_count,
            "detected_mime_type": upload.detected_mime_type,
            "client_mime_type": upload.client_mime_type,
            "duplicate": upload.is_duplicate,
        },
        "findings": [FindingResponse.model_validate(item) for item in upload.findings],
        "known_limitations": (
            "PDFSentry performs layered static analysis and antivirus scanning to identify "
            "suspicious PDF characteristics. A SAFE result does not guarantee that a file is "
            "harmless, and a suspicious result does not prove that the file is malicious."
        ),
        "download_available": False,
    }


@router.get("/api/uploads/{upload_id}/report")
def report(upload_id: uuid.UUID, user: CurrentUser, db: Database) -> dict:
    upload = db.scalar(
        select(PdfUpload)
        .options(selectinload(PdfUpload.findings))
        .where(
            PdfUpload.id == upload_id,
            PdfUpload.user_id == user.id,
            PdfUpload.status != UploadStatus.DELETED,
        )
    )
    if not upload:
        raise HTTPException(status_code=404, detail="Upload not found")
    return _report(upload)


@router.get(
    "/api/uploads/{upload_id}/findings",
    response_model=list[FindingResponse],
)
def findings(upload_id: uuid.UUID, user: CurrentUser, db: Database) -> list[Finding]:
    upload = owned_upload(db, upload_id, user.id)
    return list(
        db.scalars(
            select(Finding).where(Finding.upload_id == upload.id).order_by(Finding.score.desc())
        )
    )


@router.post(
    "/api/uploads/{upload_id}/reanalyze",
    response_model=UploadResponse,
    status_code=status.HTTP_202_ACCEPTED,
)
def reanalyze(
    upload_id: uuid.UUID,
    request: Request,
    user: CurrentUser,
    db: Database,
) -> PdfUpload:
    rate_limiter.check(f"reanalyze:{user.id}:{client_key(request, 'ip')}", 5, 60)
    upload = owned_upload(db, upload_id, user.id)
    if upload.status in {
        UploadStatus.UPLOADED,
        UploadStatus.VALIDATING,
        UploadStatus.SCANNING,
        UploadStatus.ANALYZING,
    }:
        raise HTTPException(status_code=409, detail="Analysis is already pending")
    db.execute(
        delete(Finding).where(
            Finding.upload_id == upload.id,
            ~Finding.rule_code.like("UPLOAD_%"),
        )
    )
    upload.status = UploadStatus.UPLOADED
    upload.risk_score = 0
    upload.clamav_status = ScanStatus.PENDING
    upload.clamav_signature = None
    upload.failure_reason = None
    upload.analysis_started_at = None
    upload.analysis_completed_at = None
    db.add(AnalysisJob(upload_id=upload.id, status=JobStatus.PENDING))
    record_event(db, "REANALYSIS_REQUESTED", request, user.id, upload.id)
    db.commit()
    db.refresh(upload)
    return upload


@router.get("/api/dashboard/summary")
def dashboard(user: CurrentUser, db: Database) -> dict:
    rows = db.execute(
        select(PdfUpload.status, func.count(PdfUpload.id))
        .where(PdfUpload.user_id == user.id, PdfUpload.status != UploadStatus.DELETED)
        .group_by(PdfUpload.status)
    ).all()
    counts = {status_value: count for status_value, count in rows}
    recent = list(
        db.scalars(
            select(PdfUpload)
            .where(PdfUpload.user_id == user.id, PdfUpload.status != UploadStatus.DELETED)
            .order_by(PdfUpload.uploaded_at.desc())
            .limit(5)
        )
    )
    finding_codes = db.scalars(
        select(Finding.rule_code)
        .join(PdfUpload, Finding.upload_id == PdfUpload.id)
        .where(PdfUpload.user_id == user.id)
    )
    top_findings = [
        {"rule_code": code, "count": count} for code, count in Counter(finding_codes).most_common(5)
    ]
    high_risk = db.scalar(
        select(func.count(PdfUpload.id)).where(
            PdfUpload.user_id == user.id,
            PdfUpload.risk_score >= 50,
            PdfUpload.status != UploadStatus.DELETED,
        )
    )
    return {
        "total_uploads": sum(counts.values()),
        "safe_count": counts.get(UploadStatus.SAFE, 0),
        "suspicious_count": counts.get(UploadStatus.SUSPICIOUS, 0),
        "quarantined_count": counts.get(UploadStatus.QUARANTINED, 0),
        "failed_count": counts.get(UploadStatus.ANALYSIS_FAILED, 0),
        "high_risk_count": high_risk or 0,
        "recent_uploads": [UploadResponse.model_validate(item) for item in recent],
        "top_findings": top_findings,
        "clamav_health": "available" if ping() else "unavailable",
        "generated_at": datetime.now(UTC),
    }
