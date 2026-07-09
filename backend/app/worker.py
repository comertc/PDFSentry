import logging
import time
from datetime import UTC, datetime

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.analysis import FindingData, analyze_pdf
from app.audit import record_event
from app.config import get_settings
from app.database import SessionLocal
from app.models import AnalysisJob, Finding, JobStatus, PdfUpload, ScanStatus, UploadStatus
from app.risk import classify
from app.scanner import ClamAVError, ClamAVErrorCode, scan_file

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
logger = logging.getLogger("pdfsentry.worker")
settings = get_settings()


def claim_job(db: Session) -> AnalysisJob | None:
    job = db.scalar(
        select(AnalysisJob)
        .where(
            AnalysisJob.status == JobStatus.PENDING,
            AnalysisJob.attempts < settings.max_job_attempts,
        )
        .order_by(AnalysisJob.created_at)
        .with_for_update(skip_locked=True)
        .limit(1)
    )
    if not job:
        return None
    job.status = JobStatus.RUNNING
    job.attempts += 1
    job.locked_at = datetime.now(UTC)
    job.started_at = job.started_at or datetime.now(UTC)
    db.commit()
    return job


def _persist_findings(db: Session, upload: PdfUpload, items: list[FindingData]) -> None:
    for item in items:
        db.add(
            Finding(
                upload_id=upload.id,
                rule_code=item.rule_code,
                category=item.category,
                title=item.title,
                severity=item.severity,
                score=item.score,
                description=item.description,
                evidence_summary=item.evidence_summary,
                object_reference=item.object_reference,
                recommendation=item.recommendation,
            )
        )


def process_job(db: Session, job: AnalysisJob) -> None:
    upload = db.get(PdfUpload, job.upload_id)
    if not upload:
        job.status = JobStatus.FAILED
        job.error_code = "UPLOAD_MISSING"
        db.commit()
        return
    path = settings.quarantine_dir / upload.stored_filename
    upload.analysis_started_at = datetime.now(UTC)
    upload.status = UploadStatus.SCANNING
    record_event(db, "ANALYSIS_STARTED", user_id=upload.user_id, upload_id=upload.id)
    db.commit()

    try:
        scan = scan_file(path)
        upload.clamav_status = scan.status
        upload.clamav_signature = scan.signature
    except ClamAVError as exc:
        upload.clamav_status = {
            ClamAVErrorCode.TIMEOUT: ScanStatus.TIMEOUT,
            ClamAVErrorCode.UNAVAILABLE: ScanStatus.UNAVAILABLE,
            ClamAVErrorCode.ERROR: ScanStatus.ERROR,
        }[exc.code]
        upload.failure_reason = str(exc)

    findings: list[FindingData] = []
    if upload.clamav_status != ScanStatus.INFECTED:
        upload.status = UploadStatus.ANALYZING
        db.commit()
        result = analyze_pdf(path)
        upload.page_count = result.page_count
        upload.pdf_version = result.pdf_version or upload.pdf_version
        findings = result.findings

    _persist_findings(db, upload, findings)
    existing_items = [
        FindingData(
            item.rule_code,
            item.category,
            item.title,
            item.severity,
            item.score,
            item.description,
            item.evidence_summary,
            item.recommendation,
            item.object_reference,
        )
        for item in upload.findings
    ]
    upload.risk_score, upload.severity, upload.status = classify(
        [*existing_items, *findings], upload.clamav_status
    )
    upload.analysis_completed_at = datetime.now(UTC)
    job.status = JobStatus.COMPLETED
    job.completed_at = datetime.now(UTC)
    event = (
        "FILE_QUARANTINED" if upload.status == UploadStatus.QUARANTINED else "ANALYSIS_COMPLETED"
    )
    record_event(db, event, user_id=upload.user_id, upload_id=upload.id)
    db.commit()


def fail_job(db: Session, job: AnalysisJob, exc: Exception) -> None:
    logger.exception("Analysis job failed", exc_info=exc)
    upload = db.get(PdfUpload, job.upload_id)
    if upload:
        upload.status = UploadStatus.ANALYSIS_FAILED
        upload.failure_reason = type(exc).__name__
        upload.analysis_completed_at = datetime.now(UTC)
    if job.attempts >= settings.max_job_attempts:
        job.status = JobStatus.FAILED
        job.completed_at = datetime.now(UTC)
    else:
        job.status = JobStatus.PENDING
    job.error_code = "WORKER_ERROR"
    job.error_message = type(exc).__name__
    db.commit()


def run() -> None:
    settings.analysis_dir.mkdir(parents=True, exist_ok=True)
    heartbeat = settings.analysis_dir / ".worker-heartbeat"
    while True:
        heartbeat.touch()
        with SessionLocal() as db:
            job = claim_job(db)
            if job:
                try:
                    process_job(db, job)
                except Exception as exc:  # worker must survive parser/scanner failures
                    db.rollback()
                    recovered = db.get(AnalysisJob, job.id)
                    if recovered:
                        fail_job(db, recovered, exc)
        if not job:
            time.sleep(settings.worker_poll_seconds)


if __name__ == "__main__":
    run()
