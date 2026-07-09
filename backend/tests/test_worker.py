import uuid

from app.config import get_settings
from app.database import SessionLocal
from app.models import AnalysisJob, JobStatus, PdfUpload, ScanStatus, UploadStatus, User
from app.worker import claim_job, fail_job


def add_job(db, attempts=0):
    user = User(
        email=f"{uuid.uuid4()}@example.com",
        password_hash="not-used-by-worker-tests",  # noqa: S106
    )
    db.add(user)
    db.flush()
    upload = PdfUpload(
        user_id=user.id,
        original_filename="safe.pdf",
        stored_filename=f"{uuid.uuid4()}.pdf",
        sha256="a" * 64,
        size_bytes=16,
        detected_mime_type="application/pdf",
        status=UploadStatus.UPLOADED,
        clamav_status=ScanStatus.PENDING,
    )
    db.add(upload)
    db.flush()
    job = AnalysisJob(
        upload_id=upload.id,
        status=JobStatus.PENDING,
        attempts=attempts,
    )
    db.add(job)
    db.commit()
    return upload, job


def test_job_is_claimed_once():
    with SessionLocal() as db:
        _, job = add_job(db)
        claimed = claim_job(db)
        assert claimed.id == job.id
        assert claimed.status == JobStatus.RUNNING
        assert claim_job(db) is None


def test_retry_limit_marks_job_failed():
    with SessionLocal() as db:
        upload, job = add_job(db, attempts=get_settings().max_job_attempts)
        job.status = JobStatus.RUNNING
        db.commit()
        fail_job(db, job, RuntimeError("synthetic"))
        assert job.status == JobStatus.FAILED
        assert upload.status == UploadStatus.ANALYSIS_FAILED


def test_failed_job_keeps_original_in_quarantine():
    with SessionLocal() as db:
        upload, job = add_job(db, attempts=get_settings().max_job_attempts)
        path = get_settings().quarantine_dir / upload.stored_filename
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(b"%PDF-1.4\n%%EOF\n")
        fail_job(db, job, RuntimeError("synthetic"))
        assert path.exists()


def test_poison_job_has_bounded_attempts():
    with SessionLocal() as db:
        _, job = add_job(db, attempts=get_settings().max_job_attempts)
        assert claim_job(db) is None
        assert job.status == JobStatus.PENDING
