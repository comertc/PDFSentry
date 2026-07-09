import uuid
from datetime import datetime

from pydantic import BaseModel, ConfigDict, EmailStr, Field

from app.models import ScanStatus, Severity, UploadStatus


class RegisterRequest(BaseModel):
    email: EmailStr
    password: str = Field(min_length=12, max_length=128)


class LoginRequest(BaseModel):
    email: EmailStr
    password: str = Field(min_length=1, max_length=128)


class UserResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    email: EmailStr
    created_at: datetime


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"  # noqa: S105
    expires_in: int
    user: UserResponse


class UploadResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    original_filename: str
    sha256: str
    size_bytes: int
    status: UploadStatus
    risk_score: int
    severity: Severity
    clamav_status: ScanStatus
    is_duplicate: bool
    uploaded_at: datetime
    analysis_completed_at: datetime | None


class FindingResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    rule_code: str
    category: str
    title: str
    severity: Severity
    score: int
    description: str
    evidence_summary: str
    object_reference: str | None
    recommendation: str
