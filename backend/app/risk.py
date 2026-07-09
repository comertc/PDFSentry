from app.analysis import FindingData
from app.models import ScanStatus, Severity, UploadStatus


def severity_for(score: int) -> Severity:
    if score >= 80:
        return Severity.CRITICAL
    if score >= 50:
        return Severity.HIGH
    if score >= 20:
        return Severity.MEDIUM
    return Severity.LOW


def classify(
    findings: list[FindingData],
    clamav_status: ScanStatus,
) -> tuple[int, Severity, UploadStatus]:
    if clamav_status == ScanStatus.INFECTED:
        return 100, Severity.CRITICAL, UploadStatus.QUARANTINED

    score = min(100, sum(finding.score for finding in findings))
    severity = severity_for(score)
    codes = {finding.rule_code for finding in findings}
    if clamav_status in {
        ScanStatus.ERROR,
        ScanStatus.TIMEOUT,
        ScanStatus.UNAVAILABLE,
        ScanStatus.PENDING,
    }:
        return score, severity, UploadStatus.ANALYSIS_FAILED
    if "PIKEPDF_PARSE_ERROR" in codes or "QPDF_TIMEOUT" in codes or "QPDF_UNAVAILABLE" in codes:
        return score, severity, UploadStatus.ANALYSIS_FAILED
    if "PDF_LAUNCH_ACTION" in codes and "PDF_EMBEDDED_FILE" in codes:
        return max(score, 80), Severity.CRITICAL, UploadStatus.QUARANTINED
    if score <= 19 and not any(
        finding.severity in {Severity.HIGH, Severity.CRITICAL} for finding in findings
    ):
        return score, Severity.LOW, UploadStatus.SAFE
    return score, severity, UploadStatus.SUSPICIOUS
