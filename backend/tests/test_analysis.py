from pathlib import Path

import pikepdf
import pytest

from app.analysis import FindingData, analyze_pdf
from app.models import ScanStatus, Severity, UploadStatus
from app.risk import classify, severity_for


def make_pdf(path: Path, suffix: bytes = b"") -> None:
    pdf = pikepdf.new()
    pdf.add_blank_page()
    pdf.save(path)
    if suffix:
        with path.open("ab") as output:
            output.write(suffix)


def codes(result) -> set[str]:
    return {finding.rule_code for finding in result.findings}


@pytest.mark.parametrize(
    ("marker", "rule"),
    [
        (b"\n% /JavaScript\n", "PDF_JAVASCRIPT"),
        (b"\n% /OpenAction\n", "PDF_OPEN_ACTION"),
        (b"\n% /Launch\n", "PDF_LAUNCH_ACTION"),
        (b"\n% /EmbeddedFile\n", "PDF_EMBEDDED_FILE"),
        (b"\n% /AcroForm\n", "PDF_ACROFORM"),
        (b"\n% /XFA\n", "PDF_XFA"),
        (b"\n% /SubmitForm\n", "PDF_SUBMIT_FORM"),
        (b"\nPK\x03\x04 synthetic\n", "PDF_TRAILING_SIGNATURE"),
    ],
)
def test_static_markers_create_explainable_findings(tmp_path, monkeypatch, marker, rule):
    path = tmp_path / "fixture.pdf"
    make_pdf(path, marker)
    monkeypatch.setattr("app.analysis.run_qpdf_check", lambda unused: [])
    assert rule in codes(analyze_pdf(path))


def test_safe_pdf_has_no_high_finding(tmp_path, monkeypatch):
    path = tmp_path / "safe.pdf"
    make_pdf(path)
    monkeypatch.setattr("app.analysis.run_qpdf_check", lambda unused: [])
    result = analyze_pdf(path)
    assert not any(item.severity in {Severity.HIGH, Severity.CRITICAL} for item in result.findings)


def test_risk_score_is_capped_and_severity_mapped():
    finding = FindingData("X", "TEST", "Test", Severity.HIGH, 70, "d", "e", "r")
    score, severity, status = classify([finding, finding], ScanStatus.CLEAN)
    assert (score, severity, status) == (100, Severity.CRITICAL, UploadStatus.SUSPICIOUS)
    assert [severity_for(value) for value in (0, 20, 50, 80)] == [
        Severity.LOW,
        Severity.MEDIUM,
        Severity.HIGH,
        Severity.CRITICAL,
    ]


@pytest.mark.parametrize(
    "scan_status",
    [ScanStatus.UNAVAILABLE, ScanStatus.ERROR, ScanStatus.TIMEOUT],
)
def test_scanner_failure_never_produces_safe(scan_status):
    _, _, status = classify([], scan_status)
    assert status == UploadStatus.ANALYSIS_FAILED


def test_infected_forces_quarantine():
    assert classify([], ScanStatus.INFECTED) == (
        100,
        Severity.CRITICAL,
        UploadStatus.QUARANTINED,
    )


def test_launch_with_embedded_file_forces_quarantine():
    launch = FindingData(
        "PDF_LAUNCH_ACTION",
        "ACTIVE_CONTENT",
        "Launch",
        Severity.CRITICAL,
        50,
        "d",
        "e",
        "r",
    )
    embedded = FindingData(
        "PDF_EMBEDDED_FILE",
        "EMBEDDED_CONTENT",
        "Embedded file",
        Severity.HIGH,
        20,
        "d",
        "e",
        "r",
    )
    assert classify([launch, embedded], ScanStatus.CLEAN) == (
        80,
        Severity.CRITICAL,
        UploadStatus.QUARANTINED,
    )
