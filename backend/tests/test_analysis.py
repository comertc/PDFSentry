import subprocess
from pathlib import Path

import pikepdf
import pytest

from app.analysis import FindingData, analyze_pdf, run_qpdf_check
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
        (b"\n% /AA\n", "PDF_ADDITIONAL_ACTION"),
        (b"\n% /ImportData\n", "PDF_IMPORT_DATA"),
        (b"\n% /GoToR\n", "PDF_REMOTE_GOTO"),
        (b"\n% /GoToE\n", "PDF_EMBEDDED_GOTO"),
        (b"\n% /RichMedia\n", "PDF_RICH_MEDIA"),
        (b"\n% /Movie\n", "PDF_MOVIE"),
        (b"\n% /Sound\n", "PDF_SOUND"),
        (b"\n% /Rendition\n", "PDF_RENDITION"),
        (b"\n% /Filespec\n", "PDF_FILE_SPEC"),
        (b"\n% /Collection\n", "PDF_COLLECTION"),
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


@pytest.mark.parametrize(
    "scheme",
    [b"javascript:", b"file://", b"data:", b"mailto:", b"\\\\"],
)
def test_suspicious_uri_schemes_are_reported(tmp_path, monkeypatch, scheme):
    path = tmp_path / "uri.pdf"
    make_pdf(path, b"\n% " + scheme + b" inert\n")
    monkeypatch.setattr("app.analysis.run_qpdf_check", lambda unused: [])
    assert "PDF_SUSPICIOUS_URI_SCHEME" in codes(analyze_pdf(path))


def test_qpdf_timeout_becomes_a_high_finding(tmp_path, monkeypatch):
    path = tmp_path / "safe.pdf"
    make_pdf(path)

    def timeout(*args, **kwargs):
        raise subprocess.TimeoutExpired("qpdf", 1)

    monkeypatch.setattr("app.analysis.subprocess.run", timeout)
    findings = run_qpdf_check(path)
    assert findings[0].rule_code == "QPDF_TIMEOUT"
    assert findings[0].severity == Severity.HIGH


def test_qpdf_unavailable_becomes_a_high_finding(tmp_path, monkeypatch):
    path = tmp_path / "safe.pdf"
    make_pdf(path)
    monkeypatch.setattr(
        "app.analysis.subprocess.run",
        lambda *args, **kwargs: (_ for _ in ()).throw(OSError("missing")),
    )
    assert run_qpdf_check(path)[0].rule_code == "QPDF_UNAVAILABLE"


def test_pikepdf_exception_is_safely_reported(tmp_path, monkeypatch):
    path = tmp_path / "safe.pdf"
    make_pdf(path)
    monkeypatch.setattr("app.analysis.run_qpdf_check", lambda unused: [])
    monkeypatch.setattr(
        "app.analysis.pikepdf.open",
        lambda *args, **kwargs: (_ for _ in ()).throw(pikepdf.PdfError("synthetic")),
    )
    assert "PIKEPDF_PARSE_ERROR" in codes(analyze_pdf(path))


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
