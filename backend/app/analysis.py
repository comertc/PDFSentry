import math
import re
import resource
import subprocess
from dataclasses import dataclass
from pathlib import Path

import pikepdf

from app.config import get_settings
from app.models import Severity

MAX_OBJECTS = 100_000
MAX_URI_FINDINGS = 20
MAX_TRAILING_INSPECTION = 1024 * 1024


@dataclass(frozen=True)
class FindingData:
    rule_code: str
    category: str
    title: str
    severity: Severity
    score: int
    description: str
    evidence_summary: str
    recommendation: str
    object_reference: str | None = None


@dataclass(frozen=True)
class AnalysisResult:
    findings: list[FindingData]
    page_count: int | None
    pdf_version: str | None


ACTIVE_RULES = {
    b"/JavaScript": ("PDF_JAVASCRIPT", "JavaScript action present", Severity.HIGH, 35),
    b"/JS": ("PDF_JS_ACTION", "JavaScript action alias present", Severity.HIGH, 35),
    b"/OpenAction": ("PDF_OPEN_ACTION", "Document open action present", Severity.HIGH, 25),
    b"/AA": ("PDF_ADDITIONAL_ACTION", "Additional action present", Severity.MEDIUM, 15),
    b"/Launch": ("PDF_LAUNCH_ACTION", "Launch action present", Severity.CRITICAL, 50),
    b"/SubmitForm": ("PDF_SUBMIT_FORM", "Form submission action present", Severity.HIGH, 20),
    b"/ImportData": ("PDF_IMPORT_DATA", "Form import action present", Severity.HIGH, 20),
    b"/GoToR": ("PDF_REMOTE_GOTO", "Remote document action present", Severity.MEDIUM, 15),
    b"/GoToE": ("PDF_EMBEDDED_GOTO", "Embedded document action present", Severity.MEDIUM, 15),
    b"/RichMedia": ("PDF_RICH_MEDIA", "Rich media content present", Severity.HIGH, 25),
    b"/Movie": ("PDF_MOVIE", "Movie content present", Severity.MEDIUM, 15),
    b"/Sound": ("PDF_SOUND", "Sound content present", Severity.MEDIUM, 10),
    b"/Rendition": ("PDF_RENDITION", "Rendition action present", Severity.MEDIUM, 15),
    b"/XFA": ("PDF_XFA", "XFA form present", Severity.HIGH, 20),
    b"/AcroForm": ("PDF_ACROFORM", "Interactive form present", Severity.MEDIUM, 10),
}

EMBEDDED_RULES = {
    b"/EmbeddedFile": ("PDF_EMBEDDED_FILE", "Embedded file present", Severity.HIGH, 20),
    b"/Filespec": ("PDF_FILE_SPEC", "File specification present", Severity.MEDIUM, 10),
    b"/Collection": ("PDF_COLLECTION", "PDF portfolio or collection present", Severity.HIGH, 20),
}

SUSPICIOUS_URI_SCHEMES = (b"javascript:", b"file://", b"data:", b"mailto:", b"\\\\")
TRAILING_SIGNATURES = {
    b"PK\x03\x04": "ZIP/archive",
    b"MZ": "PE executable",
    b"\x7fELF": "ELF executable",
    b"#!": "script",
}


def _limit_subprocess() -> None:
    resource.setrlimit(resource.RLIMIT_CPU, (10, 10))
    resource.setrlimit(resource.RLIMIT_AS, (512 * 1024 * 1024, 512 * 1024 * 1024))
    resource.setrlimit(resource.RLIMIT_FSIZE, (32 * 1024 * 1024, 32 * 1024 * 1024))


def _finding(
    rule_code: str,
    category: str,
    title: str,
    severity: Severity,
    score: int,
    evidence: str,
    recommendation: str,
) -> FindingData:
    return FindingData(
        rule_code=rule_code,
        category=category,
        title=title,
        severity=severity,
        score=score,
        description=f"Static inspection identified {title.lower()}.",
        evidence_summary=evidence[:500],
        recommendation=recommendation,
    )


def run_qpdf_check(path: Path) -> list[FindingData]:
    try:
        result = subprocess.run(  # noqa: S603
            ["qpdf", "--check", str(path)],  # noqa: S607
            capture_output=True,
            text=True,
            timeout=min(get_settings().analysis_timeout_seconds, 20),
            check=False,
            preexec_fn=_limit_subprocess,
        )
    except subprocess.TimeoutExpired:
        return [
            _finding(
                "QPDF_TIMEOUT",
                "STRUCTURE",
                "qpdf validation timed out",
                Severity.HIGH,
                25,
                "The structural checker exceeded its fixed timeout.",
                "Keep the file quarantined and inspect it only in an isolated environment.",
            )
        ]
    except OSError:
        return [
            _finding(
                "QPDF_UNAVAILABLE",
                "SCANNER",
                "qpdf validation unavailable",
                Severity.HIGH,
                25,
                "The qpdf executable could not be started.",
                "Restore the required scanner before trusting an analysis.",
            )
        ]
    if result.returncode == 0:
        return []
    safe_summary = (result.stderr or result.stdout or "qpdf reported an error").replace(
        str(path), "<quarantined-file>"
    )
    return [
        _finding(
            "QPDF_STRUCTURE_ERROR",
            "STRUCTURE",
            "qpdf structural validation failed",
            Severity.HIGH,
            25,
            safe_summary,
            "Treat the malformed structure as suspicious; do not open the original document.",
        )
    ]


def _entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = [data.count(value) for value in set(data)]
    return -sum((count / len(data)) * math.log2(count / len(data)) for count in counts)


def analyze_pdf(path: Path) -> AnalysisResult:
    findings = run_qpdf_check(path)
    data = path.read_bytes()
    for marker, (code, title, severity, score) in {**ACTIVE_RULES, **EMBEDDED_RULES}.items():
        count = data.count(marker)
        if count:
            findings.append(
                _finding(
                    code,
                    "ACTIVE_CONTENT" if marker in ACTIVE_RULES else "EMBEDDED_CONTENT",
                    title,
                    severity,
                    score,
                    f"Dictionary key {marker.decode('ascii')} appeared {count} time(s); "
                    "content was not executed or displayed.",
                    "Keep the original quarantined and verify whether this feature is expected.",
                )
            )

    eof_positions = [match.start() for match in re.finditer(rb"%%EOF", data)]
    if len(eof_positions) > 1:
        findings.append(
            _finding(
                "PDF_MULTIPLE_EOF",
                "STRUCTURE",
                "multiple EOF markers",
                Severity.MEDIUM,
                10,
                f"Found {len(eof_positions)} EOF markers.",
                "Review the document's incremental update history.",
            )
        )
    if eof_positions:
        trailing = data[eof_positions[-1] + 5 :][:MAX_TRAILING_INSPECTION].lstrip(b"\r\n \t")
        if trailing:
            signature = next(
                (
                    name
                    for marker, name in TRAILING_SIGNATURES.items()
                    if trailing.startswith(marker)
                ),
                None,
            )
            findings.append(
                _finding(
                    "PDF_TRAILING_SIGNATURE" if signature else "PDF_TRAILING_DATA",
                    "OBFUSCATION",
                    "suspicious data after the final EOF marker" if signature else "trailing data",
                    Severity.CRITICAL if signature else Severity.MEDIUM,
                    45 if signature else 10,
                    f"Trailing bytes: {len(trailing)}; signature indicator: {signature or 'none'}.",
                    "Do not extract or execute trailing content; retain the file in quarantine.",
                )
            )

    for scheme in SUSPICIOUS_URI_SCHEMES:
        if scheme.lower() in data.lower():
            findings.append(
                _finding(
                    "PDF_SUSPICIOUS_URI_SCHEME",
                    "URI",
                    "suspicious URI scheme",
                    Severity.HIGH,
                    25,
                    f"Scheme indicator: {scheme.decode('ascii', errors='replace')}",
                    "Do not follow the link; validate the target through a separate "
                    "trusted process.",
                )
            )

    uri_count = min(len(re.findall(rb"https?://", data, flags=re.IGNORECASE)), MAX_URI_FINDINGS)
    if uri_count >= 10:
        findings.append(
            _finding(
                "PDF_MANY_EXTERNAL_URIS",
                "URI",
                "many external URI indicators",
                Severity.MEDIUM,
                10,
                f"Detected at least {uri_count} HTTP(S) URI indicators; no request was sent.",
                "Review link destinations before opening the document.",
            )
        )
    sample = data[: min(len(data), 1024 * 1024)]
    if len(sample) > 64 * 1024 and _entropy(sample) > 7.8:
        findings.append(
            _finding(
                "PDF_HIGH_ENTROPY_DATA",
                "OBFUSCATION",
                "high-entropy content",
                Severity.MEDIUM,
                15,
                "A bounded sample had unusually high byte entropy.",
                "Treat this as an indicator only; high entropy can be caused by normal "
                "compression.",
            )
        )

    page_count: int | None = None
    pdf_version: str | None = None
    try:
        with pikepdf.open(path, suppress_warnings=False) as pdf:
            page_count = len(pdf.pages)
            pdf_version = str(pdf.pdf_version)
            object_count = len(pdf.objects)
            if object_count > MAX_OBJECTS:
                findings.append(
                    _finding(
                        "PDF_OBJECT_LIMIT",
                        "RESOURCE",
                        "excessive object count",
                        Severity.HIGH,
                        10,
                        f"Object count {object_count} exceeded inspection limit {MAX_OBJECTS}.",
                        "Keep the file quarantined due to resource-exhaustion risk.",
                    )
                )
            if page_count > 10_000:
                findings.append(
                    _finding(
                        "PDF_PAGE_COUNT",
                        "RESOURCE",
                        "excessive page count",
                        Severity.HIGH,
                        10,
                        f"Page count: {page_count}.",
                        "Confirm that the document size is expected.",
                    )
                )
            if pdf.is_encrypted:
                findings.append(
                    _finding(
                        "PDF_ENCRYPTED",
                        "STRUCTURE",
                        "encrypted or password-protected PDF",
                        Severity.MEDIUM,
                        15,
                        "pikepdf reported encryption.",
                        "Encrypted content could not be fully inspected; do not classify "
                        "it as safe.",
                    )
                )
    except pikepdf.PasswordError:
        findings.append(
            _finding(
                "PDF_PASSWORD_PROTECTED",
                "STRUCTURE",
                "password-protected PDF",
                Severity.MEDIUM,
                15,
                "The parser requires a password and did not inspect encrypted objects.",
                "Do not classify the file as safe without a complete analysis.",
            )
        )
    except pikepdf.PdfError as exc:
        findings.append(
            _finding(
                "PIKEPDF_PARSE_ERROR",
                "STRUCTURE",
                "pikepdf parsing failed",
                Severity.HIGH,
                30,
                f"Parser error type: {type(exc).__name__}.",
                "Keep the file quarantined; malformed content was not fully inspected.",
            )
        )
    return AnalysisResult(findings=findings, page_count=page_count, pdf_version=pdf_version)
