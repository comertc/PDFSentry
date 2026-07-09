import hashlib
import re
import unicodedata
from dataclasses import dataclass
from pathlib import Path

from fastapi import HTTPException, UploadFile

CHUNK_SIZE = 64 * 1024
BIDI_CONTROLS = frozenset("\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069")


@dataclass(frozen=True)
class ValidatedUpload:
    original_filename: str
    sha256: str
    size_bytes: int
    pdf_version: str | None
    has_double_extension: bool
    has_bidi_control: bool
    mime_mismatch: bool


def normalize_filename(filename: str | None) -> tuple[str, bool, bool]:
    if not filename:
        raise HTTPException(status_code=400, detail="A filename is required")
    normalized = unicodedata.normalize("NFC", filename)
    if len(normalized) > 255:
        raise HTTPException(status_code=400, detail="Filename is too long")
    if "\x00" in normalized or any(
        unicodedata.category(character) == "Cc" for character in normalized
    ):
        raise HTTPException(status_code=400, detail="Filename contains control characters")
    if "/" in normalized or "\\" in normalized or normalized in {".", ".."}:
        raise HTTPException(status_code=400, detail="Filename contains path separators")
    has_bidi = any(character in BIDI_CONTROLS for character in normalized)
    display_name = "".join(character for character in normalized if character not in BIDI_CONTROLS)
    if not display_name.lower().endswith(".pdf"):
        raise HTTPException(status_code=415, detail="Only .pdf files are accepted")
    stem = display_name[:-4]
    has_double_extension = bool(re.search(r"\.[a-z0-9]{1,8}$", stem, re.IGNORECASE))
    return display_name, has_double_extension, has_bidi


async def validate_and_store(
    upload: UploadFile,
    destination: Path,
    max_bytes: int,
) -> ValidatedUpload:
    filename, double_extension, bidi_control = normalize_filename(upload.filename)
    digest = hashlib.sha256()
    size = 0
    prefix = b""
    tail = b""
    destination.parent.mkdir(parents=True, exist_ok=True)

    try:
        with destination.open("xb") as output:
            while chunk := await upload.read(CHUNK_SIZE):
                size += len(chunk)
                if size > max_bytes:
                    raise HTTPException(status_code=413, detail="PDF exceeds the 15 MB limit")
                digest.update(chunk)
                if len(prefix) < 16:
                    prefix += chunk[: 16 - len(prefix)]
                tail = (tail + chunk)[-4096:]
                output.write(chunk)
    except Exception:
        destination.unlink(missing_ok=True)
        raise
    finally:
        await upload.close()

    if size == 0:
        destination.unlink(missing_ok=True)
        raise HTTPException(status_code=400, detail="Empty files are not accepted")
    if not prefix.startswith(b"%PDF-"):
        destination.unlink(missing_ok=True)
        raise HTTPException(status_code=415, detail="File signature is not PDF")
    if b"%%EOF" not in tail:
        destination.unlink(missing_ok=True)
        raise HTTPException(status_code=422, detail="PDF EOF marker is missing")

    version_match = re.match(rb"%PDF-(\d\.\d)", prefix)
    pdf_version = version_match.group(1).decode("ascii") if version_match else None
    mime = (upload.content_type or "").lower()
    mime_mismatch = mime not in {"application/pdf", "application/x-pdf"}
    return ValidatedUpload(
        original_filename=filename,
        sha256=digest.hexdigest(),
        size_bytes=size,
        pdf_version=pdf_version,
        has_double_extension=double_extension,
        has_bidi_control=bidi_control,
        mime_mismatch=mime_mismatch,
    )
