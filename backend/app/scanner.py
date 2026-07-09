import socket
import struct
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path

from app.config import get_settings
from app.models import ScanStatus


class ClamAVErrorCode(StrEnum):
    TIMEOUT = "TIMEOUT"
    UNAVAILABLE = "UNAVAILABLE"
    ERROR = "ERROR"


class ClamAVError(Exception):
    def __init__(self, code: ClamAVErrorCode, message: str) -> None:
        super().__init__(message)
        self.code = code


@dataclass(frozen=True)
class ScanResult:
    status: ScanStatus
    signature: str | None = None


def _connection() -> socket.socket:
    settings = get_settings()
    try:
        return socket.create_connection(
            (settings.clamav_host, settings.clamav_port),
            timeout=settings.clamav_timeout_seconds,
        )
    except TimeoutError as exc:
        raise ClamAVError(ClamAVErrorCode.TIMEOUT, "ClamAV connection timed out") from exc
    except OSError as exc:
        raise ClamAVError(ClamAVErrorCode.UNAVAILABLE, "ClamAV is unavailable") from exc


def ping() -> bool:
    try:
        with _connection() as connection:
            connection.sendall(b"zPING\0")
            return connection.recv(16).rstrip(b"\0") == b"PONG"
    except ClamAVError:
        return False


def scan_file(path: Path) -> ScanResult:
    settings = get_settings()
    try:
        with _connection() as connection:
            connection.settimeout(settings.clamav_timeout_seconds)
            connection.sendall(b"zINSTREAM\0")
            with path.open("rb") as source:
                while chunk := source.read(64 * 1024):
                    connection.sendall(struct.pack("!I", len(chunk)))
                    connection.sendall(chunk)
            connection.sendall(struct.pack("!I", 0))
            response = connection.recv(4096).rstrip(b"\0").decode("utf-8", errors="replace")
    except TimeoutError as exc:
        raise ClamAVError(ClamAVErrorCode.TIMEOUT, "ClamAV scan timed out") from exc
    except ClamAVError:
        raise
    except OSError as exc:
        raise ClamAVError(ClamAVErrorCode.ERROR, "ClamAV stream scan failed") from exc

    result = response.rsplit(": ", maxsplit=1)[-1]
    if result == "OK":
        return ScanResult(ScanStatus.CLEAN)
    if result.endswith(" FOUND"):
        return ScanResult(ScanStatus.INFECTED, result.removesuffix(" FOUND")[:255])
    raise ClamAVError(ClamAVErrorCode.ERROR, "ClamAV returned an unexpected response")
