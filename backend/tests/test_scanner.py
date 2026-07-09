import pytest

from app.models import ScanStatus
from app.scanner import ClamAVError, ClamAVErrorCode, scan_file


class FakeSocket:
    def __init__(self, response):
        self.response = response
        self.sent = bytearray()

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return None

    def settimeout(self, unused):
        return None

    def sendall(self, data):
        self.sent.extend(data)

    def recv(self, unused):
        return self.response


@pytest.mark.parametrize(
    ("response", "status", "signature"),
    [
        (b"stream: OK\0", ScanStatus.CLEAN, None),
        (b"stream: Test.Signature FOUND\0", ScanStatus.INFECTED, "Test.Signature"),
    ],
)
def test_clamav_results(tmp_path, monkeypatch, response, status, signature):
    path = tmp_path / "sample.pdf"
    path.write_bytes(b"%PDF-1.4\n%%EOF\n")
    monkeypatch.setattr("app.scanner._connection", lambda: FakeSocket(response))
    assert scan_file(path).status == status
    assert scan_file(path).signature == signature


def test_clamav_timeout_is_normalized(tmp_path, monkeypatch):
    path = tmp_path / "sample.pdf"
    path.write_bytes(b"%PDF-1.4\n%%EOF\n")

    def timeout():
        raise ClamAVError(ClamAVErrorCode.TIMEOUT, "timeout")

    monkeypatch.setattr("app.scanner._connection", timeout)
    with pytest.raises(ClamAVError) as captured:
        scan_file(path)
    assert captured.value.code == ClamAVErrorCode.TIMEOUT


def test_clamav_socket_error_is_not_clean(tmp_path, monkeypatch):
    path = tmp_path / "sample.pdf"
    path.write_bytes(b"%PDF-1.4\n%%EOF\n")

    class BrokenSocket(FakeSocket):
        def sendall(self, data):
            raise OSError("closed")

    monkeypatch.setattr("app.scanner._connection", lambda: BrokenSocket(b""))
    with pytest.raises(ClamAVError) as captured:
        scan_file(path)
    assert captured.value.code == ClamAVErrorCode.ERROR
