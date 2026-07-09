import io

import pytest

from app.upload_validation import normalize_filename


def upload(client, headers, content, filename="sample.pdf", mime="application/pdf"):
    return client.post(
        "/api/uploads",
        headers=headers,
        files={"file": (filename, io.BytesIO(content), mime)},
    )


def test_valid_pdf_is_quarantined_and_queued(client, auth_headers, minimal_pdf):
    response = upload(client, auth_headers, minimal_pdf)
    assert response.status_code == 202
    body = response.json()
    assert body["status"] == "UPLOADED"
    assert len(body["sha256"]) == 64


@pytest.mark.parametrize(
    ("filename", "content", "expected_status"),
    [
        ("sample.txt", b"%PDF-1.4\n%%EOF\n", 415),
        ("sample.pdf", b"not a pdf", 415),
        ("sample.pdf", b"", 400),
        ("../sample.pdf", b"%PDF-1.4\n%%EOF\n", 400),
        ("missing-eof.pdf", b"%PDF-1.4\n", 422),
    ],
)
def test_invalid_uploads_are_rejected(client, auth_headers, filename, content, expected_status):
    assert upload(client, auth_headers, content, filename).status_code == expected_status


def test_oversized_upload_is_rejected(client, auth_headers):
    content = b"%PDF-1.4\n" + b"x" * (15 * 1024 * 1024) + b"%%EOF\n"
    assert upload(client, auth_headers, content).status_code == 413


def test_null_byte_filename_is_rejected_before_storage():
    with pytest.raises(Exception) as captured:
        normalize_filename("bad\x00name.pdf")
    assert captured.value.status_code == 400


def test_duplicate_hash_is_reported(client, auth_headers, minimal_pdf):
    assert upload(client, auth_headers, minimal_pdf).json()["is_duplicate"] is False
    assert upload(client, auth_headers, minimal_pdf, "second.pdf").json()["is_duplicate"] is True


def test_mime_mismatch_creates_finding(client, auth_headers, minimal_pdf):
    created = upload(client, auth_headers, minimal_pdf, mime="text/plain").json()
    findings = client.get(f"/api/uploads/{created['id']}/findings", headers=auth_headers).json()
    assert {item["rule_code"] for item in findings} == {"UPLOAD_MIME_MISMATCH"}


def test_double_extension_is_flagged(client, auth_headers, minimal_pdf):
    created = upload(client, auth_headers, minimal_pdf, "invoice.exe.pdf").json()
    findings = client.get(f"/api/uploads/{created['id']}/findings", headers=auth_headers).json()
    assert any(item["rule_code"] == "UPLOAD_SUSPICIOUS_FILENAME" for item in findings)


def test_owner_isolation_returns_404(client, auth_headers, minimal_pdf):
    upload_id = upload(client, auth_headers, minimal_pdf).json()["id"]
    second = client.post(
        "/api/auth/register",
        json={"email": "other@example.com", "password": "another-secure-password"},
    ).json()
    other_headers = {"Authorization": f"Bearer {second['access_token']}"}
    assert client.get(f"/api/uploads/{upload_id}", headers=other_headers).status_code == 404
    assert client.get(f"/api/uploads/{upload_id}/report", headers=other_headers).status_code == 404
    assert client.delete(f"/api/uploads/{upload_id}", headers=other_headers).status_code == 404


def test_delete_marks_upload_unavailable(client, auth_headers, minimal_pdf):
    upload_id = upload(client, auth_headers, minimal_pdf).json()["id"]
    assert client.delete(f"/api/uploads/{upload_id}", headers=auth_headers).status_code == 204
    assert client.get(f"/api/uploads/{upload_id}", headers=auth_headers).status_code == 404


def test_no_download_endpoint_exists(client, auth_headers, minimal_pdf):
    upload_id = upload(client, auth_headers, minimal_pdf).json()["id"]
    assert client.get(f"/api/uploads/{upload_id}/download", headers=auth_headers).status_code == 404
