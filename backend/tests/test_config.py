import pytest

from app.config import _read_jwt_secret


def test_jwt_secret_is_required(monkeypatch):
    monkeypatch.delenv("JWT_SECRET", raising=False)
    with pytest.raises(RuntimeError, match="must be set"):
        _read_jwt_secret()


def test_jwt_secret_must_be_at_least_32_characters(monkeypatch):
    monkeypatch.setenv("JWT_SECRET", "too-short")
    with pytest.raises(RuntimeError, match="at least 32 characters"):
        _read_jwt_secret()


def test_valid_jwt_secret_is_returned(monkeypatch):
    value = "a-valid-test-secret-with-32-characters"
    monkeypatch.setenv("JWT_SECRET", value)
    assert _read_jwt_secret() == value
