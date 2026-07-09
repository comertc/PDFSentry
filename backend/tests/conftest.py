import os
import tempfile
from pathlib import Path

TEST_ROOT = Path(tempfile.mkdtemp(prefix="pdfsentry-tests-"))
os.environ["DATABASE_URL"] = f"sqlite+pysqlite:///{TEST_ROOT / 'test.db'}"
os.environ["JWT_SECRET"] = "test-secret-that-is-long-enough-for-hs256"  # noqa: S105
os.environ["QUARANTINE_DIR"] = str(TEST_ROOT / "quarantine")
os.environ["ANALYSIS_DIR"] = str(TEST_ROOT / "analysis")

import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from app.database import Base, engine  # noqa: E402
from app.main import app  # noqa: E402
from app.security import rate_limiter  # noqa: E402


@pytest.fixture(autouse=True)
def clean_database():
    Base.metadata.drop_all(engine)
    Base.metadata.create_all(engine)
    rate_limiter._requests.clear()
    yield
    Base.metadata.drop_all(engine)
    for path in (TEST_ROOT / "quarantine").glob("*"):
        path.unlink()


@pytest.fixture
def client() -> TestClient:
    return TestClient(app)


@pytest.fixture
def auth_headers(client: TestClient) -> dict[str, str]:
    response = client.post(
        "/api/auth/register",
        json={"email": "owner@example.com", "password": "correct-horse-battery"},
    )
    return {"Authorization": f"Bearer {response.json()['access_token']}"}


@pytest.fixture
def minimal_pdf() -> bytes:
    return b"%PDF-1.4\n1 0 obj\n<< /Type /Catalog >>\nendobj\n%%EOF\n"
