# PDFSentry

PDFSentry is a defensive web application for authenticated PDF quarantine, layered static
inspection, ClamAV scanning, explainable risk scoring, and private analysis reports.

> PDFSentry performs layered static analysis and antivirus scanning to identify suspicious PDF
> characteristics. A SAFE result does not guarantee that a file is harmless, and a suspicious
> result does not prove that the file is malicious.

PDFSentry does not execute uploaded documents or embedded content. All uploaded files remain
outside the webroot and are analyzed in an isolated worker workflow.

## What it does

- accepts authenticated PDF uploads up to 15 MB;
- normalizes untrusted metadata and stores each file under a UUID filename;
- validates extension, magic bytes, EOF marker, size, MIME consistency, and SHA-256;
- queues analysis in PostgreSQL and processes it outside the API process;
- sends bytes to a dedicated ClamAV daemon using `INSTREAM`;
- checks structure with qpdf and parses bounded structural data with pikepdf;
- detects configured active-content, attachment, URI, trailing-data, entropy, encryption, and
  resource indicators without executing them;
- calculates a 0–100 score and returns SAFE, SUSPICIOUS, QUARANTINED, or ANALYSIS_FAILED;
- enforces owner-only access and records relevant audit events.

## Threat model

The primary adversarial input is a malicious or malformed PDF and its filename. The system also
accounts for parser faults, resource exhaustion, path traversal, authorization bypass, poisoned
jobs, scanner outages, and data leakage. Trust boundaries and mitigations are documented in
[docs/threat-model.md](docs/threat-model.md).

## Architecture

```mermaid
flowchart LR
    U["Authenticated browser"] -->|HTTPS / API| F["Unprivileged Nginx + React"]
    F --> A["FastAPI"]
    A --> P[("PostgreSQL")]
    A --> Q[("Quarantine volume")]
    P --> W["Non-root analysis worker"]
    Q --> W
    W --> C["ClamAV daemon"]
    W -->|qpdf + pikepdf| P
```

The frontend has no upload volume. The API can write quarantine data. The worker receives only the
quarantine and analysis volumes and an internal network containing PostgreSQL and ClamAV. No
service mounts the Docker socket, uses host networking, or runs privileged.

## Security pipeline

1. Authenticate and rate-limit the request.
2. Stream into webroot-external quarantine with a hard byte limit.
3. Validate filename, `.pdf`, `%PDF-`, `%%EOF`, MIME indicator, and SHA-256.
4. Create a PostgreSQL job; never parse in the API process.
5. Claim once with `FOR UPDATE SKIP LOCKED`.
6. Scan through ClamAV `INSTREAM`; outage results can never become SAFE.
7. Run fixed-argument qpdf with timeout and OS resource limits, then pikepdf.
8. Store safe evidence summaries, calculate score, and retain the original in quarantine.

Raw PDF download and inline preview endpoints do not exist.

## Detection and risk scoring

Rules cover structural errors, multiple/trailing EOF data, encryption, JavaScript/action keys,
Launch actions, forms/XFA, embedded-file indicators, suspicious URI schemes, high entropy, excessive
objects/pages, and scanner failures. See [analysis rules](docs/pdf-analysis-rules.md) and
[risk scoring](docs/risk-scoring.md).

Scores map to LOW (0–19), MEDIUM (20–49), HIGH (50–79), and CRITICAL (80–100). An INFECTED ClamAV
result forces 100/QUARANTINED. A critical Launch plus embedded-file combination also quarantines.
Scanner ERROR, TIMEOUT, or UNAVAILABLE produces ANALYSIS_FAILED, never SAFE.

## ClamAV and quarantine

ClamAV runs in the official multi-architecture Debian image with a persistent signature volume.
The application stores only the returned status and, for INFECTED results, the signature name.
ClamAV is one layer rather than a complete security decision. Originals are not automatically
released or served.

## Data model

The main entities are `User`, `PdfUpload`, `AnalysisJob`, `Finding`, `EmbeddedObject`, and
`AuditEvent`. Alembic owns schema changes. Indexed ownership, hash, status, score, finding, job, and
audit fields support the dashboard and polling workflow.

## API

- `POST /api/auth/register`, `POST /api/auth/login`, `GET /api/auth/me`
- `POST/GET /api/uploads`, `GET/DELETE /api/uploads/{id}`
- `GET /api/uploads/{id}/report`, `GET /api/uploads/{id}/findings`
- `POST /api/uploads/{id}/reanalyze`
- `GET /api/dashboard/summary`, `GET /api/audit/events`
- `GET /api/health`, `GET /api/health/clamav`

Owner mismatches return 404 to avoid disclosing another user's resource.

## Docker setup

Requirements: Docker with Compose v2 and about 2 GB available memory for ClamAV.

```bash
cp .env.example .env
# Replace POSTGRES_PASSWORD, JWT_SECRET, and DEMO_PASSWORD.
docker compose up --build
```

Open `http://localhost:8080`. The one-shot `migrate` service completes before API and worker start.
Create the optional demo account with:

```bash
docker compose exec api python -m scripts.seed_demo
```

The email is `demo@pdfsentry.local`; its password comes only from `DEMO_PASSWORD`.

## Environment variables

Required: `POSTGRES_PASSWORD`, `JWT_SECRET`, and `DEMO_PASSWORD` for seeding. Important optional
settings include `DATABASE_URL`, `CORS_ORIGINS`, `JWT_EXPIRE_MINUTES`, `MAX_UPLOAD_BYTES`,
`CLAMAV_HOST`, `CLAMAV_PORT`, scanner/analysis timeouts, and retry limits. Do not commit `.env`.

The browser stores the short-lived access token in `sessionStorage`, which limits persistence
between browser sessions but remains readable by same-origin scripts. The strict CSP and absence of
third-party scripts reduce exposure. A hardened deployment should prefer an HttpOnly SameSite
cookie plus explicit CSRF protection.

## Local tests

```bash
python3 -m venv .venv
.venv/bin/pip install -e "backend[dev]"
cd backend && ../.venv/bin/ruff check . && ../.venv/bin/ruff format --check . && ../.venv/bin/pytest

cd frontend
npm ci
npm run lint
npm test -- --run
npm run build
npm audit --omit=dev
```

Tests use only harmless synthetic PDFs and mocked scanner responses.

## Security notes and limitations

A SAFE result means that no known malware signature or configured high-risk indicator was found
during the completed analysis. It is not a guarantee that the document is harmless.

Static analysis may miss unknown threats, viewer-specific exploits, sophisticated obfuscation,
encrypted content, parser differentials, and signatures not present in the current ClamAV database.
The MVP identifies embedded-file indicators but does not yet extract and recursively scan every
embedded object. It does not render PDFs, execute content, contact URI targets, query reputation
services, upload to VirusTotal, or provide automatic release/download.

## Responsible use

Use PDFSentry only for files you are authorized to handle. Do not place real malware or confidential
documents in public issues or this repository. Follow [SECURITY.md](SECURITY.md) and
[docs/sample-policy.md](docs/sample-policy.md).

## What I learned

The project demonstrates that secure file handling is a workflow, not a MIME check: quarantine,
ownership, bounded processing, scanner failure semantics, safe evidence, and honest verdict language
must agree across API, worker, UI, tests, and containers.

## Future improvements

- bounded depth-one embedded-object extraction and separate ClamAV records;
- stale-job recovery and distributed rate limiting;
- HttpOnly cookie authentication with CSRF tokens;
- sanitized-copy generation followed by complete rescanning;
- stronger PDF object-graph and incremental-update accounting;
- metrics, retention policies, and encrypted storage.

## Deutsche Zusammenfassung

PDFSentry nimmt ausschließlich authentifizierte PDF-Uploads an, speichert sie außerhalb des
Webroots in Quarantäne und analysiert sie statisch in einem separaten Worker. qpdf, pikepdf und
ClamAV liefern mehrere unabhängige Signale für einen nachvollziehbaren Risikobericht. Ein SAFE-
Ergebnis ist keine Garantie für die Harmlosigkeit einer Datei; ein verdächtiges Merkmal beweist
keine Schadsoftware.

