# Security Policy

## Supported version

Security fixes are applied to the current `main` branch. No older release line is currently
supported.

## Reporting a vulnerability

Use GitHub's private security advisory feature. Do not open a public issue for an unpatched
vulnerability. Include the affected component, impact, reproduction conditions, and a minimal
safe proof of concept. Expect an acknowledgement within seven days and a status update within
fourteen days. Resolution time depends on severity and reproducibility.

Never attach real malicious samples, exploit payloads, credentials, personal documents, or
sensitive PDFs. Use synthetic files containing inert structural indicators. If a file is needed,
coordinate a private and access-controlled transfer first.

## Scope

In scope: authentication, authorization, quarantine storage, upload validation, worker isolation,
static analysis, scanner integration, API and container configuration. Out of scope: third-party
PDF viewers, unknown ClamAV signatures, guaranteed detection of unknown threats, and attacks requiring a
deliberately modified local deployment.
