# Security Design Notes

Passwords use Argon2id through pwdlib. JWT secrets and database credentials come from the
environment. Tokens are short-lived. CORS is allowlisted. In-memory rate limits provide basic
single-process resistance for auth, upload, and reanalysis; a shared limiter is required when
scaling API replicas.

Quarantine paths are server-generated. Uploaded bytes never enter the image, static frontend, or
public path. qpdf receives a fixed argument list with no shell. The worker does not contact external
URIs. A failed parser/scanner keeps the original quarantined and never produces SAFE.

