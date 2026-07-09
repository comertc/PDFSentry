# Contributing

1. Copy `.env.example` to `.env` and replace every placeholder secret.
2. Run `docker compose up --build`, or use the local backend and frontend commands in the README.
3. Run backend Ruff checks and Pytest, then frontend ESLint, Vitest, and production build.
4. Use focused Conventional Commit messages such as `fix(upload): reject malformed filenames`.

Fixtures must be synthetic, harmless, small, and reviewable. Do not submit real malware, weaponized
documents, exploit code, active payloads, private documents, or copyrighted samples. Inert PDF
dictionary keywords may be used to test static rules. Scanner failure paths should normally be
mocked. Keep generated data, signatures, logs, caches, and uploaded documents out of Git.

