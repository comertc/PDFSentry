# Architecture

The React frontend is a static, unprivileged Nginx service and proxies `/api` with a bounded request
body. FastAPI authenticates, validates, streams, persists metadata, and queues work; it never parses
PDF structure. PostgreSQL is both system of record and the deliberately small job queue. A separate
worker claims jobs with row locking, scans through ClamAV, runs bounded static tools, and persists
findings. Named volumes keep user data outside images and the webroot.

Only Nginx is host-published. The backend network is internal. API, worker, and frontend use
read-only root filesystems, no-new-privileges, dropped capabilities, PID/CPU/memory limits, and
healthchecks. PostgreSQL and ClamAV receive only the narrow capabilities their entrypoints require
to initialize volume ownership and switch users.

