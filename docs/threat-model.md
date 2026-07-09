# Threat Model

## Assets

Uploaded PDFs, user accounts, reports, secrets, database records, quarantine storage, and scanner
services.

## Trust boundaries

```mermaid
flowchart TD
    Internet --> N["Nginx boundary"]
    N --> A["Authenticated API boundary"]
    A --> D[("Database boundary")]
    A --> Q[("Quarantine boundary")]
    D --> W["Worker/parser boundary"]
    Q --> W
    W --> C["Scanner boundary"]
```

## Threats and controls

| Threat | Primary controls |
| --- | --- |
| Malicious PDF / parser exploit | no API parsing, non-root worker, fixed arguments, timeout, resource limits |
| Zip or extraction bomb | no recursive extraction in MVP, size/object limits |
| Path traversal / malicious name | normalized metadata, separator/control rejection, UUID storage |
| Storage abuse | authentication, rate limits, 15 MB app limit, 16 MB proxy limit |
| Unauthorized access | JWT, owner predicate on every resource, 404 on mismatch |
| Scanner outage | explicit status; SAFE is impossible |
| Resource exhaustion | bounded upload, qpdf limits, container CPU/memory/PID limits |
| Poisoned job | row locking, bounded attempts, worker exception boundary |
| Data leakage | no raw download, no preview, no public volume, safe evidence summaries |

Residual risks include unknown parser vulnerabilities, signature gaps, token theft through a
same-origin script, local operator misconfiguration, and incomplete embedded-object inspection.

