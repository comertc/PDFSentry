# Risk Scoring

Scores are additive and capped at 100. Representative weights are JavaScript +35, OpenAction +25,
Launch +50, embedded file +20, XFA/SubmitForm +20, suspicious URI scheme +25, qpdf structural error
+25, parse error +30, encryption +15, trailing executable/archive signature +45, entropy +15, and
metadata/filename indicators +5–15.

LOW is 0–19, MEDIUM 20–49, HIGH 50–79, and CRITICAL 80–100. ClamAV INFECTED overrides the sum to
100/QUARANTINED. Launch plus embedded-file indicators also quarantine. Scanner or required-tool
failure prevents SAFE. SAFE additionally requires CLEAN scanning, successful parsing, a low score,
and no high/critical finding.

