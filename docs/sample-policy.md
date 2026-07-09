# Safe Sample Policy

Repository fixtures must be synthetic, harmless, minimal, and explainable. Allowed fixtures include
an empty valid PDF, a deliberately malformed non-executable PDF, and inert dictionary keywords used
to exercise static rules. Mock ClamAV for CLEAN, INFECTED, TIMEOUT, ERROR, and UNAVAILABLE unit
paths. A documented official antivirus test string may be used only ephemerally in an isolated test
environment and must not be committed.

Never add real malware, weaponized documents, exploit payloads, confidential PDFs, scripts that
generate harmful files, or samples with unclear provenance.

