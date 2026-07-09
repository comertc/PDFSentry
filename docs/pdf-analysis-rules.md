# PDF Analysis Rules

Rules are indicators, not malware verdicts. The MVP checks qpdf exit status; pikepdf parseability,
version, page/object count, and encryption; active dictionary names such as JavaScript, OpenAction,
AA, Launch, SubmitForm, ImportData, RichMedia, XFA, and AcroForm; embedded-file and collection
markers; multiple EOF markers, trailing bytes and known trailing signatures; suspicious URI schemes,
URI volume, and bounded-sample entropy.

Each finding stores a stable code, category, title, severity, score, description, bounded evidence
summary, optional object reference, and recommendation. Raw JavaScript, payload bytes, and active
content are not returned to the UI. URI targets are never requested.

Limits currently include 100,000 PDF objects, 10,000 pages, a 1 MB entropy/trailing inspection
window, bounded URI findings, a 20-second qpdf timeout, and process CPU/address-space/file-size
limits.

