import { FileUp, ShieldAlert } from "lucide-react";
import { type FormEvent, useEffect, useState } from "react";
import { useNavigate } from "react-router-dom";

import { ApiError, request } from "../api";
import { useAuth } from "../auth";
import type { Upload } from "../types";

const terminalStatuses = new Set(["SAFE", "SUSPICIOUS", "QUARANTINED", "ANALYSIS_FAILED"]);

export function UploadPage() {
  const { token } = useAuth();
  const navigate = useNavigate();
  const [file, setFile] = useState<File>();
  const [upload, setUpload] = useState<Upload>();
  const [error, setError] = useState("");
  const [submitting, setSubmitting] = useState(false);

  useEffect(() => {
    if (!upload || terminalStatuses.has(upload.status)) return;
    const timer = window.setInterval(() => {
      request<Upload>(`/uploads/${upload.id}`, {}, token).then((next) => {
        setUpload(next);
        if (terminalStatuses.has(next.status)) {
          window.clearInterval(timer);
          navigate(`/reports/${next.id}`);
        }
      }).catch((caught) => setError(caught.message));
    }, 2000);
    return () => window.clearInterval(timer);
  }, [upload, token, navigate]);

  async function submit(event: FormEvent) {
    event.preventDefault();
    if (!file) return;
    if (file.size > 15 * 1024 * 1024) {
      setError("The selected file exceeds 15 MB.");
      return;
    }
    setSubmitting(true);
    setError("");
    const body = new FormData();
    body.append("file", file);
    try {
      setUpload(await request<Upload>("/uploads", { method: "POST", body }, token));
    } catch (caught) {
      setError(caught instanceof ApiError ? caught.message : "Upload failed.");
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="mx-auto max-w-3xl">
      <p className="eyebrow">Quarantine workflow</p><h1 className="page-title">Upload PDF</h1>
      <div className="mt-6 flex gap-3 rounded-xl border border-blue-200 bg-blue-50 p-4 text-sm text-blue-950">
        <ShieldAlert className="shrink-0" aria-hidden size={20} />
        <p>Files are quarantined before analysis. PDFSentry never renders the original document and no raw download endpoint is enabled.</p>
      </div>
      <form className="panel mt-6" onSubmit={submit}>
        <label className="grid cursor-pointer place-items-center rounded-xl border-2 border-dashed border-slate-300 px-6 py-14 text-center hover:border-blue-500">
          <FileUp aria-hidden className="mb-4 text-slate-500" size={38} />
          <span className="font-semibold">Choose a PDF file</span>
          <span className="mt-1 text-sm text-slate-500">PDF only · maximum 15 MB</span>
          <input
            accept=".pdf,application/pdf"
            className="sr-only"
            onChange={(event) => setFile(event.target.files?.[0])}
            type="file"
          />
        </label>
        {file && <div className="mt-4 rounded-lg bg-slate-100 p-4 text-sm"><p className="font-medium">{file.name}</p><p className="text-slate-500">{(file.size / 1024).toFixed(1)} KB</p></div>}
        {error && <p className="mt-4 rounded-lg bg-red-50 p-3 text-sm text-red-800" role="alert">{error}</p>}
        {upload && <p className="mt-4 text-sm text-slate-600" role="status">Analysis status: <strong>{upload.status.replaceAll("_", " ")}</strong></p>}
        <button className="primary-button mt-5" disabled={!file || submitting || Boolean(upload)}>
          {submitting ? "Quarantining…" : upload ? "Analysis queued" : "Quarantine and analyze"}
        </button>
      </form>
    </div>
  );
}

