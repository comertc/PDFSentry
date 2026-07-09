import { type FormEvent, useCallback, useEffect, useState } from "react";
import { Link } from "react-router-dom";

import { request } from "../api";
import { useAuth } from "../auth";
import { EmptyState, ErrorState, LoadingState } from "../components/States";
import { StatusBadge } from "../components/StatusBadge";
import type { Upload } from "../types";

export function HistoryPage() {
  const { token } = useAuth();
  const [uploads, setUploads] = useState<Upload[]>();
  const [status, setStatus] = useState("");
  const [filename, setFilename] = useState("");
  const [error, setError] = useState("");

  const load = useCallback((query = "") => {
    setUploads(undefined);
    request<Upload[]>(`/uploads${query}`, {}, token).then(setUploads).catch((e) => setError(e.message));
  }, [token]);
  useEffect(() => load(), [load]);
  function filter(event: FormEvent) {
    event.preventDefault();
    const params = new URLSearchParams();
    if (status) params.set("status", status);
    if (filename) params.set("filename", filename);
    load(params.size ? `?${params}` : "");
  }
  return (
    <div>
      <p className="eyebrow">Private workspace</p><h1 className="page-title">Upload history</h1>
      <form className="panel mt-6 flex flex-wrap items-end gap-4" onSubmit={filter}>
        <label className="field-label flex-1">Filename<input className="text-input" onChange={(e) => setFilename(e.target.value)} value={filename} /></label>
        <label className="field-label">Status<select className="text-input" onChange={(e) => setStatus(e.target.value)} value={status}><option value="">All statuses</option>{["SAFE", "SUSPICIOUS", "QUARANTINED", "ANALYSIS_FAILED", "UPLOADED", "SCANNING", "ANALYZING"].map((value) => <option key={value}>{value}</option>)}</select></label>
        <button className="secondary-button">Apply filters</button>
      </form>
      <section className="panel mt-6 overflow-x-auto">
        {error ? <ErrorState message={error} /> : !uploads ? <LoadingState /> : !uploads.length ? <EmptyState message="No matching uploads." /> : (
          <table className="w-full min-w-[760px] text-left text-sm">
            <thead className="border-b border-slate-200 text-xs uppercase tracking-wide text-slate-500"><tr>{["Filename", "Uploaded", "Size", "SHA-256", "Status", "Risk", "ClamAV"].map((label) => <th className="px-3 py-3" key={label}>{label}</th>)}</tr></thead>
            <tbody className="divide-y divide-slate-100">{uploads.map((item) => (
              <tr key={item.id}>
                <td className="px-3 py-4"><Link className="font-semibold text-blue-700" to={`/reports/${item.id}`}>{item.original_filename}</Link></td>
                <td className="px-3 py-4 text-slate-600">{new Date(item.uploaded_at).toLocaleDateString()}</td>
                <td className="px-3 py-4">{(item.size_bytes / 1024).toFixed(1)} KB</td>
                <td className="px-3 py-4 font-mono text-xs">{item.sha256.slice(0, 12)}…</td>
                <td className="px-3 py-4"><StatusBadge value={item.status} /></td>
                <td className="px-3 py-4">{item.risk_score} · {item.severity}</td>
                <td className="px-3 py-4">{item.clamav_status}</td>
              </tr>
            ))}</tbody>
          </table>
        )}
      </section>
    </div>
  );
}
