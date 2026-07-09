import { AlertTriangle, CheckCircle2, RotateCw } from "lucide-react";
import { useEffect, useState } from "react";
import { useParams } from "react-router-dom";

import { request } from "../api";
import { useAuth } from "../auth";
import { EmptyState, ErrorState, LoadingState } from "../components/States";
import { StatusBadge } from "../components/StatusBadge";
import type { Report } from "../types";

export function ReportPage() {
  const { id } = useParams();
  const { token } = useAuth();
  const [report, setReport] = useState<Report>();
  const [error, setError] = useState("");
  useEffect(() => {
    request<Report>(`/uploads/${id}/report`, {}, token).then(setReport).catch((e) => setError(e.message));
  }, [id, token]);
  if (error) return <ErrorState message={error} />;
  if (!report) return <LoadingState label="Loading report" />;
  const { upload } = report;
  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div><p className="eyebrow">Analysis report</p><h1 className="page-title break-all">{upload.original_filename}</h1><p className="mt-2 font-mono text-xs text-slate-500">{upload.sha256}</p></div>
        <StatusBadge value={upload.status} />
      </div>
      <section className="grid gap-4 sm:grid-cols-3">
        <div className="panel"><p className="text-sm text-slate-500">Risk score</p><p className="mt-2 text-4xl font-semibold">{upload.risk_score}<span className="text-lg text-slate-400">/100</span></p><div className="mt-2"><StatusBadge value={upload.severity} /></div></div>
        <div className="panel"><p className="text-sm text-slate-500">ClamAV</p><p className="mt-3 text-lg font-semibold">{upload.clamav_status === "CLEAN" ? "No known malware detected" : upload.clamav_status}</p></div>
        <div className="panel"><p className="text-sm text-slate-500">Document</p><dl className="mt-3 grid grid-cols-2 gap-2 text-sm"><dt>Version</dt><dd>{report.metadata.pdf_version ?? "Unknown"}</dd><dt>Pages</dt><dd>{report.metadata.page_count ?? "Unknown"}</dd></dl></div>
      </section>
      <section className="flex gap-3 rounded-xl border border-amber-300 bg-amber-50 p-5 text-sm text-amber-950">
        <AlertTriangle className="shrink-0" aria-hidden /><div><h2 className="font-semibold">Known limitations</h2><p className="mt-1">{report.known_limitations}</p></div>
      </section>
      <section className="panel">
        <h2 className="section-title">Explainable findings</h2>
        {!report.findings.length ? <div className="mt-4"><EmptyState message="No configured suspicious indicator was found." /></div> : (
          <div className="mt-4 space-y-4">{report.findings.map((finding, index) => (
            <article className="rounded-xl border border-slate-200 p-5" key={`${finding.rule_code}-${index}`}>
              <div className="flex flex-wrap items-center justify-between gap-3"><div className="flex items-center gap-3"><StatusBadge value={finding.severity} /><h3 className="font-semibold">{finding.title}</h3></div><code className="text-xs text-slate-500">{finding.rule_code}</code></div>
              <p className="mt-3 text-sm text-slate-700">{finding.description}</p>
              <dl className="mt-4 grid gap-3 text-sm sm:grid-cols-2"><div><dt className="font-semibold">Safe evidence summary</dt><dd className="mt-1 text-slate-600">{finding.evidence_summary}</dd></div><div><dt className="font-semibold">Recommendation</dt><dd className="mt-1 text-slate-600">{finding.recommendation}</dd></div></dl>
            </article>
          ))}</div>
        )}
      </section>
      <section className="panel flex gap-3 text-sm text-slate-700"><CheckCircle2 className="shrink-0 text-emerald-700" aria-hidden /><p>The original PDF is not rendered or available for download. Active content and embedded objects are never executed.</p></section>
      <button className="secondary-button" onClick={() => request(`/uploads/${id}/reanalyze`, { method: "POST" }, token).then(() => window.location.reload())}><RotateCw aria-hidden size={16} /> Reanalyze</button>
    </div>
  );
}

