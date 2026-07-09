import { useEffect, useState } from "react";
import { Link } from "react-router-dom";

import { request } from "../api";
import { useAuth } from "../auth";
import { EmptyState, ErrorState, LoadingState } from "../components/States";
import { StatusBadge } from "../components/StatusBadge";
import type { Upload } from "../types";

interface Summary {
  total_uploads: number;
  safe_count: number;
  suspicious_count: number;
  quarantined_count: number;
  failed_count: number;
  high_risk_count: number;
  recent_uploads: Upload[];
  top_findings: { rule_code: string; count: number }[];
  clamav_health: string;
}

export function DashboardPage() {
  const { token } = useAuth();
  const [data, setData] = useState<Summary>();
  const [error, setError] = useState("");
  useEffect(() => {
    request<Summary>("/dashboard/summary", {}, token).then(setData).catch((e) => setError(e.message));
  }, [token]);
  if (error) return <ErrorState message={error} />;
  if (!data) return <LoadingState label="Loading dashboard" />;

  const cards = [
    ["Total PDFs", data.total_uploads],
    ["Safe", data.safe_count],
    ["Suspicious", data.suspicious_count],
    ["Quarantined", data.quarantined_count],
    ["Analysis failed", data.failed_count],
    ["High / critical", data.high_risk_count],
  ];
  return (
    <div className="space-y-8">
      <div className="flex items-end justify-between gap-4">
        <div><p className="eyebrow">Security overview</p><h1 className="page-title">Dashboard</h1></div>
        <Link className="primary-button" to="/upload">Analyze a PDF</Link>
      </div>
      <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-3">
        {cards.map(([label, value]) => (
          <section className="panel" key={label}><p className="text-sm text-slate-500">{label}</p><p className="mt-2 text-3xl font-semibold">{value}</p></section>
        ))}
      </div>
      <div className="grid gap-6 lg:grid-cols-3">
        <section className="panel lg:col-span-2">
          <div className="mb-4 flex justify-between"><h2 className="section-title">Recent analyses</h2><Link className="text-sm font-semibold text-blue-700" to="/history">View all</Link></div>
          {!data.recent_uploads.length ? <EmptyState message="No PDFs have been uploaded." /> : (
            <div className="divide-y divide-slate-100">
              {data.recent_uploads.map((item) => (
                <Link className="flex items-center justify-between gap-4 py-4" key={item.id} to={`/reports/${item.id}`}>
                  <div className="min-w-0"><p className="truncate font-medium">{item.original_filename}</p><p className="text-xs text-slate-500">{new Date(item.uploaded_at).toLocaleString()}</p></div>
                  <StatusBadge value={item.status} />
                </Link>
              ))}
            </div>
          )}
        </section>
        <section className="panel">
          <h2 className="section-title">Scanner health</h2>
          <div className="mt-4"><StatusBadge value={data.clamav_health === "available" ? "SAFE" : "ANALYSIS_FAILED"} /></div>
          <p className="mt-3 text-sm text-slate-600">
            {data.clamav_health === "available" ? "ClamAV is responding." : "ClamAV is unavailable. Files cannot receive a SAFE result."}
          </p>
          <h3 className="mt-7 text-sm font-semibold">Top findings</h3>
          <ul className="mt-3 space-y-2 text-sm">
            {data.top_findings.map((item) => <li className="flex justify-between gap-3" key={item.rule_code}><code>{item.rule_code}</code><span>{item.count}</span></li>)}
          </ul>
        </section>
      </div>
    </div>
  );
}

