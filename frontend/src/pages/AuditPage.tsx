import { useEffect, useState } from "react";

import { request } from "../api";
import { useAuth } from "../auth";
import { EmptyState, ErrorState, LoadingState } from "../components/States";

interface Event {
  id: string;
  event_type: string;
  upload_id: string | null;
  details: Record<string, unknown>;
  created_at: string;
}

export function AuditPage() {
  const { token } = useAuth();
  const [events, setEvents] = useState<Event[]>();
  const [error, setError] = useState("");
  useEffect(() => {
    request<Event[]>("/audit/events", {}, token).then(setEvents).catch((e) => setError(e.message));
  }, [token]);
  return (
    <div>
      <p className="eyebrow">Account activity</p><h1 className="page-title">Audit log</h1>
      <section className="panel mt-6">
        {error ? <ErrorState message={error} /> : !events ? <LoadingState /> : !events.length ? <EmptyState message="No audit events." /> : (
          <ol className="divide-y divide-slate-100">{events.map((event) => (
            <li className="flex flex-wrap items-center justify-between gap-3 py-4" key={event.id}><div><p className="font-medium">{event.event_type.replaceAll("_", " ")}</p>{event.upload_id && <p className="font-mono text-xs text-slate-500">{event.upload_id}</p>}</div><time className="text-sm text-slate-500">{new Date(event.created_at).toLocaleString()}</time></li>
          ))}</ol>
        )}
      </section>
    </div>
  );
}

