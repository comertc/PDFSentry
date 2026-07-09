import type { Severity, UploadStatus } from "../types";

const styles: Record<string, string> = {
  SAFE: "border-emerald-300 bg-emerald-50 text-emerald-800",
  LOW: "border-emerald-300 bg-emerald-50 text-emerald-800",
  SUSPICIOUS: "border-amber-300 bg-amber-50 text-amber-900",
  MEDIUM: "border-amber-300 bg-amber-50 text-amber-900",
  QUARANTINED: "border-red-300 bg-red-50 text-red-800",
  CRITICAL: "border-red-300 bg-red-50 text-red-800",
  HIGH: "border-orange-300 bg-orange-50 text-orange-900",
  ANALYSIS_FAILED: "border-slate-400 bg-slate-100 text-slate-800",
};

export function StatusBadge({ value }: { value: UploadStatus | Severity | string }) {
  return (
    <span
      className={`inline-flex rounded-full border px-2.5 py-1 text-xs font-semibold tracking-wide ${
        styles[value] ?? "border-blue-200 bg-blue-50 text-blue-800"
      }`}
    >
      {value.replaceAll("_", " ")}
    </span>
  );
}

