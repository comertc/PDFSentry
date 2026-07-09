export type UploadStatus =
  | "UPLOADED"
  | "VALIDATING"
  | "SCANNING"
  | "ANALYZING"
  | "SAFE"
  | "SUSPICIOUS"
  | "QUARANTINED"
  | "ANALYSIS_FAILED"
  | "DELETED";

export type Severity = "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";

export interface User {
  id: string;
  email: string;
  created_at: string;
}

export interface Upload {
  id: string;
  original_filename: string;
  sha256: string;
  size_bytes: number;
  status: UploadStatus;
  risk_score: number;
  severity: Severity;
  clamav_status: string;
  is_duplicate: boolean;
  uploaded_at: string;
  analysis_completed_at: string | null;
}

export interface Finding {
  rule_code: string;
  category: string;
  title: string;
  severity: Severity;
  score: number;
  description: string;
  evidence_summary: string;
  object_reference: string | null;
  recommendation: string;
}

export interface Report {
  upload: Upload;
  metadata: {
    pdf_version: string | null;
    page_count: number | null;
    detected_mime_type: string;
    client_mime_type: string | null;
    duplicate: boolean;
  };
  findings: Finding[];
  known_limitations: string;
  download_available: false;
}

