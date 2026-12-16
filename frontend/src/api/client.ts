import type {
  HealthInfo,
  PolicyConfig,
  SampleRepoMeta,
  ScanResult,
  ScanSummary,
  VerificationResult,
} from "../types/reposentry";

export class ApiError extends Error {
  status: number;
  errorCode?: string;

  constructor(message: string, status: number, errorCode?: string) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.errorCode = errorCode;
  }
}

async function handleResponse<T>(res: Response): Promise<T> {
  if (!res.ok) {
    let message = `Request failed (${res.status})`;
    let errorCode: string | undefined;
    try {
      const err = await res.json();
      message = err.detail || err.message || message;
      errorCode = typeof err.error_code === "string" ? err.error_code : undefined;
    } catch {
      // keep fallback
    }
    throw new ApiError(message, res.status, errorCode);
  }
  return res.json() as Promise<T>;
}

export async function fetchHealth(): Promise<HealthInfo> {
  return handleResponse(await fetch("/api/health"));
}

export async function fetchPolicies(): Promise<PolicyConfig[]> {
  return handleResponse(await fetch("/api/policies"));
}

export async function fetchSamples(): Promise<SampleRepoMeta[]> {
  return handleResponse(await fetch("/api/samples"));
}

export async function fetchRecentScans(): Promise<ScanSummary[]> {
  return handleResponse(await fetch("/api/scans?limit=25"));
}

export async function fetchScanById(scanId: string): Promise<ScanResult> {
  return handleResponse(await fetch(`/api/scans/${encodeURIComponent(scanId)}`));
}

export async function runScan(params: {
  file?: File;
  sampleId?: string;
  policyId: string;
  skipSymlinks?: boolean;
}): Promise<ScanResult> {
  const form = new FormData();
  form.append("policy_id", params.policyId);
  if (params.skipSymlinks) {
    form.append("skip_symlinks", "true");
  }
  if (params.file) {
    form.append("file", params.file);
  } else if (params.sampleId) {
    form.append("sample_id", params.sampleId);
  }
  return handleResponse(
    await fetch("/api/scans", {
      method: "POST",
      body: form,
    })
  );
}

export async function evaluatePolicyOnScan(
  scanId: string,
  policy: PolicyConfig
): Promise<ScanResult> {
  return handleResponse(
    await fetch(`/api/scans/${encodeURIComponent(scanId)}/evaluate`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(policy),
    })
  );
}

export async function verifyRemediation(params: {
  baselineScanId: string;
  file?: File;
  sampleId?: string;
  skipSymlinks?: boolean;
}): Promise<VerificationResult> {
  const form = new FormData();
  if (params.skipSymlinks) {
    form.append("skip_symlinks", "true");
  }
  if (params.file) {
    form.append("file", params.file);
  } else if (params.sampleId) {
    form.append("sample_id", params.sampleId);
  }
  return handleResponse(
    await fetch(`/api/scans/${encodeURIComponent(params.baselineScanId)}/verify`, {
      method: "POST",
      body: form,
    })
  );
}

export async function compareTwoScans(
  baselineScanId: string,
  verifiedScanId: string
): Promise<VerificationResult> {
  return handleResponse(
    await fetch("/api/verify/compare", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        baseline_scan_id: baselineScanId,
        verified_scan_id: verifiedScanId,
      }),
    })
  );
}

export function getReportUrl(scanId: string, format: "markdown" | "json"): string {
  return `/api/scans/${encodeURIComponent(scanId)}/report?format=${format}`;
}
