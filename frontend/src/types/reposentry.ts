export type ModuleType = "SECRET" | "CODE" | "CONFIG" | "DEPENDENCY";
export type Severity = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO";
export type Confidence = "HIGH" | "MEDIUM" | "LOW";
export type ReleaseDecision = "PASS" | "WARNING" | "BLOCKED";

export interface Evidence {
  snippet: string;
  matched_indicator: string;
  fingerprint_sha256: string | null;
  metadata: Record<string, unknown>;
}

export interface Finding {
  id: string;
  match_key: string;
  rule_id: string;
  module: ModuleType;
  title: string;
  file: string;
  line: number;
  column: number;
  context: string;
  severity: Severity;
  original_severity: Severity;
  confidence: Confidence;
  detection_basis: string;
  cwe_id: string;
  owasp_category: string;
  static_disclaimer: string;
  evidence: Evidence;
  remediation: string;
  suggested_fix_diff?: string | null;
  blocks_release: boolean;
  policy_reason: string;
}

export interface CorrelatedRisk {
  correlation_id: string;
  title: string;
  severity: Severity;
  modules_involved: ModuleType[];
  finding_ids: string[];
  explanation: string;
  remediation: string;
  blocks_release: boolean;
}

export interface PolicyConfig {
  policy_id: string;
  name: string;
  description: string;
  max_critical: number;
  max_high: number;
  max_medium: number;
  block_on_secrets: boolean;
  block_on_critical_correlation: boolean;
  block_on_verified_high_advisory: boolean;
  block_test_context: boolean;
  downgrade_test_context: boolean;
  warn_on_unpinned_deps: boolean;
  allow_info_on_pass: boolean;
}

export interface ScanCounts {
  by_severity: Record<Severity, number>;
  by_module: Record<ModuleType, number>;
  blocking_count: number;
  warning_count: number;
  info_count: number;
  correlated_count: number;
}

export interface ScanTelemetry {
  duration_ms: number;
  total_lines_scanned: number;
  rules_evaluated: number;
}

export interface ScanSummary {
  scan_id: string;
  target_name: string;
  repo_digest_sha256: string;
  policy_id: string;
  decision: ReleaseDecision;
  counts: ScanCounts;
  scanned_files_count: number;
  created_at: string;
}

export interface RemediationAction {
  action_id: string;
  title: string;
  rule_id: string;
  target: string;
  impact_summary: string;
  blocking_resolved: number;
  breaks_correlation: boolean;
  fix_diff?: string | null;
}

export interface ScanResult extends ScanSummary {
  policy_name: string;
  decision_summary: string[];
  findings: Finding[];
  correlated_risks: CorrelatedRisk[];
  remediation_plan?: RemediationAction[];
  skipped_files: string[];
  suppressed_count?: number;
  telemetry?: ScanTelemetry;
}

export interface VerificationResult {
  baseline_scan_id: string;
  verified_scan_id: string;
  baseline_target: string;
  verified_target: string;
  policy_id: string;
  baseline_decision: ReleaseDecision;
  verified_decision: ReleaseDecision;
  resolved: Finding[];
  remaining: Finding[];
  newly_introduced: Finding[];
  summary: {
    resolved_count: number;
    remaining_count: number;
    newly_introduced_count: number;
  };
}

export interface SampleRepoMeta {
  sample_id: string;
  name: string;
  description: string;
  expected_outcome_strict: ReleaseDecision;
}

export interface HealthInfo {
  status: string;
  advisory_count: number;
  policies: string[];
}
