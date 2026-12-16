import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { App } from "../App";
import type { PolicyConfig, SampleRepoMeta, ScanResult, VerificationResult } from "../types/reposentry";

const mockPolicies: PolicyConfig[] = [
  {
    policy_id: "strict_prod",
    name: "Strict Production Gate",
    description: "Blocks release on critical/high issues",
    max_critical: 0,
    max_high: 0,
    max_medium: 3,
    block_on_secrets: true,
    block_on_critical_correlation: true,
    block_on_verified_high_advisory: true,
    block_test_context: false,
    downgrade_test_context: true,
    warn_on_unpinned_deps: true,
    allow_info_on_pass: true,
  },
];

const mockSamples: SampleRepoMeta[] = [
  {
    sample_id: "sample_01_vulnerable_app",
    name: "01 · Vulnerable Pre-Deploy App (BLOCKED)",
    description: "Demo vulnerable app",
    expected_outcome_strict: "BLOCKED",
  },
  {
    sample_id: "sample_03_remediated_app",
    name: "03 · Remediated Release Candidate (PASS)",
    description: "Demo remediated app",
    expected_outcome_strict: "PASS",
  },
];

const mockScan: ScanResult = {
  scan_id: "scan_demo01",
  target_name: "sample_01_vulnerable_app",
  repo_digest_sha256: "abcdef1234567890abcdef1234567890",
  policy_id: "strict_prod",
  policy_name: "Strict Production Gate",
  decision: "BLOCKED",
  decision_summary: ["BLOCKED: 1 active CRITICAL finding(s) detected."],
  counts: {
    by_severity: { CRITICAL: 1, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 },
    by_module: { SECRET: 1, CODE: 0, CONFIG: 0, DEPENDENCY: 0 },
    blocking_count: 1,
    warning_count: 0,
    info_count: 0,
    correlated_count: 0,
  },
  scanned_files_count: 5,
  suppressed_count: 2,
  created_at: "2026-12-16T11:45:00Z",
  telemetry: {
    duration_ms: 42.5,
    total_lines_scanned: 140,
    rules_evaluated: 21,
  },
  remediation_plan: [
    {
      action_id: "act_01",
      title: "Externalize & rotate credentials in app/config.py",
      rule_id: "SEC-001",
      target: "app/config.py",
      impact_summary: "Clears 1 blocking finding(s)",
      blocking_resolved: 1,
      breaks_correlation: false,
      fix_diff: '- STRIPE_SECRET_KEY = "<hardcoded>"\n+ STRIPE_SECRET_KEY = os.getenv("STRIPE_SECRET_KEY")',
    },
  ],
  findings: [
    {
      id: "fnd_0001",
      match_key: "SEC-001::app/config.py::123",
      rule_id: "SEC-001",
      module: "SECRET",
      title: "Exposed Stripe Secret Key",
      file: "app/config.py",
      line: 2,
      column: 1,
      context: "production",
      severity: "CRITICAL",
      original_severity: "CRITICAL",
      confidence: "HIGH",
      detection_basis: "STATIC_REGEX",
      cwe_id: "CWE-798",
      owasp_category: "A07:2021-Identification & Auth Failures",
      static_disclaimer: "Static detection only.",
      evidence: {
        snippet: 'STRIPE_SECRET_KEY = "sk_l****7766"',
        matched_indicator: "Stripe live prefix",
        fingerprint_sha256: "abc123def456",
        metadata: { entropy: 4.2 },
      },
      remediation: "Load from env vars.",
      suggested_fix_diff: '- STRIPE_SECRET_KEY = "<hardcoded>"\n+ STRIPE_SECRET_KEY = os.getenv("STRIPE_SECRET_KEY")',
      blocks_release: true,
      policy_reason: "CRITICAL severity exceeds blocking policy.",
    },
  ],
  correlated_risks: [],
  skipped_files: [],
};

const mockVerify: VerificationResult = {
  baseline_scan_id: "scan_demo01",
  verified_scan_id: "scan_demo02",
  baseline_target: "sample_01_vulnerable_app",
  verified_target: "sample_03_remediated_app",
  policy_id: "strict_prod",
  baseline_decision: "BLOCKED",
  verified_decision: "PASS",
  resolved: mockScan.findings,
  remaining: [],
  newly_introduced: [],
  summary: {
    resolved_count: 1,
    remaining_count: 0,
    newly_introduced_count: 0,
  },
};

describe("RepoSentry Warm Editorial UI Smoke Tests", () => {
  beforeEach(() => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: RequestInfo | URL) => {
        const url = String(input);
        if (url.endsWith("/api/policies")) {
          return new Response(JSON.stringify(mockPolicies), { status: 200 });
        }
        if (url.endsWith("/api/samples")) {
          return new Response(JSON.stringify(mockSamples), { status: 200 });
        }
        if (url.includes("/api/scans?")) {
          return new Response(JSON.stringify([]), { status: 200 });
        }
        if (url.endsWith("/api/scans")) {
          return new Response(JSON.stringify(mockScan), { status: 201 });
        }
        if (url.includes("/verify")) {
          return new Response(JSON.stringify(mockVerify), { status: 201 });
        }
        return new Response("Not Found", { status: 404 });
      })
    );
  });

  it("renders editorial gate verdict, remediation plan, findings inspector, and verify diff", async () => {
    render(<App />);

    const sampleBtn = await screen.findByText("Vulnerable Pre-Deploy App");
    fireEvent.click(sampleBtn);

    const badge = await screen.findByTestId("release-decision-badge");
    expect(badge).toHaveTextContent("BLOCKED");
    expect(screen.getByTestId("suppressed-count-badge")).toHaveTextContent(
      "2 suppressed via .reposentryignore"
    );
    const remediationCard = await screen.findByRole("button", {
      name: /Externalize & rotate credentials in app\/config\.py/i,
    });

    // Clicking Fastest Path to PASS jumps straight to Findings filtered to that rule
    fireEvent.click(remediationCard);
    expect(await screen.findByRole("region", { name: "Finding Evidence Details" })).toBeInTheDocument();
    expect(screen.getByText("4.2 bits / char")).toBeInTheDocument();
    expect(screen.getByText("Suggested Fix Diff")).toBeInTheDocument();

    // Switch to Verify tab
    fireEvent.click(screen.getByText("Verify"));
    const verifyBtn = await screen.findByText("Verify with Sample 03 (Remediated)");
    fireEvent.click(verifyBtn);

    await waitFor(() => {
      expect(screen.getByText("Resolved (1)")).toBeInTheDocument();
      expect(screen.getByText("PASS")).toBeInTheDocument();
    });
  });

  it("offers Skip symlinks & re-scan recovery when backend rejects ZIP symlinks", async () => {
    let sawSkipSymlinks = false;
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        const url = String(input);
        if (url.endsWith("/api/policies")) {
          return new Response(JSON.stringify(mockPolicies), { status: 200 });
        }
        if (url.endsWith("/api/samples")) {
          return new Response(JSON.stringify(mockSamples), { status: 200 });
        }
        if (url.includes("/api/scans?")) {
          return new Response(JSON.stringify([]), { status: 200 });
        }
        if (url.endsWith("/api/scans") && init?.method === "POST") {
          const body = init.body as FormData;
          if (body.get("skip_symlinks") === "true") {
            sawSkipSymlinks = true;
            return new Response(
              JSON.stringify({
                ...mockScan,
                target_name: "requests-symlink-repo",
                skipped_files: ["tests/certs/ca (symlink skipped)"],
              }),
              { status: 201 }
            );
          }
          return new Response(
            JSON.stringify({
              error_code: "ZIP_SYMLINK_REJECTED",
              detail: "ZIP archive contains disallowed symlink entry: tests/certs/ca",
            }),
            { status: 400 }
          );
        }
        return new Response("Not Found", { status: 404 });
      })
    );

    render(<App />);
    const fileInput = await screen.findByLabelText("Upload Repository ZIP");
    const zipFile = new File(["dummy"], "requests.zip", { type: "application/zip" });
    fireEvent.change(fileInput, { target: { files: [zipFile] } });

    const retryBtn = await screen.findByRole("button", { name: "Skip symlinks & re-scan" });
    expect(screen.getByRole("alert")).toHaveTextContent("disallowed symlink entry");
    fireEvent.click(retryBtn);

    const badge = await screen.findByTestId("release-decision-badge");
    expect(badge).toHaveTextContent("BLOCKED");
    expect(sawSkipSymlinks).toBe(true);
  });
});
