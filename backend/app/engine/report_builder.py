"""Release Decision Audit Report generator (Markdown and JSON)."""

import hashlib
import json

from app.models.scan import ScanResult


def build_markdown_report(scan: ScanResult) -> str:
    """Generate an evidence-backed Markdown release readiness report."""
    lines: list[str] = [
        f"# RepoSentry Pre-Deployment Release Decision Report",
        "",
        f"- **Scan ID:** `{scan.scan_id}`",
        f"- **Target:** `{scan.target_name}`",
        f"- **Repository SHA-256 Digest:** `{scan.repo_digest_sha256}`",
        f"- **Policy Applied:** `{scan.policy_name}` (`{scan.policy_id}`)",
        f"- **Release Decision:** **{scan.decision.value}**",
        f"- **Files Scanned:** {scan.scanned_files_count}",
        f"- **Generated At:** {scan.created_at}",
        "",
        "## Decision Rationale",
    ]
    for reason in scan.decision_summary:
        lines.append(f"- {reason}")

    lines.extend([
        "",
        "## Counts Summary",
        f"- Blocking findings: {scan.counts.blocking_count}",
        f"- Warning findings: {scan.counts.warning_count}",
        f"- Informational findings: {scan.counts.info_count}",
        f"- Cross-layer correlated risks: {scan.counts.correlated_count}",
    ])

    if scan.correlated_risks:
        lines.extend(["", "## Cross-Layer Correlated Risks"])
        for corr in scan.correlated_risks:
            mods = ", ".join(m.value for m in corr.modules_involved)
            lines.extend([
                f"### [{corr.severity.value}] {corr.correlation_id}: {corr.title}",
                f"- **Modules:** {mods}",
                f"- **Linked Findings:** {', '.join(corr.finding_ids)}",
                f"- **Explanation:** {corr.explanation}",
                f"- **Remediation:** {corr.remediation}",
                "",
            ])

    lines.extend(["", "## Findings"])
    if not scan.findings:
        lines.append("No findings recorded.")
    else:
        for f in scan.findings:
            gate_tag = "BLOCKING" if f.blocks_release else "NON-BLOCKING"
            lines.extend([
                f"### [{f.severity.value} | {gate_tag}] {f.rule_id} — {f.title}",
                f"- **Location:** `{f.file}:{f.line}` (`{f.context}` context)",
                f"- **Confidence / Basis:** `{f.confidence.value}` via `{f.detection_basis.value}`",
                f"- **Evidence:** `{f.evidence.snippet}`",
                f"- **Indicator:** {f.evidence.matched_indicator}",
                f"- **Remediation:** {f.remediation}",
                f"- **Policy Note:** {f.policy_reason}",
                f"- *Note:* {f.static_disclaimer}",
                "",
            ])

    body = "\n".join(lines)
    report_hash = hashlib.sha256(body.encode("utf-8")).hexdigest()
    return f"{body}\n---\n**Report SHA-256 Integrity Digest:** `{report_hash}`\n"


def build_json_report(scan: ScanResult) -> str:
    """Serialize full ScanResult with a deterministic report digest."""
    payload = scan.model_dump(mode="json")
    canonical = json.dumps(payload, sort_keys=True)
    payload["report_sha256"] = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    return json.dumps(payload, indent=2)
