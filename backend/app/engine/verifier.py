"""Before-and-after security verification diff engine."""

from collections import defaultdict

from app.models.findings import Finding
from app.models.scan import ScanResult, VerificationResult, VerificationSummary


def compare_scans(baseline: ScanResult, verified: ScanResult) -> VerificationResult:
    """Compute resolved, remaining, and newly introduced findings using stable match keys."""
    baseline_buckets: dict[str, list[Finding]] = defaultdict(list)
    for f in baseline.findings:
        baseline_buckets[f.match_key].append(f)

    resolved: list[Finding] = []
    remaining: list[Finding] = []
    newly_introduced: list[Finding] = []

    for f in verified.findings:
        bucket = baseline_buckets.get(f.match_key)
        if bucket:
            bucket.pop(0)
            remaining.append(f)
        else:
            newly_introduced.append(f)

    for leftover in baseline_buckets.values():
        resolved.extend(leftover)

    return VerificationResult(
        baseline_scan_id=baseline.scan_id,
        verified_scan_id=verified.scan_id,
        baseline_target=baseline.target_name,
        verified_target=verified.target_name,
        policy_id=verified.policy_id,
        baseline_decision=baseline.decision,
        verified_decision=verified.decision,
        resolved=resolved,
        remaining=remaining,
        newly_introduced=newly_introduced,
        summary=VerificationSummary(
            resolved_count=len(resolved),
            remaining_count=len(remaining),
            newly_introduced_count=len(newly_introduced),
        ),
    )
