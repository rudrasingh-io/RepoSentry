"""Configurable policy engine for deterministic PASS / WARNING / BLOCKED release gating."""

from pathlib import Path
import yaml

from app.config import POLICIES_DIR
from app.models.findings import CorrelatedRisk, FileContext, Finding, ModuleType, Severity
from app.models.policy import PolicyConfig
from app.models.scan import ReleaseDecision, ScanCounts

_DOWNGRADE_MAP: dict[Severity, Severity] = {
    Severity.CRITICAL: Severity.HIGH,
    Severity.HIGH: Severity.MEDIUM,
    Severity.MEDIUM: Severity.LOW,
    Severity.LOW: Severity.INFO,
    Severity.INFO: Severity.INFO,
}


def load_policies(policies_dir: Path = POLICIES_DIR) -> dict[str, PolicyConfig]:
    """Load all YAML policy presets from disk."""
    policies: dict[str, PolicyConfig] = {}
    if not policies_dir.is_dir():
        return policies
    for path in sorted(policies_dir.glob("*.yaml")):
        raw = yaml.safe_load(path.read_text(encoding="utf-8"))
        if isinstance(raw, dict):
            cfg = PolicyConfig.model_validate(raw)
            policies[cfg.policy_id] = cfg
    return policies


def evaluate_release_gate(
    *,
    findings: list[Finding],
    correlated_risks: list[CorrelatedRisk],
    policy: PolicyConfig,
) -> tuple[ReleaseDecision, list[str], ScanCounts]:
    """Apply policy rules to findings & correlated risks and explain the decision."""
    adjusted: list[Finding] = []

    for f in findings:
        item = f.model_copy(deep=True)
        is_non_prod = item.context in (FileContext.TEST, FileContext.DOCS)
        if is_non_prod and policy.downgrade_test_context:
            item.severity = _DOWNGRADE_MAP[item.original_severity]

        blocks = False
        reasons: list[str] = []

        if is_non_prod and not policy.block_test_context:
            reasons.append(f"Non-blocking because file is in {item.context.value} context.")
        else:
            if item.severity == Severity.CRITICAL:
                blocks = True
                reasons.append("CRITICAL severity exceeds blocking policy.")
            if item.module == ModuleType.SECRET and policy.block_on_secrets and item.rule_id in ("SEC-001", "SEC-002", "SEC-003", "SEC-004", "SEC-005"):
                if item.severity in (Severity.CRITICAL, Severity.HIGH):
                    blocks = True
                    reasons.append("Policy blocks high/critical secret exposure in active files.")
            if item.rule_id == "DEP-001" and policy.block_on_verified_high_advisory and item.severity in (Severity.CRITICAL, Severity.HIGH):
                blocks = True
                reasons.append("Verified HIGH/CRITICAL dependency advisory violates policy.")

        item.blocks_release = blocks
        item.policy_reason = " ".join(reasons) if reasons else f"Evaluated as {item.severity.value} under {policy.name}."
        adjusted.append(item)

    # Mutate original list in place so caller receives policy-annotated findings
    findings[:] = adjusted

    active_findings = [
        f for f in findings
        if not (f.context in (FileContext.TEST, FileContext.DOCS) and not policy.block_test_context)
    ]

    crit_count = sum(1 for f in active_findings if f.severity == Severity.CRITICAL)
    high_count = sum(1 for f in active_findings if f.severity == Severity.HIGH)
    med_count = sum(1 for f in active_findings if f.severity == Severity.MEDIUM)

    # Threshold-based blocking for HIGH/MEDIUM if max_high or max_medium exceeded
    if high_count > policy.max_high:
        for f in active_findings:
            if f.severity == Severity.HIGH and not f.blocks_release:
                f.blocks_release = True
                f.policy_reason = (
                    f"Active HIGH findings ({high_count}) exceed policy max_high ({policy.max_high})."
                )
    if med_count > policy.max_medium:
        for f in active_findings:
            if f.severity == Severity.MEDIUM and not f.blocks_release:
                f.blocks_release = True
                f.policy_reason = (
                    f"Active MEDIUM findings ({med_count}) exceed policy max_medium ({policy.max_medium})."
                )

    for corr in correlated_risks:
        if corr.severity == Severity.CRITICAL and policy.block_on_critical_correlation:
            corr.blocks_release = True

    decision_reasons: list[str] = []
    is_blocked = False

    if crit_count > policy.max_critical:
        is_blocked = True
        decision_reasons.append(
            f"BLOCKED: {crit_count} active CRITICAL finding(s) detected (policy max_critical: {policy.max_critical})."
        )
    if high_count > policy.max_high:
        is_blocked = True
        decision_reasons.append(
            f"BLOCKED: {high_count} active HIGH finding(s) detected (policy max_high: {policy.max_high})."
        )
    if med_count > policy.max_medium:
        is_blocked = True
        decision_reasons.append(
            f"BLOCKED: {med_count} active MEDIUM finding(s) detected (policy max_medium: {policy.max_medium})."
        )

    blocking_secrets = [f for f in active_findings if f.module == ModuleType.SECRET and f.blocks_release]
    if blocking_secrets and policy.block_on_secrets:
        is_blocked = True
        decision_reasons.append(
            f"BLOCKED: {len(blocking_secrets)} secret/credential exposure(s) require rotation and removal."
        )

    blocking_corrs = [c for c in correlated_risks if c.blocks_release]
    if blocking_corrs:
        is_blocked = True
        ids = ", ".join(c.correlation_id for c in blocking_corrs)
        decision_reasons.append(
            f"BLOCKED: {len(blocking_corrs)} critical cross-layer correlated risk(s) ({ids})."
        )

    blocking_count = sum(1 for f in findings if f.blocks_release)
    warning_findings = [
        f for f in findings
        if not f.blocks_release and f.severity in (Severity.HIGH, Severity.MEDIUM, Severity.LOW)
    ]
    if not policy.warn_on_unpinned_deps:
        warning_findings = [f for f in warning_findings if f.rule_id != "DEP-002"]
    warning_count = len(warning_findings)
    info_count = sum(1 for f in findings if f.severity == Severity.INFO)

    if is_blocked:
        decision = ReleaseDecision.BLOCKED
    elif warning_count > 0 or correlated_risks:
        decision = ReleaseDecision.WARNING
        decision_reasons.append(
            f"WARNING: {warning_count} non-blocking finding(s) detected; none crossed blocking thresholds under '{policy.name}'."
        )
    else:
        decision = ReleaseDecision.PASS
        if info_count > 0 and policy.allow_info_on_pass:
            decision_reasons.append(
                f"PASS: Zero blocking or warning findings under '{policy.name}' ({info_count} informational note(s))."
            )
        else:
            decision_reasons.append(
                f"PASS: Zero policy violations detected across all scanned modules under '{policy.name}'."
            )

    counts = ScanCounts(
        by_severity={sev: sum(1 for f in findings if f.severity == sev) for sev in Severity},
        by_module={mod: sum(1 for f in findings if f.module == mod) for mod in ModuleType},
        blocking_count=blocking_count,
        warning_count=warning_count,
        info_count=info_count,
        correlated_count=len(correlated_risks),
    )

    return decision, decision_reasons, counts
