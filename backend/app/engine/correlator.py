"""Cross-layer correlation engine linking findings across code, secrets, deps, and config."""

from app.models.findings import CorrelatedRisk, FileContext, Finding, ModuleType, Severity


def correlate_findings(findings: list[Finding]) -> list[CorrelatedRisk]:
    """Identify compound deployment risks spanning multiple security layers."""
    active = [f for f in findings if f.context not in (FileContext.TEST, FileContext.DOCS)]
    correlated: list[CorrelatedRisk] = []

    secrets = [f for f in active if f.module == ModuleType.SECRET]
    debug_or_bind = [
        f
        for f in active
        if f.rule_id == "CFG-003"
        or (f.rule_id == "CODE-006" and "0.0.0.0" in f.title)
    ]
    if secrets and debug_or_bind:
        linked = secrets[:3] + debug_or_bind[:2]
        correlated.append(
            CorrelatedRisk(
                correlation_id="CORR-001",
                title="Exposed Credentials Paired with Debug/All-Interface Exposure",
                severity=Severity.CRITICAL,
                modules_involved=sorted({f.module for f in linked}, key=lambda m: m.value),
                finding_ids=[f.id for f in linked],
                explanation=(
                    "Committed credentials co-occur with enabled debug mode or 0.0.0.0 binding, "
                    "creating a direct risk of credential disclosure through debug traces or exposed endpoints."
                ),
                remediation="Remove committed credentials, rotate affected keys, disable debug mode, and restrict bind interfaces.",
            )
        )

    code_exec_or_sqli = [
        f for f in active if f.rule_id in ("CODE-001", "CODE-002", "CODE-003", "CODE-004")
    ]
    root_or_priv = [f for f in active if f.rule_id in ("CFG-001", "CFG-002")]
    if code_exec_or_sqli and root_or_priv:
        linked = code_exec_or_sqli[:3] + root_or_priv[:2]
        correlated.append(
            CorrelatedRisk(
                correlation_id="CORR-002",
                title="High-Risk Code Execution/Injection Sink Inside Root or Privileged Container",
                severity=Severity.CRITICAL,
                modules_involved=[ModuleType.CODE, ModuleType.CONFIG],
                finding_ids=[f.id for f in linked],
                explanation=(
                    "Potential injection or unsafe deserialization/shell sinks run inside a container "
                    "configured as root or privileged, magnifying post-exploitation blast radius."
                ),
                remediation="Fix the unsafe code pattern and enforce a non-root USER without privileged container flags.",
            )
        )

    verified_cves = [f for f in active if f.rule_id == "DEP-001"]
    web_exposure = [f for f in active if f.rule_id in ("CFG-004", "CFG-005")]
    if verified_cves and web_exposure:
        linked = verified_cves[:3] + web_exposure[:2]
        has_critical_cve = any(f.severity == Severity.CRITICAL for f in verified_cves)
        correlated.append(
            CorrelatedRisk(
                correlation_id="CORR-003",
                title="Known Vulnerable Dependency Exposed Behind Weak Web Security Config",
                severity=Severity.CRITICAL if has_critical_cve else Severity.HIGH,
                modules_involved=[ModuleType.DEPENDENCY, ModuleType.CONFIG],
                finding_ids=[f.id for f in linked],
                explanation=(
                    "At least one declared dependency matches a documented advisory alongside permissive CORS "
                    "or missing HTTP security headers."
                ),
                remediation="Upgrade affected packages to patched versions and enforce strict CORS and security headers.",
            )
        )

    return correlated
