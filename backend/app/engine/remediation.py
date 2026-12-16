"""Deterministic fix diff hints and highest-leverage remediation prioritization."""

from collections import defaultdict

from app.models.findings import CorrelatedRisk, Finding
from app.models.scan import RemediationAction


def _is_js_file(path: str) -> bool:
    return path.lower().endswith((".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"))


def attach_fix_diff(finding: Finding) -> None:
    """Attach concise before/after code or config patch guidance for deterministic rules."""
    if finding.suggested_fix_diff:
        return
    is_js = _is_js_file(finding.file)
    if finding.rule_id == "DEP-001":
        pkg = finding.evidence.metadata.get("package")
        fixed = finding.evidence.metadata.get("fixed_version")
        declared = finding.evidence.metadata.get("declared_version")
        if pkg and fixed:
            finding.suggested_fix_diff = f"- {pkg}=={declared}\n+ {pkg}>={fixed}"
    elif finding.rule_id == "CFG-001":
        finding.suggested_fix_diff = "- USER root\n+ RUN useradd -m appuser\n+ USER appuser"
    elif finding.rule_id == "CFG-003":
        finding.suggested_fix_diff = "- DEBUG=True\n+ DEBUG=False"
    elif finding.rule_id == "CFG-004":
        finding.suggested_fix_diff = '- allow_origins=["*"]\n+ allow_origins=["https://app.example.com"]'
    elif finding.rule_id == "CODE-001":
        finding.suggested_fix_diff = (
            "- eval(input)\n+ JSON.parse(input)"
            if is_js
            else "- eval(expr)\n+ ast.literal_eval(expr)"
        )
    elif finding.rule_id == "CODE-002" and "yaml" in finding.title.lower():
        finding.suggested_fix_diff = "- yaml.load(data)\n+ yaml.safe_load(data)"
    elif finding.rule_id == "CODE-003":
        finding.suggested_fix_diff = (
            '- exec(cmd)\n+ execFile("cmd", [arg], { shell: false })'
            if is_js
            else '- subprocess.run(cmd, shell=True)\n+ subprocess.run(["cmd", arg], shell=False)'
        )
    elif finding.rule_id == "CODE-004":
        finding.suggested_fix_diff = (
            '- db.query(`SELECT * FROM users WHERE id = ${id}`)\n+ db.query("SELECT * FROM users WHERE id = $1", [id])'
            if is_js
            else '- cur.execute(f"SELECT ... {uid}")\n+ cur.execute("SELECT ... WHERE id = ?", (uid,))'
        )
    elif finding.rule_id == "CODE-007":
        finding.suggested_fix_diff = (
            "- dangerouslySetInnerHTML={{ __html: html }}\n+ {DOMPurify.sanitize(html)}"
            if is_js
            else "- autoescape=False\n+ autoescape=True"
        )
    elif finding.rule_id in ("SEC-001", "SEC-003", "SEC-004"):
        var_name = str(finding.evidence.metadata.get("variable_name", "SECRET_VALUE"))
        env_key = var_name.upper()
        if is_js:
            finding.suggested_fix_diff = f'- {var_name}: "<hardcoded>"\n+ {var_name}: process.env.{env_key}'
        else:
            finding.suggested_fix_diff = f'- {var_name} = "<hardcoded>"\n+ {var_name} = os.getenv("{env_key}")'


def build_remediation_plan(
    findings: list[Finding], correlated: list[CorrelatedRisk]
) -> list[RemediationAction]:
    """Compute top 3 highest-leverage remediation steps ranked by unblocking impact."""
    corr_finding_ids = {fid for c in correlated for fid in c.finding_ids}
    groups: dict[tuple[str, str], list[Finding]] = defaultdict(list)

    for f in findings:
        attach_fix_diff(f)
        if not f.blocks_release:
            continue
        if f.rule_id == "DEP-001":
            pkg = str(f.evidence.metadata.get("package", f.file))
            groups[(f.rule_id, pkg)].append(f)
        else:
            groups[(f.rule_id, f.file)].append(f)

    actions: list[RemediationAction] = []
    for idx, ((rule_id, target), items) in enumerate(groups.items(), start=1):
        rep = items[0]
        breaks_corr = any(f.id in corr_finding_ids for f in items)
        pkg = rep.evidence.metadata.get("package")
        fixed = rep.evidence.metadata.get("fixed_version")
        if rule_id == "DEP-001" and pkg and fixed:
            title = f"Upgrade {pkg} to {fixed}+"
        elif rule_id == "CFG-001":
            title = f"Set non-root USER in {target}"
        elif rule_id in ("SEC-001", "SEC-002", "SEC-003", "SEC-004", "SEC-005"):
            title = f"Externalize & rotate credentials in {target}"
        else:
            title = f"Resolve {rep.title} in {target}"

        impact_parts = [f"Clears {len(items)} blocking finding(s)"]
        if breaks_corr:
            impact_parts.append("breaks compound attack path")
        actions.append(
            RemediationAction(
                action_id=f"act_{idx:02d}",
                title=title,
                rule_id=rule_id,
                target=target,
                impact_summary=" · ".join(impact_parts),
                blocking_resolved=len(items),
                breaks_correlation=breaks_corr,
                fix_diff=rep.suggested_fix_diff,
            )
        )

    actions.sort(
        key=lambda a: (-(1 if a.breaks_correlation else 0), -a.blocking_resolved, a.rule_id)
    )
    return actions[:3]
