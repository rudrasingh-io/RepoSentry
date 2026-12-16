"""Transparent suppression support via .reposentryignore files."""

from fnmatch import fnmatch
from app.ingestion.zip_guard import RepoFile
from app.models.findings import Finding


def parse_ignore_rules(files: list[RepoFile]) -> tuple[list[str], list[tuple[str, str | None]]]:
    """Parse path globs and optional rule:RULE_ID[:path_glob] lines from .reposentryignore."""
    path_globs: list[str] = []
    rule_specs: list[tuple[str, str | None]] = []

    for rf in files:
        if rf.rel_path.lower() != ".reposentryignore":
            continue
        for raw in rf.content.splitlines():
            line = raw.split("#", 1)[0].strip()
            if not line:
                continue
            if line.lower().startswith("rule:"):
                rest = line[5:].strip()
                if ":" in rest:
                    rule_id, glob_part = rest.split(":", 1)
                    rule_specs.append((rule_id.strip().upper(), glob_part.strip() or None))
                else:
                    rule_specs.append((rest.upper(), None))
            else:
                path_globs.append(line.lstrip("./"))
    return path_globs, rule_specs


def filter_ignored_findings(
    findings: list[Finding], files: list[RepoFile]
) -> tuple[list[Finding], int]:
    """Filter findings matching .reposentryignore and return (kept, suppressed_count)."""
    path_globs, rule_specs = parse_ignore_rules(files)
    if not path_globs and not rule_specs:
        return findings, 0

    kept: list[Finding] = []
    suppressed = 0
    for f in findings:
        norm_file = f.file.replace("\\", "/").lstrip("./")
        is_ignored = any(
            fnmatch(norm_file, pat) or (pat.endswith("/") and norm_file.startswith(pat))
            for pat in path_globs
        )
        if not is_ignored:
            for rule_id, opt_glob in rule_specs:
                if f.rule_id.upper() == rule_id:
                    if opt_glob is None or fnmatch(norm_file, opt_glob):
                        is_ignored = True
                        break
        if is_ignored:
            suppressed += 1
        else:
            kept.append(f)

    return kept, suppressed
