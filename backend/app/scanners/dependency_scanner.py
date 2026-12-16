"""Dependency manifest scanner (DEP-001 through DEP-003).

Parses requirements.txt and package.json without running package managers and matches
versions against a documented local advisory dataset. Clearly distinguishes verified
advisories from unpinned or outdated dependencies.
"""

import json
from pathlib import Path, PurePosixPath
import re

from packaging.specifiers import InvalidSpecifier, SpecifierSet
from packaging.version import InvalidVersion, Version

from app.config import ADVISORIES_PATH
from app.ingestion.zip_guard import RepoFile
from app.models.findings import Confidence, DetectionBasis, Finding, ModuleType, Severity
from app.scanners.base import BaseScanner, build_finding

_REQ_LINE_RE = re.compile(r"^\s*([A-Za-z0-9_.\-]+)(?:\[[^\]]+\])?\s*(.*)$")


def _extract_exact_version_from_req(spec_str: str) -> str | None:
    cleaned = spec_str.split(";", 1)[0].strip()
    if cleaned.startswith("=="):
        ver = cleaned[2:].strip().split(",")[0].strip()
        return ver or None
    return None


def _normalize_npm_version(raw_spec: str) -> tuple[str | None, bool]:
    """Return (parsed_concrete_version, is_unpinned_or_range)."""
    spec = raw_spec.strip()
    if not spec or spec in ("*", "latest", "next"):
        return None, True
    if spec.startswith(("^", "~", ">=", ">", "<", "<=")):
        # If user wrote ^1.2.3 or >=1.2.3, extract base version only as lower-bound note, mark unpinned
        candidate = spec.lstrip("^~>=< ")
        candidate = candidate.split()[0].strip()
        return (candidate if _valid_version(candidate) else None), True
    if _valid_version(spec):
        return spec, False
    return None, True


def _valid_version(ver_str: str) -> bool:
    try:
        Version(ver_str)
        return True
    except InvalidVersion:
        return False


def _version_in_any_specifier(ver_str: str, specs: list[str]) -> bool:
    try:
        version_obj = Version(ver_str)
    except InvalidVersion:
        return False
    for raw_spec in specs:
        try:
            if version_obj in SpecifierSet(raw_spec):
                return True
        except InvalidSpecifier:
            continue
    return False


class DependencyScanner(BaseScanner):
    """Matches requirements.txt and package.json declarations against local OSV-modeled advisories."""

    module = ModuleType.DEPENDENCY

    def __init__(self, advisories_path: Path = ADVISORIES_PATH) -> None:
        raw = json.loads(advisories_path.read_text(encoding="utf-8"))
        self.advisories: list[dict] = raw.get("advisories", [])
        self.baselines: dict[str, dict[str, str]] = raw.get("recommended_baselines", {})

    def scan(self, files: list[RepoFile], start_counter: int = 1) -> list[Finding]:
        findings: list[Finding] = []
        counter = start_counter

        for rf in files:
            filename = PurePosixPath(rf.rel_path).name.lower()
            if filename == "requirements.txt":
                counter = self._scan_requirements(rf, findings, counter)
            elif filename == "package.json":
                counter = self._scan_package_json(rf, findings, counter)
            elif filename == "package-lock.json":
                counter = self._scan_package_lock(rf, findings, counter)

        return findings

    def _scan_requirements(self, rf: RepoFile, findings: list[Finding], counter: int) -> int:
        for line_no, raw_line in enumerate(rf.content.splitlines(), start=1):
            stripped = raw_line.split("#", 1)[0].strip()
            if not stripped or stripped.startswith(("-r", "--", "git+", "http://", "https://")):
                continue

            match = _REQ_LINE_RE.match(stripped)
            if not match:
                continue

            pkg = match.group(1).lower().replace("_", "-")
            spec_part = match.group(2).split(";", 1)[0].strip()
            exact_ver = _extract_exact_version_from_req(spec_part)

            if exact_ver is None:
                findings.append(
                    build_finding(
                        counter=counter,
                        rule_id="DEP-002",
                        module=self.module,
                        title=f"Unpinned Python Dependency ({pkg})",
                        repo_file=rf,
                        line=line_no,
                        severity=Severity.LOW,
                        confidence=Confidence.HIGH,
                        detection_basis=DetectionBasis.UNPINNED_DEPENDENCY,
                        snippet=stripped,
                        matched_indicator=f"Package '{pkg}' is not pinned with '==' (not a confirmed CVE)",
                        remediation=f"Pin '{pkg}' to a tested, patched exact version (e.g., {pkg}==<version>) for reproducible builds.",
                        match_token=f"unpinned:pypi:{pkg}",
                        metadata={"ecosystem": "pypi", "package": pkg, "specifier": spec_part or "none"},
                    )
                )
                counter += 1
                continue

            counter = self._match_advisories(
                ecosystem="pypi",
                pkg=pkg,
                declared_ver=exact_ver,
                snippet=stripped,
                rf=rf,
                line_no=line_no,
                findings=findings,
                counter=counter,
            )
        return counter

    def _scan_package_json(self, rf: RepoFile, findings: list[Finding], counter: int) -> int:
        try:
            data = json.loads(rf.content)
        except json.JSONDecodeError:
            return counter
        if not isinstance(data, dict):
            return counter

        lines = rf.content.splitlines()
        for section in ("dependencies", "devDependencies"):
            deps = data.get(section)
            if not isinstance(deps, dict):
                continue
            for raw_pkg, raw_spec in deps.items():
                if not isinstance(raw_spec, str):
                    continue
                pkg = raw_pkg.lower()
                line_no = self._find_pkg_line(lines, raw_pkg)
                snippet = f'"{raw_pkg}": "{raw_spec}"'
                concrete_ver, is_range = _normalize_npm_version(raw_spec)

                matched_vuln = False
                if concrete_ver is not None:
                    before_count = len(findings)
                    counter = self._match_advisories(
                        ecosystem="npm",
                        pkg=pkg,
                        declared_ver=concrete_ver,
                        snippet=snippet,
                        rf=rf,
                        line_no=line_no,
                        findings=findings,
                        counter=counter,
                        from_range=is_range,
                    )
                    matched_vuln = len(findings) > before_count

                if is_range and not matched_vuln:
                    findings.append(
                        build_finding(
                            counter=counter,
                            rule_id="DEP-002",
                            module=self.module,
                            title=f"Unpinned npm Dependency Range ({raw_pkg})",
                            repo_file=rf,
                            line=line_no,
                            severity=Severity.LOW,
                            confidence=Confidence.HIGH,
                            detection_basis=DetectionBasis.UNPINNED_DEPENDENCY,
                            snippet=snippet,
                            matched_indicator=f"Version range '{raw_spec}' allows floating resolution (not a confirmed CVE)",
                            remediation="Pin exact version or verify lockfile integrity before deployment.",
                            match_token=f"unpinned:npm:{pkg}",
                            metadata={"ecosystem": "npm", "package": pkg, "specifier": raw_spec},
                        )
                    )
                    counter += 1

        return counter

    def _scan_package_lock(self, rf: RepoFile, findings: list[Finding], counter: int) -> int:
        """Scan resolved transitive packages inside npm package-lock.json (v2/v3 or v1)."""
        try:
            data = json.loads(rf.content)
        except json.JSONDecodeError:
            return counter
        if not isinstance(data, dict):
            return counter

        lines = rf.content.splitlines()
        seen_pkg_vers: set[tuple[str, str]] = set()

        def _check_pkg_ver(pkg_name: str, ver: str, search_key: str | None = None) -> None:
            nonlocal counter
            norm_pkg = pkg_name.lower()
            if not _valid_version(ver) or (norm_pkg, ver) in seen_pkg_vers:
                return
            seen_pkg_vers.add((norm_pkg, ver))
            line_no = self._find_pkg_line(lines, search_key or pkg_name)
            counter = self._match_advisories(
                ecosystem="npm",
                pkg=norm_pkg,
                declared_ver=ver,
                snippet=f'"{pkg_name}": "{ver}" (resolved lockfile)',
                rf=rf,
                line_no=line_no,
                findings=findings,
                counter=counter,
            )

        packages = data.get("packages")
        if isinstance(packages, dict):
            for pkg_path, info in packages.items():
                if not pkg_path or not isinstance(info, dict):
                    continue
                ver = info.get("version")
                if not isinstance(ver, str):
                    continue
                if "node_modules/" in pkg_path:
                    pkg_name = pkg_path.rsplit("node_modules/", 1)[-1]
                else:
                    pkg_name = pkg_path
                _check_pkg_ver(pkg_name, ver, search_key=pkg_path)

        deps_v1 = data.get("dependencies")
        if isinstance(deps_v1, dict):
            for pkg_name, info in deps_v1.items():
                if isinstance(info, dict) and isinstance(info.get("version"), str):
                    _check_pkg_ver(pkg_name, info["version"])

        return counter

    def _match_advisories(
        self,
        *,
        ecosystem: str,
        pkg: str,
        declared_ver: str,
        snippet: str,
        rf: RepoFile,
        line_no: int,
        findings: list[Finding],
        counter: int,
        from_range: bool = False,
    ) -> int:
        matched_any = False
        for adv in self.advisories:
            if adv["ecosystem"] != ecosystem or adv["package"] != pkg:
                continue
            if _version_in_any_specifier(declared_ver, adv["affected_specifiers"]):
                matched_any = True
                adv_id = adv["advisory_id"]
                findings.append(
                    build_finding(
                        counter=counter,
                        rule_id="DEP-001",
                        module=self.module,
                        title=f"Verified Advisory {adv_id} in {pkg} ({declared_ver})",
                        repo_file=rf,
                        line=line_no,
                        severity=Severity(adv["severity"]),
                        confidence=Confidence.MEDIUM if from_range else Confidence.HIGH,
                        detection_basis=DetectionBasis.ADVISORY_MATCH,
                        snippet=snippet,
                        matched_indicator=f"{adv_id}: {adv['summary']} (affected {', '.join(adv['affected_specifiers'])})",
                        remediation=f"Upgrade {pkg} to version {adv['fixed_version']} or higher.",
                        match_token=f"adv:{ecosystem}:{pkg}:{adv_id}",
                        metadata={
                            "ecosystem": ecosystem,
                            "package": pkg,
                            "declared_version": declared_ver,
                            "advisory_id": adv_id,
                            "fixed_version": adv["fixed_version"],
                        },
                    )
                )
                counter += 1

        if not matched_any:
            baseline = self.baselines.get(ecosystem, {}).get(pkg)
            if baseline and _valid_version(declared_ver) and _valid_version(baseline):
                if Version(declared_ver) < Version(baseline):
                    findings.append(
                        build_finding(
                            counter=counter,
                            rule_id="DEP-003",
                            module=self.module,
                            title=f"Outdated Package Below Reference Baseline ({pkg} {declared_ver})",
                            repo_file=rf,
                            line=line_no,
                            severity=Severity.INFO,
                            confidence=Confidence.HIGH,
                            detection_basis=DetectionBasis.OUTDATED_BASELINE,
                            snippet=snippet,
                            matched_indicator=f"Version {declared_ver} is below baseline {baseline}; no CVE matched in local dataset",
                            remediation=f"Consider upgrading {pkg} to >= {baseline} during routine maintenance.",
                            match_token=f"outdated:{ecosystem}:{pkg}",
                            metadata={
                                "ecosystem": ecosystem,
                                "package": pkg,
                                "declared_version": declared_ver,
                                "recommended_baseline": baseline,
                            },
                        )
                    )
                    counter += 1
        return counter

    @staticmethod
    def _find_pkg_line(lines: list[str], pkg_name: str) -> int:
        needle = f'"{pkg_name}"'
        for idx, line in enumerate(lines, start=1):
            if needle in line:
                return idx
        return 1
