import React, { useEffect, useMemo, useState } from "react";
import { Check, Copy, Layers, Search } from "lucide-react";
import type { Finding, ModuleType, Severity } from "../types/reposentry";

interface FindingsExplorerProps {
  findings: Finding[];
  initialModuleFilter?: ModuleType | "ALL";
  initialQuery?: string;
}

interface GroupedEntry {
  key: string;
  primary: Finding;
  occurrences: Finding[];
}

const SEV_BADGE: Record<Severity, string> = {
  CRITICAL: "border-[#FECACA] bg-[#FEF2F2] text-[#B91C1C]",
  HIGH: "border-[#FED7AA] bg-[#FFF7ED] text-[#C2410C]",
  MEDIUM: "border-[#FDE68A] bg-[#FFFBEB] text-[#B45309]",
  LOW: "border-[#99F6E4] bg-[#F0FDFA] text-[#0F766E]",
  INFO: "border-[#E5E4DE] bg-[#F5F4F0] text-[#6B6B65]",
};

export const FindingsExplorer: React.FC<FindingsExplorerProps> = ({
  findings,
  initialModuleFilter = "ALL",
  initialQuery = "",
}) => {
  const [query, setQuery] = useState(initialQuery);
  const [moduleFilter, setModuleFilter] = useState<ModuleType | "ALL">(initialModuleFilter);
  const [severityFilter, setSeverityFilter] = useState<Severity | "ALL">("ALL");
  const [blockingOnly, setBlockingOnly] = useState(false);
  const [groupRepeated, setGroupRepeated] = useState(true);
  const [selectedId, setSelectedId] = useState<string | null>(findings[0]?.id ?? null);
  const [copiedFp, setCopiedFp] = useState(false);

  useEffect(() => {
    setModuleFilter(initialModuleFilter);
  }, [initialModuleFilter]);

  useEffect(() => {
    setQuery(initialQuery);
  }, [initialQuery]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return findings.filter((f) => {
      if (moduleFilter !== "ALL" && f.module !== moduleFilter) return false;
      if (severityFilter !== "ALL" && f.severity !== severityFilter) return false;
      if (blockingOnly && !f.blocks_release) return false;
      if (q) {
        const hay = `${f.rule_id} ${f.cwe_id} ${f.title} ${f.file} ${f.owasp_category}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [findings, query, moduleFilter, severityFilter, blockingOnly]);

  const entries: GroupedEntry[] = useMemo(() => {
    if (!groupRepeated) {
      return filtered.map((f) => ({ key: f.id, primary: f, occurrences: [f] }));
    }
    const groups = new Map<string, Finding[]>();
    for (const f of filtered) {
      const pkg = f.evidence.metadata?.package;
      const gKey =
        f.rule_id === "DEP-001" && pkg
          ? `${f.rule_id}::pkg:${String(pkg)}`
          : f.rule_id === "CFG-006"
          ? `${f.rule_id}::${f.title}`
          : f.id;
      const bucket = groups.get(gKey) ?? [];
      bucket.push(f);
      groups.set(gKey, bucket);
    }
    return Array.from(groups.entries()).map(([key, occurrences]) => ({
      key,
      primary: occurrences[0],
      occurrences,
    }));
  }, [filtered, groupRepeated]);

  const selectedEntry =
    entries.find((e) => e.occurrences.some((o) => o.id === selectedId)) ??
    entries[0] ??
    null;
  const selected = selectedEntry?.primary ?? null;

  const entropyVal =
    typeof selected?.evidence.metadata?.entropy === "number"
      ? (selected.evidence.metadata.entropy as number)
      : null;

  return (
    <section className="studio-card rounded-xl p-5">
      {/* Compact Filter Toolbar */}
      <div className="mb-4 flex flex-col gap-3 border-b border-[#E5E4DE] pb-4 lg:flex-row lg:items-center lg:justify-between">
        <div className="flex items-center gap-2.5">
          <h3 className="font-display text-sm font-bold text-[#141413]">
            Findings ({filtered.length})
          </h3>
          {groupRepeated && entries.length !== filtered.length && (
            <span className="rounded bg-[#F5F4F0] px-2 py-0.5 font-mono text-[10px] text-[#6B6B65]">
              {entries.length} grouped
            </span>
          )}
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <div className="relative">
            <Search className="pointer-events-none absolute left-2.5 top-2 h-3.5 w-3.5 text-[#8C8C84]" />
            <input
              type="text"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Filter rule, CWE, path..."
              aria-label="Search findings"
              className="w-44 rounded-lg border border-[#E5E4DE] bg-[#FAFAF8] py-1.5 pl-8 pr-2.5 text-xs text-[#141413] placeholder:text-[#8C8C84] focus:border-[#0F766E] focus:outline-none"
            />
          </div>

          <select
            aria-label="Filter by module"
            value={moduleFilter}
            onChange={(e) => setModuleFilter(e.target.value as ModuleType | "ALL")}
            className="rounded-lg border border-[#E5E4DE] bg-[#FAFAF8] px-2.5 py-1.5 text-xs text-[#141413] focus:outline-none"
          >
            <option value="ALL">All Layers</option>
            <option value="SECRET">Secrets</option>
            <option value="CODE">Source AST</option>
            <option value="CONFIG">Config &amp; CI</option>
            <option value="DEPENDENCY">Dependencies</option>
          </select>

          <select
            aria-label="Filter by severity"
            value={severityFilter}
            onChange={(e) => setSeverityFilter(e.target.value as Severity | "ALL")}
            className="rounded-lg border border-[#E5E4DE] bg-[#FAFAF8] px-2.5 py-1.5 text-xs text-[#141413] focus:outline-none"
          >
            <option value="ALL">All Severities</option>
            <option value="CRITICAL">CRITICAL</option>
            <option value="HIGH">HIGH</option>
            <option value="MEDIUM">MEDIUM</option>
            <option value="LOW">LOW</option>
            <option value="INFO">INFO</option>
          </select>

          <button
            type="button"
            onClick={() => setBlockingOnly((b) => !b)}
            className={`rounded-lg border px-2.5 py-1.5 text-xs font-medium transition ${
              blockingOnly
                ? "border-[#DC2626] bg-[#FEF2F2] text-[#B91C1C]"
                : "border-[#E5E4DE] bg-white text-[#6B6B65] hover:text-[#141413]"
            }`}
          >
            Blocking
          </button>

          <button
            type="button"
            onClick={() => setGroupRepeated((g) => !g)}
            className={`inline-flex items-center gap-1 rounded-lg border px-2.5 py-1.5 text-xs font-medium transition ${
              groupRepeated
                ? "border-[#0F766E] bg-[#F0FDFA] text-[#0F766E]"
                : "border-[#E5E4DE] bg-white text-[#6B6B65] hover:text-[#141413]"
            }`}
          >
            <Layers className="h-3 w-3" />
            Group
          </button>
        </div>
      </div>

      {entries.length === 0 ? (
        <div className="studio-inset rounded-lg p-10 text-center text-xs text-[#6B6B65]">
          No findings match current filters.
        </div>
      ) : (
        <div className="grid gap-5 lg:grid-cols-12">
          {/* Left Findings List */}
          <div className="max-h-[540px] divide-y divide-[#E5E4DE] overflow-y-auto rounded-lg border border-[#E5E4DE] lg:col-span-5">
            {entries.map((entry) => {
              const f = entry.primary;
              const active = selected?.id === f.id;
              return (
                <button
                  key={entry.key}
                  type="button"
                  onClick={() => setSelectedId(f.id)}
                  className={`w-full px-3.5 py-3 text-left transition ${
                    active ? "bg-[#F5F4F0]" : "bg-white hover:bg-[#FAFAF8]"
                  }`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <div className="flex items-center gap-1.5">
                      <span className="font-mono text-[11px] font-semibold text-[#141413]">
                        {f.rule_id}
                      </span>
                      <span className="font-mono text-[10px] text-[#6B6B65]">{f.cwe_id}</span>
                      {entry.occurrences.length > 1 && (
                        <span className="rounded bg-[#E5E4DE]/70 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-[#141413]">
                          ×{entry.occurrences.length}
                        </span>
                      )}
                    </div>
                    <div className="flex items-center gap-1.5">
                      {f.blocks_release && (
                        <span className="rounded bg-[#DC2626] px-1.5 py-0.5 font-mono text-[9px] font-bold text-white">
                          BLOCK
                        </span>
                      )}
                      <span
                        className={`rounded border px-1.5 py-0.5 font-mono text-[10px] font-semibold ${SEV_BADGE[f.severity]}`}
                      >
                        {f.severity}
                      </span>
                    </div>
                  </div>
                  <div className="mt-1 text-xs font-medium text-[#141413]">{f.title}</div>
                  <div className="mt-1 flex items-center justify-between font-mono text-[11px] text-[#6B6B65]">
                    <span className="truncate">
                      {f.file}:{f.line}
                    </span>
                    <span className="ml-2 shrink-0 text-[10px] uppercase text-[#8C8C84]">
                      {f.context}
                    </span>
                  </div>
                </button>
              );
            })}
          </div>

          {/* Right Persistent Evidence & Patch Inspector */}
          {selected && (
            <div
              role="region"
              aria-label="Finding Evidence Details"
              className="studio-inset flex flex-col justify-between rounded-lg p-5 lg:col-span-7 space-y-4"
            >
              <div className="space-y-4">
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <div>
                    <div className="flex flex-wrap items-center gap-2 font-mono text-[11px] text-[#6B6B65]">
                      <span className="font-semibold text-[#0F766E]">{selected.rule_id}</span>
                      <span>·</span>
                      <span>{selected.cwe_id}</span>
                      <span>·</span>
                      <span>{selected.owasp_category}</span>
                    </div>
                    <h4 className="mt-1 font-display text-lg font-bold text-[#141413]">
                      {selected.title}
                    </h4>
                    <p className="mt-0.5 font-mono text-xs text-[#6B6B65]">
                      {selected.file}:{selected.line}:{selected.column} · {selected.context}
                    </p>
                  </div>

                  <span
                    className={`rounded border px-2 py-0.5 font-mono text-[11px] font-semibold ${SEV_BADGE[selected.severity]}`}
                  >
                    {selected.severity} · {selected.confidence} CONF
                  </span>
                </div>

                {/* Dark Monospace Evidence Block */}
                <div className="rounded-lg bg-[#141413] p-4 text-[#F8FAFC]">
                  <div className="mb-2 flex items-center justify-between font-mono text-[10px] uppercase tracking-wider text-slate-400">
                    <span>Evidence ({selected.detection_basis})</span>
                    {selected.evidence.fingerprint_sha256 && (
                      <button
                        type="button"
                        onClick={() => {
                          navigator.clipboard?.writeText(selected.evidence.fingerprint_sha256 ?? "");
                          setCopiedFp(true);
                          setTimeout(() => setCopiedFp(false), 1200);
                        }}
                        className="inline-flex items-center gap-1 text-slate-300 hover:text-white"
                      >
                        {copiedFp ? (
                          <Check className="h-3 w-3 text-emerald-400" />
                        ) : (
                          <Copy className="h-3 w-3" />
                        )}
                        {selected.evidence.fingerprint_sha256.slice(0, 12)}
                      </button>
                    )}
                  </div>
                  <div className="flex items-start gap-3 overflow-x-auto font-mono text-xs">
                    <span className="select-none text-slate-500">{selected.line}</span>
                    <code className="text-amber-200">{selected.evidence.snippet}</code>
                  </div>
                  <div className="mt-2.5 border-t border-white/10 pt-2 text-[11px] text-slate-300">
                    {selected.evidence.matched_indicator}
                  </div>
                </div>

                {selectedEntry && selectedEntry.occurrences.length > 1 && (
                  <div className="rounded-lg border border-[#E5E4DE] bg-white px-3.5 py-2.5 text-[11px] text-[#6B6B65]">
                    <span className="font-semibold text-[#141413]">
                      Grouped Occurrences ({selectedEntry.occurrences.length}):{" "}
                    </span>
                    <span className="font-mono">
                      {selectedEntry.occurrences
                        .map((o) => `${o.file}:${o.line}`)
                        .join(", ")}
                    </span>
                  </div>
                )}

                {entropyVal !== null && (
                  <div className="rounded-lg border border-[#E5E4DE] bg-white p-3">
                    <div className="mb-1 flex items-center justify-between text-xs">
                      <span className="text-[#6B6B65]">Shannon Entropy</span>
                      <span className="font-mono font-semibold text-[#141413]">
                        {entropyVal} bits / char
                      </span>
                    </div>
                    <div className="h-1.5 w-full overflow-hidden rounded-full bg-[#E5E4DE]">
                      <div
                        className="h-full rounded-full bg-[#DC2626]"
                        style={{ width: `${Math.min(100, (entropyVal / 6) * 100)}%` }}
                      />
                    </div>
                  </div>
                )}

                {selected.suggested_fix_diff && (
                  <div className="rounded-lg border border-[#A7F3D0] bg-[#ECFDF5]/60 p-3">
                    <div className="mb-1.5 font-mono text-[10px] font-semibold uppercase tracking-wider text-[#065F46]">
                      Suggested Fix Diff
                    </div>
                    <pre className="overflow-x-auto font-mono text-[11px] leading-relaxed text-[#141413]">
                      {selected.suggested_fix_diff}
                    </pre>
                  </div>
                )}

                <div className="grid gap-3 sm:grid-cols-2">
                  <div className="rounded-lg border border-[#E5E4DE] bg-white p-3 text-xs">
                    <div className="mb-1 font-mono text-[10px] uppercase tracking-wider text-[#6B6B65]">
                      Policy Trace
                    </div>
                    <p className="text-[#141413]">{selected.policy_reason}</p>
                  </div>
                  <div className="rounded-lg border border-[#E5E4DE] bg-white p-3 text-xs">
                    <div className="mb-1 font-mono text-[10px] uppercase tracking-wider text-[#0F766E]">
                      Remediation
                    </div>
                    <p className="text-[#141413]">{selected.remediation}</p>
                  </div>
                </div>
              </div>

              <p className="border-t border-[#E5E4DE] pt-2.5 text-[11px] text-[#8C8C84]">
                {selected.static_disclaimer}
              </p>
            </div>
          )}
        </div>
      )}
    </section>
  );
};
