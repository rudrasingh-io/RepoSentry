import React, { useEffect, useState } from "react";
import { Play } from "lucide-react";
import type { PolicyConfig, ScanResult } from "../types/reposentry";

interface PolicyStudioProps {
  scan: ScanResult;
  policies: PolicyConfig[];
  onEvaluatePolicy: (policy: PolicyConfig) => Promise<void>;
  isEvaluating: boolean;
}

export const PolicyStudio: React.FC<PolicyStudioProps> = ({
  scan,
  policies,
  onEvaluatePolicy,
  isEvaluating,
}) => {
  const basePolicy =
    policies.find((p) => p.policy_id === scan.policy_id) ?? policies[0];
  const [draft, setDraft] = useState<PolicyConfig | null>(basePolicy ?? null);

  useEffect(() => {
    const matched = policies.find((p) => p.policy_id === scan.policy_id);
    if (matched) setDraft(matched);
  }, [scan.policy_id, policies]);

  if (!draft) return null;

  const cweSummary = Array.from(
    scan.findings.reduce((map, f) => {
      const prev = map.get(f.cwe_id) ?? {
        cwe: f.cwe_id,
        owasp: f.owasp_category,
        count: 0,
        blocking: 0,
      };
      prev.count += 1;
      if (f.blocks_release) prev.blocking += 1;
      map.set(f.cwe_id, prev);
      return map;
    }, new Map<string, { cwe: string; owasp: string; count: number; blocking: number }>())
  ).map(([, v]) => v);

  return (
    <section className="grid gap-5 lg:grid-cols-12">
      <div className="studio-card rounded-xl p-5 lg:col-span-6 space-y-4">
        <div className="flex items-center justify-between">
          <h3 className="font-display text-sm font-bold text-[#141413]">
            Policy Gate Simulator
          </h3>
          <span className="font-mono text-[11px] font-semibold text-[#0F766E]">
            Verdict: {scan.decision}
          </span>
        </div>

        <div className="grid grid-cols-3 gap-3">
          {(
            [
              ["max_critical", "Max Critical"],
              ["max_high", "Max High"],
              ["max_medium", "Max Medium"],
            ] as const
          ).map(([field, label]) => (
            <label key={field} className="studio-inset rounded-lg p-3 text-xs">
              <span className="block text-[11px] text-[#6B6B65]">{label}</span>
              <input
                type="number"
                min={0}
                max={50}
                value={draft[field]}
                onChange={(e) =>
                  setDraft({ ...draft, [field]: Math.max(0, Number(e.target.value) || 0) })
                }
                className="mt-1.5 w-full rounded-md border border-[#E5E4DE] bg-white px-2.5 py-1.5 font-mono text-sm text-[#141413]"
              />
            </label>
          ))}
        </div>

        <div className="grid gap-2 sm:grid-cols-2">
          {(
            [
              ["block_on_secrets", "Block Active Secrets"],
              ["block_on_critical_correlation", "Block Correlations"],
              ["block_on_verified_high_advisory", "Block High/Crit CVEs"],
              ["downgrade_test_context", "Downgrade tests/ & docs/"],
              ["block_test_context", "Block Test Findings"],
              ["warn_on_unpinned_deps", "Warn Unpinned Deps"],
            ] as const
          ).map(([field, label]) => (
            <label
              key={field}
              className="studio-inset flex cursor-pointer items-center justify-between rounded-lg px-3 py-2 text-xs text-[#141413]"
            >
              <span>{label}</span>
              <input
                type="checkbox"
                checked={draft[field]}
                onChange={(e) => setDraft({ ...draft, [field]: e.target.checked })}
                className="h-4 w-4 accent-[#0F766E]"
              />
            </label>
          ))}
        </div>

        <button
          type="button"
          disabled={isEvaluating}
          onClick={() =>
            onEvaluatePolicy({
              ...draft,
              name: `${draft.name.replace(/ \(Custom\)$/, "")} (Custom)`,
            })
          }
          className="inline-flex w-full items-center justify-center gap-2 rounded-lg bg-[#0F766E] px-4 py-2.5 text-xs font-semibold text-white transition hover:bg-[#115E59] disabled:opacity-50"
        >
          <Play className="h-3.5 w-3.5" />
          {isEvaluating ? "Re-Evaluating..." : "Re-Evaluate Release Gate Live"}
        </button>
      </div>

      <div className="studio-card rounded-xl p-5 lg:col-span-6 space-y-4">
        <h3 className="font-display text-sm font-bold text-[#141413]">
          CWE &amp; OWASP Control Mapping
        </h3>
        {cweSummary.length === 0 ? (
          <div className="studio-inset rounded-lg p-8 text-center text-xs text-[#0F766E]">
            All evaluated controls passed.
          </div>
        ) : (
          <div className="max-h-80 overflow-x-auto overflow-y-auto pr-2">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-[#E5E4DE] font-mono text-[11px] text-[#6B6B65]">
                  <th className="py-2 pr-3">CWE</th>
                  <th className="py-2 pr-3">OWASP Category</th>
                  <th className="py-2 pr-3 text-right">Total</th>
                  <th className="py-2 pr-2 text-right">Blocking</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#E5E4DE]">
                {cweSummary.map((row) => (
                  <tr key={row.cwe}>
                    <td className="py-2.5 pr-3 font-mono font-semibold text-[#141413]">
                      {row.cwe}
                    </td>
                    <td className="py-2.5 pr-3 text-[#6B6B65]">{row.owasp}</td>
                    <td className="py-2.5 pr-3 text-right font-mono text-[#141413]">
                      {row.count}
                    </td>
                    <td className="py-2.5 pr-2 text-right font-mono font-bold text-[#DC2626]">
                      {row.blocking}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </section>
  );
};
