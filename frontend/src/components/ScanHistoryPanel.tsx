import React, { useState } from "react";
import { GitCompare, RefreshCw } from "lucide-react";
import type { ReleaseDecision, ScanSummary } from "../types/reposentry";

interface ScanHistoryPanelProps {
  scans: ScanSummary[];
  onLoadScan: (scanId: string) => void;
  onCompareScans: (baselineId: string, verifiedId: string) => void;
  onRefresh: () => void;
}

const BADGE: Record<ReleaseDecision, string> = {
  PASS: "border-[#A7F3D0] bg-[#ECFDF5] text-[#065F46]",
  WARNING: "border-[#FDE68A] bg-[#FFFBEB] text-[#B45309]",
  BLOCKED: "border-[#FECACA] bg-[#FEF2F2] text-[#B91C1C]",
};

export const ScanHistoryPanel: React.FC<ScanHistoryPanelProps> = ({
  scans,
  onLoadScan,
  onCompareScans,
  onRefresh,
}) => {
  const [baselineId, setBaselineId] = useState<string>("");
  const [verifiedId, setVerifiedId] = useState<string>("");

  return (
    <section className="studio-card rounded-xl p-5 space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <h3 className="font-display text-sm font-bold text-[#141413]">Audit Log</h3>
        <button
          type="button"
          onClick={onRefresh}
          className="inline-flex items-center gap-1.5 rounded-lg border border-[#E5E4DE] bg-white px-3 py-1.5 text-xs text-[#141413] hover:border-[#141413]"
        >
          <RefreshCw className="h-3.5 w-3.5" />
          Refresh
        </button>
      </div>

      {scans.length >= 2 && (
        <div className="studio-inset flex flex-wrap items-center gap-3 rounded-lg p-3 text-xs">
          <span className="font-mono text-[11px] text-[#6B6B65]">Compare:</span>
          <select
            aria-label="Baseline scan"
            value={baselineId}
            onChange={(e) => setBaselineId(e.target.value)}
            className="rounded-md border border-[#E5E4DE] bg-white px-2.5 py-1.5 font-mono text-xs text-[#141413]"
          >
            <option value="">Baseline (Before)</option>
            {scans.map((s) => (
              <option key={s.scan_id} value={s.scan_id}>
                {s.target_name} [{s.decision}] ({s.scan_id})
              </option>
            ))}
          </select>
          <select
            aria-label="Target scan"
            value={verifiedId}
            onChange={(e) => setVerifiedId(e.target.value)}
            className="rounded-md border border-[#E5E4DE] bg-white px-2.5 py-1.5 font-mono text-xs text-[#141413]"
          >
            <option value="">Target (After)</option>
            {scans.map((s) => (
              <option key={s.scan_id} value={s.scan_id}>
                {s.target_name} [{s.decision}] ({s.scan_id})
              </option>
            ))}
          </select>
          <button
            type="button"
            disabled={!baselineId || !verifiedId || baselineId === verifiedId}
            onClick={() => onCompareScans(baselineId, verifiedId)}
            className="inline-flex items-center gap-1.5 rounded-md bg-[#0F766E] px-3 py-1.5 font-semibold text-white hover:bg-[#115E59] disabled:opacity-40"
          >
            <GitCompare className="h-3.5 w-3.5" />
            Compare
          </button>
        </div>
      )}

      {scans.length === 0 ? (
        <div className="studio-inset rounded-lg p-8 text-center text-xs text-[#6B6B65]">
          No scans recorded yet.
        </div>
      ) : (
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-[#E5E4DE] font-mono text-[11px] text-[#6B6B65]">
                <th className="py-2 pr-3">Scan ID</th>
                <th className="py-2 pr-3">Target</th>
                <th className="py-2 pr-3">Policy</th>
                <th className="py-2 pr-3">Verdict</th>
                <th className="py-2 pr-3">Blocking</th>
                <th className="py-2 pr-3">Files</th>
                <th className="py-2 text-right">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#E5E4DE]">
              {scans.map((s) => (
                <tr key={s.scan_id} className="hover:bg-[#FAFAF8]">
                  <td className="py-2.5 pr-3 font-mono text-[#0F766E]">{s.scan_id}</td>
                  <td className="py-2.5 pr-3 font-medium text-[#141413]">{s.target_name}</td>
                  <td className="py-2.5 pr-3 font-mono text-[#6B6B65]">{s.policy_id}</td>
                  <td className="py-2.5 pr-3">
                    <span
                      className={`rounded border px-2 py-0.5 font-mono text-[10px] font-bold ${BADGE[s.decision]}`}
                    >
                      {s.decision}
                    </span>
                  </td>
                  <td className="py-2.5 pr-3 font-mono text-[#DC2626]">{s.counts.blocking_count}</td>
                  <td className="py-2.5 pr-3 font-mono text-[#141413]">{s.scanned_files_count}</td>
                  <td className="py-2.5 text-right">
                    <button
                      type="button"
                      onClick={() => onLoadScan(s.scan_id)}
                      className="rounded-md border border-[#E5E4DE] bg-white px-2.5 py-1 text-[11px] font-medium text-[#141413] hover:border-[#141413]"
                    >
                      Open
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
};
