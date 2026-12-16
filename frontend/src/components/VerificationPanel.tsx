import React, { useRef } from "react";
import { ArrowRight, CheckCircle, Upload } from "lucide-react";
import {
  Bar,
  BarChart,
  CartesianGrid,
  Legend,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import type {
  SampleRepoMeta,
  ScanResult,
  Severity,
  VerificationResult,
} from "../types/reposentry";

interface VerificationPanelProps {
  baselineScan: ScanResult;
  samples: SampleRepoMeta[];
  verification: VerificationResult | null;
  onVerifyFile: (file: File) => void;
  onVerifySample: (sampleId: string) => void;
  isVerifying: boolean;
}

export const VerificationPanel: React.FC<VerificationPanelProps> = ({
  baselineScan,
  samples,
  verification,
  onVerifyFile,
  onVerifySample,
  isVerifying,
}) => {
  const inputRef = useRef<HTMLInputElement | null>(null);

  const chartData = React.useMemo(() => {
    if (!verification) return [];
    const sevs: Severity[] = ["CRITICAL", "HIGH", "MEDIUM", "LOW"];
    return sevs.map((sev) => {
      const before = baselineScan.counts.by_severity[sev] ?? 0;
      const after =
        verification.remaining.filter((f) => f.severity === sev).length +
        verification.newly_introduced.filter((f) => f.severity === sev).length;
      return { severity: sev, Baseline: before, Verified: after };
    });
  }, [baselineScan, verification]);

  return (
    <section className="studio-card rounded-xl p-5 space-y-5">
      <div className="flex flex-col gap-3 md:flex-row md:items-center md:justify-between">
        <div>
          <h3 className="font-display text-sm font-bold text-[#141413]">
            Before &amp; After Verification
          </h3>
          <p className="mt-0.5 font-mono text-[11px] text-[#6B6B65]">
            Baseline: {baselineScan.scan_id} ({baselineScan.target_name})
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <input
            ref={inputRef}
            type="file"
            accept=".zip"
            className="hidden"
            onChange={(e) => {
              const f = e.target.files?.[0];
              if (f) onVerifyFile(f);
              e.currentTarget.value = "";
            }}
          />
          <button
            type="button"
            disabled={isVerifying}
            onClick={() => inputRef.current?.click()}
            className="inline-flex items-center gap-1.5 rounded-lg border border-[#E5E4DE] bg-white px-3.5 py-2 text-xs font-medium text-[#141413] hover:border-[#141413] disabled:opacity-50"
          >
            <Upload className="h-3.5 w-3.5" />
            {isVerifying ? "Verifying..." : "Upload Corrected .zip"}
          </button>

          {samples
            .filter((s) => s.sample_id === "sample_03_remediated_app")
            .map((s) => (
              <button
                key={s.sample_id}
                type="button"
                disabled={isVerifying}
                onClick={() => onVerifySample(s.sample_id)}
                className="inline-flex items-center gap-1.5 rounded-lg bg-[#0F766E] px-3.5 py-2 text-xs font-semibold text-white hover:bg-[#115E59] disabled:opacity-50"
              >
                <CheckCircle className="h-3.5 w-3.5" />
                Verify with Sample 03 (Remediated)
              </button>
            ))}
        </div>
      </div>

      {verification ? (
        <div className="space-y-4 border-t border-[#E5E4DE] pt-4">
          <div className="studio-inset flex flex-wrap items-center gap-3 rounded-lg px-4 py-3 text-xs">
            <span className="font-mono text-[11px] text-[#6B6B65]">Pre-Patch:</span>
            <span className="rounded bg-[#FEF2F2] px-2 py-0.5 font-mono font-bold text-[#B91C1C]">
              {verification.baseline_decision}
            </span>
            <ArrowRight className="h-4 w-4 text-[#8C8C84]" />
            <span className="font-mono text-[11px] text-[#6B6B65]">Post-Patch:</span>
            <span className="rounded bg-[#ECFDF5] px-2 py-0.5 font-mono font-bold text-[#065F46]">
              {verification.verified_decision}
            </span>
            <div className="ml-auto flex flex-wrap gap-4 font-mono text-[11px]">
              <span>
                Resolved:{" "}
                <strong className="text-[#0F766E]">
                  {verification.summary.resolved_count}
                </strong>
              </span>
              <span>
                Remaining:{" "}
                <strong className="text-[#D97706]">
                  {verification.summary.remaining_count}
                </strong>
              </span>
              <span>
                New:{" "}
                <strong className="text-[#DC2626]">
                  {verification.summary.newly_introduced_count}
                </strong>
              </span>
            </div>
          </div>

          <div className="studio-inset rounded-lg p-4">
            <div className="mb-2 text-xs font-semibold text-[#141413]">
              Severity Delta
            </div>
            <div className="h-44 w-full">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={chartData} margin={{ top: 8, right: 12, left: -18, bottom: 0 }}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#E5E4DE" />
                  <XAxis dataKey="severity" tick={{ fill: "#6B6B65", fontSize: 11 }} />
                  <YAxis allowDecimals={false} tick={{ fill: "#6B6B65", fontSize: 11 }} />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: "#FFFFFF",
                      borderColor: "#E5E4DE",
                      borderRadius: "8px",
                      color: "#141413",
                      fontSize: "12px",
                    }}
                  />
                  <Legend wrapperStyle={{ fontSize: "11px" }} />
                  <Bar dataKey="Baseline" fill="#DC2626" radius={[4, 4, 0, 0]} />
                  <Bar dataKey="Verified" fill="#0F766E" radius={[4, 4, 0, 0]} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          </div>

          <div className="grid gap-3 md:grid-cols-3">
            <div className="studio-inset rounded-lg p-3.5">
              <div className="mb-2 text-xs font-semibold text-[#0F766E]">
                Resolved ({verification.summary.resolved_count})
              </div>
              <ul className="max-h-52 space-y-1.5 overflow-y-auto text-[11px] text-[#141413]">
                {verification.resolved.length === 0 ? (
                  <li className="text-[#8C8C84]">None</li>
                ) : (
                  verification.resolved.map((f) => (
                    <li key={f.id} className="rounded border border-[#E5E4DE] bg-white px-2.5 py-1.5">
                      <span className="font-mono font-semibold text-[#0F766E]">{f.rule_id}</span>{" "}
                      · {f.title} <span className="text-[#6B6B65]">({f.file})</span>
                    </li>
                  ))
                )}
              </ul>
            </div>

            <div className="studio-inset rounded-lg p-3.5">
              <div className="mb-2 text-xs font-semibold text-[#B45309]">
                Remaining ({verification.summary.remaining_count})
              </div>
              <ul className="max-h-52 space-y-1.5 overflow-y-auto text-[11px] text-[#141413]">
                {verification.remaining.length === 0 ? (
                  <li className="text-[#0F766E]">Zero remaining</li>
                ) : (
                  verification.remaining.map((f) => (
                    <li key={f.id} className="rounded border border-[#E5E4DE] bg-white px-2.5 py-1.5">
                      <span className="font-mono font-semibold text-[#B45309]">{f.rule_id}</span> ·{" "}
                      {f.title} <span className="text-[#6B6B65]">({f.file}:{f.line})</span>
                    </li>
                  ))
                )}
              </ul>
            </div>

            <div className="studio-inset rounded-lg p-3.5">
              <div className="mb-2 text-xs font-semibold text-[#B91C1C]">
                Newly Introduced ({verification.summary.newly_introduced_count})
              </div>
              <ul className="max-h-52 space-y-1.5 overflow-y-auto text-[11px] text-[#141413]">
                {verification.newly_introduced.length === 0 ? (
                  <li className="text-[#8C8C84]">Zero regressions</li>
                ) : (
                  verification.newly_introduced.map((f) => (
                    <li key={f.id} className="rounded border border-[#E5E4DE] bg-white px-2.5 py-1.5">
                      <span className="font-mono font-semibold text-[#B91C1C]">{f.rule_id}</span> ·{" "}
                      {f.title} <span className="text-[#6B6B65]">({f.file}:{f.line})</span>
                    </li>
                  ))
                )}
              </ul>
            </div>
          </div>
        </div>
      ) : (
        <div className="studio-inset rounded-lg p-8 text-center text-xs text-[#6B6B65]">
          Upload a corrected ZIP or click <strong>Verify with Sample 03</strong> to compute the diff.
        </div>
      )}
    </section>
  );
};
