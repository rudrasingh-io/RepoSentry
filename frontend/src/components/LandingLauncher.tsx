import React, { useRef, useState } from "react";
import { ArrowUpRight, UploadCloud } from "lucide-react";
import type { PolicyConfig, ReleaseDecision, SampleRepoMeta } from "../types/reposentry";

interface LandingLauncherProps {
  policies: PolicyConfig[];
  samples: SampleRepoMeta[];
  selectedPolicyId: string;
  onSelectPolicy: (policyId: string) => void;
  onScanFile: (file: File) => void;
  onScanSample: (sampleId: string) => void;
  isLoading: boolean;
  compact?: boolean;
}

const OUTCOME_PILL: Record<ReleaseDecision, string> = {
  BLOCKED: "bg-[#FEF2F2] text-[#B91C1C] border-[#FECACA]",
  WARNING: "bg-[#FFFBEB] text-[#B45309] border-[#FDE68A]",
  PASS: "bg-[#ECFDF5] text-[#065F46] border-[#A7F3D0]",
};

export const LandingLauncher: React.FC<LandingLauncherProps> = ({
  policies,
  samples,
  selectedPolicyId,
  onSelectPolicy,
  onScanFile,
  onScanSample,
  isLoading,
  compact = false,
}) => {
  const inputRef = useRef<HTMLInputElement | null>(null);
  const [dragActive, setDragActive] = useState(false);

  const handleDrop = (e: React.DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    setDragActive(false);
    const file = e.dataTransfer.files?.[0];
    if (file) onScanFile(file);
  };

  return (
    <div className="space-y-5">
      {!compact && (
        <section className="studio-card rounded-xl px-6 py-7 sm:px-8">
          <div className="flex flex-col gap-5 lg:flex-row lg:items-end lg:justify-between">
            <div className="space-y-2">
              <div className="font-mono text-[11px] font-medium uppercase tracking-wider text-[#0F766E]">
                Pre-Deployment Release Gate
              </div>
              <h1 className="font-display text-3xl font-bold tracking-tight text-[#141413] sm:text-4xl">
                Verify release readiness before shipping.
              </h1>
              <p className="max-w-xl text-sm text-[#6B6B65]">
                Deterministic static audit across secrets, Python &amp; JS/TS source, deployment configs, and dependencies. Zero code execution.
              </p>
            </div>

            <div className="flex flex-wrap gap-2">
              {policies.map((p) => {
                const active = p.policy_id === selectedPolicyId;
                return (
                  <button
                    key={p.policy_id}
                    type="button"
                    disabled={isLoading}
                    onClick={() => onSelectPolicy(p.policy_id)}
                    className={`rounded-lg border px-3.5 py-2 text-xs font-medium transition ${
                      active
                        ? "border-[#0F766E] bg-[#0F766E] text-white"
                        : "border-[#E5E4DE] bg-[#FAFAF8] text-[#141413] hover:border-[#C9C8BF]"
                    }`}
                  >
                    {p.name}
                  </button>
                );
              })}
            </div>
          </div>
        </section>
      )}

      <section className="studio-card rounded-xl p-5 sm:p-6">
        <div className="grid gap-6 lg:grid-cols-12">
          {/* Dropzone */}
          <div className="lg:col-span-5">
            {compact && (
              <div className="mb-3 flex flex-wrap gap-2">
                {policies.map((p) => {
                  const active = p.policy_id === selectedPolicyId;
                  return (
                    <button
                      key={p.policy_id}
                      type="button"
                      disabled={isLoading}
                      onClick={() => onSelectPolicy(p.policy_id)}
                      className={`rounded-md border px-2.5 py-1 text-[11px] font-medium transition ${
                        active
                          ? "border-[#0F766E] bg-[#0F766E] text-white"
                          : "border-[#E5E4DE] bg-[#FAFAF8] text-[#6B6B65] hover:text-[#141413]"
                      }`}
                    >
                      {p.name}
                    </button>
                  );
                })}
              </div>
            )}

            <div
              onDragOver={(e) => {
                e.preventDefault();
                setDragActive(true);
              }}
              onDragLeave={() => setDragActive(false)}
              onDrop={handleDrop}
              onClick={() => inputRef.current?.click()}
              role="button"
              tabIndex={0}
              onKeyDown={(e) => {
                if (e.key === "Enter" || e.key === " ") inputRef.current?.click();
              }}
              className={`flex h-full min-h-[170px] cursor-pointer flex-col items-center justify-center rounded-xl border border-dashed p-6 text-center transition ${
                dragActive
                  ? "border-[#0F766E] bg-[#F0FDFA]"
                  : "border-[#D6D5CE] bg-[#FAFAF8] hover:border-[#0F766E]"
              }`}
            >
              <input
                ref={inputRef}
                aria-label="Upload Repository ZIP"
                type="file"
                accept=".zip"
                className="hidden"
                onChange={(e) => {
                  const file = e.target.files?.[0];
                  if (file) onScanFile(file);
                  e.currentTarget.value = "";
                }}
              />
              <UploadCloud className="mb-2.5 h-6 w-6 text-[#0F766E]" />
              <p className="text-sm font-semibold text-[#141413]">
                {isLoading ? "Auditing repository..." : "Upload Repository (.zip)"}
              </p>
              <p className="mt-1 font-mono text-[11px] text-[#6B6B65]">
                Max 10 MB · Zip-Slip &amp; Symlink Safe
              </p>
            </div>
          </div>

          {/* Curated Samples */}
          <div className="lg:col-span-7 space-y-3">
            <div className="flex items-center justify-between">
              <span className="text-xs font-semibold text-[#141413]">
                Sample Benchmarks
              </span>
              <span className="font-mono text-[11px] text-[#8C8C84]">
                Click to evaluate
              </span>
            </div>
            <div className="grid gap-2.5 sm:grid-cols-2">
              {samples.map((s) => (
                <button
                  key={s.sample_id}
                  type="button"
                  disabled={isLoading}
                  onClick={() => onScanSample(s.sample_id)}
                  className="group studio-inset flex flex-col justify-between rounded-xl p-3.5 text-left transition hover:border-[#0F766E]/60 hover:bg-white disabled:opacity-50"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span
                      className={`rounded border px-2 py-0.5 font-mono text-[10px] font-semibold ${OUTCOME_PILL[s.expected_outcome_strict]}`}
                    >
                      {s.expected_outcome_strict}
                    </span>
                    <ArrowUpRight className="h-3.5 w-3.5 text-[#8C8C84] transition group-hover:text-[#0F766E]" />
                  </div>
                  <div className="mt-2.5 text-xs font-semibold text-[#141413]">
                    {s.name.replace(/^\d+\s·\s/, "").replace(/\s*\([^)]+\)$/, "")}
                  </div>
                  <div className="mt-0.5 line-clamp-1 text-[11px] text-[#6B6B65]">
                    {s.description}
                  </div>
                </button>
              ))}
            </div>
          </div>
        </div>
      </section>
    </div>
  );
};
