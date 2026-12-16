import React from "react";
import { ArrowRight, Check, Copy, Download } from "lucide-react";
import { getReportUrl } from "../api/client";
import type {
  ModuleType,
  PolicyConfig,
  ReleaseDecision,
  RemediationAction,
  ScanResult,
} from "../types/reposentry";

interface GateVerdictHeroProps {
  scan: ScanResult;
  policies: PolicyConfig[];
  onSwitchPolicy: (policy: PolicyConfig) => void;
  onJumpToModule: (module: ModuleType) => void;
  onJumpToAction: (action: RemediationAction) => void;
  isReevaluating: boolean;
}

const VERDICT_BADGE: Record<ReleaseDecision, string> = {
  PASS: "bg-[#0F766E] text-white",
  WARNING: "bg-[#D97706] text-white",
  BLOCKED: "bg-[#DC2626] text-white",
};

export const GateVerdictHero: React.FC<GateVerdictHeroProps> = ({
  scan,
  policies,
  onSwitchPolicy,
  onJumpToModule,
  onJumpToAction,
  isReevaluating,
}) => {
  const [copiedDigest, setCopiedDigest] = React.useState(false);

  const layers: { step: string; id: ModuleType; label: string }[] = [
    { step: "1", id: "SECRET", label: "Secrets" },
    { step: "2", id: "CODE", label: "Source" },
    { step: "3", id: "CONFIG", label: "Config" },
    { step: "4", id: "DEPENDENCY", label: "Deps" },
  ];

  const headlineCount =
    scan.decision === "BLOCKED"
      ? `${scan.counts.blocking_count} Blocking`
      : scan.decision === "WARNING"
      ? `${scan.counts.warning_count} Warnings`
      : "Ready to Ship";

  const copyDigest = () => {
    navigator.clipboard?.writeText(scan.repo_digest_sha256);
    setCopiedDigest(true);
    setTimeout(() => setCopiedDigest(false), 1200);
  };

  return (
    <section className="space-y-4">
      {/* Main Executive Release Gate Card */}
      <div className="studio-card rounded-xl p-6">
        <div className="flex flex-col gap-6 lg:flex-row lg:items-center lg:justify-between">
          {/* Left Verdict */}
          <div className="space-y-2.5">
            <div className="flex flex-wrap items-center gap-2 font-mono text-[11px] uppercase tracking-wider text-[#6B6B65]">
              <span>Release Gate</span>
              <span>·</span>
              <span className="text-[#141413]">{scan.target_name}</span>
              <span>·</span>
              <span>{scan.telemetry ? `${scan.telemetry.duration_ms} ms` : "Local"}</span>
              {(scan.suppressed_count ?? 0) > 0 && (
                <>
                  <span>·</span>
                  <span
                    data-testid="suppressed-count-badge"
                    className="rounded border border-[#E5E4DE] bg-[#FAFAF8] px-1.5 py-0.5 normal-case text-[#0F766E]"
                  >
                    {scan.suppressed_count} suppressed via .reposentryignore
                  </span>
                </>
              )}
            </div>

            <div className="flex flex-wrap items-center gap-3">
              <h2 className="font-display text-2xl font-bold tracking-tight text-[#141413] sm:text-3xl">
                {scan.decision} — {headlineCount}
              </h2>
              <span
                data-testid="release-decision-badge"
                className={`rounded-md px-2.5 py-0.5 font-mono text-xs font-bold tracking-wide ${VERDICT_BADGE[scan.decision]}`}
              >
                {scan.decision}
              </span>
            </div>

            <div className="flex flex-wrap items-center gap-2 pt-1 text-xs">
              {policies.map((pol) => {
                const active = pol.policy_id === scan.policy_id;
                return (
                  <button
                    key={pol.policy_id}
                    type="button"
                    disabled={isReevaluating}
                    onClick={() => onSwitchPolicy(pol)}
                    className={`rounded-md border px-2.5 py-1 text-[11px] font-medium transition ${
                      active
                        ? "border-[#141413] bg-[#141413] text-white"
                        : "border-[#E5E4DE] bg-[#FAFAF8] text-[#6B6B65] hover:text-[#141413]"
                    }`}
                  >
                    {pol.name}
                  </button>
                );
              })}

              <span className="mx-1 text-[#E5E4DE]">|</span>

              <a
                href={getReportUrl(scan.scan_id, "markdown")}
                className="inline-flex items-center gap-1 rounded-md border border-[#E5E4DE] bg-white px-2.5 py-1 text-[11px] font-medium text-[#141413] hover:border-[#141413]"
              >
                <Download className="h-3 w-3" />
                Report (.md)
              </a>
              <a
                href={getReportUrl(scan.scan_id, "json")}
                className="inline-flex items-center gap-1 rounded-md border border-[#E5E4DE] bg-white px-2.5 py-1 text-[11px] font-medium text-[#141413] hover:border-[#141413]"
              >
                <Download className="h-3 w-3" />
                JSON
              </a>

              <button
                type="button"
                onClick={copyDigest}
                className="inline-flex items-center gap-1 rounded-md border border-[#E5E4DE] bg-[#FAFAF8] px-2 py-1 font-mono text-[10px] text-[#6B6B65] hover:text-[#141413]"
                title={scan.repo_digest_sha256}
              >
                {copiedDigest ? (
                  <Check className="h-3 w-3 text-[#047857]" />
                ) : (
                  <Copy className="h-3 w-3" />
                )}
                {scan.repo_digest_sha256.slice(0, 10)}
              </button>
            </div>
          </div>

          {/* Right 4-Step Horizontal Pipeline Stepper */}
          <div className="grid grid-cols-4 gap-3 sm:gap-5 lg:min-w-[420px]">
            {layers.map((layer) => {
              const items = scan.findings.filter((f) => f.module === layer.id);
              const blocking = items.filter((f) => f.blocks_release).length;
              const status = blocking > 0 ? "Failed" : items.length > 0 ? "Warn" : "Verified";
              const dotClass =
                blocking > 0
                  ? "bg-[#DC2626]"
                  : items.length > 0
                  ? "bg-[#D97706]"
                  : "bg-[#0F766E]";
              const textClass =
                blocking > 0
                  ? "text-[#B91C1C]"
                  : items.length > 0
                  ? "text-[#B45309]"
                  : "text-[#0F766E]";

              return (
                <button
                  key={layer.id}
                  type="button"
                  onClick={() => onJumpToModule(layer.id)}
                  className="group flex flex-col items-center rounded-lg border border-transparent p-2 text-center transition hover:border-[#E5E4DE] hover:bg-[#FAFAF8]"
                >
                  <span className="text-xs font-semibold text-[#141413]">
                    {layer.step}. {layer.label}
                  </span>
                  <span
                    className={`mt-2 flex h-5 w-5 items-center justify-center rounded-full text-[10px] font-bold text-white ${dotClass}`}
                  >
                    {items.length}
                  </span>
                  <span className={`mt-1.5 text-[11px] font-medium ${textClass}`}>
                    {status}
                  </span>
                </button>
              );
            })}
          </div>
        </div>
      </div>

      {/* Fastest Path to PASS — High-leverage remediation strip */}
      {scan.remediation_plan && scan.remediation_plan.length > 0 && (
        <div className="studio-card rounded-xl px-5 py-4">
          <div className="flex flex-col gap-3 md:flex-row md:items-center md:justify-between">
            <span className="font-mono text-[11px] font-semibold uppercase tracking-wider text-[#0F766E]">
              Fastest Path to PASS
            </span>
            <span className="font-mono text-[11px] text-[#6B6B65]">
              {scan.scanned_files_count} files · {scan.telemetry?.total_lines_scanned ?? 0} lines
            </span>
          </div>
          <div className="mt-3 grid gap-2.5 md:grid-cols-3">
            {scan.remediation_plan.map((act, idx) => (
              <button
                key={act.action_id}
                type="button"
                onClick={() => onJumpToAction(act)}
                className="studio-inset group flex items-start justify-between gap-2 rounded-lg px-3.5 py-2.5 text-left transition hover:border-[#0F766E] hover:bg-[#FAFAF8]"
              >
                <div>
                  <div className="text-xs font-semibold text-[#141413]">
                    {idx + 1}. {act.title}
                  </div>
                  <div className="mt-0.5 font-mono text-[11px] text-[#6B6B65]">
                    {act.impact_summary}
                  </div>
                </div>
                <ArrowRight className="mt-0.5 h-3.5 w-3.5 shrink-0 text-[#0F766E] transition-transform group-hover:translate-x-0.5" />
              </button>
            ))}
          </div>
        </div>
      )}
    </section>
  );
};
