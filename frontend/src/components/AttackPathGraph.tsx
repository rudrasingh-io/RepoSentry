import React, { useEffect, useState } from "react";
import { ArrowRight } from "lucide-react";
import type { CorrelatedRisk, ModuleType, ScanResult } from "../types/reposentry";

interface AttackPathGraphProps {
  scan: ScanResult;
  onInspectModule: (module: ModuleType) => void;
}

const LAYER_POSITIONS: Record<ModuleType, { x: number; y: number; label: string }> = {
  SECRET: { x: 105, y: 52, label: "Secrets" },
  CODE: { x: 105, y: 132, label: "Source AST" },
  DEPENDENCY: { x: 105, y: 212, label: "Dependencies" },
  CONFIG: { x: 435, y: 132, label: "Config & CI" },
};

export const AttackPathGraph: React.FC<AttackPathGraphProps> = ({
  scan,
  onInspectModule,
}) => {
  const [selectedCorr, setSelectedCorr] = useState<CorrelatedRisk | null>(
    scan.correlated_risks[0] ?? null
  );

  useEffect(() => {
    setSelectedCorr(scan.correlated_risks[0] ?? null);
  }, [scan.scan_id, scan.correlated_risks]);

  const countByMod = scan.counts.by_module;
  const corrIds = new Set(scan.correlated_risks.map((c) => c.correlation_id));

  const edgeColor = (active: boolean) => (active ? "#DC2626" : "#D6D5CE");

  return (
    <section className="studio-card rounded-xl p-5">
      <div className="mb-3 flex items-center justify-between">
        <h3 className="font-display text-sm font-bold text-[#141413]">
          Cross-Layer Correlation Graph
        </h3>
        <span className="font-mono text-[11px] text-[#6B6B65]">
          {scan.correlated_risks.length} compound risk
          {scan.correlated_risks.length === 1 ? "" : "s"}
        </span>
      </div>

      <div className="grid gap-4 lg:grid-cols-12">
        <div className="studio-inset overflow-hidden rounded-lg p-2 lg:col-span-7">
          <svg
            viewBox="0 0 720 264"
            className="h-56 w-full select-none"
            role="img"
            aria-label="Cross-Layer Correlation Graph"
          >
            {/* CORR-001: SECRET -> CONFIG */}
            <path
              d="M 190 52 C 270 52, 285 120, 350 124"
              fill="none"
              stroke={edgeColor(corrIds.has("CORR-001"))}
              strokeWidth={corrIds.has("CORR-001") ? 2 : 1.2}
              className={corrIds.has("CORR-001") ? "animate-dash-flow cursor-pointer" : ""}
              onClick={() => {
                const c = scan.correlated_risks.find((r) => r.correlation_id === "CORR-001");
                if (c) setSelectedCorr(c);
              }}
            />
            {/* CORR-002: CODE -> CONFIG */}
            <path
              d="M 190 132 L 350 132"
              fill="none"
              stroke={edgeColor(corrIds.has("CORR-002"))}
              strokeWidth={corrIds.has("CORR-002") ? 2 : 1.2}
              className={corrIds.has("CORR-002") ? "animate-dash-flow cursor-pointer" : ""}
              onClick={() => {
                const c = scan.correlated_risks.find((r) => r.correlation_id === "CORR-002");
                if (c) setSelectedCorr(c);
              }}
            />
            {/* CORR-003: DEPENDENCY -> CONFIG */}
            <path
              d="M 190 212 C 270 212, 285 144, 350 140"
              fill="none"
              stroke={edgeColor(corrIds.has("CORR-003"))}
              strokeWidth={corrIds.has("CORR-003") ? 2 : 1.2}
              className={corrIds.has("CORR-003") ? "animate-dash-flow cursor-pointer" : ""}
              onClick={() => {
                const c = scan.correlated_risks.find((r) => r.correlation_id === "CORR-003");
                if (c) setSelectedCorr(c);
              }}
            />
            {/* CONFIG -> RELEASE GATE */}
            <path
              d="M 520 132 L 580 132"
              fill="none"
              stroke={
                scan.decision === "BLOCKED"
                  ? "#DC2626"
                  : scan.decision === "WARNING"
                  ? "#D97706"
                  : "#0F766E"
              }
              strokeWidth="2"
              className="animate-dash-flow"
            />

            {corrIds.has("CORR-001") && (
              <g
                className="cursor-pointer"
                onClick={() => {
                  const c = scan.correlated_risks.find((r) => r.correlation_id === "CORR-001");
                  if (c) setSelectedCorr(c);
                }}
              >
                <rect x="235" y="64" width="66" height="18" rx="4" fill="#FEF2F2" stroke="#FECACA" />
                <text x="268" y="76" textAnchor="middle" fill="#B91C1C" fontSize="9.5" fontFamily="JetBrains Mono" fontWeight="600">
                  CORR-001
                </text>
              </g>
            )}
            {corrIds.has("CORR-002") && (
              <g
                className="cursor-pointer"
                onClick={() => {
                  const c = scan.correlated_risks.find((r) => r.correlation_id === "CORR-002");
                  if (c) setSelectedCorr(c);
                }}
              >
                <rect x="235" y="123" width="66" height="18" rx="4" fill="#FEF2F2" stroke="#FECACA" />
                <text x="268" y="135" textAnchor="middle" fill="#B91C1C" fontSize="9.5" fontFamily="JetBrains Mono" fontWeight="600">
                  CORR-002
                </text>
              </g>
            )}
            {corrIds.has("CORR-003") && (
              <g
                className="cursor-pointer"
                onClick={() => {
                  const c = scan.correlated_risks.find((r) => r.correlation_id === "CORR-003");
                  if (c) setSelectedCorr(c);
                }}
              >
                <rect x="235" y="182" width="66" height="18" rx="4" fill="#FEF2F2" stroke="#FECACA" />
                <text x="268" y="194" textAnchor="middle" fill="#B91C1C" fontSize="9.5" fontFamily="JetBrains Mono" fontWeight="600">
                  CORR-003
                </text>
              </g>
            )}

            {(Object.keys(LAYER_POSITIONS) as ModuleType[]).map((mod) => {
              const pos = LAYER_POSITIONS[mod];
              const count = countByMod[mod] ?? 0;
              const hasBlocking = scan.findings.some(
                (f) => f.module === mod && f.blocks_release
              );
              const stroke = hasBlocking
                ? "#DC2626"
                : count > 0
                ? "#D97706"
                : "#0F766E";
              return (
                <g
                  key={mod}
                  className="cursor-pointer"
                  onClick={() => onInspectModule(mod)}
                >
                  <rect
                    x={pos.x - 85}
                    y={pos.y - 24}
                    width="170"
                    height="48"
                    rx="9"
                    fill="#FFFFFF"
                    stroke={stroke}
                    strokeWidth="1.3"
                  />
                  <text
                    x={pos.x - 70}
                    y={pos.y + 4}
                    fill="#141413"
                    fontSize="12"
                    fontWeight="600"
                  >
                    {pos.label}
                  </text>
                  <rect
                    x={pos.x + 48}
                    y={pos.y - 10}
                    width="24"
                    height="20"
                    rx="5"
                    fill={hasBlocking ? "#FEF2F2" : "#F5F4F0"}
                  />
                  <text
                    x={pos.x + 60}
                    y={pos.y + 4}
                    textAnchor="middle"
                    fill={hasBlocking ? "#B91C1C" : "#141413"}
                    fontSize="11"
                    fontWeight="700"
                    fontFamily="JetBrains Mono"
                  >
                    {count}
                  </text>
                </g>
              );
            })}

            {/* Final Release Gate Node */}
            <rect
              x="580"
              y="102"
              width="120"
              height="60"
              rx="10"
              fill={
                scan.decision === "BLOCKED"
                  ? "#FEF2F2"
                  : scan.decision === "WARNING"
                  ? "#FFFBEB"
                  : "#ECFDF5"
              }
              stroke={
                scan.decision === "BLOCKED"
                  ? "#DC2626"
                  : scan.decision === "WARNING"
                  ? "#D97706"
                  : "#0F766E"
              }
              strokeWidth="1.6"
            />
            <text
              x="640"
              y="124"
              textAnchor="middle"
              fill="#6B6B65"
              fontSize="9.5"
              fontFamily="JetBrains Mono"
            >
              RELEASE GATE
            </text>
            <text
              x="640"
              y="146"
              textAnchor="middle"
              fill={
                scan.decision === "BLOCKED"
                  ? "#B91C1C"
                  : scan.decision === "WARNING"
                  ? "#B45309"
                  : "#065F46"
              }
              fontSize="14"
              fontWeight="700"
              fontFamily="JetBrains Mono"
            >
              {scan.decision}
            </text>
          </svg>
        </div>

        <div className="studio-inset flex flex-col justify-between rounded-lg p-4 lg:col-span-5">
          {scan.correlated_risks.length === 0 ? (
            <div className="flex h-full flex-col items-center justify-center py-6 text-center">
              <span className="rounded bg-[#ECFDF5] px-2.5 py-1 font-mono text-[11px] font-semibold text-[#065F46]">
                ZERO COMPOUND PATHS
              </span>
              <p className="mt-2 max-w-xs text-xs text-[#6B6B65]">
                No cross-layer exposures detected.
              </p>
            </div>
          ) : (
            <div className="space-y-3">
              <div className="flex flex-wrap gap-1.5">
                {scan.correlated_risks.map((risk) => {
                  const active = selectedCorr?.correlation_id === risk.correlation_id;
                  return (
                    <button
                      key={risk.correlation_id}
                      type="button"
                      onClick={() => setSelectedCorr(risk)}
                      className={`rounded-md border px-2 py-1 font-mono text-[11px] font-semibold transition ${
                        active
                          ? "border-[#DC2626] bg-[#FEF2F2] text-[#B91C1C]"
                          : "border-[#E5E4DE] bg-white text-[#6B6B65] hover:text-[#141413]"
                      }`}
                    >
                      {risk.correlation_id}
                    </button>
                  );
                })}
              </div>

              {selectedCorr && (
                <div className="space-y-2">
                  <div className="flex items-center justify-between gap-2">
                    <h4 className="text-xs font-semibold text-[#141413]">
                      {selectedCorr.title}
                    </h4>
                    <span className="rounded bg-[#FEF2F2] px-1.5 py-0.5 font-mono text-[10px] font-bold text-[#B91C1C]">
                      {selectedCorr.severity}
                    </span>
                  </div>
                  <p className="text-xs leading-relaxed text-[#6B6B65]">
                    {selectedCorr.explanation}
                  </p>
                  <div className="rounded-md border border-[#A7F3D0] bg-[#ECFDF5] px-3 py-2 text-[11px] text-[#065F46]">
                    <strong>Fix:</strong> {selectedCorr.remediation}
                  </div>
                  <div className="flex flex-wrap gap-1.5 pt-1">
                    {selectedCorr.modules_involved.map((mod) => (
                      <button
                        key={mod}
                        type="button"
                        onClick={() => onInspectModule(mod)}
                        className="inline-flex items-center gap-1 rounded border border-[#E5E4DE] bg-white px-2 py-1 font-mono text-[10px] text-[#141413] hover:border-[#0F766E]"
                      >
                        {mod}
                        <ArrowRight className="h-3 w-3" />
                      </button>
                    ))}
                  </div>
                </div>
              )}
            </div>
          )}
        </div>
      </div>
    </section>
  );
};
