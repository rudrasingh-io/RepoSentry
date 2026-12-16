import React from "react";
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import type { ScanResult, Severity } from "../types/reposentry";

interface ChartsPanelProps {
  scan: ScanResult;
}

const SEVERITY_COLORS: Record<Severity, string> = {
  CRITICAL: "#DC2626",
  HIGH: "#EA580C",
  MEDIUM: "#D97706",
  LOW: "#0F766E",
  INFO: "#8C8C84",
};

export const ChartsPanel: React.FC<ChartsPanelProps> = ({ scan }) => {
  const severityOrder: Severity[] = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"];
  const severityData = severityOrder.map((sev) => ({
    name: sev,
    count: scan.counts.by_severity[sev] ?? 0,
  }));

  const owaspMap = new Map<string, number>();
  for (const f of scan.findings) {
    const label =
      f.owasp_category.split(":")[0] +
      " · " +
      f.owasp_category.split("-").slice(1).join("-");
    owaspMap.set(label, (owaspMap.get(label) ?? 0) + 1);
  }
  const owaspData = Array.from(owaspMap.entries())
    .map(([category, count]) => ({ category, count }))
    .sort((a, b) => b.count - a.count)
    .slice(0, 6);

  return (
    <section className="grid gap-4 lg:grid-cols-2">
      <div className="studio-card rounded-xl p-5">
        <div className="mb-3 flex items-center justify-between">
          <h3 className="font-display text-sm font-bold text-[#141413]">
            Severity Breakdown
          </h3>
          <span className="font-mono text-[11px] text-[#6B6B65]">
            {scan.findings.length} total
          </span>
        </div>
        <div className="h-52 w-full">
          <ResponsiveContainer width="100%" height="100%">
            <BarChart data={severityData} margin={{ top: 8, right: 12, left: -18, bottom: 0 }}>
              <CartesianGrid strokeDasharray="3 3" stroke="#E5E4DE" />
              <XAxis dataKey="name" tick={{ fill: "#6B6B65", fontSize: 11 }} />
              <YAxis allowDecimals={false} tick={{ fill: "#6B6B65", fontSize: 11 }} />
              <Tooltip
                cursor={{ fill: "#F5F4F0" }}
                contentStyle={{
                  backgroundColor: "#FFFFFF",
                  borderColor: "#E5E4DE",
                  borderRadius: "8px",
                  color: "#141413",
                  fontSize: "12px",
                }}
              />
              <Bar dataKey="count" radius={[5, 5, 0, 0]}>
                {severityData.map((entry) => (
                  <Cell key={entry.name} fill={SEVERITY_COLORS[entry.name as Severity]} />
                ))}
              </Bar>
            </BarChart>
          </ResponsiveContainer>
        </div>
      </div>

      <div className="studio-card rounded-xl p-5">
        <div className="mb-3 flex items-center justify-between">
          <h3 className="font-display text-sm font-bold text-[#141413]">
            OWASP Control Exposure
          </h3>
          <span className="font-mono text-[11px] text-[#6B6B65]">CWE mapped</span>
        </div>
        {owaspData.length === 0 ? (
          <div className="studio-inset flex h-52 items-center justify-center rounded-lg text-xs text-[#0F766E]">
            No OWASP control exposures detected.
          </div>
        ) : (
          <div className="h-52 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart
                data={owaspData}
                layout="vertical"
                margin={{ top: 4, right: 16, left: 10, bottom: 0 }}
              >
                <CartesianGrid strokeDasharray="3 3" stroke="#E5E4DE" />
                <XAxis type="number" allowDecimals={false} tick={{ fill: "#6B6B65", fontSize: 11 }} />
                <YAxis
                  type="category"
                  dataKey="category"
                  width={165}
                  tick={{ fill: "#141413", fontSize: 10 }}
                />
                <Tooltip
                  cursor={{ fill: "#F5F4F0" }}
                  contentStyle={{
                    backgroundColor: "#FFFFFF",
                    borderColor: "#E5E4DE",
                    borderRadius: "8px",
                    color: "#141413",
                    fontSize: "12px",
                  }}
                />
                <Bar dataKey="count" fill="#0F766E" radius={[0, 5, 5, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        )}
      </div>
    </section>
  );
};
