import React from "react";
import { Plus, Terminal } from "lucide-react";
import { RepoSentryLogo } from "./RepoSentryLogo";
import type { ScanResult } from "../types/reposentry";

export type WorkspaceTab =
  | "overview"
  | "findings"
  | "policy"
  | "verify"
  | "history";

interface TopCommandBarProps {
  activeTab: WorkspaceTab;
  onSelectTab: (tab: WorkspaceTab) => void;
  scan: ScanResult | null;
  showLauncher: boolean;
  onToggleLauncher: () => void;
  onOpenCiModal: () => void;
}

export const TopCommandBar: React.FC<TopCommandBarProps> = ({
  activeTab,
  onSelectTab,
  scan,
  showLauncher,
  onToggleLauncher,
  onOpenCiModal,
}) => {
  const navItems: {
    id: WorkspaceTab;
    label: string;
    badge?: number;
    disabled?: boolean;
  }[] = [
    { id: "overview", label: "Overview", disabled: !scan },
    {
      id: "findings",
      label: "Findings",
      badge: scan ? scan.findings.length : undefined,
      disabled: !scan,
    },
    { id: "policy", label: "Policies", disabled: !scan },
    { id: "verify", label: "Verify", disabled: !scan },
    { id: "history", label: "Audit Log" },
  ];

  return (
    <header className="sticky top-0 z-30 border-b border-[#E5E4DE] bg-white/95 backdrop-blur-sm">
      <div className="mx-auto flex max-w-[1280px] flex-wrap items-center justify-between gap-2 px-4 py-0 sm:px-6 lg:px-8">
        <div className="flex items-center gap-3 lg:gap-7">
          <div className="flex items-center gap-2.5 py-3.5 text-[#141413]">
            <RepoSentryLogo className="h-6 w-6 shrink-0" />
            <span className="font-display text-base font-bold tracking-tight">
              RepoSentry
            </span>
          </div>

          <nav className="flex items-center gap-0.5 overflow-x-auto sm:gap-1.5">
            {navItems.map((item) => {
              const isActive = activeTab === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  disabled={item.disabled}
                  onClick={() => onSelectTab(item.id)}
                  className={`relative inline-flex items-center gap-1.5 whitespace-nowrap px-2.5 py-4 text-xs font-medium transition sm:px-3 ${
                    isActive
                      ? "text-[#141413]"
                      : "text-[#6B6B65] hover:text-[#141413] disabled:cursor-not-allowed disabled:opacity-35"
                  }`}
                >
                  <span>{item.label}</span>
                  {item.badge !== undefined && (
                    <span className="rounded-full bg-[#F5F4F0] px-1.5 py-0.5 font-mono text-[10px] font-medium text-[#141413]">
                      {item.badge}
                    </span>
                  )}
                  {isActive && (
                    <span className="absolute inset-x-2 bottom-0 h-[2px] bg-[#141413]" />
                  )}
                </button>
              );
            })}
          </nav>
        </div>

        <div className="flex shrink-0 items-center gap-2">
          {scan && (
            <>
              <button
                type="button"
                onClick={onOpenCiModal}
                className="hidden items-center gap-1.5 whitespace-nowrap rounded-lg border border-[#E5E4DE] bg-[#FAFAF8] px-3 py-1.5 font-mono text-[11px] font-medium text-[#141413] transition hover:border-[#C9C8BF] lg:inline-flex"
              >
                <Terminal className="h-3.5 w-3.5 text-[#0F766E]" />
                CI Gate
              </button>
              <button
                type="button"
                onClick={onToggleLauncher}
                className="inline-flex items-center gap-1.5 whitespace-nowrap rounded-lg bg-[#0F766E] px-3 py-1.5 text-xs font-semibold text-white transition hover:bg-[#115E59]"
              >
                <Plus className="h-3.5 w-3.5" />
                {showLauncher ? "Close" : "New Scan"}
              </button>
            </>
          )}
        </div>
      </div>
    </header>
  );
};
