import React, { useState } from "react";
import { Check, Copy, X } from "lucide-react";

interface CiGateModalProps {
  policyId: string;
  onClose: () => void;
}

export const CiGateModal: React.FC<CiGateModalProps> = ({ policyId, onClose }) => {
  const [copied, setCopied] = useState(false);

  const workflowYaml = `name: RepoSentry Release Gate
on: [pull_request, push]

jobs:
  release-gate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@b4ffde65f46336ab88eb53be808477a3936bae11
      - name: Archive repository
        run: git archive --format=zip -o repo.zip HEAD
      - name: Evaluate RepoSentry Policy (${policyId})
        run: |
          DECISION=$(curl -sS -F "file=@repo.zip" -F "policy_id=${policyId}" \\
            http://localhost:8000/api/scans | jq -r '.decision')
          echo "RepoSentry Verdict: $DECISION"
          test "$DECISION" != "BLOCKED"`;

  const handleCopy = () => {
    navigator.clipboard?.writeText(workflowYaml);
    setCopied(true);
    setTimeout(() => setCopied(false), 1200);
  };

  return (
    <div
      role="dialog"
      aria-label="CI Gate Integration Snippet"
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/30 p-4 backdrop-blur-[1px]"
    >
      <div className="studio-card w-full max-w-xl rounded-xl p-5 space-y-3">
        <div className="flex items-center justify-between">
          <h3 className="font-display text-sm font-bold text-[#141413]">
            GitHub Actions Gate Snippet
          </h3>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close CI modal"
            className="rounded p-1 text-[#6B6B65] hover:bg-[#F5F4F0] hover:text-[#141413]"
          >
            <X className="h-4 w-4" />
          </button>
        </div>
        <pre className="overflow-x-auto rounded-lg bg-[#141413] p-4 font-mono text-[11px] leading-relaxed text-[#F8FAFC]">
          {workflowYaml}
        </pre>
        <div className="flex justify-end">
          <button
            type="button"
            onClick={handleCopy}
            className="inline-flex items-center gap-1.5 rounded-lg bg-[#0F766E] px-3.5 py-2 text-xs font-semibold text-white hover:bg-[#115E59]"
          >
            {copied ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
            {copied ? "Copied" : "Copy Workflow YAML"}
          </button>
        </div>
      </div>
    </div>
  );
};
