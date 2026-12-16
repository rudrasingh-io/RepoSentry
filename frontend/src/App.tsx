import { lazy, Suspense, useEffect, useState } from "react";
import {
  ApiError,
  compareTwoScans,
  evaluatePolicyOnScan,
  fetchPolicies,
  fetchRecentScans,
  fetchSamples,
  fetchScanById,
  runScan,
  verifyRemediation,
} from "./api/client";
import { AttackPathGraph } from "./components/AttackPathGraph";
import { CiGateModal } from "./components/CiGateModal";
import { FindingsExplorer } from "./components/FindingsExplorer";
import { GateVerdictHero } from "./components/GateVerdictHero";
import { LandingLauncher } from "./components/LandingLauncher";
import { PolicyStudio } from "./components/PolicyStudio";
import { ScanHistoryPanel } from "./components/ScanHistoryPanel";
import { TopCommandBar, type WorkspaceTab } from "./components/TopCommandBar";
import { VerificationPanel } from "./components/VerificationPanel";
import type {
  ModuleType,
  PolicyConfig,
  RemediationAction,
  SampleRepoMeta,
  ScanResult,
  ScanSummary,
  VerificationResult,
} from "./types/reposentry";

const ChartsPanel = lazy(() =>
  import("./components/ChartsPanel").then((m) => ({ default: m.ChartsPanel }))
);

export function App() {
  const [policies, setPolicies] = useState<PolicyConfig[]>([]);
  const [samples, setSamples] = useState<SampleRepoMeta[]>([]);
  const [recentScans, setRecentScans] = useState<ScanSummary[]>([]);
  const [selectedPolicyId, setSelectedPolicyId] = useState("strict_prod");
  const [scanResult, setScanResult] = useState<ScanResult | null>(null);
  const [verification, setVerification] = useState<VerificationResult | null>(null);
  const [activeTab, setActiveTab] = useState<WorkspaceTab>("overview");
  const [moduleFocus, setModuleFocus] = useState<ModuleType | "ALL">("ALL");
  const [findingQueryFocus, setFindingQueryFocus] = useState("");
  const [showLauncher, setShowLauncher] = useState(false);
  const [showCiModal, setShowCiModal] = useState(false);
  const [isLoading, setIsLoading] = useState(false);
  const [isReevaluating, setIsReevaluating] = useState(false);
  const [isVerifying, setIsVerifying] = useState(false);
  const [lastUploadedFile, setLastUploadedFile] = useState<File | null>(null);
  const [errorCode, setErrorCode] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const refreshHistory = () => {
    fetchRecentScans()
      .then(setRecentScans)
      .catch(() => {});
  };

  useEffect(() => {
    Promise.all([fetchPolicies(), fetchSamples()])
      .then(([pols, smps]) => {
        setPolicies(pols);
        setSamples(smps);
        if (pols.length > 0 && !pols.some((p) => p.policy_id === "strict_prod")) {
          setSelectedPolicyId(pols[0].policy_id);
        }
      })
      .catch((err: Error) => setError(err.message));

    refreshHistory();
  }, []);

  const handleScanSuccess = (res: ScanResult) => {
    setScanResult(res);
    setVerification(null);
    setShowLauncher(false);
    setModuleFocus("ALL");
    setFindingQueryFocus("");
    setActiveTab("overview");
    refreshHistory();
  };

  const handleScanFile = async (file: File, skipSymlinks = false) => {
    setError(null);
    setErrorCode(null);
    setLastUploadedFile(file);
    setIsLoading(true);
    try {
      const res = await runScan({
        file,
        policyId: selectedPolicyId,
        skipSymlinks,
      });
      setLastUploadedFile(null);
      handleScanSuccess(res);
    } catch (err) {
      if (err instanceof ApiError) {
        setError(err.message);
        setErrorCode(err.errorCode ?? null);
      } else {
        setError(err instanceof Error ? err.message : "Scan failed");
      }
    } finally {
      setIsLoading(false);
    }
  };

  const handleScanSample = async (sampleId: string) => {
    setError(null);
    setErrorCode(null);
    setLastUploadedFile(null);
    setIsLoading(true);
    try {
      const res = await runScan({ sampleId, policyId: selectedPolicyId });
      handleScanSuccess(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Sample scan failed");
    } finally {
      setIsLoading(false);
    }
  };

  const handleReevaluatePolicy = async (policy: PolicyConfig) => {
    if (!scanResult) return;
    setError(null);
    setIsReevaluating(true);
    try {
      const updated = await evaluatePolicyOnScan(scanResult.scan_id, policy);
      setScanResult(updated);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Policy evaluation failed");
    } finally {
      setIsReevaluating(false);
    }
  };

  const handleVerifyFile = async (file: File) => {
    if (!scanResult) return;
    setError(null);
    setIsVerifying(true);
    try {
      const diff = await verifyRemediation({ baselineScanId: scanResult.scan_id, file });
      setVerification(diff);
      refreshHistory();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Verification failed");
    } finally {
      setIsVerifying(false);
    }
  };

  const handleVerifySample = async (sampleId: string) => {
    if (!scanResult) return;
    setError(null);
    setIsVerifying(true);
    try {
      const diff = await verifyRemediation({ baselineScanId: scanResult.scan_id, sampleId });
      setVerification(diff);
      refreshHistory();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Verification failed");
    } finally {
      setIsVerifying(false);
    }
  };

  const handleLoadHistoricalScan = async (scanId: string) => {
    setError(null);
    setIsLoading(true);
    try {
      const res = await fetchScanById(scanId);
      handleScanSuccess(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load scan");
    } finally {
      setIsLoading(false);
    }
  };

  const handleCompareHistorical = async (baselineId: string, verifiedId: string) => {
    setError(null);
    setIsVerifying(true);
    try {
      const [baseScan, diff] = await Promise.all([
        fetchScanById(baselineId),
        compareTwoScans(baselineId, verifiedId),
      ]);
      setScanResult(baseScan);
      setVerification(diff);
      setActiveTab("verify");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Scan comparison failed");
    } finally {
      setIsVerifying(false);
    }
  };

  const jumpToModule = (mod: ModuleType) => {
    setModuleFocus(mod);
    setFindingQueryFocus("");
    setActiveTab("findings");
  };

  const jumpToAction = (action: RemediationAction) => {
    setModuleFocus("ALL");
    setFindingQueryFocus(action.rule_id);
    setActiveTab("findings");
  };

  return (
    <div className="min-h-screen bg-[#F5F4F0] text-[#141413]">
      <TopCommandBar
        activeTab={activeTab}
        onSelectTab={setActiveTab}
        scan={scanResult}
        showLauncher={showLauncher}
        onToggleLauncher={() => setShowLauncher((v) => !v)}
        onOpenCiModal={() => setShowCiModal(true)}
      />

      <main className="mx-auto max-w-[1280px] space-y-5 px-5 py-6 sm:px-8">
        {error && (
          <div
            role="alert"
            className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-[#FECACA] bg-[#FEF2F2] px-4 py-3 text-xs text-[#B91C1C]"
          >
            <span>{error}</span>
            {errorCode === "ZIP_SYMLINK_REJECTED" && lastUploadedFile && (
              <button
                type="button"
                disabled={isLoading}
                onClick={() => handleScanFile(lastUploadedFile, true)}
                className="rounded-md border border-[#B91C1C] bg-white px-3 py-1.5 text-[11px] font-semibold text-[#B91C1C] transition hover:bg-[#FEE2E2] disabled:opacity-50"
              >
                {isLoading ? "Re-scanning..." : "Skip symlinks & re-scan"}
              </button>
            )}
          </div>
        )}

        {(!scanResult || showLauncher) && activeTab !== "history" && (
          <LandingLauncher
            policies={policies}
            samples={samples}
            selectedPolicyId={selectedPolicyId}
            onSelectPolicy={setSelectedPolicyId}
            onScanFile={handleScanFile}
            onScanSample={handleScanSample}
            isLoading={isLoading}
            compact={Boolean(scanResult)}
          />
        )}

        {activeTab === "history" && (
          <ScanHistoryPanel
            scans={recentScans}
            onLoadScan={handleLoadHistoricalScan}
            onCompareScans={handleCompareHistorical}
            onRefresh={refreshHistory}
          />
        )}

        {scanResult && activeTab === "overview" && (
          <>
            <GateVerdictHero
              scan={scanResult}
              policies={policies}
              onSwitchPolicy={handleReevaluatePolicy}
              onJumpToModule={jumpToModule}
              onJumpToAction={jumpToAction}
              isReevaluating={isReevaluating}
            />
            <AttackPathGraph scan={scanResult} onInspectModule={jumpToModule} />
            <Suspense
              fallback={
                <div className="studio-card rounded-xl p-5 font-mono text-xs text-[#6B6B65]">
                  Loading risk charts...
                </div>
              }
            >
              <ChartsPanel scan={scanResult} />
            </Suspense>
          </>
        )}

        {scanResult && activeTab === "findings" && (
          <FindingsExplorer
            findings={scanResult.findings}
            initialModuleFilter={moduleFocus}
            initialQuery={findingQueryFocus}
          />
        )}

        {scanResult && activeTab === "policy" && (
          <PolicyStudio
            scan={scanResult}
            policies={policies}
            onEvaluatePolicy={handleReevaluatePolicy}
            isEvaluating={isReevaluating}
          />
        )}

        {scanResult && activeTab === "verify" && (
          <VerificationPanel
            baselineScan={scanResult}
            samples={samples}
            verification={verification}
            onVerifyFile={handleVerifyFile}
            onVerifySample={handleVerifySample}
            isVerifying={isVerifying}
          />
        )}
      </main>

      {showCiModal && scanResult && (
        <CiGateModal
          policyId={scanResult.policy_id}
          onClose={() => setShowCiModal(false)}
        />
      )}
    </div>
  );
}

export default App;
