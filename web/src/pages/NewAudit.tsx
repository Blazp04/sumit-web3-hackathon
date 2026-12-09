import { AnimatePresence, motion } from "motion/react";
import { ArrowLeft, FileCode2, Play, Upload } from "lucide-react";
import { useEffect, useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { Choice, FileDrop, Step, type Upload as UploadFile } from "../components/form";
import { Button, CodeBlock, ErrorNote, Skeleton, cx } from "../components/ui";
import { api, useApi, type RunMode, type Sample, type SystemInfo } from "../lib/api";
import { useDemoMode } from "../lib/mode";


export default function NewAudit() {
  const nav = useNavigate();
  // The sample contracts and their scripted playbook are the demo's. In production an audit starts from an upload.
  const { demo } = useDemoMode();
  const samples = useApi<Sample[]>(demo ? "/api/samples" : null);
  const sys = useApi<SystemInfo>("/api/system");
  const [source, setSource] = useState<string>(demo ? "community-vault" : "upload"); // sample id or "upload"
  const [contracts, setContracts] = useState<UploadFile[]>([]);
  const [tests, setTests] = useState<UploadFile[]>([]);
  const [mode, setMode] = useState<RunMode | null>(null);
  const [depth, setDepth] = useState<"quick" | "standard">("quick");
  const [rounds, setRounds] = useState(3);
  const [showSource, setShowSource] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const sample = samples.data?.find((s) => s.id === source) ?? null;
  const aiReady = !!sys.data?.ai.configured;
  const playbook = demo && !!sample?.has_playbook;
  const available: Record<RunMode, boolean> = { ai: aiReady, scripted: playbook, tools: true };

  // Pick the richest mode that can actually run, and move off a mode that stops being available.
  useEffect(() => {
    if (!sys.data || (demo && !samples.data)) return;
    if (mode === null || !available[mode]) setMode(aiReady ? "ai" : playbook ? "scripted" : "tools");
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [sys.data, samples.data, source]);

  const acc = sys.data?.acceptance;
  const std = { fuzz: acc?.fuzzing?.budget_seconds ?? 60, myth: acc?.mythril?.timeout_seconds ?? 120 };
  const ready = mode !== null && (source !== "upload" || contracts.length > 0);

  async function start() {
    if (!mode) return;
    setBusy(true);
    setError(null);
    try {
      const body = source === "upload" ? { contracts, tests, mode, depth, max_iterations: rounds } : { sample: source, mode, depth, max_iterations: rounds };
      const res = await api.post<{ run_id: string }>("/api/runs", body);
      nav(`/audits/${res.run_id}`);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
      setBusy(false);
    }
  }

  return (
    <div className="mx-auto max-w-[860px]">
      <Link to="/audits" className="mb-4 inline-flex items-center gap-1.5 text-[13px] text-muted hover:text-ink">
        <ArrowLeft size={14} /> Audits
      </Link>
      <div className="label-micro mb-1.5">New audit</div>
      <h1 className="text-[24px] leading-8 font-medium tracking-[-0.02em]">Put a contract under attack</h1>
      <p className="mt-1 mb-8 text-[13.5px] text-muted">The contract is built, deployed and attacked on a local sandbox chain. Nothing leaves this machine except calls to the model when AI agents are on.</p>

      <Step n={1} title="Contract">
        {!demo ? null : !samples.data ? (
          <div className="grid grid-cols-3 gap-3">{[0, 1, 2].map((i) => <Skeleton key={i} className="h-[104px] rounded-xl" />)}</div>
        ) : (
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
            {samples.data.map((s) => (
              <Choice key={s.id} selected={source === s.id} onClick={() => setSource(s.id)} title={s.name} tag="Sample">
                {s.summary} {s.note}
              </Choice>
            ))}
            <Choice selected={source === "upload"} onClick={() => setSource("upload")} title="Your own contract" tag="Upload" icon={<Upload size={15} />}>
              One or more Solidity files, with optional Foundry tests of the intended behaviour.
            </Choice>
          </div>
        )}
        <AnimatePresence initial={false} mode="wait">
          {source === "upload" ? (
            <motion.div key="up" initial={{ opacity: 0, y: 6 }} animate={{ opacity: 1, y: 0 }} exit={{ opacity: 0 }} className={cx("grid grid-cols-1 gap-3 sm:grid-cols-2", demo && "mt-4")}>
              <FileDrop label="Contracts" hint="Vault.sol" files={contracts} onChange={setContracts} required />
              <FileDrop label="Intended-behaviour tests" hint="Vault.t.sol, optional" files={tests} onChange={setTests} />
            </motion.div>
          ) : sample ? (
            <motion.div key={sample.id} initial={{ opacity: 0 }} animate={{ opacity: 1 }} exit={{ opacity: 0 }} className="mt-3">
              <button onClick={() => setShowSource((v) => !v)} className="inline-flex items-center gap-1.5 text-[12.5px] text-muted hover:text-ink">
                <FileCode2 size={13} /> {showSource ? "Hide" : "View"} {sample.file} · {sample.lines} lines{sample.has_tests ? " · intended-behaviour tests included" : ""}
              </button>
              {showSource && <div className="mt-3"><CodeBlock code={sample.source} maxHeight={300} /></div>}
            </motion.div>
          ) : null}
        </AnimatePresence>
      </Step>

      <Step n={2} title="Who does the work">
        <div className={cx("grid grid-cols-1 gap-3", demo ? "sm:grid-cols-3" : "sm:grid-cols-2")}>
          <Choice
            selected={mode === "ai"} disabled={!aiReady} onClick={() => setMode("ai")} title="AI agents"
            note={!aiReady ? "Set ANTHROPIC_API_KEY on the server to enable" : undefined}
          >
            Claude audits the contract, proves each finding with a test, fixes the source and re-audits the fix.
          </Choice>
          {demo && (
            <Choice
              selected={mode === "scripted"} disabled={!playbook} onClick={() => setMode("scripted")} title="Scripted playbook"
              note={!playbook ? "Only for the CommunityVault sample" : undefined}
            >
              Agent steps written in advance for this sample. Every build, tool run, test and evidence check is real. No API key.
            </Choice>
          )}
          <Choice selected={mode === "tools"} onClick={() => setMode("tools")} title="Tools only">
            Slither, Mythril and your tests. Results are listed as suspected: nothing is validated or fixed.
          </Choice>
        </div>
      </Step>

      <Step n={3} title="How deep">
        <div className="flex flex-wrap items-center gap-x-8 gap-y-4">
          <div className="inline-flex rounded-lg border border-line-strong bg-surface p-0.5">
            {(["quick", "standard"] as const).map((d) => (
              <button
                key={d} onClick={() => setDepth(d)}
                className={cx("relative h-8 rounded-md px-3.5 text-[13px] font-medium transition-colors", depth === d ? "text-on-ink" : "text-muted hover:text-ink")}
              >
                {depth === d && <motion.span layoutId="depth" className="absolute inset-0 rounded-md bg-ink" transition={{ type: "spring", stiffness: 500, damping: 36 }} />}
                <span className="relative">{d === "quick" ? "Quick" : "Standard"}</span>
              </button>
            ))}
          </div>
          <span className="text-[13px] text-muted">
            {depth === "quick" ? `Fuzzing 10s and Mythril 30s per version.${demo ? " About two minutes for a sample." : ""}` : `Fuzzing ${std.fuzz}s and Mythril ${std.myth}s per version, from config/acceptance.yaml.`}
          </span>
        </div>
        {mode !== "tools" && (
          <label className="mt-4 flex items-center gap-3 text-[13px] text-muted">
            Stop after
            <select value={rounds} onChange={(e) => setRounds(Number(e.target.value))} className="h-8 rounded-lg border border-line-strong bg-surface px-2 text-[13px] text-ink">
              {[1, 2, 3, 4, 5].map((n) => <option key={n} value={n}>{n}</option>)}
            </select>
            remediation {rounds === 1 ? "round" : "rounds"} if the criteria are still not met
          </label>
        )}
      </Step>

      {error && <div className="mb-5"><ErrorNote>{error}</ErrorNote></div>}
      <div className="flex items-center gap-4 border-t border-line pt-6">
        <Button variant="primary" onClick={start} disabled={!ready || busy} icon={<Play size={14} fill="currentColor" />} className="h-10 px-5">
          {busy ? "Starting" : "Start audit"}
        </Button>
        <span className="text-[12.5px] text-muted">
          {source === "upload" && contracts.length === 0 ? "Add at least one Solidity file to start." : "You will see the audit live as it runs."}
        </span>
      </div>
    </div>
  );
}
