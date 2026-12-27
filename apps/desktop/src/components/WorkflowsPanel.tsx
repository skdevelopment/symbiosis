import { useEffect, useMemo, useRef, useState } from "react";
import { Play, Plus, Tag, CheckCircle2, X, AlertTriangle } from "lucide-react";
import type {
  CreateWorkflowRequest,
  ExecutionSurface,
  RiskTier,
  WorkflowDefinition,
} from "../types";

interface WorkflowsPanelProps {
  workflows: WorkflowDefinition[];
  onCreateWorkflow: (req: CreateWorkflowRequest) => Promise<void>;
  onTriggerWorkflow: (wf: WorkflowDefinition) => Promise<void>;
  isLight: boolean;
}

export function WorkflowsPanel({
  workflows,
  onCreateWorkflow,
  onTriggerWorkflow,
  isLight,
}: WorkflowsPanelProps) {
  const [selectedTag, setSelectedTag] = useState<string>("all");
  const [creating, setCreating] = useState(false);
  const [name, setName] = useState("");
  const [voiceTrigger, setVoiceTrigger] = useState("");
  const [tagsRaw, setTagsRaw] = useState("voice, custom");
  const [stepsRaw, setStepsRaw] = useState("Observe active window\nExecute bounded action");
  const [surface, setSurface] = useState<ExecutionSurface>("foreground_primary");
  const [maxRiskTier, setMaxRiskTier] = useState<RiskTier>("standard");
  const [scopeSummary, setScopeSummary] = useState("Active app · bounded by user ScopeGuard");
  const [saving, setSaving] = useState(false);
  const [lastTriggeredId, setLastTriggeredId] = useState<string | null>(null);
  const [workflowError, setWorkflowError] = useState<string | null>(null);
  const triggerTimerRef = useRef<number | null>(null);

  useEffect(() => {
    return () => {
      if (triggerTimerRef.current !== null) {
        window.clearTimeout(triggerTimerRef.current);
      }
    };
  }, []);

  const muted = isLight ? "text-slate-600" : "text-zinc-400";
  const cardBg = isLight
    ? "bg-slate-900/[0.04] border-slate-900/10"
    : "bg-white/[0.03] border-white/10";
  const inputCls = isLight
    ? "bg-white/70 border-slate-900/15 text-slate-900"
    : "bg-black/25 border-white/15 text-zinc-100";

  const allTags = useMemo(() => {
    const set = new Set<string>();
    for (const wf of workflows) {
      for (const tag of wf.tags) set.add(tag);
    }
    return ["all", ...Array.from(set).sort()];
  }, [workflows]);

  const filtered = useMemo(() => {
    if (selectedTag === "all") return workflows;
    return workflows.filter((wf) => wf.tags.includes(selectedTag));
  }, [workflows, selectedTag]);

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    const steps = stepsRaw
      .split("\n")
      .map((s) => s.trim())
      .filter(Boolean);
    if (!name.trim() || !voiceTrigger.trim() || steps.length === 0) return;

    setSaving(true);
    setWorkflowError(null);
    try {
      await onCreateWorkflow({
        name: name.trim(),
        voice_trigger: voiceTrigger.trim(),
        tags: tagsRaw
          .split(",")
          .map((t) => t.trim())
          .filter(Boolean),
        steps,
        surface,
        max_risk_tier: maxRiskTier,
        scope_summary: scopeSummary.trim() || "User-scoped desktop workflow",
      });
      setName("");
      setVoiceTrigger("");
      setCreating(false);
    } catch (err) {
      setWorkflowError(err instanceof Error ? err.message : String(err));
    } finally {
      setSaving(false);
    }
  };

  const handleRun = async (wf: WorkflowDefinition) => {
    setWorkflowError(null);
    try {
      setLastTriggeredId(wf.id);
      await onTriggerWorkflow(wf);
      if (triggerTimerRef.current !== null) {
        window.clearTimeout(triggerTimerRef.current);
      }
      triggerTimerRef.current = window.setTimeout(() => {
        triggerTimerRef.current = null;
        setLastTriggeredId((cur) => (cur === wf.id ? null : cur));
      }, 2400);
    } catch (err) {
      setLastTriggeredId(null);
      setWorkflowError(err instanceof Error ? err.message : String(err));
    }
  };

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h2 className="text-lg font-semibold tracking-tight">Workflows Studio</h2>
          <p className={`text-sm ${muted}`}>
            Create, tag, inspect, and trigger voice-callable desktop routines bound to user-origin{" "}
            <code>ScopeGuard</code> rules and sealed confirmations.
          </p>
        </div>

        <button
          type="button"
          onClick={() => setCreating((v) => !v)}
          className="flex items-center gap-1.5 rounded-full px-3.5 py-1.5 text-xs font-medium transition"
          style={{
            backgroundColor: "rgba(var(--lg-accent-rgb), 0.16)",
            color: "var(--lg-accent-ink)",
          }}
        >
          {creating ? <X className="h-3.5 w-3.5" /> : <Plus className="h-3.5 w-3.5" />}
          {creating ? "Cancel" : "New Workflow"}
        </button>
      </div>

      {workflowError && (
        <div
          role="alert"
          className={`flex items-center gap-2 rounded-xl border px-3.5 py-2 text-xs ${
            isLight
              ? "border-rose-500/35 bg-rose-500/15 text-rose-800"
              : "border-rose-500/35 bg-rose-500/15 text-rose-300"
          }`}
        >
          <AlertTriangle className="h-3.5 w-3.5 shrink-0" />
          <span>{workflowError}</span>
        </div>
      )}

      {/* Create Workflow Form */}
      {creating && (
        <form onSubmit={handleCreate} className={`rounded-2xl border p-5 space-y-4 ${cardBg}`}>
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <label className="space-y-1 text-xs">
              <span className={muted}>Workflow Name</span>
              <input
                type="text"
                required
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder="Release Readiness Sweep"
                className={`w-full rounded-xl border px-3 py-2 text-xs outline-none ${inputCls}`}
              />
            </label>
            <label className="space-y-1 text-xs">
              <span className={muted}>Voice Trigger Phrase</span>
              <input
                type="text"
                required
                value={voiceTrigger}
                onChange={(e) => setVoiceTrigger(e.target.value)}
                placeholder="Symbiosis, check release readiness"
                className={`w-full rounded-xl border px-3 py-2 text-xs outline-none ${inputCls}`}
              />
            </label>
          </div>

          <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
            <label className="space-y-1 text-xs">
              <span className={muted}>Tags (comma-separated)</span>
              <input
                type="text"
                value={tagsRaw}
                onChange={(e) => setTagsRaw(e.target.value)}
                className={`w-full rounded-xl border px-3 py-2 text-xs outline-none ${inputCls}`}
              />
            </label>
            <label className="space-y-1 text-xs">
              <span className={muted}>Execution Surface</span>
              <select
                value={surface}
                onChange={(e) => setSurface(e.target.value as ExecutionSurface)}
                className={`w-full rounded-xl border px-3 py-2 text-xs outline-none ${inputCls}`}
              >
                <option value="foreground_primary">Foreground Primary</option>
                <option value="background_best_effort">Background Best-Effort</option>
              </select>
            </label>
            <label className="space-y-1 text-xs">
              <span className={muted}>Max Risk Tier</span>
              <select
                value={maxRiskTier}
                onChange={(e) => setMaxRiskTier(e.target.value as RiskTier)}
                className={`w-full rounded-xl border px-3 py-2 text-xs outline-none ${inputCls}`}
              >
                <option value="read_only">Read-Only</option>
                <option value="standard">Standard</option>
                <option value="consequential">Consequential (requires approval pill)</option>
              </select>
            </label>
          </div>

          <label className="block space-y-1 text-xs">
            <span className={muted}>Scope Summary</span>
            <input
              type="text"
              value={scopeSummary}
              onChange={(e) => setScopeSummary(e.target.value)}
              className={`w-full rounded-xl border px-3 py-2 text-xs outline-none ${inputCls}`}
            />
          </label>

          <label className="block space-y-1 text-xs">
            <span className={muted}>Steps (one per line)</span>
            <textarea
              rows={3}
              value={stepsRaw}
              onChange={(e) => setStepsRaw(e.target.value)}
              className={`w-full rounded-xl border px-3 py-2 text-xs font-mono outline-none ${inputCls}`}
            />
          </label>

          <div className="flex justify-end">
            <button
              type="submit"
              disabled={saving}
              className="rounded-full px-4 py-1.5 text-xs font-semibold transition disabled:opacity-50"
              style={{
                backgroundColor: "var(--lg-accent)",
                color: "#090D16",
              }}
            >
              {saving ? "Saving..." : "Save Workflow"}
            </button>
          </div>
        </form>
      )}

      {/* Tag Filter Pills */}
      <div className="flex flex-wrap items-center gap-1.5">
        {allTags.map((tag) => {
          const active = tag === selectedTag;
          return (
            <button
              key={tag}
              type="button"
              onClick={() => setSelectedTag(tag)}
              className="flex items-center gap-1 rounded-full border border-current/10 px-3 py-1 text-xs font-medium transition"
              style={
                active
                  ? {
                      borderColor: "var(--lg-accent)",
                      backgroundColor: "rgba(var(--lg-accent-rgb), 0.15)",
                      color: "var(--lg-accent-ink)",
                    }
                  : undefined
              }
            >
              <Tag className="h-3 w-3 opacity-70" />
              {tag}
            </button>
          );
        })}
      </div>

      {/* Workflow Cards */}
      <div className="space-y-3">
        {filtered.map((wf) => (
          <div key={wf.id} className={`rounded-2xl border p-4 space-y-3 ${cardBg}`}>
            <div className="flex flex-col justify-between gap-3 sm:flex-row sm:items-start">
              <div className="space-y-1">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="text-sm font-semibold">{wf.name}</span>
                  <span
                    className="rounded-full px-2 py-0.5 text-[10px] font-medium"
                    style={{
                      backgroundColor: "rgba(var(--lg-accent-rgb), 0.16)",
                      color: "var(--lg-accent)",
                    }}
                  >
                    {wf.steps.length} steps
                  </span>
                  {wf.tags.map((t) => (
                    <span
                      key={t}
                      className="rounded-full bg-current/[0.06] px-2 py-0.5 text-[10px] opacity-80"
                    >
                      #{t}
                    </span>
                  ))}
                </div>
                <div className="text-xs italic opacity-90">&ldquo;{wf.voice_trigger}&rdquo;</div>
                <div className={`text-xs ${muted}`}>{wf.scope_summary}</div>
              </div>

              <button
                type="button"
                onClick={() => void handleRun(wf)}
                className="flex items-center gap-1.5 self-start rounded-full border border-current/15 px-3.5 py-1.5 text-xs font-medium transition hover:opacity-90"
                style={{ color: "var(--lg-accent-ink)" }}
              >
                {lastTriggeredId === wf.id ? (
                  <>
                    <CheckCircle2 className="h-3.5 w-3.5" />
                    Dispatched
                  </>
                ) : (
                  <>
                    <Play className="h-3 w-3" />
                    Trigger Voice Routine
                  </>
                )}
              </button>
            </div>

            <ol className={`list-decimal pl-5 text-xs space-y-0.5 ${muted}`}>
              {wf.steps.map((step, i) => (
                <li key={i}>{step}</li>
              ))}
            </ol>
          </div>
        ))}
      </div>
    </div>
  );
}
