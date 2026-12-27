import { useState } from "react";
import { Mic, Play, Plus, Sparkles } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Card,
  CardAction,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
  DialogTrigger,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import type { CreateWorkflowRequest, WorkflowDefinition } from "../types";

export interface RoutinesPanelProps {
  workflows: WorkflowDefinition[];
  onCreateWorkflow: (req: CreateWorkflowRequest) => Promise<void>;
  onRunWorkflow: (wf: WorkflowDefinition) => Promise<void>;
}

export function RoutinesPanel({
  workflows,
  onCreateWorkflow,
  onRunWorkflow,
}: RoutinesPanelProps) {
  const [open, setOpen] = useState(false);
  const [name, setName] = useState("");
  const [voiceTrigger, setVoiceTrigger] = useState("");
  const [stepsText, setStepsText] = useState("");
  const [runningId, setRunningId] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!name.trim() || !voiceTrigger.trim()) return;
    setSaving(true);
    try {
      const steps = stepsText
        .split("\n")
        .map((line) => line.trim())
        .filter(Boolean);
      await onCreateWorkflow({
        name: name.trim(),
        voice_trigger: voiceTrigger.trim(),
        tags: ["custom"],
        steps: steps.length > 0 ? steps : [voiceTrigger.trim()],
        surface: "foreground_primary",
        max_risk_tier: "standard",
        scope_summary: "Custom voice routine",
      });
      setName("");
      setVoiceTrigger("");
      setStepsText("");
      setOpen(false);
    } finally {
      setSaving(false);
    }
  };

  return (
    <div className="flex flex-col gap-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-lg font-semibold tracking-tight">Routines</h2>
          <p className="text-sm text-muted-foreground">
            Save multi-step tasks you can trigger with a single phrase or click.
          </p>
        </div>

        <Dialog open={open} onOpenChange={setOpen}>
          <DialogTrigger
            render={
              <Button type="button" size="sm" className="gap-1.5" />
            }
          >
            <Plus className="h-4 w-4" />
            New Routine
          </DialogTrigger>
          <DialogContent>
            <DialogHeader>
              <DialogTitle>Create a Routine</DialogTitle>
              <DialogDescription>
                Give it a name, a phrase you want to say, and what Symbiosis should do.
              </DialogDescription>
            </DialogHeader>
            <form onSubmit={(e) => void handleCreate(e)} className="flex flex-col gap-3.5">
              <div className="flex flex-col gap-1.5">
                <label className="text-xs font-medium">Routine name</label>
                <Input
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  placeholder="e.g. Morning Mail Check"
                  required
                />
              </div>
              <div className="flex flex-col gap-1.5">
                <label className="text-xs font-medium">Say this to run it</label>
                <Input
                  value={voiceTrigger}
                  onChange={(e) => setVoiceTrigger(e.target.value)}
                  placeholder="e.g. Check my unread messages"
                  required
                />
              </div>
              <div className="flex flex-col gap-1.5">
                <label className="text-xs font-medium">Steps (one per line)</label>
                <textarea
                  value={stepsText}
                  onChange={(e) => setStepsText(e.target.value)}
                  rows={3}
                  placeholder={"Open Mail\nSummarize unread threads\nDraft short replies"}
                  className="w-full rounded-md border border-input bg-transparent px-3 py-2 text-sm outline-none focus-visible:border-ring focus-visible:ring-3 focus-visible:ring-ring/50"
                />
              </div>
              <DialogFooter>
                <Button type="button" variant="outline" onClick={() => setOpen(false)}>
                  Cancel
                </Button>
                <Button type="submit" disabled={saving || !name.trim() || !voiceTrigger.trim()}>
                  {saving ? "Saving…" : "Save Routine"}
                </Button>
              </DialogFooter>
            </form>
          </DialogContent>
        </Dialog>
      </div>

      {workflows.length === 0 ? (
        <Card className="lg-surface border">
          <CardContent className="flex flex-col items-center gap-2 py-10 text-center">
            <Sparkles className="h-7 w-7 text-muted-foreground" />
            <div className="text-sm font-medium">No routines yet</div>
            <p className="text-xs text-muted-foreground max-w-xs">
              Create your first routine to automate everyday tasks with a voice command.
            </p>
          </CardContent>
        </Card>
      ) : (
        <div className="grid grid-cols-1 gap-3.5 md:grid-cols-2">
          {workflows.map((wf) => (
            <Card key={wf.id} size="sm" className="lg-surface border">
              <CardHeader>
                <CardTitle>{wf.name}</CardTitle>
                <CardDescription className="flex items-center gap-1.5 text-xs">
                  <Mic className="h-3 w-3 text-primary shrink-0" />
                  <span className="truncate">&ldquo;{wf.voice_trigger}&rdquo;</span>
                </CardDescription>
                <CardAction>
                  <Button
                    type="button"
                    size="xs"
                    variant="secondary"
                    disabled={runningId === wf.id}
                    onClick={async () => {
                      setRunningId(wf.id);
                      try {
                        await onRunWorkflow(wf);
                      } finally {
                        setRunningId(null);
                      }
                    }}
                    className="gap-1"
                  >
                    <Play className="h-3 w-3" />
                    {runningId === wf.id ? "Running…" : "Run"}
                  </Button>
                </CardAction>
              </CardHeader>
              <CardContent className="gap-2.5">
                <ol className="flex flex-col gap-1.5 text-xs text-muted-foreground">
                  {wf.steps.map((step, i) => (
                    <li key={i} className="flex items-start gap-2">
                      <span className="flex h-4 w-4 shrink-0 items-center justify-center rounded-full bg-muted text-[10px] font-semibold text-foreground">
                        {i + 1}
                      </span>
                      <span className="leading-snug">{step}</span>
                    </li>
                  ))}
                </ol>
                {wf.tags.length > 0 && (
                  <div className="flex flex-wrap gap-1 pt-1">
                    {wf.tags.map((tag) => (
                      <Badge key={tag} variant="outline" className="text-[10px]">
                        {tag}
                      </Badge>
                    ))}
                  </div>
                )}
              </CardContent>
            </Card>
          ))}
        </div>
      )}
    </div>
  );
}
