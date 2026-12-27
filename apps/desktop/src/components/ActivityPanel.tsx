import { CheckCircle2, Clock, ShieldAlert, XCircle } from "lucide-react";
import {
  Accordion,
  AccordionContent,
  AccordionItem,
  AccordionTrigger,
} from "@/components/ui/accordion";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent } from "@/components/ui/card";
import type { LatencyBreakdown, ReplayResponse, ReplayStep } from "../types";

export interface LatencyStageBar {
  id: "capture" | "vad_stt" | "decider" | "planner" | "safety_gate" | "input";
  label: string;
  ms: number;
  color: string;
}

export function buildLatencyStages(latency: LatencyBreakdown): LatencyStageBar[] {
  return [
    { id: "capture", label: "Capture", ms: latency.capture_ms, color: "#38BDF8" },
    { id: "vad_stt", label: "Voice", ms: latency.vad_stt_ms ?? 0, color: "#2DD4BF" },
    { id: "decider", label: "Decider", ms: latency.decider_ms, color: "#A855F7" },
    {
      id: "planner",
      label: "Planner",
      ms: (latency.planner_ms ?? 0) + latency.grounding_ms,
      color: "#818CF8",
    },
    { id: "safety_gate", label: "Safety", ms: latency.safety_gate_ms, color: "#F59E0B" },
    { id: "input", label: "Action", ms: latency.execution_ms, color: "#34D399" },
  ];
}

export function totalLatency(step: ReplayStep): number {
  return buildLatencyStages(step.latency).reduce((acc, s) => acc + s.ms, 0);
}

function plainStatus(step: ReplayStep): {
  label: string;
  variant: "secondary" | "destructive" | "outline";
  icon: "ok" | "warn" | "err";
} {
  const lower = step.status.toLowerCase();
  if (lower.includes("block") || step.risk_tier === "hard_forbidden") {
    return { label: "Blocked", variant: "destructive", icon: "err" };
  }
  if (lower.includes("pending") || lower.includes("approval")) {
    return { label: "Asked First", variant: "outline", icon: "warn" };
  }
  return { label: "Done", variant: "secondary", icon: "ok" };
}

function formatTime(ms: number): string {
  try {
    return new Date(ms).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
  } catch {
    return "";
  }
}

export interface ActivityPanelProps {
  replay: ReplayResponse;
}

export function ActivityPanel({ replay }: ActivityPanelProps) {
  const ordered = [...replay.steps].reverse();

  return (
    <div className="flex flex-col gap-5">
      <div>
        <h2 className="text-lg font-semibold tracking-tight">Activity</h2>
        <p className="text-sm text-muted-foreground">
          Everything Symbiosis did in plain English. Expand any item to inspect technical details.
        </p>
      </div>

      {ordered.length === 0 ? (
        <Card className="lg-surface border">
          <CardContent className="flex flex-col items-center gap-2 py-10 text-center">
            <Clock className="h-7 w-7 text-muted-foreground" />
            <div className="text-sm font-medium">No activity yet</div>
            <p className="text-xs text-muted-foreground max-w-xs">
              Commands you speak or type will show up here with a simple timeline.
            </p>
          </CardContent>
        </Card>
      ) : (
        <div className="flex flex-col gap-2.5">
          {ordered.map((step) => {
            const st = plainStatus(step);
            const stages = buildLatencyStages(step.latency);
            const totalMs = totalLatency(step);

            return (
              <Card key={step.action_id} size="sm" className="lg-surface border">
                <CardContent className="gap-2">
                  <div className="flex items-start justify-between gap-3">
                    <div className="flex items-start gap-2.5 min-w-0">
                      {st.icon === "ok" ? (
                        <CheckCircle2 className="h-4 w-4 text-emerald-500 shrink-0 mt-0.5" />
                      ) : st.icon === "warn" ? (
                        <ShieldAlert className="h-4 w-4 text-amber-500 shrink-0 mt-0.5" />
                      ) : (
                        <XCircle className="h-4 w-4 text-destructive shrink-0 mt-0.5" />
                      )}
                      <div className="min-w-0">
                        <div className="text-sm font-medium leading-snug">
                          {step.action_summary}
                        </div>
                        <div className="mt-0.5 flex flex-wrap items-center gap-2 text-xs text-muted-foreground">
                          <span>{step.app || "Desktop"}</span>
                          <span>·</span>
                          <span>{formatTime(step.timestamp_ms)}</span>
                        </div>
                      </div>
                    </div>

                    <Badge variant={st.variant} className="shrink-0">
                      {st.label}
                    </Badge>
                  </div>

                  {/* Collapsible Power-User Details (shadcn Base UI Accordion) */}
                  <Accordion>
                    <AccordionItem value={step.action_id} className="border-t border-border/50 pt-1">
                      <AccordionTrigger className="py-1.5 text-xs text-muted-foreground hover:no-underline">
                        Details ({totalMs.toFixed(1)} ms)
                      </AccordionTrigger>
                      <AccordionContent className="pb-1">
                        <div className="flex flex-col gap-2.5 rounded-lg bg-muted/50 p-3 text-xs">
                          <div className="grid grid-cols-2 gap-2 sm:grid-cols-3">
                            <div>
                              <span className="text-muted-foreground">Safety: </span>
                              <span className="font-medium">{step.safety_verdict}</span>
                            </div>
                            <div>
                              <span className="text-muted-foreground">Risk: </span>
                              <span className="font-medium">{step.risk_tier}</span>
                            </div>
                            <div>
                              <span className="text-muted-foreground">Step ID: </span>
                              <span className="font-mono">{step.action_id}</span>
                            </div>
                          </div>

                          <div className="flex flex-wrap gap-2">
                            {stages
                              .filter((s) => s.ms > 0)
                              .map((s) => (
                                <span
                                  key={s.id}
                                  className="inline-flex items-center gap-1.5 rounded-md border border-border/60 bg-background/70 px-2 py-0.5 font-mono text-[11px]"
                                >
                                  <span
                                    className="h-2 w-2 rounded-full"
                                    style={{ backgroundColor: s.color }}
                                  />
                                  {s.label}: {s.ms.toFixed(1)}ms
                                </span>
                              ))}
                          </div>

                          {step.action_payload && (
                            <pre className="max-h-32 overflow-auto rounded-md bg-background/80 p-2 font-mono text-[11px] text-muted-foreground">
                              {JSON.stringify(step.action_payload, null, 2)}
                            </pre>
                          )}
                        </div>
                      </AccordionContent>
                    </AccordionItem>
                  </Accordion>
                </CardContent>
              </Card>
            );
          })}
        </div>
      )}
    </div>
  );
}
