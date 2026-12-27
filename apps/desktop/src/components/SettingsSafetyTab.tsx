import { useState } from "react";
import { Lock, ShieldCheck } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Separator } from "@/components/ui/separator";
import { Switch } from "@/components/ui/switch";
import { ToggleGroup, ToggleGroupItem } from "@/components/ui/toggle-group";
import type {
  ApprovalCategory,
  OperatingMode,
  SafetySettings,
  SafetySettingsPatch,
} from "../types";

export interface SettingsSafetyTabProps {
  safety: SafetySettings;
  onUpdateSafety: (patch: SafetySettingsPatch) => Promise<void>;
  onTriggerTestApproval: (category: ApprovalCategory) => Promise<void>;
}

export function SettingsSafetyTab({
  safety,
  onUpdateSafety,
  onTriggerTestApproval,
}: SettingsSafetyTabProps) {
  const [saving, setSaving] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const patch = async (next: SafetySettingsPatch) => {
    setSaving(true);
    setErrorMsg(null);
    try {
      await onUpdateSafety(next);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    } finally {
      setSaving(false);
    }
  };

  const activeMode =
    safety.mode === "preempted" ? "hands_free_auto" : safety.mode;

  return (
    <div className="flex flex-col gap-5">
      {/* Control Level */}
      <Card size="sm" className="lg-surface border">
        <CardHeader>
          <CardTitle>Control Level</CardTitle>
          <CardDescription>
            Choose how independently Symbiosis acts on your screen.
          </CardDescription>
        </CardHeader>
        <CardContent className="gap-3">
          <ToggleGroup
            multiple={false}
            variant="outline"
            size="sm"
            spacing={0}
            aria-label="Control Level"
            value={[activeMode]}
            onValueChange={(vals) => {
              const next = vals[0] as OperatingMode | undefined;
              if (next && next !== activeMode) void patch({ mode: next });
            }}
            className="grid w-full grid-cols-2 sm:grid-cols-4"
          >
            <ToggleGroupItem value="hands_free_auto" className="text-xs">
              Auto
            </ToggleGroupItem>
            <ToggleGroupItem value="confirm_risky" className="text-xs">
              Ask First
            </ToggleGroupItem>
            <ToggleGroupItem value="assist" className="text-xs">
              Watch Only
            </ToggleGroupItem>
            <ToggleGroupItem value="observe" className="text-xs">
              Dry Run
            </ToggleGroupItem>
          </ToggleGroup>
        </CardContent>
      </Card>

      {/* Plain-English Safety Toggles */}
      <Card size="sm" className="lg-surface border">
        <CardHeader>
          <CardTitle>Everyday Protections</CardTitle>
          <CardDescription>
            Choose when Symbiosis should pause and check with you first.
          </CardDescription>
        </CardHeader>
        <CardContent className="gap-4">
          <div className="flex items-center justify-between gap-3">
            <div>
              <div className="text-xs font-medium">Ask before sending messages</div>
              <div className="text-[11px] text-muted-foreground">
                Draft freely, then wait for your OK before sending emails or chats.
              </div>
            </div>
            <Switch
              checked={safety.confirm_outbound_messages}
              disabled={saving}
              onCheckedChange={(checked) => void patch({ confirm_outbound_messages: checked })}
              aria-label="Ask before sending messages"
            />
          </div>

          <Separator />

          <div className="flex items-center justify-between gap-3">
            <div>
              <div className="text-xs font-medium">Ask before messaging someone new</div>
              <div className="text-[11px] text-muted-foreground">
                Confirm whenever an email or message goes to a brand-new contact.
              </div>
            </div>
            <Switch
              checked={safety.confirm_new_recipients}
              disabled={saving}
              onCheckedChange={(checked) => void patch({ confirm_new_recipients: checked })}
              aria-label="Ask before messaging someone new"
            />
          </div>

          <Separator />

          <div className="flex items-center justify-between gap-3">
            <div>
              <div className="text-xs font-medium">Ask before changing system settings</div>
              <div className="text-[11px] text-muted-foreground">
                Require confirmation before modifying OS preferences or network settings.
              </div>
            </div>
            <Switch
              checked={safety.confirm_system_settings}
              disabled={saving}
              onCheckedChange={(checked) => void patch({ confirm_system_settings: checked })}
              aria-label="Ask before changing system settings"
            />
          </div>

          {errorMsg && <p className="text-xs text-destructive">{errorMsg}</p>}
        </CardContent>
      </Card>

      {/* Always-On Protections */}
      <Card size="sm" className="lg-surface border">
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <ShieldCheck className="h-4 w-4 text-emerald-500" />
            Always Protected
          </CardTitle>
          <CardDescription>
            Built-in safety rules that stay on at all times to keep your data safe.
          </CardDescription>
        </CardHeader>
        <CardContent className="gap-3">
          <div className="flex items-center justify-between gap-3 rounded-lg border border-border/70 bg-muted/40 px-3 py-2.5">
            <div className="flex items-center gap-2.5">
              <Lock className="h-3.5 w-3.5 text-emerald-500 shrink-0" />
              <div>
                <div className="text-xs font-medium">
                  Always protect delete, payments &amp; passwords
                </div>
                <div className="text-[11px] text-muted-foreground">
                  Permanent deletions, payments, terminal commands, and credentials always require
                  your direct confirmation.
                </div>
              </div>
            </div>
            <Badge variant="secondary" className="shrink-0">
              Locked On
            </Badge>
          </div>

          <div className="flex items-center justify-between gap-3 rounded-lg border border-border/70 bg-muted/40 px-3 py-2.5">
            <div className="flex items-center gap-2.5">
              <Lock className="h-3.5 w-3.5 text-emerald-500 shrink-0" />
              <div>
                <div className="text-xs font-medium">Ignore password managers</div>
                <div className="text-[11px] text-muted-foreground">
                  Password fields are automatically blacked out before anything leaves your screen.
                </div>
              </div>
            </div>
            <Badge variant="secondary" className="shrink-0">
              Locked On
            </Badge>
          </div>

          <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
            <span className="text-xs text-muted-foreground">
              Preview the confirmation dialog safely:
            </span>
            <div className="flex flex-wrap gap-1.5">
              {(["PAY", "DELETE", "SEND"] as ApprovalCategory[]).map((cat) => (
                <Button
                  key={cat}
                  type="button"
                  size="xs"
                  variant="outline"
                  onClick={() => void onTriggerTestApproval(cat)}
                >
                  Test {cat === "PAY" ? "Payment" : cat === "DELETE" ? "Delete" : "Send"}
                </Button>
              ))}
            </div>
          </div>
        </CardContent>
      </Card>
    </div>
  );
}
