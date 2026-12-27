import { KeyRound, Mic, Palette, ShieldCheck, Sliders } from "lucide-react";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { SettingsAccountsTab } from "./SettingsAccountsTab";
import { SettingsAdvancedTab } from "./SettingsAdvancedTab";
import { SettingsLookTab } from "./SettingsLookTab";
import { SettingsSafetyTab } from "./SettingsSafetyTab";
import { SettingsVoiceTab } from "./SettingsVoiceTab";
import type { StreamFeedItem } from "./LiveCommandPanel";
import type {
  ApprovalCategory,
  GrounderStatusResponse,
  GrounderTestResponse,
  IslandPreferences,
  MicTestResponse,
  ProviderAccountKind,
  ProviderAccountsReport,
  ProviderKind,
  ProvidersResponse,
  SafetySettings,
  SafetySettingsPatch,
  SaveSecretResponse,
  SettingsSubTab,
  ThemeSpec,
  UpdateGrounderRequest,
  UpdateProvidersRequest,
  VoiceBridgeState,
  VoiceDevicesResponse,
  VoiceEngineMode,
  VoiceTriggerMode,
} from "../types";

export interface SettingsPanelProps {
  activeSubTab: SettingsSubTab;
  onSubTabChange: (tab: SettingsSubTab) => void;
  theme: ThemeSpec;
  onThemeChange: (next: ThemeSpec) => void;
  onIslandPreferencesChange: (prefs: IslandPreferences) => void;
  nativeIslandVisible: boolean;
  onToggleIsland: () => void;
  voiceState: VoiceBridgeState;
  waveformBars: number[];
  speakReplies: boolean;
  onSpeakRepliesChange: (next: boolean) => void;
  onSetVoiceMode: (
    engine: VoiceEngineMode,
    trigger?: VoiceTriggerMode,
    talkbackEnabled?: boolean
  ) => Promise<void>;
  onListVoiceDevices: () => Promise<VoiceDevicesResponse>;
  onTestMicrophone: (device?: string, durationMs?: number) => Promise<MicTestResponse>;
  accounts: ProviderAccountsReport;
  providers: ProvidersResponse;
  savedSecrets: Record<string, string>;
  grounder?: GrounderStatusResponse;
  onSelectAccount: (accountId: ProviderAccountKind, tosOptIn?: boolean) => Promise<void>;
  onRefreshAccounts: () => Promise<void>;
  onSaveSecret: (provider: string, secret: string) => Promise<SaveSecretResponse>;
  onSelectLocalModel: (backend: ProviderKind, baseUrl: string, model: string) => Promise<void>;
  onSaveProviders: (update: UpdateProvidersRequest) => Promise<void>;
  onUpdateGrounder?: (patch: UpdateGrounderRequest) => Promise<void>;
  onTestGrounder?: (target?: string) => Promise<GrounderTestResponse>;
  onRefreshGrounder?: () => Promise<void>;
  safety: SafetySettings;
  onUpdateSafety: (patch: SafetySettingsPatch) => Promise<void>;
  onTriggerTestApproval: (category: ApprovalCategory) => Promise<void>;
  recentEvents: StreamFeedItem[];
}

export function SettingsPanel({
  activeSubTab,
  onSubTabChange,
  theme,
  onThemeChange,
  onIslandPreferencesChange,
  nativeIslandVisible,
  onToggleIsland,
  voiceState,
  waveformBars,
  speakReplies,
  onSpeakRepliesChange,
  onSetVoiceMode,
  onListVoiceDevices,
  onTestMicrophone,
  accounts,
  providers,
  savedSecrets,
  grounder,
  onSelectAccount,
  onRefreshAccounts,
  onSaveSecret,
  onSelectLocalModel,
  onSaveProviders,
  onUpdateGrounder,
  onTestGrounder,
  onRefreshGrounder,
  safety,
  onUpdateSafety,
  onTriggerTestApproval,
  recentEvents,
}: SettingsPanelProps) {
  return (
    <div className="flex flex-col gap-5">
      <div>
        <h2 className="text-lg font-semibold tracking-tight">Settings</h2>
        <p className="text-sm text-muted-foreground">
          Personalize appearance, voice, connected AI accounts, and safety rules.
        </p>
      </div>

      <Tabs
        value={activeSubTab}
        onValueChange={(val) => {
          if (val) onSubTabChange(val as SettingsSubTab);
        }}
        className="w-full gap-4"
      >
        <TabsList className="w-full justify-start overflow-x-auto">
          <TabsTrigger value="look" className="gap-1.5 text-xs">
            <Palette className="h-3.5 w-3.5" />
            Look &amp; Themes
          </TabsTrigger>
          <TabsTrigger value="voice" className="gap-1.5 text-xs">
            <Mic className="h-3.5 w-3.5" />
            Voice
          </TabsTrigger>
          <TabsTrigger value="accounts" className="gap-1.5 text-xs">
            <KeyRound className="h-3.5 w-3.5" />
            AI &amp; Accounts
          </TabsTrigger>
          <TabsTrigger value="safety" className="gap-1.5 text-xs">
            <ShieldCheck className="h-3.5 w-3.5" />
            Safety
          </TabsTrigger>
          <TabsTrigger value="advanced" className="gap-1.5 text-xs">
            <Sliders className="h-3.5 w-3.5" />
            Advanced
          </TabsTrigger>
        </TabsList>

        <TabsContent value="look">
          <SettingsLookTab
            theme={theme}
            onThemeChange={onThemeChange}
            onIslandPreferencesChange={onIslandPreferencesChange}
            nativeIslandVisible={nativeIslandVisible}
            onToggleIsland={onToggleIsland}
          />
        </TabsContent>

        <TabsContent value="voice">
          <SettingsVoiceTab
            voiceState={voiceState}
            waveformBars={waveformBars}
            speakReplies={speakReplies}
            onSpeakRepliesChange={onSpeakRepliesChange}
            onSetVoiceMode={onSetVoiceMode}
            onListVoiceDevices={onListVoiceDevices}
            onTestMicrophone={onTestMicrophone}
          />
        </TabsContent>

        <TabsContent value="accounts">
          <SettingsAccountsTab
            accounts={accounts}
            providers={providers}
            savedSecrets={savedSecrets}
            grounder={grounder}
            onSelectAccount={onSelectAccount}
            onRefreshAccounts={onRefreshAccounts}
            onSaveSecret={onSaveSecret}
            onSelectLocalModel={onSelectLocalModel}
            onUpdateGrounder={onUpdateGrounder}
            onTestGrounder={onTestGrounder}
            onRefreshGrounder={onRefreshGrounder}
          />
        </TabsContent>

        <TabsContent value="safety">
          <SettingsSafetyTab
            safety={safety}
            onUpdateSafety={onUpdateSafety}
            onTriggerTestApproval={onTriggerTestApproval}
          />
        </TabsContent>

        <TabsContent value="advanced">
          <SettingsAdvancedTab
            providers={providers}
            grounder={grounder}
            onSaveProviders={onSaveProviders}
            onUpdateGrounder={onUpdateGrounder}
            recentEvents={recentEvents}
          />
        </TabsContent>
      </Tabs>
    </div>
  );
}
