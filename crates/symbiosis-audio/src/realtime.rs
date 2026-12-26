//! Cloud full-duplex Live WebSocket audio transports built on `tokio-tungstenite`:
//! - [`GeminiLiveTransport`]: `BidiGenerateContent` setup, `16 kHz` `PCM16LE` audio chunks,
//!   `1 FPS` video/screen frame upload, `START_OF_ACTIVITY_INTERRUPTS` barge-in, and `goAway`
//!   graceful session resumption checkpointing.
//! - [`OpenAiRealtimeTransport`]: `session.update`, `24 kHz` `PCM16LE` input audio buffer
//!   append/commit/truncate on barge-in, streaming tool-call argument assembly, and
//!   context-window item pruning.

use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use futures_util::{SinkExt, StreamExt};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::HeaderValue;
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream, connect_async};
use uuid::Uuid;

use crate::capture::{SAMPLE_RATE_16K, SAMPLE_RATE_24K};
use crate::resample::{f32_to_pcm16, pcm16_to_le_bytes};
use crate::{AudioError, RealtimeTransport};

type WsStream = WebSocketStream<MaybeTlsStream<TcpStream>>;

/// Normalized inbound event emitted by cloud full-duplex realtime voice transports.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RealtimeEvent {
    /// Server acknowledged session setup / configuration.
    SessionReady { session_id: Option<String> },
    /// Assistant output `PCM16LE` audio delta.
    AudioDelta { pcm16_le: Vec<u8>, sample_rate: u32 },
    /// Streaming or final transcript text delta.
    TranscriptDelta {
        text: String,
        is_final: bool,
        role: String,
    },
    /// Incremental streamed tool-call JSON arguments delta.
    ToolCallDelta {
        call_id: String,
        name: String,
        arguments_delta: String,
    },
    /// Completed tool-call invocation ready for broker dispatch.
    ToolCall {
        call_id: String,
        name: String,
        arguments_json: String,
    },
    /// Server signaled barge-in interruption of current model speech.
    Interrupted { reason: String },
    /// Server updated the session resumption handle.
    SessionResumptionUpdate { handle: String, resumable: bool },
    /// Server signaled an imminent disconnect (`goAway`) with an optional resumption handle.
    GoAway {
        time_left_ms: Option<u64>,
        resumption_handle: Option<String>,
    },
    /// Current assistant turn completed.
    TurnComplete,
    /// Server reported a protocol or runtime error.
    Error { message: String },
    /// Underlying WebSocket closed cleanly.
    Closed,
}

/// Checkpoint persisted by [`GeminiLiveTransport`] for seamless `goAway` reconnection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResumptionCheckpoint {
    /// Local correlation session identifier.
    pub session_id: String,
    /// Opaque server resumption token from `sessionResumptionUpdate`.
    pub handle: String,
    /// Whether the server marked this checkpoint resumable.
    pub resumable: bool,
    /// Whether a `goAway` warning has been received for this connection.
    pub go_away_received: bool,
    /// Remaining lifetime reported by `goAway` in milliseconds (if any).
    pub time_left_ms: Option<u64>,
}

/// Configuration for [`GeminiLiveTransport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GeminiLiveConfig {
    /// Gemini Live `BidiGenerateContent` WebSocket URL (`wss://...` or loopback `ws://127.0.0.1:...`).
    pub url: String,
    /// Gemini Live model resource name (e.g. `"models/gemini-2.5-flash-native-audio-preview"`).
    pub model: String,
    /// Optional system instruction text.
    pub system_instruction: Option<String>,
    /// Optional previous session resumption handle for seamless reconnect after `goAway`.
    pub resumption_handle: Option<String>,
    /// Response modalities requested in `generationConfig` (default `["AUDIO"]`).
    pub response_modalities: Vec<String>,
    /// Minimum interval between uploaded video/screen frames (`1000 ms` = `1 FPS` default).
    pub video_frame_interval_ms: u64,
    /// Input audio sample rate in Hz (default `16_000`).
    pub input_sample_rate: u32,
}

impl GeminiLiveConfig {
    /// Creates a Gemini Live configuration targeting `url` and `model` with `16 kHz` audio,
    /// `1 FPS` video upload, and `START_OF_ACTIVITY_INTERRUPTS` barge-in.
    pub fn new(url: impl Into<String>, model: impl Into<String>) -> Self {
        Self {
            url: url.into(),
            model: model.into(),
            system_instruction: None,
            resumption_handle: None,
            response_modalities: vec!["AUDIO".to_owned()],
            video_frame_interval_ms: 1_000,
            input_sample_rate: SAMPLE_RATE_16K,
        }
    }

    /// Attaches a previous resumption handle to restore context after a `goAway` disconnect.
    #[must_use]
    pub fn with_resumption_handle(mut self, handle: impl Into<String>) -> Self {
        self.resumption_handle = Some(handle.into());
        self
    }

    /// Configures a custom video frame rate-limit interval in milliseconds.
    #[must_use]
    pub const fn with_video_frame_interval_ms(mut self, interval_ms: u64) -> Self {
        self.video_frame_interval_ms = interval_ms;
        self
    }
}

/// Full-duplex `Gemini Live` WebSocket transport implementing `BidiGenerateContent` setup,
/// `16 kHz` `PCM16LE` streaming, `1 FPS` screen frame upload, `START_OF_ACTIVITY_INTERRUPTS`
/// barge-in, and `goAway` graceful session resumption checkpointing.
pub struct GeminiLiveTransport {
    config: GeminiLiveConfig,
    ws: WsStream,
    session_id: String,
    last_video_sent: Option<Instant>,
    checkpoint: Option<ResumptionCheckpoint>,
    pending_events: VecDeque<RealtimeEvent>,
}

impl GeminiLiveTransport {
    /// Connects to the Gemini Live WebSocket endpoint and sends the initial `BidiGenerateContent`
    /// `setup` message.
    pub async fn connect(config: GeminiLiveConfig) -> Result<Self, AudioError> {
        let (ws, _resp) = connect_async(&config.url).await.map_err(|e| {
            AudioError::Realtime(format!("gemini live websocket connect failed: {e}"))
        })?;
        let session_id = Uuid::new_v4().to_string();
        let initial_checkpoint =
            config
                .resumption_handle
                .as_ref()
                .map(|handle| ResumptionCheckpoint {
                    session_id: session_id.clone(),
                    handle: handle.clone(),
                    resumable: true,
                    go_away_received: false,
                    time_left_ms: None,
                });

        let mut transport = Self {
            config,
            ws,
            session_id,
            last_video_sent: None,
            checkpoint: initial_checkpoint,
            pending_events: VecDeque::new(),
        };
        transport.send_setup().await?;
        tracing::debug!(session_id = %transport.session_id, "gemini live setup sent");
        Ok(transport)
    }

    /// Returns the latest session resumption checkpoint (updated by `sessionResumptionUpdate` and `goAway`).
    pub const fn resumption_checkpoint(&self) -> Option<&ResumptionCheckpoint> {
        self.checkpoint.as_ref()
    }

    /// Sends a `16 kHz` `PCM16LE` audio chunk over `realtimeInput.audio`.
    pub async fn send_pcm16_chunk(&mut self, pcm16: &[i16]) -> Result<(), AudioError> {
        let b64 = BASE64_STANDARD.encode(pcm16_to_le_bytes(pcm16));
        let payload = json!({
            "realtimeInput": {
                "audio": {
                    "mimeType": format!("audio/pcm;rate={}", self.config.input_sample_rate),
                    "data": b64,
                }
            }
        });
        self.send_json(&payload).await
    }

    /// Sends a screen/camera video frame rate-limited to `1 FPS` (`video_frame_interval_ms`).
    ///
    /// Returns `Ok(true)` if the frame was transmitted, or `Ok(false)` if skipped due to `1 FPS` pacing.
    pub async fn send_video_frame(
        &mut self,
        mime_type: &str,
        image_bytes: &[u8],
    ) -> Result<bool, AudioError> {
        let min_interval = Duration::from_millis(self.config.video_frame_interval_ms);
        if let Some(last) = self.last_video_sent
            && last.elapsed() < min_interval
        {
            return Ok(false);
        }
        let b64 = BASE64_STANDARD.encode(image_bytes);
        let payload = json!({
            "realtimeInput": {
                "video": {
                    "mimeType": mime_type,
                    "data": b64,
                }
            }
        });
        self.send_json(&payload).await?;
        self.last_video_sent = Some(Instant::now());
        Ok(true)
    }

    /// Sends an explicit `activityStart` signal to trigger `START_OF_ACTIVITY_INTERRUPTS` barge-in.
    pub async fn send_activity_start(&mut self) -> Result<(), AudioError> {
        let payload = json!({
            "realtimeInput": {
                "activityStart": {}
            }
        });
        self.send_json(&payload).await
    }

    /// Sends an explicit `activityEnd` signal at end of user speech.
    pub async fn send_activity_end(&mut self) -> Result<(), AudioError> {
        let payload = json!({
            "realtimeInput": {
                "activityEnd": {}
            }
        });
        self.send_json(&payload).await
    }

    /// Receives and decodes the next [`RealtimeEvent`] from the Gemini Live WebSocket.
    pub async fn next_event(&mut self) -> Result<RealtimeEvent, AudioError> {
        if let Some(queued) = self.pending_events.pop_front() {
            return Ok(queued);
        }

        loop {
            let Some(frame) = self.ws.next().await else {
                return Ok(RealtimeEvent::Closed);
            };
            let msg =
                frame.map_err(|e| AudioError::Realtime(format!("gemini live recv error: {e}")))?;

            let text = match msg {
                Message::Text(t) => t.to_string(),
                Message::Binary(b) => String::from_utf8(b.to_vec()).map_err(|e| {
                    AudioError::Realtime(format!("gemini live non-utf8 binary frame: {e}"))
                })?,
                Message::Ping(p) => {
                    self.ws.send(Message::Pong(p)).await.map_err(|e| {
                        AudioError::Realtime(format!("gemini live pong failed: {e}"))
                    })?;
                    continue;
                }
                Message::Close(_) => return Ok(RealtimeEvent::Closed),
                Message::Pong(_) | Message::Frame(_) => continue,
            };

            let val: Value = serde_json::from_str(&text).map_err(|e| {
                AudioError::Realtime(format!("gemini live invalid JSON frame: {e}"))
            })?;

            self.parse_server_message(&val);
            if let Some(ev) = self.pending_events.pop_front() {
                return Ok(ev);
            }
        }
    }

    /// Gracefully closes the WebSocket connection.
    pub async fn close(&mut self) -> Result<(), AudioError> {
        self.ws
            .close(None)
            .await
            .map_err(|e| AudioError::Realtime(format!("gemini live close failed: {e}")))
    }

    async fn send_setup(&mut self) -> Result<(), AudioError> {
        let mut resumption = json!({});
        if let Some(ref handle) = self.config.resumption_handle {
            resumption["handle"] = json!(handle);
        }

        let mut setup = json!({
            "model": self.config.model,
            "generationConfig": {
                "responseModalities": self.config.response_modalities,
            },
            "realtimeInputConfig": {
                "activityHandling": "START_OF_ACTIVITY_INTERRUPTS",
                "automaticActivityDetection": {
                    "disabled": false
                }
            },
            "sessionResumption": resumption,
        });

        if let Some(ref sys) = self.config.system_instruction {
            setup["systemInstruction"] = json!({
                "parts": [{ "text": sys }]
            });
        }

        self.send_json(&json!({ "setup": setup })).await
    }

    async fn send_json(&mut self, value: &Value) -> Result<(), AudioError> {
        let text = serde_json::to_string(value)
            .map_err(|e| AudioError::Realtime(format!("gemini live serialize error: {e}")))?;
        self.ws
            .send(Message::Text(text.into()))
            .await
            .map_err(|e| AudioError::Realtime(format!("gemini live send error: {e}")))
    }

    fn parse_server_message(&mut self, val: &Value) {
        if val.get("setupComplete").is_some() {
            self.pending_events.push_back(RealtimeEvent::SessionReady {
                session_id: Some(self.session_id.clone()),
            });
        }
        self.parse_resumption_and_go_away(val);
        if let Some(sc) = val.get("serverContent") {
            self.parse_server_content(sc);
        }
        if let Some(calls) = val
            .get("toolCall")
            .and_then(|tc| tc.get("functionCalls"))
            .and_then(Value::as_array)
        {
            for call in calls {
                let call_id = call
                    .get("id")
                    .and_then(Value::as_str)
                    .map_or_else(|| Uuid::new_v4().to_string(), str::to_owned);
                let name = call
                    .get("name")
                    .and_then(Value::as_str)
                    .unwrap_or("unknown")
                    .to_owned();
                let args = call.get("args").cloned().unwrap_or_else(|| json!({}));
                self.pending_events.push_back(RealtimeEvent::ToolCall {
                    call_id,
                    name,
                    arguments_json: args.to_string(),
                });
            }
        }
        if let Some(err) = val.get("error") {
            let msg = err
                .get("message")
                .and_then(Value::as_str)
                .map_or_else(|| err.to_string(), str::to_owned);
            self.pending_events
                .push_back(RealtimeEvent::Error { message: msg });
        }
    }

    fn parse_resumption_and_go_away(&mut self, val: &Value) {
        if let Some(update) = val.get("sessionResumptionUpdate")
            && let Some(handle) = update.get("newHandle").and_then(Value::as_str)
        {
            let resumable = update
                .get("resumable")
                .and_then(Value::as_bool)
                .unwrap_or(true);
            let prev_go_away = self.checkpoint.as_ref().is_some_and(|c| c.go_away_received);
            let prev_time_left = self.checkpoint.as_ref().and_then(|c| c.time_left_ms);
            self.checkpoint = Some(ResumptionCheckpoint {
                session_id: self.session_id.clone(),
                handle: handle.to_owned(),
                resumable,
                go_away_received: prev_go_away,
                time_left_ms: prev_time_left,
            });
            self.pending_events
                .push_back(RealtimeEvent::SessionResumptionUpdate {
                    handle: handle.to_owned(),
                    resumable,
                });
        }

        if let Some(go_away) = val.get("goAway") {
            let time_left_ms = go_away.get("timeLeft").and_then(parse_duration_ms);
            if let Some(ref mut cp) = self.checkpoint {
                cp.go_away_received = true;
                cp.time_left_ms = time_left_ms;
            }
            let handle = self.checkpoint.as_ref().map(|c| c.handle.clone());
            tracing::warn!(
                session_id = %self.session_id,
                ?time_left_ms,
                has_resumption_handle = handle.is_some(),
                "gemini live goAway received"
            );
            self.pending_events.push_back(RealtimeEvent::GoAway {
                time_left_ms,
                resumption_handle: handle,
            });
        }
    }

    fn parse_server_content(&mut self, sc: &Value) {
        if sc.get("interrupted").and_then(Value::as_bool) == Some(true) {
            self.pending_events.push_back(RealtimeEvent::Interrupted {
                reason: "START_OF_ACTIVITY_INTERRUPTS".to_owned(),
            });
        }

        if let Some(parts) = sc
            .get("modelTurn")
            .and_then(|m| m.get("parts"))
            .and_then(Value::as_array)
        {
            for part in parts {
                if let Some(text) = part.get("text").and_then(Value::as_str) {
                    self.pending_events
                        .push_back(RealtimeEvent::TranscriptDelta {
                            text: text.to_owned(),
                            is_final: false,
                            role: "assistant".to_owned(),
                        });
                }
                if let Some(inline) = part.get("inlineData")
                    && let Some(b64) = inline.get("data").and_then(Value::as_str)
                    && let Ok(pcm16_le) = BASE64_STANDARD.decode(b64)
                {
                    let sr = inline
                        .get("mimeType")
                        .and_then(Value::as_str)
                        .and_then(parse_rate_from_mime)
                        .unwrap_or(SAMPLE_RATE_24K);
                    self.pending_events.push_back(RealtimeEvent::AudioDelta {
                        pcm16_le,
                        sample_rate: sr,
                    });
                }
            }
        }

        if let Some(tx) = sc
            .get("outputTranscription")
            .and_then(|o| o.get("text"))
            .and_then(Value::as_str)
        {
            self.pending_events
                .push_back(RealtimeEvent::TranscriptDelta {
                    text: tx.to_owned(),
                    is_final: false,
                    role: "assistant".to_owned(),
                });
        }

        if sc.get("turnComplete").and_then(Value::as_bool) == Some(true) {
            self.pending_events.push_back(RealtimeEvent::TurnComplete);
        }
    }
}

#[async_trait]
impl RealtimeTransport for GeminiLiveTransport {
    fn provider_name(&self) -> &'static str {
        "gemini_live"
    }

    async fn send_audio(&mut self, pcm_frame: &[f32]) -> Result<(), AudioError> {
        let pcm16 = f32_to_pcm16(pcm_frame);
        self.send_pcm16_chunk(&pcm16).await
    }
}

/// Configuration for [`OpenAiRealtimeTransport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenAiRealtimeConfig {
    /// Realtime WebSocket URL (`wss://api.openai.com/v1/realtime?model=...` or loopback `ws://...`).
    pub url: String,
    /// Optional Bearer API key sent in the WebSocket HTTP upgrade `Authorization` header.
    pub api_key: Option<String>,
    /// Voice preset (e.g. `"alloy"`, `"marin"`, `"cedar"`).
    pub voice: String,
    /// Optional system instructions sent in `session.update`.
    pub instructions: Option<String>,
    /// Maximum conversation items retained before pruning oldest items via `conversation.item.delete`.
    pub max_context_items: usize,
    /// Optional `OpenAI` function tool declarations included in `session.update`.
    pub tools: Vec<Value>,
}

impl OpenAiRealtimeConfig {
    /// Creates an `OpenAI` Realtime configuration for `url` with `24 kHz` `pcm16` I/O and
    /// bounded context-window pruning.
    pub fn new(url: impl Into<String>) -> Self {
        Self {
            url: url.into(),
            api_key: None,
            voice: "alloy".to_owned(),
            instructions: None,
            max_context_items: 24,
            tools: Vec::new(),
        }
    }

    /// Sets the maximum number of retained conversation items before pruning oldest items.
    #[must_use]
    pub fn with_max_context_items(mut self, max_items: usize) -> Self {
        self.max_context_items = max_items.max(1);
        self
    }

    /// Sets an optional Bearer API key for authenticated cloud endpoints.
    #[must_use]
    pub fn with_api_key(mut self, api_key: impl Into<String>) -> Self {
        self.api_key = Some(api_key.into());
        self
    }
}

#[derive(Debug, Clone)]
struct PendingToolCall {
    name: String,
    arguments: String,
}

/// Full-duplex `OpenAI Realtime` WebSocket transport implementing `session.update`, `24 kHz`
/// `PCM16LE` input audio append/commit/truncate on barge-in, streaming tool-call events, and
/// context-window item pruning.
pub struct OpenAiRealtimeTransport {
    config: OpenAiRealtimeConfig,
    ws: WsStream,
    context_items: VecDeque<String>,
    pending_tool_calls: HashMap<String, PendingToolCall>,
    pending_events: VecDeque<RealtimeEvent>,
}

impl OpenAiRealtimeTransport {
    /// Connects to the `OpenAI` Realtime WebSocket endpoint and sends `session.update`.
    pub async fn connect(config: OpenAiRealtimeConfig) -> Result<Self, AudioError> {
        let mut request = config.url.as_str().into_client_request().map_err(|e| {
            AudioError::Realtime(format!("openai realtime invalid request URL: {e}"))
        })?;
        request
            .headers_mut()
            .insert("OpenAI-Beta", HeaderValue::from_static("realtime=v1"));
        if let Some(ref key) = config.api_key {
            let val = HeaderValue::from_str(&format!("Bearer {key}")).map_err(|e| {
                AudioError::InvalidConfig(format!("invalid bearer header value: {e}"))
            })?;
            request.headers_mut().insert("Authorization", val);
        }

        let (ws, _resp) = connect_async(request).await.map_err(|e| {
            AudioError::Realtime(format!("openai realtime websocket connect failed: {e}"))
        })?;

        let mut transport = Self {
            config,
            ws,
            context_items: VecDeque::new(),
            pending_tool_calls: HashMap::new(),
            pending_events: VecDeque::new(),
        };
        transport.send_session_update().await?;
        Ok(transport)
    }

    /// Sends `session.update` configuring `24 kHz` `pcm16` audio, voice, turn detection, and tools.
    pub async fn send_session_update(&mut self) -> Result<(), AudioError> {
        let mut session = json!({
            "modalities": ["audio", "text"],
            "voice": self.config.voice,
            "input_audio_format": "pcm16",
            "output_audio_format": "pcm16",
            "turn_detection": {
                "type": "server_vad",
                "create_response": true,
                "interrupt_response": true,
            },
            "tools": self.config.tools,
        });
        if let Some(ref instructions) = self.config.instructions {
            session["instructions"] = json!(instructions);
        }
        let msg = json!({
            "event_id": Uuid::new_v4().to_string(),
            "type": "session.update",
            "session": session,
        });
        self.send_json(&msg).await
    }

    /// Appends a `24 kHz` `PCM16LE` chunk via `input_audio_buffer.append`.
    pub async fn append_audio_pcm16(&mut self, pcm16: &[i16]) -> Result<(), AudioError> {
        let b64 = BASE64_STANDARD.encode(pcm16_to_le_bytes(pcm16));
        let msg = json!({
            "event_id": Uuid::new_v4().to_string(),
            "type": "input_audio_buffer.append",
            "audio": b64,
        });
        self.send_json(&msg).await
    }

    /// Commits the buffered `24 kHz` input audio (`input_audio_buffer.commit`) and optionally
    /// triggers `response.create`.
    pub async fn commit_audio(&mut self, create_response: bool) -> Result<(), AudioError> {
        let commit = json!({
            "event_id": Uuid::new_v4().to_string(),
            "type": "input_audio_buffer.commit",
        });
        self.send_json(&commit).await?;
        if create_response {
            let create = json!({
                "event_id": Uuid::new_v4().to_string(),
                "type": "response.create",
            });
            self.send_json(&create).await?;
        }
        Ok(())
    }

    /// Clears the pending input audio buffer (`input_audio_buffer.clear`).
    pub async fn clear_audio_buffer(&mut self) -> Result<(), AudioError> {
        let msg = json!({
            "event_id": Uuid::new_v4().to_string(),
            "type": "input_audio_buffer.clear",
        });
        self.send_json(&msg).await
    }

    /// Cancels the active response and truncates server-side assistant audio at `audio_end_ms`
    /// on user barge-in (`response.cancel` + `conversation.item.truncate`).
    pub async fn truncate_on_barge_in(
        &mut self,
        item_id: &str,
        content_index: u32,
        audio_end_ms: u64,
    ) -> Result<(), AudioError> {
        let cancel = json!({
            "event_id": Uuid::new_v4().to_string(),
            "type": "response.cancel",
        });
        self.send_json(&cancel).await?;

        let truncate = json!({
            "event_id": Uuid::new_v4().to_string(),
            "type": "conversation.item.truncate",
            "item_id": item_id,
            "content_index": content_index,
            "audio_end_ms": audio_end_ms,
        });
        self.send_json(&truncate).await
    }

    /// Records a conversation item ID into the tracked context window.
    pub fn track_context_item(&mut self, item_id: impl Into<String>) {
        let id = item_id.into();
        if !self.context_items.iter().any(|existing| existing == &id) {
            self.context_items.push_back(id);
        }
    }

    /// Returns the number of tracked conversation items currently in the context window.
    pub fn tracked_context_len(&self) -> usize {
        self.context_items.len()
    }

    /// Prunes oldest conversation items exceeding `config.max_context_items` by issuing
    /// `conversation.item.delete` events over the WebSocket.
    pub async fn prune_context_window(&mut self) -> Result<Vec<String>, AudioError> {
        let mut pruned = Vec::new();
        while self.context_items.len() > self.config.max_context_items {
            let Some(oldest) = self.context_items.pop_front() else {
                break;
            };
            let delete = json!({
                "event_id": Uuid::new_v4().to_string(),
                "type": "conversation.item.delete",
                "item_id": oldest,
            });
            self.send_json(&delete).await?;
            pruned.push(oldest);
        }
        Ok(pruned)
    }

    /// Receives and decodes the next [`RealtimeEvent`] from the `OpenAI` Realtime WebSocket.
    pub async fn next_event(&mut self) -> Result<RealtimeEvent, AudioError> {
        if let Some(queued) = self.pending_events.pop_front() {
            return Ok(queued);
        }

        loop {
            let Some(frame) = self.ws.next().await else {
                return Ok(RealtimeEvent::Closed);
            };
            let msg = frame
                .map_err(|e| AudioError::Realtime(format!("openai realtime recv error: {e}")))?;

            let text = match msg {
                Message::Text(t) => t.to_string(),
                Message::Binary(b) => String::from_utf8(b.to_vec()).map_err(|e| {
                    AudioError::Realtime(format!("openai realtime non-utf8 binary frame: {e}"))
                })?,
                Message::Ping(p) => {
                    self.ws.send(Message::Pong(p)).await.map_err(|e| {
                        AudioError::Realtime(format!("openai realtime pong failed: {e}"))
                    })?;
                    continue;
                }
                Message::Close(_) => return Ok(RealtimeEvent::Closed),
                Message::Pong(_) | Message::Frame(_) => continue,
            };

            let val: Value = serde_json::from_str(&text).map_err(|e| {
                AudioError::Realtime(format!("openai realtime invalid JSON frame: {e}"))
            })?;

            self.parse_server_event(&val);
            if let Some(ev) = self.pending_events.pop_front() {
                return Ok(ev);
            }
        }
    }

    /// Gracefully closes the WebSocket connection.
    pub async fn close(&mut self) -> Result<(), AudioError> {
        self.ws
            .close(None)
            .await
            .map_err(|e| AudioError::Realtime(format!("openai realtime close failed: {e}")))
    }

    async fn send_json(&mut self, value: &Value) -> Result<(), AudioError> {
        let text = serde_json::to_string(value)
            .map_err(|e| AudioError::Realtime(format!("openai realtime serialize error: {e}")))?;
        self.ws
            .send(Message::Text(text.into()))
            .await
            .map_err(|e| AudioError::Realtime(format!("openai realtime send error: {e}")))
    }

    fn parse_server_event(&mut self, val: &Value) {
        let event_type = val.get("type").and_then(Value::as_str).unwrap_or("");
        match event_type {
            "session.created" | "session.updated" => {
                let session_id = val
                    .get("session")
                    .and_then(|s| s.get("id"))
                    .and_then(Value::as_str)
                    .map(str::to_owned);
                self.pending_events
                    .push_back(RealtimeEvent::SessionReady { session_id });
            }
            "conversation.item.created" => {
                if let Some(id) = val
                    .get("item")
                    .and_then(|i| i.get("id"))
                    .and_then(Value::as_str)
                {
                    self.track_context_item(id);
                }
            }
            "response.output_item.added"
            | "response.function_call_arguments.delta"
            | "response.function_call_arguments.done" => {
                self.parse_tool_call_event(event_type, val);
            }
            "response.audio.delta" => {
                if let Some(b64) = val.get("delta").and_then(Value::as_str)
                    && let Ok(pcm16_le) = BASE64_STANDARD.decode(b64)
                {
                    self.pending_events.push_back(RealtimeEvent::AudioDelta {
                        pcm16_le,
                        sample_rate: SAMPLE_RATE_24K,
                    });
                }
            }
            "response.audio_transcript.delta" => {
                if let Some(delta) = val.get("delta").and_then(Value::as_str) {
                    self.pending_events
                        .push_back(RealtimeEvent::TranscriptDelta {
                            text: delta.to_owned(),
                            is_final: false,
                            role: "assistant".to_owned(),
                        });
                }
            }
            "response.audio_transcript.done" => {
                if let Some(transcript) = val.get("transcript").and_then(Value::as_str) {
                    self.pending_events
                        .push_back(RealtimeEvent::TranscriptDelta {
                            text: transcript.to_owned(),
                            is_final: true,
                            role: "assistant".to_owned(),
                        });
                }
            }
            "input_audio_buffer.speech_started" => {
                self.pending_events.push_back(RealtimeEvent::Interrupted {
                    reason: "input_audio_buffer.speech_started".to_owned(),
                });
            }
            "response.done" => {
                self.pending_events.push_back(RealtimeEvent::TurnComplete);
            }
            "error" => {
                let msg = val
                    .get("error")
                    .and_then(|e| e.get("message"))
                    .and_then(Value::as_str)
                    .map_or_else(|| val.to_string(), str::to_owned);
                self.pending_events
                    .push_back(RealtimeEvent::Error { message: msg });
            }
            _ => {}
        }
    }

    fn parse_tool_call_event(&mut self, event_type: &str, val: &Value) {
        match event_type {
            "response.output_item.added" => {
                if let Some(item) = val.get("item") {
                    if let Some(id) = item.get("id").and_then(Value::as_str) {
                        self.track_context_item(id);
                    }
                    if item.get("type").and_then(Value::as_str) == Some("function_call") {
                        let call_id = item
                            .get("call_id")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_owned();
                        let name = item
                            .get("name")
                            .and_then(Value::as_str)
                            .unwrap_or("unknown")
                            .to_owned();
                        if !call_id.is_empty() {
                            self.pending_tool_calls.insert(
                                call_id,
                                PendingToolCall {
                                    name,
                                    arguments: String::new(),
                                },
                            );
                        }
                    }
                }
            }
            "response.function_call_arguments.delta" => {
                let call_id = val
                    .get("call_id")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_owned();
                let delta = val
                    .get("delta")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_owned();
                let name = val.get("name").and_then(Value::as_str).map(str::to_owned);
                let entry = self
                    .pending_tool_calls
                    .entry(call_id.clone())
                    .or_insert_with(|| PendingToolCall {
                        name: name.clone().unwrap_or_else(|| "unknown".to_owned()),
                        arguments: String::new(),
                    });
                if let Some(n) = name {
                    entry.name = n;
                }
                entry.arguments.push_str(&delta);
                self.pending_events.push_back(RealtimeEvent::ToolCallDelta {
                    call_id,
                    name: entry.name.clone(),
                    arguments_delta: delta,
                });
            }
            "response.function_call_arguments.done" => {
                let call_id = val
                    .get("call_id")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_owned();
                let prev = self.pending_tool_calls.remove(&call_id);
                let name = val
                    .get("name")
                    .and_then(Value::as_str)
                    .map(str::to_owned)
                    .or_else(|| prev.as_ref().map(|p| p.name.clone()))
                    .unwrap_or_else(|| "unknown".to_owned());
                let arguments_json = val
                    .get("arguments")
                    .and_then(Value::as_str)
                    .map(str::to_owned)
                    .or_else(|| prev.map(|p| p.arguments))
                    .unwrap_or_else(|| "{}".to_owned());
                self.pending_events.push_back(RealtimeEvent::ToolCall {
                    call_id,
                    name,
                    arguments_json,
                });
            }
            _ => {}
        }
    }
}

#[async_trait]
impl RealtimeTransport for OpenAiRealtimeTransport {
    fn provider_name(&self) -> &'static str {
        "openai_realtime"
    }

    async fn send_audio(&mut self, pcm_frame: &[f32]) -> Result<(), AudioError> {
        let pcm16 = f32_to_pcm16(pcm_frame);
        self.append_audio_pcm16(&pcm16).await
    }
}

fn parse_duration_ms(val: &Value) -> Option<u64> {
    if let Some(ms) = val.as_u64() {
        return Some(ms);
    }
    let s = val.as_str()?.trim();
    if let Some(ms_str) = s.strip_suffix("ms") {
        return ms_str.trim().parse::<u64>().ok();
    }
    if let Some(sec_str) = s.strip_suffix('s') {
        let secs = sec_str.trim().parse::<f64>().ok()?;
        if secs.is_finite() && secs >= 0.0 {
            #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
            return Some((secs * 1000.0).round() as u64);
        }
    }
    s.parse::<u64>().ok()
}

fn parse_rate_from_mime(mime: &str) -> Option<u32> {
    for part in mime.split(';') {
        if let Some(rate_str) = part.trim().strip_prefix("rate=")
            && let Ok(rate) = rate_str.trim().parse::<u32>()
        {
            return Some(rate);
        }
    }
    None
}
