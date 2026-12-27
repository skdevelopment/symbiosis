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
use futures_util::stream::{SplitSink, SplitStream};
use futures_util::{SinkExt, StreamExt};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::HeaderValue;
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream, connect_async};
use uuid::Uuid;
use zeroize::ZeroizeOnDrop;

use crate::capture::{SAMPLE_RATE_16K, SAMPLE_RATE_24K};
use crate::resample::{f32_to_pcm16, pcm16_to_le_bytes};
use crate::{AudioError, RealtimeTransport};

/// Verified live `Gemini Live` (`BidiGenerateContent` v1beta) native audio model resource name.
pub const DEFAULT_GEMINI_LIVE_MODEL: &str = "models/gemini-2.5-flash-native-audio-preview-12-2025";

type WsStream = WebSocketStream<MaybeTlsStream<TcpStream>>;
type WsSink = SplitSink<WsStream, Message>;
type WsSource = SplitStream<WsStream>;

/// Cancellation-safe inbound WebSocket item returned by split readers so `tokio::select!`
/// never cancels a `ws.send(Pong)` write mid-flush.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum RealtimeInbound {
    Event(RealtimeEvent),
    Ping(Vec<u8>),
}

fn sanitize_ws_error(raw: impl std::fmt::Display) -> String {
    let text = raw.to_string();
    // Redact any accidental `?key=...` or `&key=...` query parameter from error text.
    let mut out = String::with_capacity(text.len());
    let mut rest = text.as_str();
    while let Some(idx) = rest.find("key=") {
        out.push_str(&rest[..idx + 4]);
        out.push_str("[REDACTED]");
        let after = &rest[idx + 4..];
        let end = after
            .find(|c: char| c.is_whitespace() || matches!(c, '&' | '"' | '\'' | ')' | ']'))
            .unwrap_or(after.len());
        rest = &after[end..];
    }
    out.push_str(rest);
    out
}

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
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ZeroizeOnDrop)]
pub struct GeminiLiveConfig {
    /// Gemini Live `BidiGenerateContent` WebSocket URL (`wss://...` or loopback `ws://127.0.0.1:...`).
    /// Must NOT contain `?key=` query parameters; pass credentials via [`Self::api_key`].
    #[zeroize(skip)]
    pub url: String,
    /// Optional Gemini API key sent via the `x-goog-api-key` WebSocket upgrade HTTP header.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_key: Option<String>,
    /// Gemini Live model resource name (e.g. `"models/gemini-2.5-flash-native-audio-preview-12-2025"`).
    #[zeroize(skip)]
    pub model: String,
    /// Optional system instruction text.
    #[zeroize(skip)]
    pub system_instruction: Option<String>,
    /// Optional previous session resumption handle for seamless reconnect after `goAway`.
    #[zeroize(skip)]
    pub resumption_handle: Option<String>,
    /// Response modalities requested in `generationConfig` (default `["AUDIO"]`).
    #[zeroize(skip)]
    pub response_modalities: Vec<String>,
    /// Minimum interval between uploaded video/screen frames (`1000 ms` = `1 FPS` default).
    #[zeroize(skip)]
    pub video_frame_interval_ms: u64,
    /// Input audio sample rate in Hz (default `16_000`).
    #[zeroize(skip)]
    pub input_sample_rate: u32,
    /// Whether server-side `automaticActivityDetection` is enabled (default `false` because
    /// local `SpeechBandVad` / PTT drives manual `activityStart`/`activityEnd` signals; enabling
    /// both simultaneously triggers Google `1007` protocol errors).
    #[serde(default)]
    #[zeroize(skip)]
    pub automatic_activity_detection: bool,
}

impl GeminiLiveConfig {
    /// Creates a Gemini Live configuration targeting `url` and `model` with `16 kHz` audio,
    /// `1 FPS` video upload, `START_OF_ACTIVITY_INTERRUPTS` barge-in, and server automatic VAD
    /// disabled so local VAD / PTT can send manual activity signals without `1007` collisions.
    pub fn new(url: impl Into<String>, model: impl Into<String>) -> Self {
        Self {
            url: url.into(),
            api_key: None,
            model: model.into(),
            system_instruction: None,
            resumption_handle: None,
            response_modalities: vec!["AUDIO".to_owned()],
            video_frame_interval_ms: 1_000,
            input_sample_rate: SAMPLE_RATE_16K,
            automatic_activity_detection: false,
        }
    }

    /// Sets the Gemini API key delivered via the `x-goog-api-key` HTTP upgrade header.
    #[must_use]
    pub fn with_api_key(mut self, api_key: impl Into<String>) -> Self {
        self.api_key = Some(api_key.into());
        self
    }

    /// Enables or disables server-side `automaticActivityDetection`.
    #[must_use]
    pub const fn with_automatic_activity_detection(mut self, enabled: bool) -> Self {
        self.automatic_activity_detection = enabled;
        self
    }

    /// Attaches a previous resumption handle to restore context after a `goAway` disconnect.
    #[must_use]
    pub fn with_resumption_handle(mut self, handle: impl Into<String>) -> Self {
        self.resumption_handle = Some(handle.into());
        self
    }

    /// Sets an explicit system instruction guiding Gemini Live's concise spoken replies.
    #[must_use]
    pub fn with_system_instruction(mut self, instruction: impl Into<String>) -> Self {
        self.system_instruction = Some(instruction.into());
        self
    }

    /// Configures a custom video frame rate-limit interval in milliseconds.
    #[must_use]
    pub const fn with_video_frame_interval_ms(mut self, interval_ms: u64) -> Self {
        self.video_frame_interval_ms = interval_ms;
        self
    }
}

/// Write half of a split [`GeminiLiveTransport`] (used by cancellation-safe pump tasks).
pub(crate) struct GeminiLiveWriter {
    config: GeminiLiveConfig,
    ws_sink: WsSink,
}

impl GeminiLiveWriter {
    pub(crate) async fn send_audio(&mut self, pcm_frame: &[f32]) -> Result<(), AudioError> {
        let pcm16 = f32_to_pcm16(pcm_frame);
        let b64 = BASE64_STANDARD.encode(pcm16_to_le_bytes(&pcm16));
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

    pub(crate) async fn send_activity_start(&mut self) -> Result<(), AudioError> {
        self.send_json(&json!({ "realtimeInput": { "activityStart": {} } }))
            .await
    }

    pub(crate) async fn send_activity_end(&mut self) -> Result<(), AudioError> {
        self.send_json(&json!({ "realtimeInput": { "activityEnd": {} } }))
            .await
    }

    pub(crate) async fn send_client_text(&mut self, text: &str) -> Result<(), AudioError> {
        self.send_json(&json!({
            "clientContent": {
                "turns": [{
                    "role": "user",
                    "parts": [{ "text": text }]
                }],
                "turnComplete": true
            }
        }))
        .await
    }

    pub(crate) async fn send_pong(&mut self, payload: Vec<u8>) -> Result<(), AudioError> {
        self.ws_sink
            .send(Message::Pong(payload.into()))
            .await
            .map_err(|e| {
                AudioError::Realtime(format!("gemini live pong failed: {}", sanitize_ws_error(e)))
            })
    }

    pub(crate) async fn close(&mut self) -> Result<(), AudioError> {
        self.ws_sink.close().await.map_err(|e| {
            AudioError::Realtime(format!(
                "gemini live close failed: {}",
                sanitize_ws_error(e)
            ))
        })
    }

    async fn send_json(&mut self, value: &Value) -> Result<(), AudioError> {
        let text = serde_json::to_string(value)
            .map_err(|e| AudioError::Realtime(format!("gemini live serialize error: {e}")))?;
        self.ws_sink
            .send(Message::Text(text.into()))
            .await
            .map_err(|e| {
                AudioError::Realtime(format!("gemini live send error: {}", sanitize_ws_error(e)))
            })
    }
}

/// Read-only half of a split [`GeminiLiveTransport`] (100% cancellation-safe in `tokio::select!`).
pub(crate) struct GeminiLiveReader {
    ws_stream: WsSource,
    session_id: String,
    checkpoint: Option<ResumptionCheckpoint>,
    pending_events: VecDeque<RealtimeEvent>,
}

impl GeminiLiveReader {
    pub(crate) async fn next_inbound(&mut self) -> Result<RealtimeInbound, AudioError> {
        if let Some(queued) = self.pending_events.pop_front() {
            return Ok(RealtimeInbound::Event(queued));
        }

        loop {
            let Some(frame) = self.ws_stream.next().await else {
                return Ok(RealtimeInbound::Event(RealtimeEvent::Closed));
            };
            let msg = frame.map_err(|e| {
                AudioError::Realtime(format!("gemini live recv error: {}", sanitize_ws_error(e)))
            })?;

            let text = match msg {
                Message::Text(t) => t.to_string(),
                Message::Binary(b) => String::from_utf8(b.to_vec()).map_err(|e| {
                    AudioError::Realtime(format!("gemini live non-utf8 binary frame: {e}"))
                })?,
                Message::Ping(p) => return Ok(RealtimeInbound::Ping(p.to_vec())),
                Message::Close(frame) => {
                    if let Some(cf) = frame {
                        let code: u16 = cf.code.into();
                        let reason = sanitize_ws_error(cf.reason.as_str());
                        if code != 1000 && code != 1001 {
                            return Ok(RealtimeInbound::Event(RealtimeEvent::Error {
                                message: format!("Gemini Live WebSocket closed ({code}): {reason}"),
                            }));
                        }
                    }
                    return Ok(RealtimeInbound::Event(RealtimeEvent::Closed));
                }
                Message::Pong(_) | Message::Frame(_) => continue,
            };

            let val: Value = serde_json::from_str(&text).map_err(|e| {
                AudioError::Realtime(format!("gemini live invalid JSON frame: {e}"))
            })?;

            parse_gemini_server_message(
                &self.session_id,
                &mut self.checkpoint,
                &mut self.pending_events,
                &val,
            );
            if let Some(ev) = self.pending_events.pop_front() {
                return Ok(RealtimeInbound::Event(ev));
            }
        }
    }
}

/// Full-duplex `Gemini Live` WebSocket transport implementing `BidiGenerateContent` setup,
/// `16 kHz` `PCM16LE` streaming, `1 FPS` screen frame upload, `START_OF_ACTIVITY_INTERRUPTS`
/// barge-in, and `goAway` graceful session resumption checkpointing.
pub struct GeminiLiveTransport {
    config: GeminiLiveConfig,
    ws_sink: WsSink,
    ws_stream: WsSource,
    session_id: String,
    last_video_sent: Option<Instant>,
    checkpoint: Option<ResumptionCheckpoint>,
    pending_events: VecDeque<RealtimeEvent>,
}

impl GeminiLiveTransport {
    /// Connects to the Gemini Live WebSocket endpoint using the `x-goog-api-key` header (never
    /// `?key=` URL query strings) and sends the initial `BidiGenerateContent` `setup` message.
    pub async fn connect(config: GeminiLiveConfig) -> Result<Self, AudioError> {
        let mut request = config.url.as_str().into_client_request().map_err(|e| {
            AudioError::Realtime(format!(
                "gemini live invalid request URL: {}",
                sanitize_ws_error(e)
            ))
        })?;
        if let Some(ref key) = config.api_key {
            let trimmed = key.trim();
            if !trimmed.is_empty() {
                let val = HeaderValue::from_str(trimmed).map_err(|e| {
                    AudioError::InvalidConfig(format!("invalid x-goog-api-key header: {e}"))
                })?;
                request.headers_mut().insert("x-goog-api-key", val);
            }
        }

        let (ws, _resp) = connect_async(request).await.map_err(|e| {
            AudioError::Realtime(format!(
                "gemini live websocket connect failed: {}",
                sanitize_ws_error(e)
            ))
        })?;
        let (ws_sink, ws_stream) = ws.split();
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
            ws_sink,
            ws_stream,
            session_id,
            last_video_sent: None,
            checkpoint: initial_checkpoint,
            pending_events: VecDeque::new(),
        };
        transport.send_setup().await?;
        tracing::debug!(session_id = %transport.session_id, "gemini live setup sent");
        Ok(transport)
    }

    /// Waits up to `timeout` for the server's `setupComplete` handshake acknowledgement,
    /// surfacing immediate WebSocket close errors (`1007`/`1008`/invalid model/auth) instead
    /// of silently succeeding before the server rejects `setup`.
    pub async fn verify_setup(&mut self, timeout: Duration) -> Result<(), AudioError> {
        let ev = tokio::time::timeout(timeout, self.next_event())
            .await
            .map_err(|_| {
                AudioError::Realtime(
                    "timed out waiting for Gemini Live setupComplete handshake".to_owned(),
                )
            })??;
        match ev {
            RealtimeEvent::SessionReady { .. } => Ok(()),
            RealtimeEvent::Error { message } => Err(AudioError::Realtime(message)),
            RealtimeEvent::Closed => Err(AudioError::Realtime(
                "Gemini Live WebSocket closed before setupComplete".to_owned(),
            )),
            other => {
                self.pending_events.push_front(other);
                Ok(())
            }
        }
    }

    /// Splits this transport into a write half and a cancellation-safe read half.
    pub(crate) fn into_split(self) -> (GeminiLiveWriter, GeminiLiveReader) {
        let writer = GeminiLiveWriter {
            config: self.config,
            ws_sink: self.ws_sink,
        };
        let reader = GeminiLiveReader {
            ws_stream: self.ws_stream,
            session_id: self.session_id,
            checkpoint: self.checkpoint,
            pending_events: self.pending_events,
        };
        (writer, reader)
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
            let Some(frame) = self.ws_stream.next().await else {
                return Ok(RealtimeEvent::Closed);
            };
            let msg = frame.map_err(|e| {
                AudioError::Realtime(format!("gemini live recv error: {}", sanitize_ws_error(e)))
            })?;

            let text = match msg {
                Message::Text(t) => t.to_string(),
                Message::Binary(b) => String::from_utf8(b.to_vec()).map_err(|e| {
                    AudioError::Realtime(format!("gemini live non-utf8 binary frame: {e}"))
                })?,
                Message::Ping(p) => {
                    self.ws_sink.send(Message::Pong(p)).await.map_err(|e| {
                        AudioError::Realtime(format!(
                            "gemini live pong failed: {}",
                            sanitize_ws_error(e)
                        ))
                    })?;
                    continue;
                }
                Message::Close(frame) => {
                    if let Some(cf) = frame {
                        let code: u16 = cf.code.into();
                        let reason = sanitize_ws_error(cf.reason.as_str());
                        if code != 1000 && code != 1001 {
                            return Ok(RealtimeEvent::Error {
                                message: format!("Gemini Live WebSocket closed ({code}): {reason}"),
                            });
                        }
                    }
                    return Ok(RealtimeEvent::Closed);
                }
                Message::Pong(_) | Message::Frame(_) => continue,
            };

            let val: Value = serde_json::from_str(&text).map_err(|e| {
                AudioError::Realtime(format!("gemini live invalid JSON frame: {e}"))
            })?;

            parse_gemini_server_message(
                &self.session_id,
                &mut self.checkpoint,
                &mut self.pending_events,
                &val,
            );
            if let Some(ev) = self.pending_events.pop_front() {
                return Ok(ev);
            }
        }
    }

    /// Gracefully closes the WebSocket connection.
    pub async fn close(&mut self) -> Result<(), AudioError> {
        self.ws_sink.close().await.map_err(|e| {
            AudioError::Realtime(format!(
                "gemini live close failed: {}",
                sanitize_ws_error(e)
            ))
        })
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
            "inputAudioTranscription": {},
            "outputAudioTranscription": {},
            "realtimeInputConfig": {
                "activityHandling": "START_OF_ACTIVITY_INTERRUPTS",
                "automaticActivityDetection": {
                    "disabled": !self.config.automatic_activity_detection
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
        self.ws_sink
            .send(Message::Text(text.into()))
            .await
            .map_err(|e| {
                AudioError::Realtime(format!("gemini live send error: {}", sanitize_ws_error(e)))
            })
    }
}

fn parse_gemini_server_message(
    session_id: &str,
    checkpoint: &mut Option<ResumptionCheckpoint>,
    pending_events: &mut VecDeque<RealtimeEvent>,
    val: &Value,
) {
    if val.get("setupComplete").is_some() {
        pending_events.push_back(RealtimeEvent::SessionReady {
            session_id: Some(session_id.to_owned()),
        });
    }
    parse_gemini_resumption_and_go_away(session_id, checkpoint, pending_events, val);
    if let Some(sc) = val.get("serverContent") {
        parse_gemini_server_content(pending_events, sc);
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
            pending_events.push_back(RealtimeEvent::ToolCall {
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
        pending_events.push_back(RealtimeEvent::Error { message: msg });
    }
}

fn parse_gemini_resumption_and_go_away(
    session_id: &str,
    checkpoint: &mut Option<ResumptionCheckpoint>,
    pending_events: &mut VecDeque<RealtimeEvent>,
    val: &Value,
) {
    if let Some(update) = val.get("sessionResumptionUpdate")
        && let Some(handle) = update.get("newHandle").and_then(Value::as_str)
    {
        let resumable = update
            .get("resumable")
            .and_then(Value::as_bool)
            .unwrap_or(true);
        let prev_go_away = checkpoint.as_ref().is_some_and(|c| c.go_away_received);
        let prev_time_left = checkpoint.as_ref().and_then(|c| c.time_left_ms);
        *checkpoint = Some(ResumptionCheckpoint {
            session_id: session_id.to_owned(),
            handle: handle.to_owned(),
            resumable,
            go_away_received: prev_go_away,
            time_left_ms: prev_time_left,
        });
        pending_events.push_back(RealtimeEvent::SessionResumptionUpdate {
            handle: handle.to_owned(),
            resumable,
        });
    }

    if let Some(go_away) = val.get("goAway") {
        let time_left_ms = go_away.get("timeLeft").and_then(parse_duration_ms);
        if let Some(cp) = checkpoint.as_mut() {
            cp.go_away_received = true;
            cp.time_left_ms = time_left_ms;
        }
        let handle = checkpoint.as_ref().map(|c| c.handle.clone());
        tracing::warn!(
            session_id = %session_id,
            ?time_left_ms,
            has_resumption_handle = handle.is_some(),
            "gemini live goAway received"
        );
        pending_events.push_back(RealtimeEvent::GoAway {
            time_left_ms,
            resumption_handle: handle,
        });
    }
}

fn parse_gemini_server_content(pending_events: &mut VecDeque<RealtimeEvent>, sc: &Value) {
    if sc.get("interrupted").and_then(Value::as_bool) == Some(true) {
        pending_events.push_back(RealtimeEvent::Interrupted {
            reason: "START_OF_ACTIVITY_INTERRUPTS".to_owned(),
        });
    }

    // Parse user speech transcription separately with role = "user".
    if let Some(input_tx) = sc.get("inputTranscription")
        && let Some(text) = input_tx.get("text").and_then(Value::as_str)
    {
        let finished = input_tx
            .get("finished")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        pending_events.push_back(RealtimeEvent::TranscriptDelta {
            text: text.to_owned(),
            is_final: finished,
            role: "user".to_owned(),
        });
    }

    if let Some(parts) = sc
        .get("modelTurn")
        .and_then(|m| m.get("parts"))
        .and_then(Value::as_array)
    {
        for part in parts {
            if let Some(text) = part.get("text").and_then(Value::as_str) {
                pending_events.push_back(RealtimeEvent::TranscriptDelta {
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
                pending_events.push_back(RealtimeEvent::AudioDelta {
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
        let finished = sc
            .get("outputTranscription")
            .and_then(|o| o.get("finished"))
            .and_then(Value::as_bool)
            .unwrap_or(false);
        pending_events.push_back(RealtimeEvent::TranscriptDelta {
            text: tx.to_owned(),
            is_final: finished,
            role: "assistant".to_owned(),
        });
    }

    if sc.get("turnComplete").and_then(Value::as_bool) == Some(true) {
        pending_events.push_back(RealtimeEvent::TurnComplete);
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

#[allow(clippy::unnecessary_wraps)]
fn default_openai_input_transcription_model() -> Option<String> {
    Some("gpt-4o-mini-transcribe".to_owned())
}

/// Configuration for [`OpenAiRealtimeTransport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ZeroizeOnDrop)]
pub struct OpenAiRealtimeConfig {
    /// Realtime WebSocket URL (`wss://api.openai.com/v1/realtime?model=...` or loopback `ws://...`).
    #[zeroize(skip)]
    pub url: String,
    /// Optional Bearer API key sent in the WebSocket HTTP upgrade `Authorization` header.
    pub api_key: Option<String>,
    /// Voice preset (e.g. `"alloy"`, `"marin"`, `"cedar"`).
    #[zeroize(skip)]
    pub voice: String,
    /// Optional system instructions sent in `session.update`.
    #[zeroize(skip)]
    pub instructions: Option<String>,
    /// Maximum conversation items retained before pruning oldest items via `conversation.item.delete`.
    #[zeroize(skip)]
    pub max_context_items: usize,
    /// Optional `OpenAI` function tool declarations included in `session.update`.
    #[zeroize(skip)]
    pub tools: Vec<Value>,
    /// Whether `OpenAI` server-side VAD is enabled (default `false` when local VAD / PTT
    /// commits buffers manually, preventing `input_audio_buffer_commit_empty` collisions).
    #[serde(default)]
    #[zeroize(skip)]
    pub server_vad: bool,
    /// Transcription model for user speech (`input_audio_transcription`, default `"gpt-4o-mini-transcribe"`).
    #[serde(default = "default_openai_input_transcription_model")]
    #[zeroize(skip)]
    pub input_transcription_model: Option<String>,
}

impl OpenAiRealtimeConfig {
    /// Creates an `OpenAI` Realtime configuration for `url` with `24 kHz` `pcm16` I/O,
    /// user `input_audio_transcription`, and bounded context-window pruning.
    pub fn new(url: impl Into<String>) -> Self {
        Self {
            url: url.into(),
            api_key: None,
            voice: "alloy".to_owned(),
            instructions: None,
            max_context_items: 24,
            tools: Vec::new(),
            server_vad: false,
            input_transcription_model: default_openai_input_transcription_model(),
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

    /// Enables or disables `OpenAI` server-side VAD (`turn_detection`).
    #[must_use]
    pub const fn with_server_vad(mut self, enabled: bool) -> Self {
        self.server_vad = enabled;
        self
    }
}

#[derive(Debug, Clone)]
struct PendingToolCall {
    name: String,
    arguments: String,
}

/// Write half of a split [`OpenAiRealtimeTransport`].
pub(crate) struct OpenAiRealtimeWriter {
    ws_sink: WsSink,
}

impl OpenAiRealtimeWriter {
    pub(crate) async fn send_audio(&mut self, pcm_frame: &[f32]) -> Result<(), AudioError> {
        let pcm16 = f32_to_pcm16(pcm_frame);
        let b64 = BASE64_STANDARD.encode(pcm16_to_le_bytes(&pcm16));
        let msg = json!({
            "event_id": Uuid::new_v4().to_string(),
            "type": "input_audio_buffer.append",
            "audio": b64,
        });
        self.send_json(&msg).await
    }

    pub(crate) async fn commit_audio(&mut self, create_response: bool) -> Result<(), AudioError> {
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

    pub(crate) async fn clear_audio_buffer(&mut self) -> Result<(), AudioError> {
        let msg = json!({
            "event_id": Uuid::new_v4().to_string(),
            "type": "input_audio_buffer.clear",
        });
        self.send_json(&msg).await
    }

    pub(crate) async fn send_pong(&mut self, payload: Vec<u8>) -> Result<(), AudioError> {
        self.ws_sink
            .send(Message::Pong(payload.into()))
            .await
            .map_err(|e| {
                AudioError::Realtime(format!(
                    "openai realtime pong failed: {}",
                    sanitize_ws_error(e)
                ))
            })
    }

    pub(crate) async fn close(&mut self) -> Result<(), AudioError> {
        self.ws_sink.close().await.map_err(|e| {
            AudioError::Realtime(format!(
                "openai realtime close failed: {}",
                sanitize_ws_error(e)
            ))
        })
    }

    async fn send_json(&mut self, value: &Value) -> Result<(), AudioError> {
        let text = serde_json::to_string(value)
            .map_err(|e| AudioError::Realtime(format!("openai realtime serialize error: {e}")))?;
        self.ws_sink
            .send(Message::Text(text.into()))
            .await
            .map_err(|e| {
                AudioError::Realtime(format!(
                    "openai realtime send error: {}",
                    sanitize_ws_error(e)
                ))
            })
    }
}

/// Read-only half of a split [`OpenAiRealtimeTransport`] (100% cancellation-safe in `tokio::select!`).
pub(crate) struct OpenAiRealtimeReader {
    ws_stream: WsSource,
    context_items: VecDeque<String>,
    pending_tool_calls: HashMap<String, PendingToolCall>,
    pending_events: VecDeque<RealtimeEvent>,
}

impl OpenAiRealtimeReader {
    pub(crate) async fn next_inbound(&mut self) -> Result<RealtimeInbound, AudioError> {
        if let Some(queued) = self.pending_events.pop_front() {
            return Ok(RealtimeInbound::Event(queued));
        }

        loop {
            let Some(frame) = self.ws_stream.next().await else {
                return Ok(RealtimeInbound::Event(RealtimeEvent::Closed));
            };
            let msg = frame.map_err(|e| {
                AudioError::Realtime(format!(
                    "openai realtime recv error: {}",
                    sanitize_ws_error(e)
                ))
            })?;

            let text = match msg {
                Message::Text(t) => t.to_string(),
                Message::Binary(b) => String::from_utf8(b.to_vec()).map_err(|e| {
                    AudioError::Realtime(format!("openai realtime non-utf8 binary frame: {e}"))
                })?,
                Message::Ping(p) => return Ok(RealtimeInbound::Ping(p.to_vec())),
                Message::Close(frame) => {
                    if let Some(cf) = frame {
                        let code: u16 = cf.code.into();
                        let reason = sanitize_ws_error(cf.reason.as_str());
                        if code != 1000 && code != 1001 {
                            return Ok(RealtimeInbound::Event(RealtimeEvent::Error {
                                message: format!("Gemini Live WebSocket closed ({code}): {reason}"),
                            }));
                        }
                    }
                    return Ok(RealtimeInbound::Event(RealtimeEvent::Closed));
                }
                Message::Pong(_) | Message::Frame(_) => continue,
            };

            let val: Value = serde_json::from_str(&text).map_err(|e| {
                AudioError::Realtime(format!("openai realtime invalid JSON frame: {e}"))
            })?;

            parse_openai_server_event(
                &mut self.context_items,
                &mut self.pending_tool_calls,
                &mut self.pending_events,
                &val,
            );
            if let Some(ev) = self.pending_events.pop_front() {
                return Ok(RealtimeInbound::Event(ev));
            }
        }
    }
}

/// Full-duplex `OpenAI Realtime` WebSocket transport implementing `session.update`, `24 kHz`
/// `PCM16LE` input audio append/commit/truncate on barge-in, streaming tool-call events, and
/// context-window item pruning.
pub struct OpenAiRealtimeTransport {
    config: OpenAiRealtimeConfig,
    ws_sink: WsSink,
    ws_stream: WsSource,
    context_items: VecDeque<String>,
    pending_tool_calls: HashMap<String, PendingToolCall>,
    pending_events: VecDeque<RealtimeEvent>,
}

impl OpenAiRealtimeTransport {
    /// Connects to the `OpenAI` Realtime WebSocket endpoint and sends `session.update`.
    pub async fn connect(config: OpenAiRealtimeConfig) -> Result<Self, AudioError> {
        let mut request = config.url.as_str().into_client_request().map_err(|e| {
            AudioError::Realtime(format!(
                "openai realtime invalid request URL: {}",
                sanitize_ws_error(e)
            ))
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
            AudioError::Realtime(format!(
                "openai realtime websocket connect failed: {}",
                sanitize_ws_error(e)
            ))
        })?;
        let (ws_sink, ws_stream) = ws.split();

        let mut transport = Self {
            config,
            ws_sink,
            ws_stream,
            context_items: VecDeque::new(),
            pending_tool_calls: HashMap::new(),
            pending_events: VecDeque::new(),
        };
        transport.send_session_update().await?;
        Ok(transport)
    }

    /// Waits up to `timeout` for the server's `setupComplete` handshake acknowledgement,
    /// surfacing immediate WebSocket close errors (`1007`/`1008`/invalid model/auth) instead
    /// of silently succeeding before the server rejects `setup`.
    pub async fn verify_setup(&mut self, timeout: Duration) -> Result<(), AudioError> {
        let ev = tokio::time::timeout(timeout, self.next_event())
            .await
            .map_err(|_| {
                AudioError::Realtime(
                    "timed out waiting for Gemini Live setupComplete handshake".to_owned(),
                )
            })??;
        match ev {
            RealtimeEvent::SessionReady { .. } => Ok(()),
            RealtimeEvent::Error { message } => Err(AudioError::Realtime(message)),
            RealtimeEvent::Closed => Err(AudioError::Realtime(
                "Gemini Live WebSocket closed before setupComplete".to_owned(),
            )),
            other => {
                self.pending_events.push_front(other);
                Ok(())
            }
        }
    }

    /// Splits this transport into a write half and a cancellation-safe read half.
    pub(crate) fn into_split(self) -> (OpenAiRealtimeWriter, OpenAiRealtimeReader) {
        let writer = OpenAiRealtimeWriter {
            ws_sink: self.ws_sink,
        };
        let reader = OpenAiRealtimeReader {
            ws_stream: self.ws_stream,
            context_items: self.context_items,
            pending_tool_calls: self.pending_tool_calls,
            pending_events: self.pending_events,
        };
        (writer, reader)
    }

    /// Sends `session.update` configuring `24 kHz` `pcm16` audio, user input transcription,
    /// voice, turn detection (null when local VAD drives manual commits), and tools.
    pub async fn send_session_update(&mut self) -> Result<(), AudioError> {
        let turn_detection = if self.config.server_vad {
            json!({
                "type": "server_vad",
                "create_response": true,
                "interrupt_response": true,
            })
        } else {
            Value::Null
        };

        let mut session = json!({
            "modalities": ["audio", "text"],
            "voice": self.config.voice,
            "input_audio_format": "pcm16",
            "output_audio_format": "pcm16",
            "turn_detection": turn_detection,
            "tools": self.config.tools,
        });
        if let Some(ref model) = self.config.input_transcription_model {
            session["input_audio_transcription"] = json!({ "model": model });
        }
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
            let Some(frame) = self.ws_stream.next().await else {
                return Ok(RealtimeEvent::Closed);
            };
            let msg = frame.map_err(|e| {
                AudioError::Realtime(format!(
                    "openai realtime recv error: {}",
                    sanitize_ws_error(e)
                ))
            })?;

            let text = match msg {
                Message::Text(t) => t.to_string(),
                Message::Binary(b) => String::from_utf8(b.to_vec()).map_err(|e| {
                    AudioError::Realtime(format!("openai realtime non-utf8 binary frame: {e}"))
                })?,
                Message::Ping(p) => {
                    self.ws_sink.send(Message::Pong(p)).await.map_err(|e| {
                        AudioError::Realtime(format!(
                            "openai realtime pong failed: {}",
                            sanitize_ws_error(e)
                        ))
                    })?;
                    continue;
                }
                Message::Close(frame) => {
                    if let Some(cf) = frame {
                        let code: u16 = cf.code.into();
                        let reason = sanitize_ws_error(cf.reason.as_str());
                        if code != 1000 && code != 1001 {
                            return Ok(RealtimeEvent::Error {
                                message: format!("Gemini Live WebSocket closed ({code}): {reason}"),
                            });
                        }
                    }
                    return Ok(RealtimeEvent::Closed);
                }
                Message::Pong(_) | Message::Frame(_) => continue,
            };

            let val: Value = serde_json::from_str(&text).map_err(|e| {
                AudioError::Realtime(format!("openai realtime invalid JSON frame: {e}"))
            })?;

            parse_openai_server_event(
                &mut self.context_items,
                &mut self.pending_tool_calls,
                &mut self.pending_events,
                &val,
            );
            if let Some(ev) = self.pending_events.pop_front() {
                return Ok(ev);
            }
        }
    }

    /// Gracefully closes the WebSocket connection.
    pub async fn close(&mut self) -> Result<(), AudioError> {
        self.ws_sink.close().await.map_err(|e| {
            AudioError::Realtime(format!(
                "openai realtime close failed: {}",
                sanitize_ws_error(e)
            ))
        })
    }

    async fn send_json(&mut self, value: &Value) -> Result<(), AudioError> {
        let text = serde_json::to_string(value)
            .map_err(|e| AudioError::Realtime(format!("openai realtime serialize error: {e}")))?;
        self.ws_sink
            .send(Message::Text(text.into()))
            .await
            .map_err(|e| {
                AudioError::Realtime(format!(
                    "openai realtime send error: {}",
                    sanitize_ws_error(e)
                ))
            })
    }
}

fn parse_openai_server_event(
    context_items: &mut VecDeque<String>,
    pending_tool_calls: &mut HashMap<String, PendingToolCall>,
    pending_events: &mut VecDeque<RealtimeEvent>,
    val: &Value,
) {
    let event_type = val.get("type").and_then(Value::as_str).unwrap_or("");
    match event_type {
        "session.created" | "session.updated" => {
            let session_id = val
                .get("session")
                .and_then(|s| s.get("id"))
                .and_then(Value::as_str)
                .map(str::to_owned);
            pending_events.push_back(RealtimeEvent::SessionReady { session_id });
        }
        "conversation.item.created" => {
            if let Some(id) = val
                .get("item")
                .and_then(|i| i.get("id"))
                .and_then(Value::as_str)
                && !context_items.iter().any(|existing| existing == id)
            {
                context_items.push_back(id.to_owned());
            }
        }
        "conversation.item.input_audio_transcription.delta" => {
            if let Some(delta) = val.get("delta").and_then(Value::as_str) {
                pending_events.push_back(RealtimeEvent::TranscriptDelta {
                    text: delta.to_owned(),
                    is_final: false,
                    role: "user".to_owned(),
                });
            }
        }
        "conversation.item.input_audio_transcription.completed" => {
            if let Some(transcript) = val.get("transcript").and_then(Value::as_str) {
                pending_events.push_back(RealtimeEvent::TranscriptDelta {
                    text: transcript.to_owned(),
                    is_final: true,
                    role: "user".to_owned(),
                });
            }
        }
        "response.output_item.added"
        | "response.function_call_arguments.delta"
        | "response.function_call_arguments.done" => {
            parse_openai_tool_call_event(
                context_items,
                pending_tool_calls,
                pending_events,
                event_type,
                val,
            );
        }
        "response.audio.delta" => {
            if let Some(b64) = val.get("delta").and_then(Value::as_str)
                && let Ok(pcm16_le) = BASE64_STANDARD.decode(b64)
            {
                pending_events.push_back(RealtimeEvent::AudioDelta {
                    pcm16_le,
                    sample_rate: SAMPLE_RATE_24K,
                });
            }
        }
        "response.audio_transcript.delta" => {
            if let Some(delta) = val.get("delta").and_then(Value::as_str) {
                pending_events.push_back(RealtimeEvent::TranscriptDelta {
                    text: delta.to_owned(),
                    is_final: false,
                    role: "assistant".to_owned(),
                });
            }
        }
        "response.audio_transcript.done" => {
            if let Some(transcript) = val.get("transcript").and_then(Value::as_str) {
                pending_events.push_back(RealtimeEvent::TranscriptDelta {
                    text: transcript.to_owned(),
                    is_final: true,
                    role: "assistant".to_owned(),
                });
            }
        }
        "input_audio_buffer.speech_started" => {
            pending_events.push_back(RealtimeEvent::Interrupted {
                reason: "input_audio_buffer.speech_started".to_owned(),
            });
        }
        "response.done" => {
            pending_events.push_back(RealtimeEvent::TurnComplete);
        }
        "error" => {
            let msg = val
                .get("error")
                .and_then(|e| e.get("message"))
                .and_then(Value::as_str)
                .map_or_else(|| val.to_string(), str::to_owned);
            pending_events.push_back(RealtimeEvent::Error { message: msg });
        }
        _ => {}
    }
}

fn parse_openai_tool_call_event(
    context_items: &mut VecDeque<String>,
    pending_tool_calls: &mut HashMap<String, PendingToolCall>,
    pending_events: &mut VecDeque<RealtimeEvent>,
    event_type: &str,
    val: &Value,
) {
    match event_type {
        "response.output_item.added" => {
            if let Some(item) = val.get("item") {
                if let Some(id) = item.get("id").and_then(Value::as_str)
                    && !context_items.iter().any(|existing| existing == id)
                {
                    context_items.push_back(id.to_owned());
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
                        pending_tool_calls.insert(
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
            let entry = pending_tool_calls
                .entry(call_id.clone())
                .or_insert_with(|| PendingToolCall {
                    name: name.clone().unwrap_or_else(|| "unknown".to_owned()),
                    arguments: String::new(),
                });
            if let Some(n) = name {
                entry.name = n;
            }
            entry.arguments.push_str(&delta);
            pending_events.push_back(RealtimeEvent::ToolCallDelta {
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
            let prev = pending_tool_calls.remove(&call_id);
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
            pending_events.push_back(RealtimeEvent::ToolCall {
                call_id,
                name,
                arguments_json,
            });
        }
        _ => {}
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
