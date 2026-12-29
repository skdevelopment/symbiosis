//! Scoped Linux `PipeWire` WebRTC AEC3 (`libpipewire-module-echo-cancel` + `libspa-aec-webrtc`)
//! session manager (zero `unsafe`).
//!
//! Spawns a private, broker-scoped `pipewire -c <temp.conf>` client process that exposes two
//! low-priority virtual nodes (`priority.session = 0`, `priority.driver = 0`):
//! - `symbiosis_aec_sink_<pid>_<id>` (speaker render reference sink routed to default output)
//! - `symbiosis_aec_source_<pid>_<id>` (sample-synchronized WebRTC AEC3 echo-cancelled mic)
//!
//! Guarantees:
//! - NEVER mutates or overrides the user's global desktop default audio sink or source.
//! - Uses PID+UUID-scoped node names so multiple instances never collide.
//! - Automatically tears down both virtual nodes and removes its temporary config file on
//!   [`PipeWireEchoCancelSession::stop`] or [`Drop`].
//! - Compiles cleanly on macOS and Windows (where [`PipeWireEchoCancelSession::try_start`]
//!   returns `None` so cross-platform playback echo guard runs seamlessly).

use std::path::PathBuf;

/// Prefix shared by all broker-scoped internal Symbiosis `PipeWire` AEC virtual nodes.
pub const SYMBIOSIS_AEC_NODE_PREFIX: &str = "symbiosis_aec_";

/// Returns `true` if `node_name` is an internal Symbiosis `PipeWire` AEC virtual node that
/// should be hidden from user-facing microphone device dropdowns.
pub fn is_internal_symbiosis_aec_node(node_name: &str) -> bool {
    node_name.trim().starts_with(SYMBIOSIS_AEC_NODE_PREFIX)
}

/// Configuration for a scoped [`PipeWireEchoCancelSession`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PipeWireAecConfig {
    /// Internal processing sample rate in Hz (default `48_000` matching USB DAC & webcam mics).
    pub sample_rate: u32,
    /// Native `PipeWire` quantum in samples (default `480` = `10 ms` at `48 kHz`).
    pub quantum_samples: u32,
    /// Optional explicit physical capture source target (uses `PipeWire` default mic if `None`).
    pub capture_target: Option<String>,
    /// Optional explicit physical speaker playback target (uses `PipeWire` default sink if `None`).
    pub playback_target: Option<String>,
}

impl Default for PipeWireAecConfig {
    fn default() -> Self {
        Self {
            sample_rate: 48_000,
            quantum_samples: 480,
            capture_target: None,
            playback_target: None,
        }
    }
}

/// Validates that a `PipeWire` node name contains only safe identifier characters.
pub fn is_safe_pipewire_node_name(name: &str) -> bool {
    let trimmed = name.trim();
    !trimmed.is_empty()
        && trimmed.len() <= 128
        && trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
}

/// Renders the scoped `PipeWire` WebRTC AEC3 client configuration string.
pub fn render_pipewire_aec_config(
    sink_name: &str,
    source_name: &str,
    capture_name: &str,
    playback_name: &str,
    cfg: &PipeWireAecConfig,
) -> String {
    let rate = cfg.sample_rate.clamp(16_000, 96_000);
    let quantum = cfg.quantum_samples.clamp(160, 2_048);

    let capture_target_line = cfg
        .capture_target
        .as_deref()
        .map(str::trim)
        .filter(|s| is_safe_pipewire_node_name(s))
        .map(|s| format!("                target.object = \"{s}\"\n"))
        .unwrap_or_default();

    let playback_target_line = cfg
        .playback_target
        .as_deref()
        .map(str::trim)
        .filter(|s| is_safe_pipewire_node_name(s))
        .map(|s| format!("                target.object = \"{s}\"\n"))
        .unwrap_or_default();

    format!(
        r#"context.properties = {{
    log.level = 1
}}
context.spa-libs = {{
    audio.convert.* = audioconvert/libspa-audioconvert
    support.*       = support/libspa-support
}}
context.modules = [
    {{ name = libpipewire-module-rt
        flags = [ ifexists nofail ]
    }}
    {{ name = libpipewire-module-protocol-native }}
    {{ name = libpipewire-module-client-node }}
    {{ name = libpipewire-module-adapter }}
    {{ name = libpipewire-module-echo-cancel
        args = {{
            library.name = aec/libspa-aec-webrtc
            node.latency = {quantum}/{rate}
            audio.rate = {rate}
            aec.args = {{
                webrtc.gain_control = false
                webrtc.high_pass_filter = true
                webrtc.noise_suppression = true
                webrtc.transient_suppression = true
                webrtc.voice_detection = false
                webrtc.mobile_mode = false
            }}
            capture.props = {{
                node.name = "{capture_name}"
                node.passive = true
{capture_target_line}            }}
            source.props = {{
                node.name = "{source_name}"
                node.description = "Symbiosis Echo-Cancelled Mic"
                audio.channels = 1
                audio.position = [ MONO ]
                priority.session = 0
                priority.driver = 0
            }}
            sink.props = {{
                node.name = "{sink_name}"
                node.description = "Symbiosis Echo-Cancel Reference Sink"
                audio.channels = 1
                audio.position = [ MONO ]
                priority.session = 0
                priority.driver = 0
            }}
            playback.props = {{
                node.name = "{playback_name}"
                node.passive = true
{playback_target_line}            }}
        }}
    }}
]
"#
    )
}

/// Returns `true` when Linux `PipeWire` WebRTC AEC3 (`libpipewire-module-echo-cancel.so` +
/// `libspa-aec-webrtc.so` + `pipewire` + `pw-cat` + `pw-record`) is installed on this host.
#[allow(clippy::missing_const_for_fn)]
pub fn is_pipewire_webrtc_aec_available() -> bool {
    #[cfg(target_os = "linux")]
    {
        let has_bins = ["pipewire", "pw-cat", "pw-record", "pactl"]
            .iter()
            .all(|bin| find_exec(bin).is_some());
        if !has_bins {
            return false;
        }
        let has_echo_mod = [
            "/usr/lib/pipewire-0.3/libpipewire-module-echo-cancel.so",
            "/usr/lib64/pipewire-0.3/libpipewire-module-echo-cancel.so",
            "/usr/lib/x86_64-linux-gnu/pipewire-0.3/libpipewire-module-echo-cancel.so",
            "/usr/lib/aarch64-linux-gnu/pipewire-0.3/libpipewire-module-echo-cancel.so",
        ]
        .iter()
        .any(|p| PathBuf::from(p).is_file());
        let has_webrtc_spa = [
            "/usr/lib/spa-0.2/aec/libspa-aec-webrtc.so",
            "/usr/lib64/spa-0.2/aec/libspa-aec-webrtc.so",
            "/usr/lib/x86_64-linux-gnu/spa-0.2/aec/libspa-aec-webrtc.so",
            "/usr/lib/aarch64-linux-gnu/spa-0.2/aec/libspa-aec-webrtc.so",
        ]
        .iter()
        .any(|p| PathBuf::from(p).is_file());
        has_echo_mod && has_webrtc_spa
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

/// Broker-scoped `PipeWire` WebRTC AEC3 virtual sink/source pair that cleans itself up on drop.
pub struct PipeWireEchoCancelSession {
    sink_name: String,
    source_name: String,
    config_path: PathBuf,
    #[cfg(target_os = "linux")]
    child: Option<tokio::process::Child>,
}

impl std::fmt::Debug for PipeWireEchoCancelSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PipeWireEchoCancelSession")
            .field("sink_name", &self.sink_name)
            .field("source_name", &self.source_name)
            .field("config_path", &self.config_path)
            .finish_non_exhaustive()
    }
}

impl PipeWireEchoCancelSession {
    /// Attempts to launch a scoped `PipeWire` WebRTC AEC3 instance on Linux and waits up to
    /// `~1.2 s` for both the virtual reference sink and echo-cancelled capture source to appear.
    ///
    /// Returns `None` cleanly on macOS, Windows, headless Linux, or hosts without WebRTC AEC.
    #[cfg(target_os = "linux")]
    pub async fn try_start(cfg: PipeWireAecConfig) -> Option<Self> {
        use std::process::Stdio;
        use std::time::{Duration, Instant};

        if !is_pipewire_webrtc_aec_available() {
            return None;
        }

        let pid = std::process::id();
        let short_id = &uuid::Uuid::new_v4().simple().to_string()[..8];
        let sink_name = format!("{SYMBIOSIS_AEC_NODE_PREFIX}sink_{pid}_{short_id}");
        let source_name = format!("{SYMBIOSIS_AEC_NODE_PREFIX}source_{pid}_{short_id}");
        let capture_name = format!("{SYMBIOSIS_AEC_NODE_PREFIX}cap_{pid}_{short_id}");
        let playback_name = format!("{SYMBIOSIS_AEC_NODE_PREFIX}play_{pid}_{short_id}");

        let base_dir = std::env::var_os("XDG_RUNTIME_DIR")
            .map(PathBuf::from)
            .filter(|p| p.is_dir())
            .unwrap_or_else(std::env::temp_dir);
        let config_path = base_dir.join(format!("symbiosis-pw-aec-{pid}-{short_id}.conf"));
        let config_text = render_pipewire_aec_config(
            &sink_name,
            &source_name,
            &capture_name,
            &playback_name,
            &cfg,
        );

        if tokio::fs::write(&config_path, config_text).await.is_err() {
            return None;
        }

        let Ok(child) = tokio::process::Command::new("pipewire")
            .arg("-c")
            .arg(&config_path)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
        else {
            let _ = tokio::fs::remove_file(&config_path).await;
            return None;
        };

        let mut session = Self {
            sink_name: sink_name.clone(),
            source_name: source_name.clone(),
            config_path,
            child: Some(child),
        };

        // Wait up to 1.2s for PipeWire to expose both virtual nodes without touching defaults.
        let deadline = Instant::now() + Duration::from_millis(1_200);
        while Instant::now() < deadline {
            if let Some(ch) = session.child.as_mut()
                && matches!(ch.try_wait(), Ok(Some(_)))
            {
                session.stop().await;
                return None;
            }
            let sn = sink_name.clone();
            let src = source_name.clone();
            let ready = tokio::task::spawn_blocking(move || pactl_nodes_ready(&sn, &src))
                .await
                .unwrap_or(false);
            if ready {
                return Some(session);
            }
            tokio::time::sleep(Duration::from_millis(60)).await;
        }

        session.stop().await;
        None
    }

    /// Always returns `None` on non-Linux platforms.
    #[cfg(not(target_os = "linux"))]
    pub fn try_start(_cfg: PipeWireAecConfig) -> impl std::future::Future<Output = Option<Self>> {
        std::future::ready(None)
    }

    /// `PipeWire` sink node name to pass to `pw-cat --playback --target <sink_name>`.
    pub fn sink_name(&self) -> &str {
        &self.sink_name
    }

    /// `PipeWire` source node name to pass to `pw-record --target <source_name>`.
    pub fn source_name(&self) -> &str {
        &self.source_name
    }

    /// Cleanly terminates the scoped `pipewire` child process and removes the temporary config.
    #[cfg(target_os = "linux")]
    pub async fn stop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.start_kill();
            let _ = tokio::time::timeout(std::time::Duration::from_millis(300), child.wait()).await;
        }
        let _ = std::fs::remove_file(&self.config_path);
    }

    /// Cleanly removes any temporary config file on non-Linux platforms.
    #[cfg(not(target_os = "linux"))]
    pub fn stop(&mut self) -> impl std::future::Future<Output = ()> + '_ {
        let _ = std::fs::remove_file(&self.config_path);
        std::future::ready(())
    }
}

impl Drop for PipeWireEchoCancelSession {
    fn drop(&mut self) {
        #[cfg(target_os = "linux")]
        if let Some(mut child) = self.child.take() {
            let _ = child.start_kill();
        }
        let _ = std::fs::remove_file(&self.config_path);
    }
}

#[cfg(target_os = "linux")]
fn pactl_nodes_ready(sink_name: &str, source_name: &str) -> bool {
    use std::process::{Command, Stdio};

    let has_sink = Command::new("pactl")
        .args(["list", "short", "sinks"])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .is_ok_and(|out| {
            out.status.success()
                && String::from_utf8_lossy(&out.stdout).lines().any(|line| {
                    line.split('\t')
                        .nth(1)
                        .is_some_and(|n| n.trim() == sink_name)
                })
        });
    if !has_sink {
        return false;
    }

    Command::new("pactl")
        .args(["list", "short", "sources"])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .is_ok_and(|out| {
            out.status.success()
                && String::from_utf8_lossy(&out.stdout).lines().any(|line| {
                    line.split('\t')
                        .nth(1)
                        .is_some_and(|n| n.trim() == source_name)
                })
        })
}

#[cfg(target_os = "linux")]
fn find_exec(name: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(name);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_scoped_pipewire_aec_config_with_zero_priority_and_validates_names() {
        let cfg = PipeWireAecConfig {
            sample_rate: 48_000,
            quantum_samples: 480,
            capture_target: Some("alsa_input.usb-webcam".to_owned()),
            playback_target: None,
        };
        let rendered = render_pipewire_aec_config(
            "symbiosis_aec_sink_42_abcd",
            "symbiosis_aec_source_42_abcd",
            "symbiosis_aec_cap_42_abcd",
            "symbiosis_aec_play_42_abcd",
            &cfg,
        );
        assert!(rendered.contains("libpipewire-module-echo-cancel"));
        assert!(rendered.contains("aec/libspa-aec-webrtc"));
        assert!(rendered.contains("priority.session = 0"));
        assert!(rendered.contains("priority.driver = 0"));
        assert!(rendered.contains("webrtc.transient_suppression = true"));
        assert!(rendered.contains("target.object = \"alsa_input.usb-webcam\""));

        assert!(is_internal_symbiosis_aec_node("symbiosis_aec_source_1_2"));
        assert!(!is_internal_symbiosis_aec_node(
            "alsa_input.usb-046d_C270_HD_WEBCAM"
        ));
        assert!(is_safe_pipewire_node_name("symbiosis_aec_sink_42_abcd"));
        assert!(!is_safe_pipewire_node_name("bad;node name"));
    }
}
