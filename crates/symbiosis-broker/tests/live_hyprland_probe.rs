#![cfg(target_os = "linux")]

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use symbiosis_audio::{
    AudioSpeaker, EarconKind, PlaybackCompletion, SAMPLE_RATE_24K, synthesize_earcon_pcm16,
};
use symbiosis_os::{
    A11yDriver, CaptureDriver, InputDriver, PreemptionMonitor, create_native_driver,
};
use symbiosis_protocol::Point;

fn query_hyprctl_cursor() -> Option<Point> {
    let out = std::process::Command::new("hyprctl")
        .arg("cursorpos")
        .output()
        .ok()?;
    let text = String::from_utf8(out.stdout).ok()?;
    let (xs, ys) = text.trim().split_once(',')?;
    Some(Point {
        x: xs.trim().parse().ok()?,
        y: ys.trim().parse().ok()?,
    })
}

#[tokio::test]
#[ignore = "requires live Hyprland Wayland session and PipeWire audio sink"]
async fn live_hyprland_cursor_glide_fast_capture_and_pipewire_drain() {
    let driver = create_native_driver().expect("connect native Wayland driver");

    // 1. Live capture + A11y + scaled JPEG benchmark (target: dramatically faster than 879ms!).
    let t_cap = Instant::now();
    let frame = driver.capture_frame().await.expect("capture_frame");
    let cap_ms = t_cap.elapsed().as_secs_f64() * 1_000.0;

    let t_a11y = Instant::now();
    let controls = driver.focused_controls().await.expect("focused_controls");
    let a11y_ms = t_a11y.elapsed().as_secs_f64() * 1_000.0;

    let t_jpeg = Instant::now();
    let jpeg = driver
        .capture_masked_jpeg()
        .await
        .expect("capture_masked_jpeg")
        .expect("some jpeg");
    let jpeg_ms = t_jpeg.elapsed().as_secs_f64() * 1_000.0;
    let jpeg_kb = u32::try_from(jpeg.len()).unwrap_or(u32::MAX);
    println!(
        "LIVE_CAPTURE: size={}x{} app={} cap_ms={:.1} a11y_ms={:.1} jpeg_ms={:.1} total_ms={:.1} jpeg_kb={:.1} controls={}",
        frame.signature.width,
        frame.signature.height,
        frame.active_app_name,
        cap_ms,
        a11y_ms,
        jpeg_ms,
        cap_ms + a11y_ms + jpeg_ms,
        f64::from(jpeg_kb) / 1024.0,
        controls.len(),
    );
    assert!(
        cap_ms + a11y_ms + jpeg_ms < 400.0,
        "capture + a11y + scaled jpeg should be fast (<400ms)"
    );

    // 2. Live visible smooth cursor glide + ZERO false preemption!
    let orig = query_hyprctl_cursor().expect("hyprctl cursorpos");
    let target = Point {
        x: if orig.x > 400 {
            orig.x - 220
        } else {
            orig.x + 220
        },
        y: if orig.y > 300 {
            orig.y - 120
        } else {
            orig.y + 120
        },
    };
    driver.set_preemption_armed(true);
    let t_move = Instant::now();
    driver.move_cursor(target).await.expect("move_cursor");
    let move_ms = t_move.elapsed().as_secs_f64() * 1_000.0;
    tokio::time::sleep(Duration::from_millis(60)).await;
    let landed = query_hyprctl_cursor().expect("hyprctl cursorpos after move");
    let preempt_after = driver.poll_preemption().await;
    println!(
        "LIVE_CURSOR: orig=({},{}) target=({},{}) landed=({},{}) glide_ms={:.1} false_preempt={:?}",
        orig.x, orig.y, target.x, target.y, landed.x, landed.y, move_ms, preempt_after
    );
    // Restore cursor smoothly back to original position.
    driver.move_cursor(orig).await.expect("restore cursor");
    driver.set_preemption_armed(false);

    assert!(
        landed.x.abs_diff(target.x) <= 32 && landed.y.abs_diff(target.y) <= 32,
        "cursor must visibly move to target ({target:?}), landed at ({landed:?})"
    );
    assert!(
        preempt_after.is_none(),
        "smooth cursor glide MUST NOT trigger false preemption; got {preempt_after:?}"
    );

    // 3. Live PipeWire `pw-cat` AudioSpeaker playback with trailing silence & clean EOF drain!
    let speaker = AudioSpeaker::spawn_host();
    let completions: Arc<Mutex<Vec<PlaybackCompletion>>> = Arc::new(Mutex::new(Vec::new()));
    let cb_list = Arc::clone(&completions);
    speaker.set_completion_listener(move |ev| {
        cb_list
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(ev);
    });
    let chime = synthesize_earcon_pcm16(EarconKind::ListenStart, SAMPLE_RATE_24K);
    let mut phrase = Vec::with_capacity(chime.len() * 2);
    phrase.extend_from_slice(&chime);
    phrase.extend_from_slice(&chime);
    speaker.play_pcm16(phrase, SAMPLE_RATE_24K);
    speaker.finish_turn();
    assert!(
        speaker.wait_drained(Duration::from_secs(5)).await,
        "pw-cat speaker must drain cleanly to EOF"
    );
    let done = completions
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    println!("LIVE_AUDIO: {done:?}");
    assert_eq!(done.len(), 1);
    assert_eq!(done[0].sink, "pw-cat");
    assert_eq!(done[0].reason, "drained");
    assert!(
        done[0].drain_duration_ms >= 200,
        "pw-cat must drain trailing silence cleanly without premature kill (got {}ms)",
        done[0].drain_duration_ms
    );
}
