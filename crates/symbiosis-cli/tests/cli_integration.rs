use std::process::Command;

use serde_json::Value;
use uuid::Uuid;

fn symbiosis_bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_symbiosis"))
}

#[test]
fn cli_doctor_json_emits_valid_host_config_secret_and_ollama_diagnostics() {
    let tmp = std::env::temp_dir().join(format!("symbiosis-cli-doc-{}.toml", Uuid::new_v4()));
    let output = symbiosis_bin()
        .args(["doctor", "--json", "--config"])
        .arg(&tmp)
        .output()
        .expect("run symbiosis doctor --json");
    assert!(
        output.status.success(),
        "doctor failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let parsed: Value = serde_json::from_slice(&output.stdout).expect("valid doctor JSON");
    assert_eq!(parsed["config"]["valid"], true);
    assert!(parsed["host"]["os"].is_string());
    assert!(parsed["host"]["checks"].is_array());
    assert_eq!(parsed["secret_store"]["rejects_plaintext_fallback"], true);
    assert!(parsed["ollama"]["reachable"].is_boolean());
    assert_eq!(
        parsed["security"]["l0_safety_gate_obfuscated_shell_blocked"],
        true
    );
}

#[test]
fn cli_run_fake_desktop_json_returns_outcome_and_14_stage_latency_ledger() {
    let tmp_cfg = std::env::temp_dir().join(format!("symbiosis-cli-run-{}.toml", Uuid::new_v4()));
    let output = symbiosis_bin()
        .args(["run", "scroll down", "--fake-desktop", "--json", "--config"])
        .arg(&tmp_cfg)
        .output()
        .expect("run symbiosis run --fake-desktop --json");
    assert!(
        output.status.success(),
        "run failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let parsed: Value = serde_json::from_slice(&output.stdout).expect("valid run JSON");
    assert_eq!(parsed["outcome"]["outcome"], "instant_completed");
    assert_eq!(parsed["steps_executed"], 1);
    assert_eq!(parsed["planner_calls"], 0);
    let latency = parsed["latency"].as_object().expect("latency object");
    assert_eq!(latency.len(), 14);

    // Verify --mode guide and --mode dry-run flags.
    let dry_out = symbiosis_bin()
        .args([
            "run",
            "scroll down",
            "--fake-desktop",
            "--mode",
            "dry-run",
            "--json",
            "--config",
        ])
        .arg(&tmp_cfg)
        .output()
        .expect("dry-run");
    assert!(dry_out.status.success());
    let dry_json: Value = serde_json::from_slice(&dry_out.stdout).expect("dry json");
    assert_eq!(dry_json["outcome"]["outcome"], "dry_run");

    let guide_out = symbiosis_bin()
        .args([
            "run",
            "click Allow",
            "--fake-desktop",
            "--mode",
            "guide",
            "--json",
            "--config",
        ])
        .arg(&tmp_cfg)
        .output()
        .expect("guide");
    assert!(guide_out.status.success());
    let guide_json: Value = serde_json::from_slice(&guide_out.stdout).expect("guide json");
    assert_eq!(guide_json["outcome"]["outcome"], "guided");
    let _ = std::fs::remove_file(&tmp_cfg);
}

#[test]
fn cli_connect_print_only_produces_valid_json_for_all_five_agents() {
    for agent in ["claude-code", "codex", "cursor", "opencode", "antigravity"] {
        let output = symbiosis_bin()
            .args(["connect", agent, "--print-only"])
            .output()
            .expect("run connect --print-only");
        assert!(
            output.status.success(),
            "connect {agent} failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let parsed: Value = serde_json::from_slice(&output.stdout)
            .unwrap_or_else(|e| panic!("invalid JSON for {agent}: {e}"));
        if agent == "opencode" {
            assert_eq!(parsed["mcp"]["symbiosis"]["command"][0], "symbiosis");
            assert_eq!(parsed["mcp"]["symbiosis"]["command"][1], "mcp");
        } else {
            assert_eq!(parsed["mcpServers"]["symbiosis"]["command"], "symbiosis");
            assert_eq!(parsed["mcpServers"]["symbiosis"]["args"][0], "mcp");
        }
    }
}

#[test]
fn cli_connect_merges_existing_json_preserving_utf8_bom() {
    let dir = std::env::temp_dir().join(format!("symbiosis-connect-bom-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).expect("mkdir");
    let target = dir.join("mcp.json");
    let mut initial = vec![0xEF_u8, 0xBB, 0xBF];
    initial.extend_from_slice(br#"{"mcpServers":{"existing":{"command":"node","args":["a.js"]}}}"#);
    std::fs::write(&target, &initial).expect("write initial");

    let output = symbiosis_bin()
        .args(["connect", "cursor", "--target"])
        .arg(&target)
        .output()
        .expect("run connect merge");
    assert!(
        output.status.success(),
        "connect merge failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let merged = std::fs::read(&target).expect("read merged");
    assert!(
        merged.starts_with(&[0xEF, 0xBB, 0xBF]),
        "UTF-8 BOM must be preserved after merge"
    );
    let parsed: Value = serde_json::from_slice(&merged[3..]).expect("valid merged JSON");
    assert_eq!(parsed["mcpServers"]["existing"]["command"], "node");
    assert_eq!(parsed["mcpServers"]["symbiosis"]["command"], "symbiosis");

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn cli_config_lifecycle_and_plaintext_secret_refusal() {
    let dir = std::env::temp_dir().join(format!("symbiosis-cli-cfg-{}", Uuid::new_v4()));
    let cfg_path = dir.join("config.toml");

    // 1. config init
    let init = symbiosis_bin()
        .args(["config", "init", "--config"])
        .arg(&cfg_path)
        .output()
        .expect("config init");
    assert!(init.status.success());
    assert!(cfg_path.exists());

    // 2. config set-provider ollama
    let set_prov = symbiosis_bin()
        .args(["config", "set-provider", "ollama", "--config"])
        .arg(&cfg_path)
        .output()
        .expect("set-provider");
    assert!(set_prov.status.success());

    // 3. config set-decider ollama-logprobs
    let set_dec = symbiosis_bin()
        .args(["config", "set-decider", "ollama-logprobs", "--config"])
        .arg(&cfg_path)
        .output()
        .expect("set-decider");
    assert!(set_dec.status.success());

    // 4. config set-mode guide
    let set_mode = symbiosis_bin()
        .args(["config", "set-mode", "guide", "--config"])
        .arg(&cfg_path)
        .output()
        .expect("set-mode");
    assert!(set_mode.status.success());

    // 5. config show --json reflects updates
    let show = symbiosis_bin()
        .args(["config", "show", "--json", "--config"])
        .arg(&cfg_path)
        .output()
        .expect("config show");
    assert!(show.status.success());
    let parsed: Value = serde_json::from_slice(&show.stdout).expect("show json");
    assert_eq!(parsed["config"]["default_mode"], "assist");
    assert_eq!(parsed["config"]["provider"]["preset"], "ollama");
    assert_eq!(parsed["config"]["decider"]["kind"], "ollama_logprobs");

    // 6. Attempting to store a raw API key via --api-key-env MUST fail and leave file clean!
    let bad = symbiosis_bin()
        .args([
            "config",
            "set-provider",
            "openai",
            "--api-key-env",
            "sk-live-secret-token-999",
            "--config",
        ])
        .arg(&cfg_path)
        .output()
        .expect("bad secret");
    assert!(
        !bad.status.success(),
        "raw API key in --api-key-env must be rejected"
    );
    let raw_toml = std::fs::read_to_string(&cfg_path).expect("read toml");
    assert!(!raw_toml.contains("sk-live-secret-token-999"));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn cli_accounts_json_and_hands_free_auto_mode_work_end_to_end() {
    let tmp_cfg = std::env::temp_dir().join(format!("symbiosis-cli-acct-{}.toml", Uuid::new_v4()));

    // 1. `symbiosis accounts --json` reports all 5 provider account descriptors & active brain.
    let acct_out = symbiosis_bin()
        .args(["accounts", "--json", "--config"])
        .arg(&tmp_cfg)
        .output()
        .expect("run symbiosis accounts --json");
    assert!(
        acct_out.status.success(),
        "accounts failed: {}",
        String::from_utf8_lossy(&acct_out.stderr)
    );
    let parsed: Value = serde_json::from_slice(&acct_out.stdout).expect("valid accounts JSON");
    assert!(parsed["active_brain"].is_string());
    assert!(parsed["ollama_reachable"].is_boolean());
    let accounts = parsed["accounts"].as_array().expect("accounts array");
    assert_eq!(accounts.len(), 5);
    assert!(
        accounts
            .iter()
            .any(|a| a["id"] == "agy" && a["requires_api_key"] == false)
    );
    assert!(
        accounts
            .iter()
            .any(|a| a["id"] == "codex" && a["requires_api_key"] == false)
    );
    assert!(
        accounts
            .iter()
            .any(|a| a["id"] == "claude" && a["opt_in_tos_warning"] == true)
    );

    // 2. `symbiosis run --mode hands-free-auto` executes standard instant actions automatically.
    let hf_out = symbiosis_bin()
        .args([
            "run",
            "scroll down",
            "--fake-desktop",
            "--mode",
            "hands-free-auto",
            "--json",
        ])
        .output()
        .expect("run hands-free-auto");
    assert!(
        hf_out.status.success(),
        "hands-free-auto failed: {}",
        String::from_utf8_lossy(&hf_out.stderr)
    );
    let hf_json: Value = serde_json::from_slice(&hf_out.stdout).expect("hf json");
    assert_eq!(hf_json["outcome"]["outcome"], "instant_completed");
    assert_eq!(hf_json["steps_executed"], 1);

    // 3. Persisted `hands-free-auto` in config.toml MUST NOT force Guide mode when running `symbiosis run` without `--mode`!
    let hf_set = symbiosis_bin()
        .args(["config", "set-mode", "hands-free-auto", "--config"])
        .arg(&tmp_cfg)
        .output()
        .expect("set-mode hands-free-auto");
    assert!(hf_set.status.success());

    let hf_persisted_run = symbiosis_bin()
        .args(["run", "scroll down", "--fake-desktop", "--json", "--config"])
        .arg(&tmp_cfg)
        .output()
        .expect("run with persisted hands-free-auto");
    assert!(hf_persisted_run.status.success());
    let hf_persisted_json: Value = serde_json::from_slice(&hf_persisted_run.stdout).expect("json");
    assert_eq!(
        hf_persisted_json["outcome"]["outcome"], "instant_completed",
        "persisted HandsFreeAuto must execute instead of forcing Guide mode"
    );

    // 4. `config set-provider cli-bridge` enables cli_bridge.enabled and updates selected_brain!
    let set_cb = symbiosis_bin()
        .args(["config", "set-provider", "cli-bridge", "--json", "--config"])
        .arg(&tmp_cfg)
        .output()
        .expect("set-provider cli-bridge");
    assert!(set_cb.status.success());
    let cb_json: Value = serde_json::from_slice(&set_cb.stdout).expect("cb json");
    assert_eq!(cb_json["config"]["provider"]["preset"], "cli_bridge");
    assert_eq!(cb_json["config"]["cli_bridge"]["enabled"], true);

    // 5. `symbiosis serve --help` must NOT expose a hardcoded `dev-loopback-token` default!
    let serve_help = symbiosis_bin()
        .args(["serve", "--help"])
        .output()
        .expect("serve --help");
    assert!(serve_help.status.success());
    let help_text = String::from_utf8_lossy(&serve_help.stdout);
    assert!(
        !help_text.contains("dev-loopback-token"),
        "symbiosis serve must not default to hardcoded dev-loopback-token"
    );

    let _ = std::fs::remove_file(&tmp_cfg);
}
