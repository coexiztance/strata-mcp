use serde_json::{Value, json};
use std::{
    fs,
    path::PathBuf,
    process::Command,
    sync::atomic::{AtomicUsize, Ordering},
};

const CANARY: &str = "STRATA_PRIVATE_CANARY";
const BIN: &str = env!("CARGO_BIN_EXE_mcp-strata");

struct Fixture(PathBuf);
impl Fixture {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let root = std::env::current_dir().unwrap().join("target");
        fs::create_dir_all(&root).unwrap();
        let path = root.join(format!(
            "fixture-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
    fn write(&self, name: &str, data: impl AsRef<[u8]>) {
        fs::write(self.0.join(name), data).unwrap();
    }
    fn cmd(&self) -> Command {
        let mut c = Command::new(BIN);
        c.current_dir(&self.0)
            .env("PATH", &self.0)
            .env("CODEX_HOME", &self.0)
            .env("CLAUDE_CONFIG_DIR", &self.0)
            .env_remove(CANARY);
        c
    }
    fn capture(&self, client: &str, file: &str) -> Command {
        let mut cmd = self.cmd();
        cmd.args([
            "capture", "--client", client, "--server", CANARY, "--config", file,
        ]);
        cmd
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

fn run(c: &mut Command, code: i32) -> String {
    let o = c.output().unwrap();
    let stdout = String::from_utf8(o.stdout).unwrap();
    let stderr = String::from_utf8(o.stderr).unwrap();
    assert!(!stdout.contains(CANARY) && !stderr.contains(CANARY));
    assert_eq!(o.status.code(), Some(code), "{stderr}");
    if code == 0 {
        assert!(stderr.is_empty());
    } else {
        assert!(stdout.is_empty() && !stderr.is_empty());
    }
    stdout
}

fn json_output(c: &mut Command) -> Value {
    serde_json::from_str(&run(c, 0)).unwrap()
}

#[test]
fn path_only_change_produces_actionable_difference() {
    let f = Fixture::new();
    f.write(
        "config.toml",
        format!("[mcp_servers.{CANARY}]\ncommand='fixture-runner'\nargs=['{CANARY}']"),
    );
    let name = if cfg!(windows) {
        "fixture-runner.exe"
    } else {
        "fixture-runner"
    };
    f.write(name, b"dummy");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let before = json_output(&mut f.capture("codex", "config.toml"));
        assert_eq!(before["collector"]["lookup"], "no_execute_bits");
        fs::set_permissions(f.0.join(name), fs::Permissions::from_mode(0o700)).unwrap();
    }
    let a = run(&mut f.capture("codex", "config.toml"), 0);
    let b = run(
        f.capture("codex", "config.toml")
            .env("PATH", f.0.join("empty")),
        0,
    );
    f.write("a", a);
    f.write("b", b);
    let r = json_output(f.cmd().args(["compare", "a", "b", "--format", "json"]));
    assert_eq!(r["baseline"]["declared"], r["candidate"]["declared"]);
    assert_eq!(r["baseline"]["collector"]["lookup"], "candidate");
    assert_eq!(r["candidate"]["collector"]["lookup"], "not_found");
    let findings = r["findings"].as_array().unwrap();
    assert_eq!(findings.len(), 2);
    assert_eq!(findings[0]["id"], "DIFF03");
    assert_eq!(findings[1]["id"], "RUN01");
    assert!(
        findings[0]["remediation"]
            .as_str()
            .unwrap()
            .contains("Compare PATH")
    );
    assert!(
        findings[1]["remediation"]
            .as_str()
            .unwrap()
            .contains("PATH")
    );
    for item in findings {
        for key in [
            "evidence",
            "severity",
            "confidence",
            "explanation",
            "remediation",
        ] {
            assert!(!item[key].as_str().unwrap().is_empty());
        }
    }
    let same = run(f.cmd().args(["compare", "a", "a"]), 0);
    assert!(same.contains("No rule matched"));
    let longer = std::env::join_paths([f.0.join("empty"), f.0.clone()]).unwrap();
    f.write(
        "c",
        run(f.capture("codex", "config.toml").env("PATH", longer), 0),
    );
    let shifted = run(f.cmd().args(["compare", "a", "c"]), 0);
    assert!(shifted.contains("DIFF09") && shifted.contains("position 1 -> 2"));
}

#[test]
fn cross_client_reports_omit_sensitive_values_and_reject_injected_text() {
    let f = Fixture::new();
    f.write(
        "config.toml",
        format!(
            r#"[mcp_servers.{CANARY}]
url="https://example.invalid/?token={CANARY}"
bearer_token_env_var="{CANARY}"
http_headers={{Authorization="Bearer {CANARY}"}}
"#
        ),
    );
    f.write(
        ".mcp.json",
        json!({"mcpServers":{(CANARY):{
            "command":CANARY,"env":{"PATH":CANARY,"KEY":format!("${{{CANARY}}}")},
            "args":[format!("--token={CANARY}"),"$(touch marker)"]
        }}})
        .to_string(),
    );
    let a = run(f.capture("codex", "config.toml").env(CANARY, CANARY), 0);
    let b = run(&mut f.capture("claude", ".mcp.json"), 0);
    assert!(!a.contains("example.invalid") && !b.contains("touch"));
    f.write("a", &a);
    f.write("b", &b);
    for format in ["text", "json", "markdown"] {
        let text = run(f.cmd().args(["compare", "a", "b", "--format", format]), 0);
        for id in ["DIFF01", "DIFF05", "DIFF06", "CFG03", "ENV01"] {
            assert!(text.contains(id));
        }
        let report = run(f.cmd().args(["report", "b", "--format", format]), 0);
        assert!(report.contains("ENV01"));
        if format == "markdown" {
            assert!(report.starts_with("# MCP Strata"));
        }
    }
    let mut hostile: Value = serde_json::from_str(&b).unwrap();
    hostile["collector"]["instructions"] = json!(CANARY);
    f.write("bad", hostile.to_string());
    run(f.cmd().args(["report", "bad"]), 2);
    assert!(!f.0.join("marker").exists());
}

#[test]
fn scan_finds_scopes_and_default_capture_checks_cwd() {
    let f = Fixture::new();
    f.write(".mcp.json", "invalid JSON");
    f.write(
        "config.toml",
        format!(
            "[mcp_servers.{CANARY}]\ncommand='demo'\ncwd='{}'\nenabled=false",
            f.0.display()
        ),
    );
    let scan = run(f.cmd().arg("scan"), 0);
    assert!(scan.contains("user=true") && scan.contains("project=true"));
    let c = json_output(
        f.cmd()
            .args(["capture", "--client", "codex", "--server", CANARY]),
    );
    assert_eq!(c["collector"]["cwd"], "present");
    assert_eq!(c["declared"]["enabled"], false);
    assert!(!c.to_string().contains("fixture-"));
}

#[test]
fn malformed_missing_oversized_and_foreign_input_fail_privately() {
    let f = Fixture::new();
    f.write("bad", format!("not a document {CANARY}"));
    f.write("big", vec![b' '; 1_048_577]);
    f.write("absent", "[mcp_servers.other]\ncommand='x'");
    f.write("foreign", r#"{"version":2}"#);
    for path in ["bad", CANARY, "big", "absent", "."] {
        run(&mut f.capture("codex", path), 2);
    }
    run(&mut f.capture("claude", "bad"), 2);
    run(f.cmd().args(["compare", "foreign", "bad"]), 2);
    run(f.cmd().args(["capture", "--client", CANARY]), 2);
}

#[cfg(windows)]
#[test]
fn batch_shim_is_classified_without_execution() {
    let f = Fixture::new();
    f.write("runner.cmd", "@echo fail > marker");
    f.write(
        "config.toml",
        format!("[mcp_servers.{CANARY}]\ncommand='runner'"),
    );
    let c = json_output(&mut f.capture("codex", "config.toml"));
    assert_eq!(c["collector"]["lookup"], "batch_shim");
    assert!(!f.0.join("marker").exists());
}

#[test]
fn launcher_activation_and_directory_changes_are_distinct() {
    let f = Fixture::new();
    for (file, cmd, dir, enabled) in [
        ("a", "npx", f.0.clone(), true),
        ("b", "node", f.0.join("absent"), false),
    ] {
        f.write(
            "config.toml",
            format!(
                "[mcp_servers.{CANARY}]\ncommand='{cmd}'\ncwd='{}'\nenabled={enabled}",
                dir.display()
            ),
        );
        f.write(file, run(&mut f.capture("codex", "config.toml"), 0));
    }
    let s = run(f.cmd().args(["compare", "a", "b"]), 0);
    for id in ["DIFF02", "DIFF04", "DIFF08", "RUN04", "CFG01"] {
        assert!(s.contains(id), "{s}");
    }
}

#[test]
fn http_alias_environment_defaults_and_snapshot_validation() {
    let f = Fixture::new();
    f.write("config",json!({"mcpServers":{(CANARY):{"type":"streamable-http","url":"https://example.invalid/${X:-default}"}}}).to_string());
    let c = json_output(&mut f.capture("claude", "config"));
    assert_eq!(c["declared"]["transport"], "http");
    assert_eq!(c["declared"]["local_refs"], 0);
    assert_eq!(c["collector"]["lookup"], "not_applicable");
    for (section, key, value) in [
        ("collector", "missing_refs", json!(1)),
        ("declared", "command_form", json!("bare")),
        ("collector", "lookup", json!(CANARY)),
        ("collector", "path_position", json!(99)),
    ] {
        let mut bad = c.clone();
        bad[section][key] = value;
        f.write("bad", bad.to_string());
        run(f.cmd().args(["report", "bad"]), 2);
    }
}

#[test]
fn nested_input_is_bounded() {
    let f = Fixture::new();
    let nested = format!("{}1{}", "[".repeat(1024), "]".repeat(1024));
    f.write("deep.json", format!(r#"{{"mcpServers":{{"s":{nested}}}}}"#));
    f.write("deep.toml", format!("[mcp_servers]\ns={nested}"));
    run(&mut f.capture("claude", "deep.json"), 2);
    run(&mut f.capture("codex", "deep.toml"), 2);
}

#[cfg(unix)]
#[test]
fn symlink_is_skipped() {
    let f = Fixture::new();
    f.write(
        "original",
        format!("[mcp_servers.{CANARY}]\ncommand='dummy'"),
    );
    std::os::unix::fs::symlink(f.0.join("original"), f.0.join("link")).unwrap();
    run(&mut f.capture("codex", "link"), 2);
}

#[test]
fn skipped_path_entries_prevent_a_conclusive_miss() {
    let f = Fixture::new();
    f.write(
        "config.toml",
        format!("[mcp_servers.{CANARY}]\ncommand='fixture-runner'"),
    );
    for (dirs, expected) in [
        (vec!["relative".into(), "../other".into()], "unchecked"),
        (vec![f.0.clone(), "relative".into()], "unchecked"),
        (vec![f.0.clone()], "not_found"),
    ] {
        let path = std::env::join_paths(dirs).unwrap();
        let capture = json_output(f.capture("codex", "config.toml").env("PATH", path));
        assert_eq!(capture["collector"]["lookup"], expected);
        assert!(capture["collector"]["path_position"].is_null());
    }
}

#[test]
fn absolute_commands_point_to_configured_files() {
    let f = Fixture::new();
    let exe = f.0.join(format!("{CANARY}.exe"));
    f.write(
        "config.toml",
        format!("[mcp_servers.{CANARY}]\ncommand={}", json!(exe)),
    );
    fs::write(&exe, b"").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&exe, fs::Permissions::from_mode(0o700)).unwrap();
    }
    f.write("before", run(&mut f.capture("codex", "config.toml"), 0));
    fs::rename(exe, f.0.join("moved")).unwrap();
    f.write("after", run(&mut f.capture("codex", "config.toml"), 0));
    let result = json_output(
        f.cmd()
            .args(["compare", "before", "after", "--format", "json"]),
    );
    let findings = result["findings"].as_array().unwrap();
    assert_eq!(findings.len(), 2);
    for (item, id) in findings.iter().zip(["DIFF03", "RUN01"]) {
        assert_eq!(item["id"], id);
        let advice = item["remediation"].as_str().unwrap();
        assert!(advice.contains("configured") && advice.contains("access"));
        assert!(!advice.contains("PATH") && !advice.contains("restart"));
    }
}

#[test]
fn mixed_lookup_advice_limits_path_to_the_bare_command() {
    let f = Fixture::new();
    let name = format!("{CANARY}.exe");
    f.write(&name, b"");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(f.0.join(&name), fs::Permissions::from_mode(0o700)).unwrap();
    }
    // The same filename exists on PATH, but the configured absolute file is absent.
    for (capture, command) in [
        ("absolute", f.0.join("missing").join(&name)),
        ("bare", PathBuf::from(&name)),
    ] {
        f.write(
            "config.toml",
            format!("[mcp_servers.{CANARY}]\ncommand={}", json!(command)),
        );
        f.write(capture, run(&mut f.capture("codex", "config.toml"), 0));
    }
    for (left, right, side) in [
        ("absolute", "bare", "Baseline"),
        ("bare", "absolute", "Candidate"),
    ] {
        let r = json_output(f.cmd().args(["compare", left, right, "--format", "json"]));
        let (absolute, bare) = if left == "absolute" {
            (&r["baseline"], &r["candidate"])
        } else {
            (&r["candidate"], &r["baseline"])
        };
        assert_eq!(absolute["collector"]["lookup"], "not_found");
        assert!(absolute["collector"]["path_position"].is_null());
        assert_eq!(bare["collector"]["path_position"], 1);
        let findings = r["findings"].as_array().unwrap();
        assert_eq!(findings.len(), 3);
        assert_eq!(findings[0]["id"], "DIFF02");
        assert_eq!(findings[1]["id"], "DIFF03");
        assert!(
            findings[1]["remediation"]
                .as_str()
                .unwrap()
                .contains("PATH only for a bare command")
        );
        assert_eq!(findings[2]["id"], "RUN01");
        assert!(findings[2]["evidence"].as_str().unwrap().starts_with(side));
        assert!(
            !findings[2]["remediation"]
                .as_str()
                .unwrap()
                .contains("PATH")
        );
    }
}

#[cfg(windows)]
#[test]
fn literal_percent_paths_are_checked_but_percent_variables_are_not() {
    let f = Fixture::new();
    for (name, is_template) in [("with%percent", false), ("with%STRATA_VAR%end", true)] {
        let dir = f.0.join(name);
        fs::create_dir(&dir).unwrap();
        let exe = dir.join("dummy.exe");
        fs::write(&exe, b"").unwrap();
        f.write(
            "config.toml",
            format!(
                "[mcp_servers.{CANARY}]\ncommand={}\ncwd={}",
                json!(exe),
                json!(dir)
            ),
        );
        let c = json_output(&mut f.capture("codex", "config.toml"));
        let (form, lookup, cwd) = if is_template {
            ("template", "unchecked", "unchecked")
        } else {
            ("absolute", "candidate", "present")
        };
        assert_eq!(c["declared"]["command_form"], form);
        assert_eq!(c["collector"]["lookup"], lookup);
        assert_eq!(c["collector"]["cwd"], cwd);
    }
}

#[cfg(windows)]
#[test]
fn windows_non_executable_suffix_reports_an_unverified_file() {
    let f = Fixture::new();
    f.write("fixture-v1.exe", b"");
    f.write(
        "v1.toml",
        format!("[mcp_servers.{CANARY}]\ncommand='fixture-v1.exe'"),
    );
    let v1 = run(&mut f.capture("codex", "v1.toml"), 0);
    assert_eq!(serde_json::from_str::<Value>(&v1).unwrap()["version"], 1);
    f.write("v1-cap", v1);
    let name = format!("{CANARY}.txt");
    f.write(&name, b"");
    for (command, position) in [
        (PathBuf::from(&name), json!(1)),
        (f.0.join(&name), Value::Null),
    ] {
        f.write(
            "config.toml",
            format!("[mcp_servers.{CANARY}]\ncommand={}", json!(command)),
        );
        let cap = run(&mut f.capture("codex", "config.toml"), 0);
        let c: Value = serde_json::from_str(&cap).unwrap();
        assert_eq!(c["collector"]["lookup"], "windows_unverified_file");
        assert_eq!(c["collector"]["path_position"], position);
        f.write("cap", cap);
        let r = json_output(f.cmd().args(["report", "cap", "--format", "json"]));
        let findings = r["findings"].as_array().unwrap();
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0]["id"], "RUN05");
        let comparison = run(f.cmd().args(["compare", "v1-cap", "cap"]), 0);
        assert!(comparison.contains("DIFF03") && comparison.contains("RUN05"));
        assert!(
            findings[0]["explanation"]
                .as_str()
                .unwrap()
                .contains("not verified")
        );
        for (field, value) in [("version", json!(1)), ("host", json!("linux"))] {
            let mut invalid = c.clone();
            if field == "version" {
                invalid[field] = value;
            } else {
                invalid["collector"][field] = value;
            }
            f.write("bad-cap", invalid.to_string());
            run(f.cmd().args(["report", "bad-cap"]), 2);
        }
    }
}

#[test]
fn claude_local_only_entry_explains_unsupported_scope_without_disclosure() {
    let f = Fixture::new();
    let projects = json!({(CANARY): {"mcpServers": {(CANARY): {"command": CANARY}}}});
    for config in [
        json!({"projects": projects}),
        json!({"mcpServers": {}, "projects": projects}),
    ] {
        f.write("local.json", config.to_string());
        let out = f.capture("claude", "local.json").output().unwrap();
        assert_eq!(out.status.code(), Some(2));
        assert!(out.stdout.is_empty());
        let stderr = String::from_utf8(out.stderr).unwrap();
        assert!(!stderr.contains(CANARY));
        assert!(
            stderr.contains("Claude Code local scope") && stderr.contains(".mcp.json"),
            "{stderr}"
        );
    }
    f.write(
        "mixed.json",
        json!({"mcpServers": {(CANARY): {"command": "node"}}, "projects": projects}).to_string(),
    );
    let c = json_output(&mut f.capture("claude", "mixed.json"));
    assert_eq!(c["declared"]["launcher"], "node");
    for config in [
        format!(r#"{{"mcpServers":null,"projects":{projects}}}"#),
        format!(r#"{{"projects":{projects},"invalid":}}"#),
        r#"{"projects":{"other":{"mcpServers":{"other":{"command":"demo"}}}}}"#.into(),
    ] {
        f.write("bad.json", config);
        let out = f.capture("claude", "bad.json").output().unwrap();
        assert_eq!(out.status.code(), Some(2));
        assert!(
            !String::from_utf8(out.stderr)
                .unwrap()
                .contains("local scope")
        );
    }
}

#[test]
fn local_scope_rejects_obviously_invalid_entries() {
    let f = Fixture::new();
    for entry in [
        json!({}),
        json!(null),
        json!({"command":42}),
        json!({"command":null}),
        json!({"type":"http","url":""}),
        json!({"type":"stdio","url":"demo"}),
    ] {
        f.write(
            "case.json",
            json!({"mcpServers":{},"projects":{(CANARY):{"mcpServers":{(CANARY):entry}}}})
                .to_string(),
        );
        let out = f.capture("claude", "case.json").output().unwrap();
        assert_eq!(out.status.code(), Some(2));
        assert!(out.stdout.is_empty());
        let err = String::from_utf8(out.stderr).unwrap();
        assert!(!err.contains(CANARY));
        assert!(
            err.contains("Invalid or unsupported server settings"),
            "{err}"
        );
    }
    let projects = json!({(CANARY):{"mcpServers":{(CANARY):{"type":"future"}}}});
    f.write("future", json!({"projects":projects}).to_string());
    let out = f.capture("claude", "future").output().unwrap();
    assert!(
        String::from_utf8(out.stderr)
            .unwrap()
            .contains("local scope")
    );
    f.write(
        "top",
        json!({"mcpServers":{(CANARY):null},"projects":projects}).to_string(),
    );
    let out = f.capture("claude", "top").output().unwrap();
    assert!(
        String::from_utf8(out.stderr)
            .unwrap()
            .contains("Invalid or unsupported server settings")
    );
}

#[test]
fn windows_reclassification_is_not_evidence_of_path_drift() {
    let f = Fixture::new();
    f.write(
        "config.toml",
        format!("[mcp_servers.{CANARY}]\ncommand='fixture.txt'"),
    );
    // Exercise the offline reader on every host using synthetic Windows snapshots.
    let mut c = json_output(&mut f.capture("codex", "config.toml"));
    c["collector"]["host"] = json!("windows");
    c["collector"]["wsl_hint"] = json!(false);
    c["collector"]["lookup"] = json!("candidate");
    c["collector"]["path_position"] = json!(1);
    f.write("old", c.to_string());
    c["version"] = json!(2);
    c["collector"]["lookup"] = json!("windows_unverified_file");
    f.write("new", c.to_string());
    for (a, b) in [("old", "new"), ("new", "old")] {
        let r = json_output(f.cmd().args(["compare", a, b, "--format", "json"]));
        let diff = &r["findings"][0];
        assert_eq!(diff["id"], "DIFF03");
        assert!(
            diff["explanation"]
                .as_str()
                .unwrap()
                .contains("classification")
        );
        assert!(diff["explanation"].as_str().unwrap().contains("PATH"));
        assert!(!diff["remediation"].as_str().unwrap().contains("restart"));
        assert_eq!(r["findings"][1]["id"], "RUN05");
    }
}

#[test]
fn literal_path_characters_and_placeholders() {
    let f = Fixture::new();
    for (part, template) in [
        ("PROGRA~1", false),
        ("end$", false),
        ("with%percent", false),
        ("%VAR%", true),
        ("$VAR", true),
        ("$env:FOO", true),
        ("${VAR}", true),
        ("${VAR:-default}", true),
        ("$$", true),
        ("~/tool", true),
        ("~$tool", true),
    ] {
        let path = if part.starts_with('~') {
            PathBuf::from(part)
        } else {
            f.0.join(part)
        };
        if !template {
            fs::create_dir(&path).unwrap();
        }
        f.write(
            "config.toml",
            format!(
                "[mcp_servers.{CANARY}]\ncommand={}\ncwd={}",
                json!(path.join("missing.exe")),
                json!(path)
            ),
        );
        let c = json_output(&mut f.capture("codex", "config.toml"));
        let (form, lookup, cwd) = if template {
            ("template", "unchecked", "unchecked")
        } else {
            ("absolute", "not_found", "present")
        };
        assert_eq!(c["declared"]["command_form"], form, "{part}");
        assert_eq!(c["collector"]["lookup"], lookup);
        assert_eq!(c["collector"]["cwd"], cwd);
    }
}
