# Contributing

Use stable Rust with Cargo, rustfmt, Clippy and a native linker. Windows development uses the MSVC toolchain. Start with `cargo fetch --locked` and the [fixture walkthrough](README.md). No MCP client, credentials or server are needed.

```sh
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
cargo build
```

Run `cargo audit` if installed. CI also checks the committed lockfile. For a focused example, run `cargo test --test cli path_only_change`. It changes the test subprocess PATH while keeping the config fixed. Keep process state isolated. Never change the developer's actual settings.

## Small contributions

- **Adapters** should document the client version or source, supported scope and a synthetic example for valid and invalid input.
- **Rules** need a stable ID, severity, confidence, evidence, interpretation and next check. Test both a match and a counterexample.
- **Platforms** need the host, launcher and distinction between observation and inference. Avoid universal conclusions from a single shell.
- **Reports** must preserve redaction across stdout, stderr, JSON and Markdown. Add a synthetic canary before widening the schema.

Use English for code, comments, public documentation and commits. Keep changes focused, use safe Rust, justify new dependencies and include tests and known limits. For a bug report include expected and actual behavior, version, OS, shell, minimal synthetic inputs and reproduction commands. Review output before sharing. Follow [SECURITY.md](SECURITY.md) for sensitive findings.
