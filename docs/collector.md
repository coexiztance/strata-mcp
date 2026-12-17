# Collector fixture check

Use separate local checkouts on native Windows (MSVC) and inside an actual
WSL distro (Linux toolchain and filesystem). Record OS version and rustc
version privately on each. From each repo root run

```sh
rustc -V
cargo fmt --all -- --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked --all-targets
cargo build --locked
```

Use Python 3.9+ and fresh private output directories. In PowerShell run
`[Environment]::OSVersion.VersionString`, `wsl.exe --list --verbose` and
`py -3 docs/collector.py target/windows`. Inside the chosen distro run
`uname -sr` and `python3 docs/collector.py target/wsl`. Copy just the
four redacted Windows captures into target/windows inside the Linux
checkout via trusted local storage. There run
`python3 docs/collector.py target/windows target/wsl`.
Confirm the actual distro independently. The environment hint alone is insufficient.

The helper runs only Strata. One synthetic Codex stdio entry keeps the same
ID, bare command and single argument. The empty stub is metadata only.
Each host uses one native absolute cwd. The PATH case points only the
collector at an empty directory. The cwd case restores PATH and removes
the declared directory without editing the config.

| Pair against base | Observed change | Expected local IDs |
|---|---|---|
| same | none | none |
| path | candidate at 1 to not_found | DIFF03, RUN01 |
| cwd | present to missing | DIFF04, RUN04 |

Across hosts add DIFF07 to each row, including the otherwise unchanged
pair. An empty finding list does not establish compatibility.
Effective client-child state remains unknown. A v1 unchecked lookup (RUN03)
covers searches where skipped entries prevent a conclusive miss.

Executed on native Debian 13, Linux 6.18.64, rustc 1.100.1 with the Cargo
commands above and `python3 docs/collector.py target/linux`. All three
local rows passed. Windows and WSL remain pending.
