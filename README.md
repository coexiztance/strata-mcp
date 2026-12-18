# MCP Strata

**Trace the environment. Find the difference.**

Compare the launch conditions of one MCP server in two shells, on two machines, or across Codex and Claude Code. Strata is an experimental local Rust CLI. It reads one selected configuration at a time, checks the collector's environment and writes a small JSON snapshot to stdout. It never starts the server or contacts the endpoint. No AI service or subscription is required.

## Try it on Windows

Use a stable Rust toolchain with the MSVC build tools. From the repository root, run this PowerShell example with the included synthetic files. The commands write two disposable captures under `target`.

```powershell
cargo build --locked
.\target\debug\mcp-strata.exe scan
.\target\debug\mcp-strata.exe capture --client codex --config fixtures/codex.toml --server demo | Set-Content -Encoding utf8 target/a.capture.json
.\target\debug\mcp-strata.exe capture --client claude --config fixtures/claude.json --server demo | Set-Content -Encoding utf8 target/b.capture.json
.\target\debug\mcp-strata.exe compare target/a.capture.json target/b.capture.json
.\target\debug\mcp-strata.exe report target/b.capture.json --format markdown
```

Both entries declare the same Node launcher. The [Codex fixture](fixtures/codex.toml) supplies a dummy literal. The [Claude fixture](fixtures/claude.json) refers to `STRATA_DEMO_KEY`. Expect **DIFF05** for the different reference counts and **ENV01** if that variable is absent. Node availability depends on the shell. You need neither Node nor a server to try the example.

### Windows troubleshooting: the terminal finds the command but Codex cannot connect over stdio

In [Codex issue #55888](https://github.com/openai/codex/issues/55888), a user reported that a background process kept an older PATH. A candidate in your terminal only tells you what Strata found there. The background client may have a different PATH.

1. Check which configuration Codex selected (user or project). Privately verify that the entry points to the trusted launcher you intended.
2. If you can run Strata in both environments, repeat the Codex `capture` step above for the same entry in each. Save separate files and use `compare` as shown above. Two captures from the same terminal cannot reveal a client-only PATH difference.

Even matching captures leave the connection unexplained. Strata cannot observe the actual child process or MCP protocol errors.

[Compare Windows and Ubuntu on WSL2 with one synthetic entry](docs/windows-wsl2.md).

## Use your own configurations

Run `capture` separately in each environment. Use the same logical server on both sides. A Windows capture describes the Windows process even if the selected file belongs to a WSL project. For WSL, run a Linux build inside the distribution. Keep original files private and use only trusted local storage.

| Command | Behavior |
| --- | --- |
| `mcp-strata scan` | Check PATH for client candidates and check user and current-directory project files by metadata. A negative result can also mean inaccessible or skipped. |
| `mcp-strata capture --client codex --server demo` | Select one exact key from the user TOML. Add `--config .codex/config.toml` for a project file. |
| `mcp-strata capture --client claude --server demo --config .mcp.json` | Select one top-level project entry. Omitting the file selects the user JSON. |
| `mcp-strata compare a.capture.json b.capture.json --format json` | Compare the baseline with a second capture. Output formats are `text` (default), `json` and `markdown`. |
| `mcp-strata report a.capture.json --format markdown` | Explain one snapshot offline. Use the original capture JSON as input to both commands. |

On Linux the executable after `cargo build --locked` is `./target/debug/mcp-strata`. Redirect capture stdout using `> a.capture.json` in a POSIX shell. Use UTF-8 when saving files. Exit codes are 0 for a completed check including findings, 1 for output failure and 2 for invalid arguments or input.

## Reading the evidence

- **Declared** summarizes a single entry, including transport, command form, launcher category, argument count, PATH override and authentication references. Codex user config defaults to `~/.codex/config.toml` under `CODEX_HOME` when set. Claude defaults to `~/.claude.json`. Supply an explicit path when `CLAUDE_CONFIG_DIR` is set.
- **Collector** describes Strata's OS, Linux WSL environment hint, executable candidate, one-based PATH position, configured working directory check and absent local references. A match indicates file metadata only. The client might run with different privileges, a stale PATH or a different working directory.
- On Windows, an explicit file with an extension other than `.exe`, `.com`, `.cmd` or `.bat` is reported as found with unverified launchability (RUN05). These captures use v2 JSON, which v0.1.0 cannot read. Updated Strata reads and compares both v1 and v2; other captures remain v1.
- **Findings** distinguish differences from possible effects. High confidence applies to differences in the supplied data. Warnings describe possible launch problems. A clean summary leaves credentials, protocol negotiation and server health unresolved.

## Limits and privacy

Only top-level `mcp_servers` (Codex) and `mcpServers` (Claude Code) are selected. No scope merging, project approval, nested Claude local entries, plugin state or execution policy evaluation. Supported declarations include stdio, HTTP and explicit Claude SSE. URLs, arguments and credentials are never tested. Only simple Claude variable references and defaults are recognized. Unknown settings may be ignored.

Snapshots omit identifiers, raw paths, command strings, arguments, URLs, variable names, values and hashes. Matching summaries can hide different programs, versions, destinations or secrets. Check the pairing yourself before drawing conclusions. Review even sanitized output before sharing. See the [threat model](SECURITY.md).

[Contributing](CONTRIBUTING.md) · [MIT](LICENSE)
