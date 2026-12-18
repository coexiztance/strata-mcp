# Compare Windows and Ubuntu on WSL2 with MCP Strata

Extract the [v0.1.1 source ZIP](https://github.com/coexiztance/strata-mcp/archive/refs/tags/v0.1.1.zip) into a fresh private folder on C: accessible from Ubuntu under `/mnt/c`. Start PowerShell beside `Cargo.toml`. You need stable Rust on both systems, MSVC build tools on Windows and a Linux linker in Ubuntu. Stop if a command fails.

## 1. Windows PowerShell

Run `wsl.exe -l -v` and confirm Ubuntu shows version 2. Substitute its listed name below if different. This creates a dummy Codex entry and saves the Windows capture in the shared folder.

```powershell
cargo build --locked --target-dir target
New-Item -ItemType Directory -Path target/pair | Out-Null
'[mcp_servers.demo]', 'command = "strata-demo-inert"' | Set-Content -Encoding ascii target/pair/demo.toml
.\target\debug\mcp-strata.exe capture --client codex --config target/pair/demo.toml --server demo | Set-Content -Encoding utf8 target/pair/windows.json
wsl.exe -d Ubuntu --cd "$PWD"
```

## 2. Ubuntu in WSL2

Stay in the same mounted folder. Build the Linux binary separately and compare the two captures in Windows-first order.

```bash
build=$(mktemp -d)
cargo build --locked --target-dir "$build"
bin="$build/debug/mcp-strata"
"$bin" capture --client codex --config target/pair/demo.toml --server demo > target/pair/wsl2.json
"$bin" compare target/pair/windows.json target/pair/wsl2.json
```

Expect **DIFF07** for Windows versus Linux. Strata compares the collector OS and a WSL hint. Only the inventory check above confirms WSL2. Other findings depend on each environment, including whether PATH lookup found the dummy name or skipped locations.

A candidate means file metadata matched. It cannot prove that a client sees the same PATH, launches the file or completes an MCP handshake. This exercise starts no server and leaves PATH unchanged. Keep the files private and share only finding IDs.
