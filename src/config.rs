use std::{
    collections::{BTreeMap, BTreeSet},
    env, fs,
    io::Read,
    path::{Path, PathBuf},
};

use clap::ValueEnum;
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;

pub type Result<T> = std::result::Result<T, &'static str>;
const INVALID: &str =
    "Invalid or unsupported server settings. Check the selected client and transport.";
const LIMIT: u64 = 1024 * 1024;

#[derive(Clone, Copy, Debug, Deserialize, Serialize, ValueEnum, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Client {
    Codex,
    Claude,
}

impl Client {
    pub fn user_file(self) -> Option<PathBuf> {
        match self {
            Self::Codex => env::var_os("CODEX_HOME")
                .filter(|s| !s.is_empty())
                .map(PathBuf::from)
                .or_else(|| env::home_dir().map(|h| h.join(".codex")))
                .map(|dir| dir.join("config.toml")),
            Self::Claude if env::var_os("CLAUDE_CONFIG_DIR").is_some() => None,
            Self::Claude => env::home_dir().map(|h| h.join(".claude.json")),
        }
    }
    pub fn project_file(self) -> &'static str {
        match self {
            Self::Codex => ".codex/config.toml",
            Self::Claude => ".mcp.json",
        }
    }
    pub fn binary(self) -> &'static str {
        match self {
            Self::Codex => "codex",
            Self::Claude => "claude",
        }
    }
}

pub fn read(path: &Path) -> Result<String> {
    const UNREADABLE: &str = "Cannot read input. Check file location and permissions.";
    if !crate::probe::regular_file(path) {
        return Err(UNREADABLE);
    }
    let mut text = String::new();
    fs::File::open(path)
        .map_err(|_| UNREADABLE)?
        .take(LIMIT + 1)
        .read_to_string(&mut text)
        .map_err(|_| "Expected a readable UTF-8 file.")?;
    if text.len() as u64 > LIMIT {
        return Err("Input exceeds 1 MiB.");
    }
    if text.starts_with('\u{feff}') {
        text.remove(0);
    }
    Ok(text)
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Transport {
    Stdio,
    Http,
    Sse,
}

// Private, short-lived input. No Debug or Serialize on settings or references.
#[derive(Deserialize, Default)]
#[serde(default)]
struct Settings {
    #[serde(rename = "type")]
    kind: Option<String>,
    command: Option<String>,
    url: Option<String>,
    cwd: Option<String>,
    enabled: Option<bool>,
    args: Vec<String>,
    env: BTreeMap<String, String>,
    env_vars: Vec<Reference>,
    bearer_token_env_var: Option<String>,
    env_http_headers: BTreeMap<String, String>,
    http_headers: BTreeMap<String, String>,
    headers: BTreeMap<String, String>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Reference {
    Name(String),
    Object { name: String, source: String },
}

pub struct Launch {
    pub client: Client,
    pub transport: Transport,
    pub command: Option<String>,
    pub cwd: Option<String>,
    pub enabled: Option<bool>,
    pub args: usize,
    pub path_override: bool,
    pub headers: usize,
    pub bearer: bool,
    pub references: BTreeSet<String>,
    pub remote_refs: usize,
}

fn variable(name: &str) -> Result<()> {
    if name.is_empty()
        || name.len() > 256
        || name.starts_with(|c: char| c.is_ascii_digit())
        || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        return Err("Unsupported environment variable name.");
    }
    Ok(())
}

fn placeholders(value: &str, refs: &mut BTreeSet<String>) -> Result<()> {
    for tail in value.split("${").skip(1) {
        let (item, _) = tail.split_once('}').ok_or(INVALID)?;
        if let Some((name, _)) = item.split_once(":-") {
            variable(name)?;
        } else {
            variable(item)?;
            refs.insert(item.to_owned());
        }
    }
    Ok(())
}

#[derive(Deserialize)]
struct CodexFile {
    mcp_servers: BTreeMap<String, Value>,
}

#[derive(Deserialize)]
struct ClaudeFile {
    #[serde(default, rename = "mcpServers", deserialize_with = "present_servers")]
    servers: Option<BTreeMap<String, Value>>,
    #[serde(default)]
    projects: Value,
}

fn present_servers<'de, D: Deserializer<'de>>(
    d: D,
) -> std::result::Result<Option<BTreeMap<String, Value>>, D::Error> {
    // Absent is allowed for detection; an explicit null or other non-object is invalid.
    BTreeMap::deserialize(d).map(Some)
}

// Check only the required endpoint of known transports. Other named
// transports may have a different shape that Strata does not understand.
fn plausible_local_entry(entry: &Value) -> bool {
    let Some(fields) = entry.as_object() else {
        return false;
    };
    let present = |key: &str| {
        fields
            .get(key)
            .and_then(Value::as_str)
            .is_some_and(|v| !v.trim().is_empty() && !v.contains('\0'))
    };
    match fields.get("type") {
        None => present("command") && !fields.contains_key("url"),
        Some(Value::String(kind)) => match kind.as_str() {
            "stdio" => present("command") && !fields.contains_key("url"),
            "http" | "streamable-http" | "sse" => present("url") && !fields.contains_key("command"),
            _ => !kind.trim().is_empty(),
        },
        _ => false,
    }
}

impl ClaudeFile {
    fn select(mut self, name: &str) -> Result<Value> {
        if let Some(entry) = self
            .servers
            .as_mut()
            .and_then(|servers| servers.remove(name))
        {
            return Ok(entry);
        }
        // Inspect only the shape of matching entries. Never select a project.
        let mut invalid_local = false;
        for entry in self
            .projects
            .as_object()
            .into_iter()
            .flat_map(|projects| projects.values())
            .filter_map(|project| project.get("mcpServers")?.as_object()?.get(name))
        {
            if !plausible_local_entry(entry) {
                invalid_local = true;
                continue;
            }
            return Err(
                "Claude Code local scope is not supported. Pass a supported top-level configuration, such as --config .mcp.json, for a server declared there.",
            );
        }
        if invalid_local {
            return Err(INVALID);
        }
        if self.servers.is_some() {
            Err("Server not found in the selected scope.")
        } else {
            Err("Invalid JSON or missing mcpServers object.")
        }
    }
}

pub fn parse(client: Client, name: &str, text: &str) -> Result<Launch> {
    let entry = match client {
        Client::Codex => toml::from_str::<CodexFile>(text)
            .map_err(|_| "Invalid TOML or missing mcp_servers table.")?
            .mcp_servers
            .remove(name)
            .ok_or("Server not found in the selected scope.")?,
        Client::Claude => serde_json::from_str::<ClaudeFile>(text)
            .map_err(|_| "Invalid JSON or missing mcpServers object.")?
            .select(name)?,
    };
    let fields = entry.as_object().ok_or(INVALID)?;
    if fields.values().any(Value::is_null) {
        return Err(INVALID);
    }
    let s: Settings = serde_json::from_value(entry).map_err(|_| INVALID)?;
    let transport = match (
        client,
        s.kind.as_deref(),
        s.command.as_deref(),
        s.url.as_deref(),
    ) {
        (_, None, Some(cmd), None) | (Client::Claude, Some("stdio"), Some(cmd), None)
            if !cmd.trim().is_empty() && !cmd.contains('\0') =>
        {
            Transport::Stdio
        }
        (Client::Codex, None, None, Some(url))
        | (Client::Claude, Some("http" | "streamable-http"), None, Some(url))
            if !url.trim().is_empty() =>
        {
            Transport::Http
        }
        (Client::Claude, Some("sse"), None, Some(url)) if !url.trim().is_empty() => Transport::Sse,
        _ => return Err(INVALID),
    };
    if (transport == Transport::Stdio
        && (!s.headers.is_empty()
            || !s.http_headers.is_empty()
            || !s.env_http_headers.is_empty()
            || s.bearer_token_env_var.is_some()))
        || (transport != Transport::Stdio
            && (!s.args.is_empty()
                || s.cwd.is_some()
                || !s.env.is_empty()
                || !s.env_vars.is_empty()))
        || (client == Client::Claude
            && (!s.env_vars.is_empty()
                || !s.env_http_headers.is_empty()
                || !s.http_headers.is_empty()
                || s.bearer_token_env_var.is_some()))
        || (client == Client::Codex && !s.headers.is_empty())
    {
        return Err(INVALID);
    }
    let mut references = BTreeSet::new();
    let mut remote_refs = 0;
    if client == Client::Claude {
        for value in s
            .command
            .iter()
            .chain(&s.args)
            .chain(s.env.values())
            .chain(s.url.iter())
            .chain(s.headers.values())
        {
            placeholders(value, &mut references)?;
        }
    } else {
        for item in s.env_vars {
            match item {
                Reference::Name(name) => {
                    references.insert(name);
                }
                Reference::Object { name, source } => match source.as_str() {
                    "local" => {
                        references.insert(name);
                    }
                    "remote" => {
                        variable(&name)?;
                        remote_refs += 1;
                    }
                    _ => return Err(INVALID),
                },
            }
        }
        references.extend(
            s.bearer_token_env_var
                .iter()
                .chain(s.env_http_headers.values())
                .cloned(),
        );
    }
    if references.len() > 256 {
        return Err("Too many variable references.");
    }
    for name in &references {
        variable(name)?;
    }
    Ok(Launch {
        client,
        transport,
        command: s.command,
        cwd: s.cwd,
        enabled: match client {
            Client::Codex => Some(s.enabled.unwrap_or(true)),
            Client::Claude => None,
        },
        args: s.args.len(),
        path_override: s.env.keys().any(|k| k.eq_ignore_ascii_case("PATH")),
        headers: s.headers.len() + s.http_headers.len() + s.env_http_headers.len(),
        bearer: s.bearer_token_env_var.is_some(),
        references,
        remote_refs,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn claude_deduplicates_references_and_skips_defaults() {
        let launch=parse(Client::Claude,"s",r#"{"mcpServers":{"s":{"command":"run","args":["${A}","${B:-fallback}"],"env":{"X":"${A}"}}}}"#).unwrap();
        assert_eq!(launch.references, BTreeSet::from(["A".into()]));
        assert_eq!(launch.enabled, None);
    }

    #[test]
    fn codex_separates_remote_and_local() {
        let launch = parse(
            Client::Codex,
            "s",
            r#"[mcp_servers.s]
command="run"
env_vars=["A",{ name="B",source="remote" }]
enabled=false
"#,
        )
        .unwrap();
        assert_eq!(launch.remote_refs, 1);
        assert_eq!(launch.references.len(), 1);
        assert_eq!(launch.enabled, Some(false));
    }

    #[test]
    fn rejects_ambiguous_transport_and_invalid_references() {
        for entry in [
            r#"{"url":"x"}"#,
            r#"{"command":"x","url":"x"}"#,
            r#"{"type":"sdk"}"#,
            r#"{"command":"${bad=name}"}"#,
            r#"{"command":null}"#,
        ] {
            assert!(
                parse(
                    Client::Claude,
                    "s",
                    &format!(r#"{{"mcpServers":{{"s":{entry}}}}}"#)
                )
                .is_err()
            );
        }
    }
}
