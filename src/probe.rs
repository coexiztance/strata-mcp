use crate::config::{Client, Launch, Result, Transport};
use serde::{Deserialize, Serialize};
use std::{
    env, fs,
    io::ErrorKind,
    path::{Component, Path},
};

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Host {
    Windows,
    Linux,
    Macos,
    Other,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Lookup {
    NotApplicable,
    Candidate,
    BatchShim,
    WindowsUnverifiedFile,
    NoExecuteBits,
    NotFound,
    Inaccessible,
    Unchecked,
}

impl Lookup {
    fn is_file_match(self) -> bool {
        matches!(
            self,
            Self::Candidate | Self::BatchShim | Self::WindowsUnverifiedFile
        )
    }
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Directory {
    Unspecified,
    Present,
    Missing,
    WrongType,
    Unchecked,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Form {
    None,
    Bare,
    Absolute,
    Relative,
    Foreign,
    Template,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Launcher {
    Node,
    Npx,
    Python,
    Uv,
    Wsl,
    Shell,
    Other,
}

fn launcher(cmd: &str) -> Launcher {
    let name = cmd
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or_default()
        .to_ascii_lowercase();
    let stem = name
        .strip_suffix(".exe")
        .or_else(|| name.strip_suffix(".cmd"))
        .unwrap_or(&name);
    match stem {
        "node" => Launcher::Node,
        "npx" => Launcher::Npx,
        "python" | "python3" | "py" => Launcher::Python,
        "uv" | "uvx" => Launcher::Uv,
        "wsl" => Launcher::Wsl,
        "cmd" | "powershell" | "pwsh" | "bash" | "sh" | "zsh" => Launcher::Shell,
        _ => Launcher::Other,
    }
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Declared {
    pub client: Client,
    pub transport: Transport,
    pub enabled: Option<bool>,
    pub command_form: Form,
    pub launcher: Option<Launcher>,
    pub args: usize,
    pub path_override: bool,
    pub headers: usize,
    pub bearer_ref: bool,
    pub local_refs: usize,
    pub remote_refs: usize,
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Observed {
    pub host: Host,
    pub wsl_hint: bool,
    pub lookup: Lookup,
    pub path_position: Option<usize>,
    pub cwd: Directory,
    pub missing_refs: usize,
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Capture {
    pub(crate) version: u8,
    pub declared: Declared,
    pub collector: Observed,
}

impl Capture {
    pub fn load(s: &str) -> Result<Self> {
        const BAD: &str = "Invalid or incompatible capture. Expected Strata v1 or v2 JSON.";
        let c: Self = serde_json::from_str(s).map_err(|_| BAD)?;
        let d = &c.declared;
        let stdio = d.transport == Transport::Stdio;
        let o = &c.collector;
        let path_hit = d.command_form == Form::Bare && o.lookup.is_file_match();
        if !matches!(c.version, 1 | 2)
            || (o.lookup == Lookup::WindowsUnverifiedFile
                && (c.version != 2
                    || o.host != Host::Windows
                    || !matches!(d.command_form, Form::Bare | Form::Absolute)))
            || d.local_refs > 256
            || c.collector.missing_refs > d.local_refs
            || stdio != (d.command_form != Form::None)
            || stdio != d.launcher.is_some()
            || (stdio && (d.headers != 0 || d.bearer_ref))
            || (!stdio
                && (d.args != 0
                    || d.path_override
                    || d.remote_refs != 0
                    || o.cwd != Directory::Unspecified))
            || (o.wsl_hint && o.host != Host::Linux)
            || (d.client == Client::Claude && (d.remote_refs != 0 || d.bearer_ref))
            || (d.client == Client::Codex && d.transport == Transport::Sse)
            || path_hit != o.path_position.is_some()
            || o.path_position.is_some_and(|n| !(1..=256).contains(&n))
            || stdio != (c.collector.lookup != Lookup::NotApplicable)
            || (d.client == Client::Codex) != d.enabled.is_some()
            || [d.args, d.headers, d.remote_refs]
                .iter()
                .any(|&n| n > 1_048_576)
        {
            return Err(BAD);
        }
        Ok(c)
    }
}

fn form(cmd: &str) -> Form {
    // A lone percent sign can appear in a literal filename. Only treat
    // paired, nonempty names within one path component as percent templates.
    let percent_template = cmd.rsplit_once('%').is_some_and(|(head, _)| {
        head.split('%').skip(1).any(|name| {
            !name.is_empty()
                && !name.contains(['/', '\\', ':', '='])
                && !name.chars().any(char::is_control)
        })
    });
    // Permit a single trailing dollar in a literal component (e.g. data$).
    // Keep standalone dollars, shell expressions and leading tildes unchecked.
    let dollar_template = cmd
        .split(['/', '\\'])
        .any(|part| part == "$" || part.strip_suffix('$').unwrap_or(part).contains('$'));
    if cmd.starts_with('~') || dollar_template || percent_template {
        return Form::Template;
    }
    if (cfg!(windows) && cmd.starts_with('/'))
        || (!cfg!(windows) && (cmd.contains('\\') || cmd.as_bytes().get(1) == Some(&b':')))
    {
        return Form::Foreign;
    }
    if Path::new(cmd).is_absolute() {
        Form::Absolute
    } else if cmd.contains(['/', '\\', ':']) || cmd == "." || cmd == ".." {
        Form::Relative
    } else {
        Form::Bare
    }
}

fn local(path: &Path) -> bool {
    #[cfg(windows)]
    {
        use std::path::Prefix;
        for part in path.components() {
            match part {
                Component::Prefix(p) if !matches!(p.kind(), Prefix::Disk(_)) => return false,
                Component::Normal(name) if name.as_encoded_bytes().contains(&b':') => return false,
                _ => {}
            }
        }
    }
    let raw = path.as_os_str().as_encoded_bytes();
    !raw.starts_with(b"//") && !raw.starts_with(b"\\\\")
}

fn linked(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const REPARSE_POINT: u32 = 0x400;
        meta.file_attributes() & REPARSE_POINT != 0
    }
    #[cfg(not(windows))]
    meta.is_symlink()
}

// Check ancestors in order so a configured junction cannot redirect a later probe.
fn inspect(path: &Path) -> std::io::Result<fs::Metadata> {
    let blocked = || std::io::Error::from(ErrorKind::Unsupported);
    if !local(path) || path.components().count() > 64 {
        return Err(blocked());
    }
    let mut current = std::path::PathBuf::new();
    for component in path.components() {
        current.push(component);
        if matches!(component, Component::Normal(_)) && linked(&fs::symlink_metadata(&current)?) {
            return Err(blocked());
        }
    }
    fs::symlink_metadata(path)
}

pub fn regular_file(path: &Path) -> bool {
    inspect(path).is_ok_and(|m| m.is_file() && !linked(&m))
}

fn configured(path: &Path) -> bool {
    // A different drive letter could refer to a mapped network share.
    #[cfg(windows)]
    if !env::current_dir().is_ok_and(|base| base.components().next() == path.components().next()) {
        return false;
    }
    path.is_absolute() && !path.components().any(|c| c == Component::ParentDir) && local(path)
}

fn directory(cwd: Option<&str>) -> Directory {
    let Some(cwd) = cwd else {
        return Directory::Unspecified;
    };
    let path = Path::new(cwd);
    if form(cwd) != Form::Absolute || !configured(path) {
        return Directory::Unchecked;
    }
    match inspect(path) {
        Ok(m) if m.is_dir() => Directory::Present,
        Ok(_) => Directory::WrongType,
        Err(e) if e.kind() == ErrorKind::NotFound => Directory::Missing,
        Err(_) => Directory::Unchecked,
    }
}

fn candidate(path: &Path) -> Lookup {
    let m = match inspect(path) {
        Ok(m) if m.is_file() => m,
        Ok(_) => return Lookup::NotFound,
        Err(e) if e.kind() == ErrorKind::NotFound => return Lookup::NotFound,
        Err(e) if e.kind() == ErrorKind::Unsupported => return Lookup::Unchecked,
        Err(_) => return Lookup::Inaccessible,
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if m.permissions().mode() & 0o111 == 0 {
            return Lookup::NoExecuteBits;
        }
    }
    #[cfg(windows)]
    {
        let _ = m;
        let extension = path.extension();
        if extension.is_some_and(|s| s.eq_ignore_ascii_case("cmd") || s.eq_ignore_ascii_case("bat"))
        {
            return Lookup::BatchShim;
        }
        if !extension
            .is_some_and(|s| s.eq_ignore_ascii_case("exe") || s.eq_ignore_ascii_case("com"))
        {
            return Lookup::WindowsUnverifiedFile;
        }
    }
    Lookup::Candidate
}

fn search(path: &Path) -> Lookup {
    if cfg!(windows) && path.extension().is_none() {
        for suffix in ["exe", "com", "cmd", "bat"] {
            let result = candidate(&path.with_extension(suffix));
            if result != Lookup::NotFound {
                return result;
            }
        }
        return Lookup::NotFound;
    }
    candidate(path)
}

pub fn lookup(cmd: &str) -> (Lookup, Option<usize>) {
    match form(cmd) {
        Form::Absolute if configured(Path::new(cmd)) => return (search(Path::new(cmd)), None),
        Form::Bare if cmd.len() <= 255 && !cmd.chars().any(char::is_control) => {}
        _ => return (Lookup::Unchecked, None),
    }
    let Some(path) = env::var_os("PATH") else {
        return (Lookup::Unchecked, None);
    };
    let mut fallback = Lookup::NotFound;
    for (i, dir) in env::split_paths(&path).enumerate() {
        if i >= 256 {
            return (Lookup::Unchecked, None);
        }
        if !configured(&dir) {
            if fallback == Lookup::NotFound {
                fallback = Lookup::Unchecked;
            }
            continue;
        }
        match search(&dir.join(cmd)) {
            Lookup::NotFound => {}
            result if result.is_file_match() => return (result, Some(i + 1)),
            result => fallback = result,
        }
    }
    (fallback, None)
}

pub fn capture(l: Launch) -> Capture {
    let (lookup, path_position) = l
        .command
        .as_deref()
        .map_or((Lookup::NotApplicable, None), lookup);
    let host = match env::consts::OS {
        "windows" => Host::Windows,
        "linux" => Host::Linux,
        "macos" => Host::Macos,
        _ => Host::Other,
    };
    Capture {
        // Keep the original format for captures that do not use the new status.
        version: if lookup == Lookup::WindowsUnverifiedFile {
            2
        } else {
            1
        },
        declared: Declared {
            client: l.client,
            transport: l.transport,
            enabled: l.enabled,
            command_form: l.command.as_deref().map_or(Form::None, form),
            launcher: l.command.as_deref().map(launcher),
            args: l.args,
            path_override: l.path_override,
            headers: l.headers,
            bearer_ref: l.bearer,
            local_refs: l.references.len(),
            remote_refs: l.remote_refs,
        },
        collector: Observed {
            host,
            wsl_hint: host == Host::Linux && env::var_os("WSL_DISTRO_NAME").is_some(),
            lookup,
            path_position,
            cwd: directory(l.cwd.as_deref()),
            missing_refs: l
                .references
                .iter()
                .filter(|name| env::var_os(name).is_none())
                .count(),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn unsupported_paths_are_never_resolved() {
        for cmd in [
            "../server",
            "./server",
            r"\\host\share\tool",
            "//host/share/tool",
            "${VAR}/x",
            "..",
            "C:tool",
        ] {
            assert_eq!(lookup(cmd).0, Lookup::Unchecked);
        }
        assert_eq!(directory(Some("../elsewhere")), Directory::Unchecked);
        assert_eq!(directory(Some("//host/share")), Directory::Unchecked);
    }
}
