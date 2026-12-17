mod config;
mod probe;
mod report;
use report::Format;

use clap::{Parser, Subcommand};
use config::{Client, Result};
use probe::Capture;
use std::{
    io::{self, Write},
    path::{Path, PathBuf},
    process::ExitCode,
};

#[derive(Parser)]
#[command(version, about)]
struct Cli {
    #[command(subcommand)]
    action: Action,
}

#[derive(Subcommand)]
enum Action {
    /// Locate client candidates and config files without reading their contents
    Scan,
    /// Print one sanitized JSON capture to stdout
    Capture {
        #[arg(long, value_enum)]
        client: Client,
        /// Exact top-level server key
        #[arg(long)]
        server: String,
        /// One local file (defaults to the user config)
        #[arg(long)]
        config: Option<PathBuf>,
    },
    /// Inspect one saved JSON capture
    Report {
        file: PathBuf,
        #[arg(long, value_enum, default_value = "text")]
        format: Format,
    },
    /// Compare two captures of the same logical server, in order
    Compare {
        baseline: PathBuf,
        candidate: PathBuf,
        #[arg(long, value_enum, default_value = "text")]
        format: Format,
    },
}

fn load(path: &Path) -> Result<Capture> {
    Capture::load(&config::read(path)?)
}

fn run(cli: Cli) -> Result<String> {
    match cli.action {
        Action::Scan => {
            let mut output = String::new();
            for client in [Client::Codex, Client::Claude] {
                let user = client.user_file().map(|p| probe::regular_file(&p));
                let project = probe::regular_file(Path::new(client.project_file()));
                let (binary, _) = probe::lookup(client.binary());
                output.push_str(&format!(
                    "{client:?}  PATH={binary:?}  user={}  project={project}\n",
                    user.map_or("unknown".into(), |v| v.to_string())
                ));
            }
            Ok(output)
        }
        Action::Capture {
            client,
            server,
            config,
        } => {
            let file = config
                .or_else(|| client.user_file())
                .ok_or("Unknown user location. Supply --config.")?;
            let launch = config::parse(client, &server, &config::read(&file)?)?;
            serde_json::to_string_pretty(&probe::capture(launch))
                .map_err(|_| "Cannot serialize capture.")
        }
        Action::Report { file, format } => report::render(&load(&file)?, None, format),
        Action::Compare {
            baseline,
            candidate,
            format,
        } => report::render(&load(&baseline)?, Some(&load(&candidate)?), format),
    }
}

fn main() -> ExitCode {
    let cli = match Cli::try_parse() {
        Ok(c) => c,
        Err(e) if !e.use_stderr() => {
            return if e.print().is_ok() {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            };
        }
        Err(_) => {
            let _ = writeln!(io::stderr(), "Invalid arguments. See mcp-strata --help.");
            return ExitCode::from(2);
        }
    };
    match run(cli) {
        Ok(text) if writeln!(io::stdout(), "{}", text.trim_end()).is_ok() => ExitCode::SUCCESS,
        Ok(_) => ExitCode::FAILURE,
        Err(msg) => {
            let _ = writeln!(io::stderr(), "error: {msg}");
            ExitCode::from(2)
        }
    }
}
