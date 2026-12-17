use crate::{
    config::Result,
    probe::{Capture, Directory, Form, Host, Lookup},
};
use clap::ValueEnum;
use serde::Serialize;
use std::fmt::Write;

#[derive(Clone, Copy, ValueEnum)]
pub enum Format {
    Text,
    Json,
    Markdown,
}

const SCOPE: &str = "Each capture describes one config file and the Strata process. Client behavior remains unverified. Pair the same server manually. Findings suggest checks only.";

#[derive(Serialize)]
struct Finding {
    id: &'static str,
    severity: &'static str,
    confidence: &'static str,
    evidence: String,
    explanation: &'static str,
    remediation: &'static str,
}

#[derive(Serialize)]
struct Report<'a> {
    scope: &'static str,
    baseline: &'a Capture,
    #[serde(skip_serializing_if = "Option::is_none")]
    candidate: Option<&'a Capture>,
    findings: Vec<Finding>,
}

fn inspect(label: &str, c: &Capture, out: &mut Vec<Finding>) {
    let d = &c.declared;
    let o = &c.collector;
    let mut warn = |id, evidence: String, explanation, remediation| {
        out.push(Finding {
            id,
            severity: "warning",
            confidence: "medium",
            evidence: format!("{label} {evidence}"),
            explanation,
            remediation,
        });
    };
    if d.enabled == Some(false) {
        warn(
            "CFG01",
            "declares enabled=false".into(),
            "This scope disables the server.",
            "Check the effective scope and intentional disablement.",
        );
    }
    if d.command_form == Form::Foreign {
        warn(
            "CFG02",
            format!("declares foreign path syntax on {:?}", o.host),
            "The path may belong to another OS.",
            "Check the path inside the intended Windows or Linux environment.",
        );
    }
    if d.path_override {
        warn(
            "CFG03",
            "declares a PATH override".into(),
            "The collector used its own PATH. Client resolution may differ.",
            "Review the override locally and check the launcher search order.",
        );
    }
    match o.lookup {
        Lookup::NotFound | Lookup::Inaccessible | Lookup::NoExecuteBits => warn(
            "RUN01",
            format!("collector lookup = {:?}", o.lookup),
            "The limited search found no usable candidate.",
            if d.command_form == Form::Absolute {
                "Privately review the absolute path configured for the executable. Check that the file exists there and that you have access to run it."
            } else {
                "Check the executable location, PATH and access rights in the intended context."
            },
        ),
        Lookup::BatchShim => warn(
            "RUN02",
            "collector found a Windows batch shim".into(),
            "Batch files may need client-specific launch handling.",
            "Verify the trusted launcher and client documentation before changing command arguments.",
        ),
        Lookup::WindowsUnverifiedFile => warn(
            "RUN05",
            "collector found a Windows file with an unrecognized launcher extension".into(),
            "Launchability was not verified for this extension.",
            "Check the intended executable or interpreter in the client documentation. Do not infer launch support from the file's presence.",
        ),
        Lookup::Unchecked => warn(
            "RUN03",
            "collector lookup inconclusive".into(),
            "A path, template or search location could not be checked safely.",
            "Verify the expanded path and launch directory locally.",
        ),
        _ => {}
    }
    if matches!(
        o.cwd,
        Directory::Missing | Directory::WrongType | Directory::Unchecked
    ) {
        warn(
            "RUN04",
            format!("collector cwd check = {:?}", o.cwd),
            "The declared directory could not be confirmed.",
            "Check the absolute directory in the target environment and how the client interprets cwd.",
        );
    }
    if o.missing_refs > 0 {
        warn(
            "ENV01",
            format!(
                "collector lacks {} of {} local references",
                o.missing_refs, d.local_refs
            ),
            "A forwarded or interpolated variable may be unavailable.",
            "Review the referenced variable names in the selected entry and the client's inheritance rules. Keep values private.",
        );
    }
}

fn compare(a: &Capture, b: &Capture, out: &mut Vec<Finding>) {
    let (x, y) = (&a.declared, &b.declared);
    let (p, q) = (&a.collector, &b.collector);
    let mut delta = |id, evidence, explanation, remediation| {
        out.push(Finding {
            id,
            severity: "info",
            confidence: "high",
            evidence,
            explanation,
            remediation,
        })
    };
    if x.transport != y.transport {
        delta(
            "DIFF01",
            format!("declared transport {:?} -> {:?}", x.transport, y.transport),
            "The entries use different connection methods.",
            "Verify that both endpoints expose the intended server and client-supported transport.",
        );
    }
    if x.command_form != y.command_form
        || x.args != y.args
        || x.path_override != y.path_override
        || x.launcher != y.launcher
    {
        delta(
            "DIFF02",
            format!(
                "declared command form / launcher class / argument count / PATH override {:?} / {} / {} / {} -> {:?} / {} / {} / {}",
                x.command_form,
                label(x.launcher),
                x.args,
                x.path_override,
                y.command_form,
                label(y.launcher),
                y.args,
                y.path_override
            ),
            "The launch settings differ.",
            "Review launcher paths, wrappers and argument boundaries privately.",
        );
    }
    if p.lookup != q.lookup && x.command_form != Form::None && y.command_form != Form::None {
        // Capture::load only accepts WindowsUnverifiedFile on Windows v2.
        let legacy_candidate = |c: &Capture| {
            c.version == 1
                && c.collector.host == Host::Windows
                && c.collector.lookup == Lookup::Candidate
        };
        let reclassified = (legacy_candidate(a) && q.lookup == Lookup::WindowsUnverifiedFile)
            || (legacy_candidate(b) && p.lookup == Lookup::WindowsUnverifiedFile);
        delta(
            "DIFF03",
            format!(
                "collector executable lookup {:?} -> {:?}",
                p.lookup, q.lookup
            ),
            if reclassified {
                "Windows file classification changed between capture versions. This difference alone does not establish a PATH change."
            } else {
                "Executable discovery differs between captures."
            },
            if reclassified {
                "Repeat both captures with the same Strata version and check the intended launcher privately."
            } else if x.command_form == Form::Absolute && y.command_form == Form::Absolute {
                "Privately compare the configured executable paths. Check file availability and access rights at both locations."
            } else if x.command_form == Form::Absolute || y.command_form == Form::Absolute {
                "Privately check the configured absolute path and file access. Check PATH only for a bare command."
            } else {
                "Check that both commands target the same program. Compare PATH and restart stale launchers if appropriate."
            },
        );
    }
    if p.cwd != q.cwd {
        delta(
            "DIFF04",
            format!("collector cwd check {:?} -> {:?}", p.cwd, q.cwd),
            "The launch directory evidence differs.",
            "Check how each client selects its working directory and resolves relative arguments.",
        );
    }
    if (x.local_refs, x.remote_refs, p.missing_refs)
        != (y.local_refs, y.remote_refs, q.missing_refs)
    {
        delta(
            "DIFF05",
            format!(
                "local / remote / missing local references {} / {} / {} -> {} / {} / {}",
                x.local_refs,
                x.remote_refs,
                p.missing_refs,
                y.local_refs,
                y.remote_refs,
                q.missing_refs
            ),
            "Variable declarations or availability differ.",
            "Check forwarding, scope and launcher inheritance on each side.",
        );
    }
    if (x.headers, x.bearer_ref) != (y.headers, y.bearer_ref) {
        delta(
            "DIFF06",
            format!(
                "declared headers / bearer reference {} / {} -> {} / {}",
                x.headers, x.bearer_ref, y.headers, y.bearer_ref
            ),
            "Header or authentication configuration differs.",
            "Check the authentication method required by each endpoint. No credentials were verified.",
        );
    }
    if (p.host, p.wsl_hint) != (q.host, q.wsl_hint) {
        delta(
            "DIFF07",
            format!(
                "collector OS / WSL hint {:?} / {} -> {:?} / {}",
                p.host, p.wsl_hint, q.host, q.wsl_hint
            ),
            "Path conventions and environment inheritance may differ.",
            "Check drive and mount paths and which side starts the server.",
        );
    }
    if let (Some(left), Some(right)) = (x.enabled, y.enabled)
        && left != right
    {
        delta(
            "DIFF08",
            format!("declared enabled {left} -> {right}"),
            "The entries differ in activation.",
            "Confirm the effective configuration layer.",
        );
    }
    if let (Some(left), Some(right)) = (p.path_position, q.path_position)
        && left != right
    {
        delta(
            "DIFF09",
            format!("collector PATH match position {left} -> {right}"),
            "A candidate appeared at a different search position. The files may still be equivalent.",
            "Compare search order and check which installation each launcher selects.",
        );
    }
}

fn label<T: std::fmt::Debug>(value: Option<T>) -> String {
    value.map_or_else(|| "n/a".into(), |v| format!("{v:?}"))
}

pub fn render(a: &Capture, b: Option<&Capture>, format: Format) -> Result<String> {
    let mut findings = Vec::new();
    if let Some(b) = b {
        compare(a, b, &mut findings);
    }
    inspect("Baseline", a, &mut findings);
    if let Some(b) = b {
        inspect("Candidate", b, &mut findings);
    }
    if matches!(format, Format::Json) {
        return serde_json::to_string_pretty(&Report {
            scope: SCOPE,
            baseline: a,
            candidate: b,
            findings,
        })
        .map_err(|_| "Cannot serialize report.");
    }
    let (title, heading) = match format {
        Format::Markdown => ("# ", "## "),
        _ => ("", ""),
    };
    let mut s = format!("{title}MCP Strata\n\n{SCOPE}\n");
    for (side, c) in [("Baseline", Some(a)), ("Candidate", b)] {
        let Some(c) = c else { continue };
        let d = &c.declared;
        let o = &c.collector;
        let enabled = d.enabled.map_or("unknown".into(), |v| v.to_string());
        let _ = writeln!(s, "\n{heading}{side} ({:?})\n", d.client);
        let _ = writeln!(
            s,
            "- Declared {:?}, enabled {enabled}, command {:?}, launcher class {}, {} args, PATH override {}, {} headers, bearer reference {}, {} local and {} remote variable references.",
            d.transport,
            d.command_form,
            label(d.launcher),
            d.args,
            d.path_override,
            d.headers,
            d.bearer_ref,
            d.local_refs,
            d.remote_refs
        );
        let _ = writeln!(
            s,
            "- Collector {:?}, WSL hint {}, lookup {:?}, PATH position {}, cwd {:?}, {} missing local references.",
            o.host,
            o.wsl_hint,
            o.lookup,
            label(o.path_position),
            o.cwd,
            o.missing_refs
        );
    }
    if findings.is_empty() {
        s.push_str("\nNo rule matched. Matching summaries do not prove compatibility.\n");
    }
    for f in findings {
        let _ = writeln!(
            s,
            "\n{heading}{} [{} | {} confidence]\n\n- {}\n- {}\n- {}",
            f.id, f.severity, f.confidence, f.evidence, f.explanation, f.remediation
        );
    }
    Ok(s)
}
