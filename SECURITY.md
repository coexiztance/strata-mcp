# Security and disclosure

Run Strata as a normal user on a trusted local filesystem. Treat configurations, imported snapshots and any external report as untrusted. This version has no server execution, helper invocation, authentication client, telemetry or application network calls. It writes only to standard streams. Shell redirection can overwrite files.

| Threat | Boundary and mitigation | Residual risk |
| --- | --- | --- |
| Malicious commands, server code, configuration or prompt injection | No subprocesses, shell, evaluation, remote requests or AI. Only fixed messages, enums, counts and booleans enter reports. Unknown snapshot fields are rejected. | A forged but plausible capture can still mislead. Verify provenance before acting. |
| Traversal, special files and denial of service | Read operator-selected regular files up to 1 MiB. Reject UNC syntax, symlinks and Windows reparse points during metadata checks. Skip parent traversal in configured paths. Bound PATH visits and local variable references to 256 each. Keep parser depth protections enabled. | Metadata checks and opens are separate. Avoid concurrently modified directories, network mounts, automounts and mapped drives. OS filesystem access may involve a network. No protection against a hostile OS or local file races. |
| Token and environment disclosure | Raw configuration exists temporarily in process memory. No credential storage, environment enumeration, parser error text, raw command logging or output containing input strings. Named local variable presence uses short-lived OS lookups. No memory wiping guarantee. | Host, launcher categories, positions, file availability and reference counts can reveal context. A specially prepared file can test for a particular path or variable. Never send results back automatically. Keep secrets out of CLI arguments, filenames and shell history. |
| Excessive privileges and false certainty | Candidate checks inspect metadata and Unix execute bits only. No ACL, sandbox or credential changes. | A matching file may still be unusable. Never elevate privileges or disable controls based on a finding alone. |
| Supply chain compromise | Review the lockfile, restrict dependencies and CI token permissions, pin checkout by commit, run RustSec checks on changes and weekly. | Build scripts and procedural macros run during compilation. Advisory databases have gaps. Review changes in an isolated checkout. |

## Reporting

Use a private maintainer channel or GitHub private vulnerability reporting if enabled. This local project has no public disclosure endpoint yet. Share a minimal synthetic reproduction, affected revision, platform and impact. Omit real configurations, authentication data and private paths. Avoid public disclosure until coordinated. For upstream issues, follow that project's security policy and use only authorized test environments.
