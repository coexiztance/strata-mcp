"""Run from repo root after cargo build --locked. Python 3.9+."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

binary = Path("target/debug/mcp-strata" + (".exe" if os.name == "nt" else "")).resolve()
out = Path(sys.argv[1]).resolve()
server = "fixture_canary"


def cli(*args, **kwargs):
    raw = subprocess.check_output([binary, *args], **kwargs)
    if server.encode() in raw:
        raise ValueError("fixture data leaked")
    return json.loads(raw)


def collect():
    out.mkdir(mode=0o700)
    with tempfile.TemporaryDirectory(dir=out) as tmp:
        root = Path(tmp)
        cwd = root / "fixture_canary_dir"
        cwd.mkdir()
        empty = root / "empty"
        empty.mkdir()
        stub = root / ("fixture_canary.exe" if os.name == "nt" else server)
        stub.touch(mode=0o700)
        config = root / "fixture.toml"
        # JSON's ASCII mode turns non-BMP characters into invalid TOML surrogate escapes.
        cwd_toml = json.dumps(str(cwd), ensure_ascii=False).replace("\x7f", r"\u007f")
        config.write_text(
            f'[mcp_servers.{server}]\ncommand="{server}"\nargs=["{server}"]\n'
            f'cwd={cwd_toml}\n', encoding="utf8")
        for case in ("base", "same", "path", "cwd"):
            if case == "cwd":
                cwd.rmdir()
            env = dict(os.environ, PATH=str(empty if case == "path" else root))
            cap = cli("capture", "--client", "codex", "--server", server,
                      "--config", config, env=env, cwd=root)
            (out / case).write_text(json.dumps(cap), encoding="utf8")


def check(left, right, cross):
    for case, expected in (("same", []), ("path", ["DIFF03", "RUN01"]),
                           ("cwd", ["DIFF04", "RUN04"])):
        result = cli("compare", left / "base", right / case, "--format", "json")
        a, b = result["baseline"], result["candidate"]
        x, y = a["collector"], b["collector"]
        if cross:
            expected.append("DIFF07")
            if (x["host"], y["host"], y["wsl_hint"]) != ("windows", "linux", True):
                raise ValueError("expected native Windows and Linux with WSL hint")
        want = dict(x, lookup="not_found" if case == "path" else "candidate",
                    path_position=None if case == "path" else 1,
                    cwd="missing" if case == "cwd" else "present",
                    host=y["host"], wsl_hint=y["wsl_hint"])
        ids = sorted(item["id"] for item in result["findings"])
        if (a["declared"] != b["declared"] or y != want or ids != sorted(expected)
                or (x["lookup"], x["path_position"], x["cwd"]) != ("candidate", 1, "present")):
            raise ValueError("unexpected collector comparison")
        print(case, ids)


if len(sys.argv) == 2:
    collect()
    check(out, out, False)
else:
    check(out, Path(sys.argv[2]), True)
