"""Static checks only. Match exact dependency metadata in the selected runtime."""

import argparse
import hashlib
from importlib import metadata
import json
from pathlib import Path
import re
import tomllib

PATTERNS = {
    "credential": r"(?<![A-Za-z0-9])(?:cph_|gh[pousr]_|github_pat_|sk-(?:proj-)?|xox[baprs]-)[A-Za-z0-9_-]{20,}|(?:AKIA|ASIA)[A-Z0-9]{16}",
    "private_key": r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----",
    "authenticated_url": r"https?://[^\s/:]+:[^\s/@]+@",
    "host_path": r"(?:/(?:Users|home)/[\w.-]+/|/private/var/folders/[a-z0-9]{2}/|[A-Za-z]:\\Users\\[\w.-]+\\)",
    "placeholder_digest": r"sha256:0{32,}",
}
APACHE = "c71d239df91726fc519c6eb72d318ec65820627232b2f796219e87dcf35d0ab4"
DOCKER_CONTEXT = {
    "Dockerfile",
    ".dockerignore",
    "seed_data.py",
    "requirements.lock",
    *[
        "workspace/risk_engine/" + n + ".py"
        for n in (
            "__init__",
            "app/__init__",
            "app/main",
            "db",
            "evaluator",
            "redaction",
            "replay",
        )
    ],
}


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def scan(root):
    errors = []

    def check(flag, reason):
        if not flag:
            errors.append(reason)

    files = {}
    for p in sorted(root.rglob("*")):
        if ".git" in p.parts:
            continue
        rel = str(p.relative_to(root))
        if p.is_symlink():
            errors.append("symlink: " + rel)
            continue
        if p.name == "__pycache__" or p.suffix in (".pyc", ".pyo"):
            errors.append("bytecode: " + rel)
        if not p.is_file():
            continue
        files[rel] = sha(p)
        try:
            text = p.read_text()
        except UnicodeDecodeError:
            errors.append("unreviewed binary: " + rel)
            continue
        for key, regex in PATTERNS.items():
            if re.search(regex, text):
                errors.append(key + ": " + rel)
    env = root / "environment"
    check(
        {k.removeprefix("environment/") for k in files if k.startswith("environment/")}
        == DOCKER_CONTEXT,
        "unexpected build inventory",
    )
    check(
        (env / ".dockerignore").read_text().splitlines()
        == [
            "**",
            "!requirements.lock",
            "!seed_data.py",
            "!workspace/",
            "workspace/*",
            "!workspace/risk_engine/",
            "workspace/risk_engine/*",
            "!workspace/risk_engine/app/",
            "workspace/risk_engine/app/*",
            *["!" + n for n in sorted(DOCKER_CONTEXT) if n.startswith("workspace/")],
            "**/__pycache__/",
            "**/*.pyc",
            "**/*.db*",
            "**/*.tmp",
        ],
        "build allowlist drift",
    )
    docker = (env / "Dockerfile").read_text()
    directives = re.findall(r"(?im)^\s*((?:COPY|ADD)\s+[^\n]+)", docker)
    check(
        directives
        == [
            "COPY requirements.lock /app/environment/requirements.lock",
            "COPY seed_data.py /app/environment/seed_data.py",
            "COPY workspace /app/workspace",
        ],
        "unexpected COPY/ADD",
    )
    check(
        "--require-hashes" in docker
        and re.findall(r"(?m)^USER (.+)$", docker) == ["app"],
        "runtime identity or lock",
    )
    image = re.findall(r"(?m)^FROM (python:3\.13-slim@sha256:[0-9a-f]{64})$", docker)
    prov = (root / "PROVENANCE.md").read_text()
    check(len(image) == 1 and image[0] in prov, "base-image provenance")
    doc = re.findall(r"(?m)^\| ([\w.-]+) \| ([0-9.]+) \| (.+?) \|$", prov)
    lock = (
        (env / "requirements.lock")
        .read_text()
        .replace(chr(92) + "\n", " ")
        .splitlines()
    )
    observed = []
    for entry in lock:
        spec, *hashes = entry.split()
        pkg, version = spec.split("==")
        check(
            hashes
            and all(re.fullmatch("--hash=sha256:[0-9a-f]{64}", h) for h in hashes),
            "unlocked " + pkg,
        )
        try:
            dist = metadata.distribution(pkg)
        except metadata.PackageNotFoundError:
            errors.append("missing runtime package: " + pkg)
            continue
        check(dist.version == version, "version mismatch " + pkg)
        observed.append(
            (
                pkg,
                version,
                dist.metadata.get("License-Expression") or dist.metadata.get("License"),
            )
        )
    check(
        len(observed) == len(set(observed)) == 23 and sorted(doc) == sorted(observed),
        "package/version/license mismatch",
    )

    def workspace(prefix):
        return {
            k.removeprefix(prefix): v for k, v in files.items() if k.startswith(prefix)
        }

    check(
        workspace("workspace/") == workspace("environment/workspace/"),
        "workspace drift",
    )
    text = (root / "LICENSE").read_bytes()
    license = tomllib.loads((root / "task.toml").read_text())["metadata"]["license"]
    check(
        license == "Apache-2.0"
        and hashlib.sha256(text.split(b"\n---")[0]).hexdigest() == APACHE
        and b"Additional AI Training, Evaluation & Modification Grant" in text,
        "license mismatch",
    )
    for name, digest in json.loads((root / "tests/suite.v1.json").read_text()).items():
        check(files.get("tests/" + name) == digest, "verifier manifest drift: " + name)
    return dict(
        passed=not errors,
        files_scanned=len(files),
        issue_hits=len(errors),
        issues=errors,
        license=license,
        packages=len(observed),
        environment=workspace("environment/"),
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--out")
    args = parser.parse_args()
    report = scan(Path(__file__).resolve().parents[1])
    text = json.dumps(report, indent=2)
    print(text)
    if args.out:
        Path(args.out).write_text(text + "\n")
    raise SystemExit(not report["passed"])
