#!/usr/bin/env python3
"""DepGuard: scan a project's dependencies against OSV.dev and report known vulnerabilities.

Supports requirements.txt, go.mod, pom.xml and package-lock.json.
Deterministic by design (no LLM in the decision path), so it cannot be prompt-injected.

Usage:
  python depguard.py .                          # text report
  python depguard.py . --format markdown        # paste-ready PR comment
  python depguard.py . --fail-on high           # exit 1 if HIGH or CRITICAL found (CI gate)
"""
import argparse
import json
import re
import sys
import urllib.request
import xml.etree.ElementTree as ET
from pathlib import Path

OSV_BATCH = "https://api.osv.dev/v1/querybatch"
OSV_VULN = "https://api.osv.dev/v1/vulns/{}"
RANK = {"UNKNOWN": 0, "LOW": 1, "MODERATE": 2, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
SKIP_DIRS = {"node_modules", ".git", "venv", ".venv", "target", "vendor"}


# ---------- parsers: each returns [(ecosystem, name, version), ...] ----------
def parse_requirements(path):
    deps = []
    for line in path.read_text().splitlines():
        m = re.match(r"^\s*([A-Za-z0-9_.\-]+)\s*==\s*([A-Za-z0-9_.\-]+)", line)
        if m:
            deps.append(("PyPI", m.group(1), m.group(2)))
    return deps


def parse_go_mod(path):
    deps = []
    for line in path.read_text().splitlines():
        m = re.match(r"^\s*(?:require\s+)?([\w.\-/]+\.[\w.\-/]+)\s+v([\w.\-+]+)", line)
        if m:
            deps.append(("Go", m.group(1), m.group(2)))
    return deps


def parse_pom(path):
    root = ET.parse(path).getroot()
    local = lambda el: el.tag.split("}")[-1]
    props = {}
    for el in root.iter():
        if local(el) == "properties":
            for p in el:
                props[local(p)] = (p.text or "").strip()
    deps = []
    for el in root.iter():
        if local(el) != "dependency":
            continue
        f = {local(c): (c.text or "").strip() for c in el}
        version = re.sub(r"\$\{([^}]+)\}", lambda m: props.get(m.group(1), m.group(0)), f.get("version", ""))
        if f.get("groupId") and f.get("artifactId") and version and "$" not in version:
            deps.append(("Maven", f"{f['groupId']}:{f['artifactId']}", version))
    return deps


def parse_package_lock(path):
    data = json.loads(path.read_text())
    deps = []
    for key, info in (data.get("packages") or {}).items():
        if key and info.get("version"):
            deps.append(("npm", key.split("node_modules/")[-1], info["version"]))
    return deps


PARSERS = {
    "requirements.txt": parse_requirements,
    "go.mod": parse_go_mod,
    "pom.xml": parse_pom,
    "package-lock.json": parse_package_lock,
}


def collect(root):
    deps = set()
    for p in Path(root).rglob("*"):
        if p.name in PARSERS and not (set(p.parts) & SKIP_DIRS):
            try:
                deps.update(PARSERS[p.name](p))
            except Exception as e:  # keep scanning even if one file is malformed
                print(f"warning: could not parse {p}: {e}", file=sys.stderr)
    return sorted(deps)


# ---------- OSV access ----------
def post_json(url, payload):
    req = urllib.request.Request(url, json.dumps(payload).encode(), {"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=30) as r:
        return json.load(r)


def get_json(url):
    with urllib.request.urlopen(url, timeout=30) as r:
        return json.load(r)


def osv_query(deps):
    """Return {(eco, name, version): [vuln ids]} using the batch endpoint."""
    hits = {}
    for i in range(0, len(deps), 500):
        chunk = deps[i:i + 500]
        queries = [{"package": {"name": n, "ecosystem": e}, "version": v} for e, n, v in chunk]
        results = post_json(OSV_BATCH, {"queries": queries}).get("results", [])
        for dep, res in zip(chunk, results):
            ids = [v["id"] for v in (res or {}).get("vulns", [])]
            if ids:
                hits[dep] = ids
    return hits


def severity_of(vuln):
    sev = (vuln.get("database_specific") or {}).get("severity")
    return str(sev).upper() if sev else "UNKNOWN"


def fixed_versions(vuln):
    out = set()
    for a in vuln.get("affected", []):
        for r in a.get("ranges", []):
            out.update(e["fixed"] for e in r.get("events", []) if "fixed" in e)
    return sorted(out)


def clean(text, limit=100):
    """OSV text is untrusted input: flatten it and keep it short and table-safe."""
    return re.sub(r"\s+", " ", str(text or "")).replace("|", "/").replace("<", "").replace(">", "")[:limit]


def build_findings(hits):
    details = {}
    for ids in hits.values():
        for vid in ids:
            if vid not in details:
                try:
                    details[vid] = get_json(OSV_VULN.format(vid))
                except Exception:
                    details[vid] = {}
    findings = []
    for (eco, name, ver), ids in hits.items():
        for vid in ids:
            v = details[vid]
            findings.append({
                "package": f"{name}@{ver}", "ecosystem": eco, "id": vid,
                "severity": severity_of(v), "summary": clean(v.get("summary")),
                "fixed": ", ".join(fixed_versions(v)) or "n/a",
            })
    return sorted(findings, key=lambda f: -RANK.get(f["severity"], 0))


# ---------- reporting ----------
def render(findings, fmt, total):
    if not findings:
        return f"DepGuard: no known vulnerabilities across {total} dependencies."
    if fmt == "markdown":
        lines = [f"### DepGuard: {len(findings)} finding(s) across {total} dependencies", "",
                 "| Severity | Package | ID | Fixed in | Summary |", "|---|---|---|---|---|"]
        lines += [f"| {f['severity']} | {f['package']} | {f['id']} | {f['fixed']} | {f['summary']} |" for f in findings]
        return "\n".join(lines)
    return "\n".join(f"[{f['severity']:<8}] {f['package']}  {f['id']}  fix: {f['fixed']}\n           {f['summary']}"
                     for f in findings)


def main(argv=None):
    ap = argparse.ArgumentParser(description="Check dependencies against OSV.dev")
    ap.add_argument("path", nargs="?", default=".")
    ap.add_argument("--format", choices=["text", "markdown"], default="text")
    ap.add_argument("--fail-on", choices=["low", "medium", "high", "critical"], help="exit 1 at/above this severity")
    args = ap.parse_args(argv)

    deps = collect(args.path)
    if not deps:
        print("DepGuard: no supported dependency files found.")
        return 0
    findings = build_findings(osv_query(deps))
    print(render(findings, args.format, len(deps)))
    if args.fail_on:
        gate = RANK[args.fail_on.upper()]
        if any(RANK.get(f["severity"], 0) >= gate for f in findings):
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
