# DepGuard

A small dependency checker. It reads your dependency files, asks [OSV.dev](https://osv.dev) about known vulnerabilities, and reports them with severity and fixed versions. It can fail a CI build above a chosen severity.

**Supports:** `requirements.txt`, `go.mod`, `pom.xml`, `package-lock.json`. No third-party Python packages needed.

## Usage
```
python depguard.py .                       # text report
python depguard.py . --format markdown     # paste-ready PR comment
python depguard.py . --fail-on high        # exit 1 on HIGH/CRITICAL (CI gate)
```

## GitHub Actions
```yaml
name: depguard
on: [pull_request]
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: python depguard.py . --fail-on high
```

## Design choices
- **Deterministic:** no LLM decides what is vulnerable, so a malicious package description cannot prompt-inject the verdict.
- **Untrusted output is sanitised:** advisory text from OSV is flattened, shortened and stripped of table and HTML characters before it reaches a PR comment.
- **Fails safe:** a malformed file is reported and skipped; the scan continues.

## Next steps
- Parse CVSS vectors for accurate severity (currently uses the advisory's labelled severity).
- Post the markdown report to the PR through the GitHub API.
- Add an optional LLM step that only *summarises* findings, never decides them, with an allowlisted output format.
