# SecScanner Demo

This folder contains a **deliberately vulnerable** demo application so you can see SecScanner’s features and output. **Do not use this code in production.**

## Quick start

From the **Security Linter** project root (parent of `demo/`):

```bash
# Install (once). Then run the demo.
pip install -e .

# Run the demo. Use python -m so it works even if Scripts isn't on PATH.
python -m secscanner scan demo
```

Without installing (from project root):

```bash
# PowerShell
$env:PYTHONPATH="src"; python -m secscanner scan demo

# Cmd
set PYTHONPATH=src && python -m secscanner scan demo
```

You should see a list of findings: Critical, High, Medium, and Low.

## What each file demonstrates

| File | Intended findings | Feature shown |
|------|-------------------|---------------|
| `app.py` | S003 (secret), S007 (route no auth), S008 (admin no auth), S009 (client role), S010 (SSRF), S011 (debug) | Secrets, auth, design smells, misconfig |
| `database.py` | S001 (SQL injection), S005 (pickle/yaml unsafe) | Injection, deserialization |
| `shell.py` | S002 (shell injection) | Shell injection |
| `crypto.py` | S004 (MD5, SHA1, random) | Weak crypto |
| `files.py` | S006 (path traversal) | Path traversal |
| `secrets_demo.py` | S003 / SECRET (hard-coded password/secret) | Secret detection |
| `flask_app.py` | S007, S008 (routes without auth, admin without auth), S009 (request.get) | Framework-aware, design smells |
| `taint_demo.py` | TAINT (request → execute) | Taint tracking |
| `.env` | CONFIG-DEBUG | Config scanning |
| `config.yml` | CONFIG-DEBUG | Config scanning |
| `Dockerfile` | DOCKER-SECRET, DOCKER-EXPOSE | Dockerfile checks |
| `requirements.txt` | DEP-VULN (if old versions) | Dependency / SBOM |

## Try all output formats

```bash
# Console (default)
secscanner scan demo

# JSON report with scorecard
secscanner scan demo --output json --output-path demo-report.json

# SARIF (for GitHub Code Scanning)
secscanner scan demo --output sarif --output-path demo-results.sarif

# HTML report
secscanner scan demo --output html --output-path demo-report.html
```

Open `demo-report.html` in a browser for a readable summary.

## Run the full demo script

From the project root:

```bash
python demo/run_demo.py
```

This scans `demo/`, prints a short summary, and writes JSON, SARIF, and HTML under `demo/output/`.

## Suppression and baselining

**Inline:** Add on the same line as the flagged code:

```python
# secscanner: ignore S001
cursor.execute("SELECT * FROM users WHERE id = %s" % user_id)
```

**Baseline file:** Create e.g. `demo/.secscanner-baseline.txt` with one entry per line:

```
S001
S004:demo/crypto.py:12
```

Then run:

```bash
secscanner scan demo --baseline demo/.secscanner-baseline.txt
```

Findings in the baseline are suppressed.

## CI behavior

To see a non-zero exit code when high/critical findings exist:

```bash
secscanner scan demo --severity-threshold high
# Exit code 1 if any High or Critical finding
```

To always exit 0 (e.g. for reporting only):

```bash
secscanner scan demo --no-exit-on-severity
```

## Custom YAML rule

The project’s `rules/example_rule.yaml` matches `eval(`. To use it, run the scanner from the **project root** (so `rules/` is found):

```bash
secscanner scan demo
```

If the demo or your code contains `eval(`, you’ll get a CUSTOM-001 finding when that rule is loaded from `rules/`.
