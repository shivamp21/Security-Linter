# SecScanner – Python Static Vulnerability Scanner

A Python-based security tool that analyzes a codebase without executing it to identify potential vulnerabilities, insecure coding patterns, misconfigurations, and security design smells.

## Features

- **Repository crawl**: Discovers Python packages, modules, entry points, and sensitive components (auth, payments, file upload, admin routes).
- **Static analysis**: AST-based rules for SQL/shell injection, unsafe deserialization, path traversal, weak crypto, hard-coded secrets, missing auth, and design smells.
- **Output**: Console, JSON, SARIF (GitHub Code Scanning), and HTML reports.
- **CI/CD**: Exit code based on severity threshold; optional baselining and suppression.

## Install

```bash
pip install -e .
```

## Demo

A **demo** folder contains a deliberately vulnerable app so you can see all features:

```bash
# Scan the demo (from project root). Use python -m if 'secscanner' isn't on PATH.
python -m secscanner scan demo
# or, after pip install -e . and if Scripts is on PATH:
secscanner scan demo

# Generate all report formats at once
python demo/run_demo.py
```

Reports are written to `demo/output/` (JSON, SARIF, HTML). See [demo/README.md](demo/README.md) for what each file demonstrates and how to try baselining and custom rules.

### Sample output (scanning the demo)

**Console report:**

```
=== SecScanner Report ===

Scanned 10 files

Findings: 30 total
  Critical: 7, High: 9, Medium: 14, Low: 0

  [CRITICAL] S003: Possible hard-coded secret in variable API_KEY
    demo/app.py:9
    > API_KEY = "DEMO_PLACEHOLDER_USE_ENV_VAR_IN_PRODUCTION_12345"
    Fix: Use environment variables or a secrets manager; never commit secrets.

  [HIGH] S001: SQL query built with string formatting; possible SQL injection
    demo/database.py:10
    > cursor.execute("SELECT * FROM users WHERE id = %s" % user_id)
    Fix: Use parameterized queries (e.g. cursor.execute(sql, (params,)) or ORM).

  [HIGH] S006: open() with possibly user-controlled path; path traversal risk
    demo/files.py:8
    > with open(filename_from_request) as f:
    Fix: Validate and sanitize paths; use os.path.realpath and ensure path is under allowed root.

  [HIGH] S008: Admin or sensitive route '/admin/dashboard' has no auth decorator
    demo/flask_app.py:15
    Fix: Add @login_required or role check; do not trust client for admin actions.

  [MEDIUM] S004: MD5 is cryptographically weak; do not use for security purposes
    demo/crypto.py:10
    > return hashlib.md5(password.encode()).hexdigest()
    Fix: Use SHA-256 or stronger (e.g. hashlib.sha256) or bcrypt/argon2 for passwords.
  ...
```

**JSON report** (excerpt: scorecard):

```json
{
  "summary": { "total": 30, "critical": 7, "high": 9, "medium": 14, "low": 0 },
  "scorecard": {
    "by_category": { "secrets": 6, "injection": 2, "design_smell": 5, "crypto": 3, "misconfig": 3 },
    "top_vulnerable_files": [
      { "file": "app.py", "count": 6 },
      { "file": "flask_app.py", "count": 6 },
      { "file": "secrets_demo.py", "count": 4 }
    ]
  }
}
```

**HTML report** — running `python demo/run_demo.py` generates `demo/output/report.html` with a full findings table and scorecard for viewing in a browser.

## Usage

```bash
# Scan current directory (console output). Prefer python -m if the script isn't on PATH.
python -m secscanner scan
python -m secscanner scan .

# Output to file
secscanner scan --output json --output-path report.json
secscanner scan --output sarif --output-path results.sarif
secscanner scan --output html --output-path report.html

# CI: fail on High/Critical
secscanner scan --severity-threshold high

# Use config file
secscanner scan --config secscanner.yaml

# Baseline (suppress known findings)
secscanner scan --baseline .secscanner-baseline.txt
```

## Config (secscanner.yaml)

```yaml
target: .
exclude: [".venv", "tests"]
severity_threshold: high
baseline: .secscanner-baseline.txt
disable: []  # rule IDs to disable
scan_dependencies: true
scan_config_files: true
scan_secrets: true
```

## Rules (built-in)

| ID   | Category        | Description                          |
|------|------------------|--------------------------------------|
| S001 | injection        | Possible SQL injection               |
| S002 | injection        | Possible shell command injection     |
| S003 | secrets          | Hard-coded secret                    |
| S004 | crypto           | Weak cryptography (MD5, SHA1, random) |
| S005 | deserialization  | Unsafe deserialization (pickle, yaml)|
| S006 | path_traversal   | User-controlled path in open()       |
| S007 | auth             | Route without auth decorator         |
| S008 | design_smell     | Admin route without auth             |

## CI/CD

Exit code is 1 if any finding has severity >= `--severity-threshold` (default: high). Use in CI to fail the build on critical/high findings.

### GitHub Actions

```yaml
- name: SecScanner
  run: |
    pip install -e .
    secscanner scan . --output sarif --output-path secscanner-results.sarif
  continue-on-error: true
- name: Upload SARIF
  uses: github/codeql-action/upload-sarif@v2
  with:
    sarif_file: secscanner-results.sarif
```

To fail the build on high/critical:

```yaml
- run: secscanner scan . --severity-threshold high
```

### Pre-commit

Add to `.pre-commit-config.yaml`:

```yaml
repos:
  - repo: local
    hooks:
      - id: secscanner
        name: secscanner
        entry: secscanner scan . --severity-threshold high
        language: system
```

## Custom rules (YAML)

Place YAML files under `rules/` or `.secscanner/rules/` with structure:

```yaml
rules:
  - id: CUSTOM-001
    pattern: "eval\\s*\\("
    message: "Avoid eval()"
    severity: high
    category: injection
```

## License

MIT
