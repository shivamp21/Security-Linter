# SecScanner rule reference

## Built-in rules

| ID   | Category       | Severity | Description |
|------|----------------|----------|-------------|
| S001 | injection      | high     | SQL query built with string formatting; use parameterized queries |
| S002 | injection      | high     | Shell command with user input and shell=True |
| S003 | secrets        | critical | Hard-coded secret (API key, password, etc.) |
| S004 | crypto         | medium   | Weak crypto (MD5, SHA1, random for tokens) |
| S005 | deserialization| high     | Unsafe deserialization (pickle.loads, yaml.load without Loader) |
| S006 | path_traversal | high     | open() with possibly user-controlled path |
| S007 | auth           | medium   | Route handler without auth decorator |
| S008 | design_smell   | high     | Admin/sensitive route without auth |
| S009 | design_smell   | medium   | Client-supplied role/price/redirect used without server-side check |
| S010 | ssrf           | high     | Outbound request URL may be user-controlled |
| S011 | misconfig      | medium   | app.run(debug=True) |
| SECRET| secrets        | critical | Regex/pattern secret in source (from secrets detector) |
| TAINT| taint          | high     | Untrusted data flows to dangerous sink |
| DEP-VULN | dependencies | medium | Dependency may have known vulnerabilities |
| CONFIG-DEBUG | misconfig | medium | Debug enabled in config/.env |

## Design smells

The scanner flags architectural red flags:

- **Missing auth on admin**: Routes with "admin", "manage", "dashboard" in path but no auth decorator.
- **Client-supplied trust**: Use of `request.get("role")`, `request.get("price")`, etc., as a reminder to validate server-side.
- **Taint flows**: Untrusted source (request, env, input) flowing to SQL, subprocess, open(), eval.

## Suppression

- Inline: add `# secscanner: ignore S001` or `# nosec` on the line.
- Baseline file: list rule IDs or `rule_id:path:line` in a file and pass `--baseline path`.
