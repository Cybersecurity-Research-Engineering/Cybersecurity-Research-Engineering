# Security and Authorization Policy

## Authorized use
Red Team and active assessment features may only be used against systems the operator owns or is explicitly authorized to test. Before active testing, establish an explicit target allowlist and exclusions, engagement/authorization reference, permitted test categories, valid time window, rate/resource limits, and operator/audit context. If scope is absent, invalid, expired or ambiguous, fail closed. A hostname supplied by a user is not proof of authorization.

## Safe defaults
- Prefer passive inspection for initial releases.
- Make active checks opt-in and explain them before execution.
- Use conservative request rates, timeouts, concurrency and payload sizes.
- Provide dry-run/preview modes where meaningful.
- Do not follow redirects outside authorized scope.
- Do not run destructive checks against production by default.
- Exclude stealth, persistence, credential theft and uncontrolled malware deployment.

## Evidence and privacy
Collect only data needed for the stated purpose. Redact credentials, tokens, personal data and sensitive headers. Store evidence references and digests rather than duplicating sensitive payloads unnecessarily. Restrict evidence access and document retention/deletion. Preserve source, timestamp, tool version and acquisition method.

## Malware handling
Treat samples as untrusted data. Never execute them on developer workstations or general-purpose CI runners. Use disposable isolated analysis environments with restricted networking. Make transfer, execution and cleanup explicit and auditable. Static analysis must not invoke sample code.

## Secure development
Every repository must include a threat model, trust boundaries, input validation, safe error handling, dependency review, vulnerability checks, secret scanning, secure configuration guidance, unit/integration/security tests, release notes, known limitations and vulnerability disclosure instructions.

## Release blockers
Block releases for unresolved critical security findings; unreviewed privilege escalation or authorization paths; scope bypass; secret leakage; evidence integrity failures; missing install/rollback instructions for claimed supported packages; or functionality claims unsupported by implementation and tests.
