# Contributing

## Before starting
1. Identify the relevant tool or shared-component repository.
2. Read its README, architecture, threat model, security policy and supported-platform matrix.
3. Find or open an issue describing the intended behavior.
4. For security-sensitive changes, agree on the threat model and test plan before implementation.

## Engineering requirements
- Keep changes focused and reviewable.
- Preserve compatibility or document breaking changes.
- Test normal behavior, invalid input, boundaries and failures.
- Never commit secrets, credentials, private keys or unredacted sensitive logs.
- Document permissions and Linux-specific dependencies.
- Avoid shell command construction from untrusted input.
- Keep dependencies minimal and justify new runtime dependencies.
- Update documentation and changelog when behavior changes.

## Linux validation
Test on at least one supported Linux distribution and record its exact name, version, architecture and commands. Changes to packaging, filesystem paths, privileges, services or kernel interfaces require broader distribution testing.

## Security-sensitive changes
Authorization, network scanning, evidence handling, parsers, privilege boundaries, malware samples and remote-input changes require explicit security tests and independent review before release.

## Pull requests
Include the problem, expected behavior, design and threat-model impact, tests and results, Linux distributions/architectures tested, permission/configuration changes, known limitations and rollback considerations. Never describe a check as complete unless implemented and verified.
