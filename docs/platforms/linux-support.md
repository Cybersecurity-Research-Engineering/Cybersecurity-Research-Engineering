# Linux Support Policy

Linux is a required supported platform, not a best-effort port.

## Initial distribution targets

| Distribution | Target |
|---|---|
| Ubuntu LTS | Primary |
| Debian stable | Primary |
| Fedora stable | Primary |
| Arch Linux | Primary rolling-release target |

These are ecosystem targets, not claims that every tool is already compatible. A tool may claim support only after its own release test matrix passes.

## Runtime expectations
- Prefer POSIX-compatible paths and interfaces where practical.
- Respect XDG Base Directory conventions for user configuration and state.
- Use standard package-managed locations; never write into source directories at runtime.
- Support non-root execution by default.
- Detect missing dependencies and provide actionable guidance.
- Do not assume a desktop environment, shell, init system or package manager.
- Do not require containers for ordinary CLI use unless isolation is intrinsic to the feature.

## Privilege model
Every tool documents whether root is required, the exact operation needing elevation, required Linux capabilities/groups/devices/kernel interfaces, unprivileged mode, privilege dropping, and how to inspect granted permissions. Never run the entire application as root to access one privileged feature. Prefer narrowly scoped capabilities or brokered helpers.

## Services
A systemd unit is appropriate only for a long-running collector, agent or server. Use a dedicated unprivileged account where possible, restrictive hardening, minimal writable paths and capabilities, clean shutdown/upgrade behavior, and no secrets in unit files or process arguments. One-shot CLI utilities must not enable a background service without explicit consent.

## Packaging
Use appropriate packaging per language and distribution: Python pyproject.toml and isolated environments; reproducible Cargo builds for Rust; reproducible Go binaries; pinned TypeScript dependencies. Add Debian packages and RPMs where appropriate; provide a maintained PKGBUILD or documented community packaging path for Arch. Do not call a package official unless published through the distribution's official channel.

## CI matrix
Test supported distribution images, x86_64 (and aarch64 when feasible), clean install, upgrade, CLI smoke tests, unit/integration/security suites, non-root behavior, permission denial, paths with spaces and non-ASCII characters, missing dependencies, read-only filesystems, signals and clean service shutdown, and uninstall behavior.

Hardware-specific tools document supported kernels, devices, drivers and capabilities.

## Security-specific Linux requirements
Network tools document raw-socket/packet-capture requirements. Endpoint tools explain kernel interfaces and compatibility risks. File-integrity tools handle symlinks, hard links, mount boundaries and race conditions. Malware analysis uses disposable isolated environments and never executes untrusted samples on a normal workstation. Log collectors redact sensitive data and avoid unrelated personal data collection.

## Release gate
A tool cannot claim support for a distribution until its documented installation path and automated or reproducible manual test suite pass there. Other distributions may work but remain labelled unverified.
