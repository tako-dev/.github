# CLAUDE.md — tako-dev/.github Contract

> This repository is **PUBLIC** so both `tako-dev/*` organization repositories and standalone private repositories can invoke its reusable workflows via `workflow_call`.

## Hard Rules

1. **Strict Public OPSEC**: NEVER commit secrets, credentials, RFC1918 private/LAN/mesh IP addresses, internal host aliases, private control-plane URLs, or private infrastructure topology to this repository.
2. **Zero Shell Injection**: NEVER interpolate `${{ inputs.* }}` or `${{ secrets.* }}` directly inside `run:` blocks. Always pass values via `env:` and validate them before invoking `docker` or `curl`.
3. **Self-Contained Reusable Workflows**: Called workflows execute in the caller's checkout; keep `.github/workflows/*.yml` self-contained without assuming files from this repository are checked out.
4. **Validation Gate**: Run `python3 -m unittest discover -s tests -v` before opening or updating any PR. All changes must be merged via independent review (`author != gatekeeper`).
