# tako-dev Shared GitHub Actions Workflows

Organization-wide reusable GitHub Actions workflows for `tako-dev` and related microservices.

## Available Reusable Workflows

### `acr-build-push.yml` — Docker Buildx & Hong Kong ACR Push

Builds a container image with Docker Buildx, reuses a persistent local BuildKit builder (`tako-ci`) on self-hosted runners (with automatic fallback to ephemeral Buildx + GHA cache on GitHub-hosted runners), pushes to Aliyun Container Registry (`registry.cn-hongkong.aliyuncs.com/shiroha/<image_name>`), and optionally triggers a signed HQ Release Controller deployment.

#### Authentication Modes (Zero Per-Repo Secret Duplication)

1. **`tako-dev/*` Organization Repositories** — Configure `ALIYUN_REGISTRY_USERNAME`, `ALIYUN_REGISTRY_PASSWORD` (and optionally `HQ_RELEASE_WEBHOOK_SECRET`) **once** as Organization Secrets, then call with `secrets: inherit`. Every job runs `docker login` inside an isolated temporary `DOCKER_CONFIG` (symlinking persistent `buildx` builders) and cleans it up unconditionally on exit.
2. **Standalone Private Repositories on Self-Hosted Runners** — Omit per-repo ACR secrets completely. When `runner.environment == 'self-hosted'` and `host_acr_auth_fallback: true` (default), the workflow uses the runner host's managed Docker credential helper (`credHelpers`) or host Docker config without requiring per-repo GitHub Secrets.

#### Quick Start (6–10 lines in caller workflow)

**1. Build & Push on `main` (works identically for org repos with `secrets: inherit` and self-hosted private repos with zero repo secrets):**

```yaml
jobs:
  build-and-push:
    if: (github.event_name == 'push' || github.event_name == 'workflow_dispatch') && github.ref == 'refs/heads/main'
    uses: tako-dev/.github/.github/workflows/acr-build-push.yml@main
    with:
      image_name: tako-hub
      tag_prefix: hub
      tag: ${{ inputs.tag }}
      runner: ${{ vars.TAKO_RUNNER || 'tako-build' }}
    secrets: inherit
```

**2. PR Build-Only Validation (`push: false`, no registry login needed):**

```yaml
jobs:
  validate-image:
    if: github.event_name == 'pull_request'
    uses: tako-dev/.github/.github/workflows/acr-build-push.yml@main
    with:
      image_name: tako-hub
      runner: ${{ vars.TAKO_RUNNER || 'tako-build' }}
      push: false
```

**3. Build, Push & Trigger Signed Release Controller:**

```yaml
jobs:
  build-deploy:
    uses: tako-dev/.github/.github/workflows/acr-build-push.yml@main
    with:
      image_name: my-service
      runner: ${{ vars.TAKO_RUNNER || 'tako-build' }}
      require_main_ancestor: true
      inject_version_build_args: true
      notify_release: true
      release_rep_id: my-service
      release_webhook_url: ${{ vars.HQ_RELEASE_WEBHOOK_URL }}
      release_immediate: ${{ inputs.immediate == true }}
    secrets: inherit
```

## Key Inputs

| Input | Default | Description |
|---|---|---|
| `image_name` | *(required)* | Image repo name under `<registry>/<namespace>/<image_name>` |
| `registry` | `registry.cn-hongkong.aliyuncs.com` | Container registry host |
| `namespace` | `shiroha` | Registry namespace |
| `dockerfile` | `Dockerfile` | Dockerfile path |
| `context` | `.` | Build context directory |
| `platforms` | `linux/amd64` | Target platform(s) |
| `runner` | `tako-build` | Runner label or JSON array string (e.g. `'["self-hosted","Linux","X64"]'`) |
| `builder` | `tako-ci` | Persistent Buildx builder name (auto-detected) |
| `tag` | `""` | Explicit tag; empty auto-generates from git tag or `<tag_prefix>-YYYYMMDD-HHMM-g<shortSHA>` |
| `tag_prefix` | `""` | Prefix for auto-generated tags (defaults to `image_name`) |
| `extra_tags` | `latest` | Comma-separated extra tags (set `""` to disable) |
| `build_args` | `""` | Newline-separated `KEY=VALUE` build args |
| `push` | `true` | Push image (`false` for PR dry-run validation) |
| `host_acr_auth_fallback` | `true` | Allow host-managed Docker credential helper/config on self-hosted runners when ACR secrets are omitted |
| `notify_release` | `false` | Trigger release webhook after push |
| `release_mode` | `hq-signed` | `hq-signed` (`release-webhook-v1` HMAC-SHA256) or `n8n-legacy` |
| `release_webhook_url` | `""` | Required when `notify_release=true` and `release_mode=hq-signed` (pass e.g. `vars.HQ_RELEASE_WEBHOOK_URL`) |

## Testing Locally

```bash
python3 -m unittest discover -s tests -v
```
