# helix-workflows — Helix Secrets (Reusable Workflow)

**Advisory secret triage that any repo can reference in one line — no copy-pasting the workflow or the scanner.**

Zero-config by default. Masked findings only — secrets never leave the runner.

- Model: **Helix Secrets 1.0.0** — 50 features, 108 provider formats, 3 presets (`balanced` default)
- Output: SARIF → Code Scanning, redacted JSON artifact, optional PR comment
- Scope: working tree / PR diff — no history rewrite. Advisory-only: no findings ≠ clean.

---

## Quick start — one-line reusable workflow (recommended)

In the consumer repo, create `.github/workflows/helix-secrets.yml`:

```yaml
name: Helix Secrets
on:
  push:
    branches: [main, master]
  pull_request:
  workflow_dispatch:
jobs:
  helix:
    permissions:
      contents: read
      actions: read            # codeql-action status reporting
      security-events: write   # SARIF → Code Scanning
      pull-requests: write     # PR comment
    uses: Infinitode/helix-workflows/.github/workflows/helix-secrets-reusable.yml@main
    with:
      preset: balanced
    secrets: inherit
```

Commit. Done — it runs on every push to `main`/`master` and every pull request.

**How it works:** a reusable workflow executes with the *caller's* checkout, so
`helix-secrets-reusable.yml` resolves its own repo/ref (from `GITHUB_WORKFLOW_REF`
— the exact ref you pinned) and checks this central repo out into
`.helix-secrets/` next to your code, then runs the scanner against your working
tree. Nothing from this repo needs to be vendored into yours, and pinning
`@v1` or a SHA pins the scanner version too. Full guide: [`docs/workflow-guide.md`](docs/workflow-guide.md).

Alternatives:

- **Drop-in file** — copy [`.github/workflows/helix-secrets.yml`](.github/workflows/helix-secrets.yml) (in this repo) into your repo at the same path when you want triggers/permissions defined in-file.
- **Examples** — [`examples/push-pr-consumer.yml`](examples/push-pr-consumer.yml), [`examples/manual-gating.yml`](examples/manual-gating.yml), [`examples/scheduled-nightly.yml`](examples/scheduled-nightly.yml).

## What it does

1. Checks out your repo, plus this central repo into `.helix-secrets/` (excluded from the scan)
2. Runs `scripts/scan.mjs` — file enumeration → heuristic patterns + entropy → banding
3. Uploads `helix.sarif` to **Code Scanning** (Security → Code scanning alerts)
4. Uploads `helix.redacted.json` + SARIF as a workflow artifact (14 days)
5. Comments a masked summary on PRs (idempotent, never posts secrets)

All values are redacted to `first4…last2 (len)` — the action never logs raw candidates.

## Presets

| Preset | Review ≥ | High ≥ | Use |
|---|---|---|---|
| `strict` | 0.78 | 0.86 | Minimum-noise, legacy thresholds |
| `balanced` | **0.32** | **0.70** | **Default** — frozen S1–S6 gates |
| `sensitive` | 0.28 | 0.70 | Broader audit/hunt |

Set via `with.preset` in the reusable workflow, or the `workflow_dispatch` input of the drop-in.

## Gating (optional)

Set `fail_on_high: true` to fail the check when High findings exist — then wire your branch protection to require this check (reported as `<job> / Helix Secrets Triage`).

> Helix is advisory. Gating is opt-in and should always be paired with human review.

## Local reproduction & model access

The canonical 50-feature model runs in the interactive workbench — **https://infinitode.netlify.app/experiments/helix-secrets/** (page is public; the model loads after a free Infinitode sign-in, and scoring happens locally in your browser).

The GitHub Actions scanner in this repo needs **no sign-in and no model download**: `scripts/scan.mjs` is a standalone implementation of the same spec (presets, thresholds, bands, reason codes in `config/helix.config.json`). Run it locally (zero dependencies, Node ≥ 18):

```bash
node scripts/scan.mjs --preset balanced --summary
# SARIF + redacted JSON:
node scripts/scan.mjs --preset strict --format sarif --output helix.sarif --redacted-json helix.redacted.json
```

Compare any Code Scanning alert with the workbench — same bands, same reason codes.

## Verifying SARIF

Every run structurally validates `helix.sarif` in-workflow (`Validate SARIF` step), then uploads it (category `helix-secrets`) — on public repos no Advanced Security licence is needed; on private repos GHAS is required and the step is non-fatal by default (`sarif_required`). After merge to a default branch, findings appear under **Security → Code scanning alerts**. Details: [`docs/workflow-guide.md`](docs/workflow-guide.md#verifying-sarif-works).

## Configuration

`config/helix.config.json` holds thresholds, bands, reason codes, redaction policy, and scan excludes (`node_modules`, `dist`, vendor, lockfiles, `.helix-secrets/`, …). In the reusable workflow, callers can override scan scope with `with.paths`; a caller-provided `./config/helix.config.json` takes precedence over the central one (the scanner's own checkout is always excluded). See [`docs/workflow-guide.md`](docs/workflow-guide.md).

## Repo layout

```
.github/workflows/helix-secrets-reusable.yml   # central reusable workflow (reference this)
.github/workflows/helix-secrets.yml            # drop-in workflow (copy this file)
scripts/scan.mjs                               # zero-dependency scanner
config/helix.config.json                       # presets, thresholds, excludes, reason codes
examples/                                      # consumer caller workflows
docs/workflow-guide.md                         # hosting, inputs, gating, troubleshooting
```

## Security & privacy

- Scanner runs entirely in the GitHub Actions runner — **no source upload to Infinitode**.
- SARIF and artifacts contain only masked previews; raw values are never emitted.
- **Access:** this repo is **public**, so any consumer repo can reference the reusable workflow with its default `GITHUB_TOKEN` — no PAT or extra setup. (Only a privately forked copy would need the reusable workflow's `token` secret; see [`docs/workflow-guide.md`](docs/workflow-guide.md).)
- SARIF is advisory — treat as triage, not ground truth.

---

Questions? See `docs/workflow-guide.md` or open an issue in this repo.
