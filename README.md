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
2. Installs `onnxruntime-node` (`npm ci` from the locked scanner checkout, with a heuristic-proxy fallback if install fails) and runs `scripts/scan.mjs` — file enumeration → reference preprocessor (108 formats, evasion normalizers) → ONNX 50-feature scoring → banding
3. Uploads `helix.sarif` to **Code Scanning** (Security → Code scanning alerts)
4. Uploads `helix.redacted.json` + SARIF as a workflow artifact (14 days)
5. Comments a masked summary on PRs (idempotent, never posts secrets) with line-by-line diff snippets showing exactly where each finding is (`-` marks the flagged line, ±2 context lines, secret values masked in place)

All values are redacted to `first4…last2 (len)` — the action never logs raw candidates, including inside diff snippets.

## Demo

**1. Add this one file to your repo** as `.github/workflows/helix-secrets.yml`:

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

**2. Open a pull request that touches a secret.** The bot comments a masked, line-by-line diff so you can jump straight to the offending line:

> ### Helix Secrets — Advisory Triage (preset: **balanced**)
>
> **1** findings — **1 High**, **0 Review** — across **48** files.
> **1 High — prioritize review before merge.**
>
> #### `src/config.js:6` — High · SENSITIVE_ASSIGNMENT_CONTEXT · score 0.993
>
> ```diff
>   4 const timeoutMs = 5000;
>   5 const maxRetries = 3;
> - 6 const api_key = "xK9f…cX (len 27)";
>   7
>   8 export function buildClient() {
> ```
>
> Advisory only, masked, no findings ≠ clean. Secret values are masked in snippets above (`- ` = flagged line). Details: Code scanning alerts / `helix-secrets-redacted` artifact. [Workbench](https://infinitode.netlify.app/experiments/helix-secrets/)

**3. Fix it and re-push.** Rotate the flagged secret (removing it from the file isn't enough if it was ever committed), replace it with an env var/secret store, and push again — the comment updates in place. The PR comment shows the first 10 findings; the job summary shows the first 25 with diffs; Code Scanning alerts and the `helix-secrets-redacted` artifact contain every finding. More variants: [`examples/`](examples/).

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

The model is in this repo: `model/model.onnx` (frozen 1.0.0, opset 15) with `model/config.json` (presets — source of truth) and `model/rules.json`. The Actions scanner loads it locally in the runner via `onnxruntime-node` (pinned in `package.json`/`package-lock.json`) — **no sign-in and no model download at scan time**. If the ONNX runtime can't be installed/loaded, the scanner falls back to a heuristic proxy (and `scripts/scan-heuristics.mjs` is available as a zero-dependency standalone heuristic scanner).

The same canonical model also runs in the interactive workbench — **https://infinitode.netlify.app/experiments/helix-secrets/** (page is public; the browser model loads after a free Infinitode sign-in, and scoring happens locally in your browser).

Run it locally (Node ≥ 18):

```bash
npm ci            # installs onnxruntime-node from the lockfile
node scripts/scan.mjs --preset balanced --summary
# SARIF + redacted JSON:
node scripts/scan.mjs --preset strict --format sarif --output helix.sarif --redacted-json helix.redacted.json
npm test          # scorer parity (37 cases) + smoke test (full model + heuristics fallback)
```

Compare any Code Scanning alert with the workbench — same bands, same reason codes.

## Verifying SARIF

Every run structurally validates `helix.sarif` in-workflow (`Validate SARIF` step), then uploads it (category `helix-secrets`) — on public repos no Advanced Security licence is needed; on private repos GHAS is required and the step is non-fatal by default (`sarif_required`). After merge to a default branch, findings appear under **Security → Code scanning alerts**. Details: [`docs/workflow-guide.md`](docs/workflow-guide.md#verifying-sarif-works).

## Configuration

Preset thresholds live in `model/config.json` (source of truth, frozen 1.0.0). `config/helix.config.json` holds scan excludes (`node_modules`, `dist`, vendor, lockfiles, `.helix-secrets/`, and `inference/` — the scanner's own reference implementation, excluded so central-repo self-scans don't flag its regex literals), plus band/reason-code metadata mirrored for the heuristic fallback. In the reusable workflow, callers can override scan scope with `with.paths`; a caller-provided `./config/helix.config.json` takes precedence over the central one (the scanner's own checkout is always excluded). See [`docs/workflow-guide.md`](docs/workflow-guide.md).

## Repo layout

```
.github/workflows/helix-secrets-reusable.yml   # central reusable workflow (reference this)
.github/workflows/helix-secrets.yml            # drop-in workflow (copy this file)
scripts/scan.mjs                               # full-model scanner (ONNX, heuristic-proxy fallback)
scripts/scan-heuristics.mjs                    # standalone heuristic scanner (zero dependencies)
model/                                         # model.onnx + config.json (presets) + rules.json
inference/                                     # reference preprocessor (50 features) + scorer/banding
config/helix.config.json                       # scan excludes, bands, reason codes (heuristic mirror)
package.json / package-lock.json               # onnxruntime-node 1.22.0 (pinned, npm ci in workflows)
tests/                                         # scorer parity + smoke tests (npm test)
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
