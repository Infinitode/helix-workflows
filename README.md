# helix-workflows — Helix Secrets (Reusable Workflow)

**Advisory secret triage that any repo can reference in one line — no copy-pasting the workflow or the scanner.**

Zero-config by default. Masked findings only — secrets never leave the runner.

- Model: **Helix Secrets 1.0.0** — 50 features, 108 provider formats, 3 presets (`balanced` default)
- Output: SARIF → Code Scanning, redacted JSON artifact, optional PR comment
- Scope: every file in the working tree (on a pull request too, not only the changed lines); Git history is not scanned. Advisory-only: no findings ≠ clean.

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
    uses: Infinitode/helix-workflows/.github/workflows/helix-secrets-reusable.yml@v1
    with:
      preset: balanced
```

Commit. Done — it runs on every push to `main`/`master` and every pull request.

**How it works:** a reusable workflow executes with the *caller's* checkout, so
`helix-secrets-reusable.yml` checks this central repo out into `.helix-secrets/`
next to your code, at exactly the commit the workflow file came from, then runs
the scanner against your working tree. Nothing from this repo needs to be
vendored into yours, and pinning `@v1` or a SHA pins the scanner version too.
Full guide: [`docs/workflow-guide.md`](docs/workflow-guide.md) — also published as the [Infinitode documentation on GitBook](https://infinitode-docs.gitbook.io/documentation/ai-documentation).

**Same results as the experiment:** the scanner uses the same model, rules, preprocessor, scorer and file limits as the [Helix Secrets workbench](https://infinitode.netlify.app/experiments/helix-secrets/), and `npm test` compares its findings with ones recorded from the workbench itself.

Alternatives:

- **Drop-in file** — copy [`.github/workflows/helix-secrets.yml`](.github/workflows/helix-secrets.yml) (in this repo) into your repo at the same path when you want triggers/permissions defined in-file.
- **Examples** — [`examples/push-pr-consumer.yml`](examples/push-pr-consumer.yml), [`examples/manual-gating.yml`](examples/manual-gating.yml), [`examples/scheduled-nightly.yml`](examples/scheduled-nightly.yml).

## GitHub Action (Marketplace)

Helix Secrets is also available as a composite GitHub Action. Add it as a step after checkout, in any workflow:

```yaml
permissions:
  contents: read
  security-events: write   # only if upload-sarif is true

steps:
  - uses: actions/checkout@v5

  - uses: Infinitode/helix-workflows@v1
    with:
      preset: balanced
      upload-sarif: true   # optional; requires GHAS on private repos
```

Inputs: `preset` (`balanced` default, `strict`, `sensitive`), `paths` (default: whole workspace), `fail-on-high` (default `false`), `upload-sarif` (default `false`), `sarif-required` (default `false`). Outputs: `sarif-file` and `redacted-json-file`, relative to the workspace.

The action scans the workspace it runs in and posts no PR comments; use the reusable workflow above for those. Metadata is in [`action.yml`](action.yml).

## What it does

1. Checks out your repo, plus this central repo into `.helix-secrets/` (excluded from the scan)
2. Installs `onnxruntime-node` (`npm ci` from the locked scanner checkout; if that fails the job fails, because without the model there is no result) and runs `scripts/scan.mjs` — file enumeration → reference preprocessor (108 formats, evasion normalizers) → ONNX 50-feature scoring → banding
3. Uploads `helix.sarif` to **Code Scanning** (Security → Code scanning alerts)
4. Uploads `helix.redacted.json` + SARIF as a workflow artifact (14 days)
5. Comments a masked summary on PRs (idempotent, never posts secrets) with line-by-line diff snippets showing exactly where each finding is (`-` marks the flagged line, ±2 context lines, secret values masked in place)

Values of 16 characters or more are shown as `first4…last2 (len N)`, shorter ones only as `*** (len N)`. Snippets also mask random-looking tokens and quoted passwords that were not flagged.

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
    uses: Infinitode/helix-workflows/.github/workflows/helix-secrets-reusable.yml@v1
    with:
      preset: balanced
```

**2. Open a pull request that touches a secret.** The bot comments a masked, line-by-line diff so you can jump straight to the offending line:

> ### Helix Secrets — 1 finding (1 High, 0 Review)
>
> Preset **balanced** (Review ≥ 0.32, High ≥ 0.7) · **48** files scanned
>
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
> Advisory only: no findings does not mean clean. Values are masked; `-` marks the flagged line. Same model and rules as the [workbench](https://infinitode.netlify.app/experiments/helix-secrets/).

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

The model is in this repo: `model/model.onnx` (frozen 1.0.0, opset 15) with `model/config.json` (presets — source of truth) and `model/rules.json`. The Actions scanner loads it locally in the runner via `onnxruntime-node` (pinned in `package.json`/`package-lock.json`) — **no sign-in and no model download at scan time**. If the ONNX runtime or the model can't be loaded, the scan stops with exit code 2. `scripts/scan-heuristics.mjs` is a separate quick local scan that needs no npm packages; it does not use the model, so its findings differ.

The same canonical model also runs in the interactive workbench — **https://infinitode.netlify.app/experiments/helix-secrets/** (page is public; the browser model loads after a free Infinitode sign-in, and scoring happens locally in your browser).

Run it locally (Node ≥ 18):

```bash
npm ci --ignore-scripts  # installs onnxruntime-node from the lockfile (as the workflow does)
node scripts/scan.mjs --preset balanced --summary
# SARIF + redacted JSON:
node scripts/scan.mjs --preset strict --format sarif --output helix.sarif --redacted-json helix.redacted.json
npm test          # scorer vectors, parity with the experiment, behaviour of both scanners
```

Compare any Code Scanning alert with the workbench — same bands, same reason codes.

## Verifying SARIF

Every run structurally validates `helix.sarif` in-workflow (`Validate SARIF` step), then uploads it (category `helix-secrets`) — on public repos no Advanced Security licence is needed; on private repos GHAS is required and the step is non-fatal by default (`sarif_required`). After merge to a default branch, findings appear under **Security → Code scanning alerts**. Details: [`docs/workflow-guide.md`](docs/workflow-guide.md#verifying-sarif-works).

## Configuration

Preset thresholds live in `model/config.json` (source of truth, frozen 1.0.0).

Like the experiment, the scanner reads every text file up to 2 MiB in the repository, including `dist/`, `vendor/`, minified files and lockfiles if they are committed. Files that Git ignores, the scanner's own checkout and its reports are left out. To narrow that:

- `with.paths` — comma-separated files, folders or globs, for example `src/**/*.js,config`. A selection that matches nothing fails the job.
- `config/helix.config.json` in **your** repository — `{ "scan": { "exclude_globs": ["fixtures/**", "**/*.map"] } }`. The report states how many files this left out.

## Repo layout

```
.github/workflows/helix-secrets-reusable.yml   # central reusable workflow (reference this)
.github/workflows/helix-secrets.yml            # drop-in workflow (copy this file)
action.yml                                     # composite GitHub Action (Marketplace metadata)
scripts/scan.mjs                               # full-model scanner (what the workflows run)
scripts/scan-heuristics.mjs                    # quick local scan without the model (no npm packages)
scripts/lib.mjs                                # shared: options, file selection, masking, outputs
model/                                         # model.onnx + config.json (presets) + rules.json
inference/                                     # reference preprocessor (50 features) + scorer/banding
config/helix.config.json                       # reference: bands, reason codes; excludes for this repo (none)
package.json / package-lock.json               # onnxruntime-node 1.22.0 (pinned, npm ci in workflows)
tests/                                         # npm test, incl. findings recorded from the experiment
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
