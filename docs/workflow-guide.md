# Helix Secrets Workflow Guide

This repo (`Infinitode/helix-workflows`) hosts Helix Secrets centrally. Consumer
repos reference the reusable workflow — no workflow or scanner files need to be
copied into consumer repos.

## How the reusable workflow finds the scanner

A GitHub reusable workflow runs with the **caller's** checkout, not the
workflow's own repo. So `helix-secrets-reusable.yml`:

1. Resolves its own repo/ref from `GITHUB_WORKFLOW_REF` — i.e. the exact ref the
   consumer pinned (`@main`, `@v1`, a SHA, …). Inputs `helix_repo` / `helix_ref`
   override this (e.g. if you forked `helix-workflows` under another name).
2. Checks out the caller repo at the workspace root, and this central repo into
   `.helix-secrets/` beside it.
3. Installs the scanner's locked dependencies (`npm ci` in
   `.helix-secrets/` — onnxruntime-node for `model/model.onnx`; a failed
   install warns and the scanner falls back to heuristic-proxy scoring).
4. Runs `.helix-secrets/scripts/scan.mjs` against the caller's working tree.
   The scanner's own checkout is always excluded from the scan.

Consequence: **pinning the consumer pins the scanner.** `@main` tracks the
latest scanner; `@v1` or a full SHA freezes both workflow and scanner.

## Consumer setup

In the consumer repo, create `.github/workflows/helix-secrets.yml`:

```yaml
name: Helix Secrets
on:
  push: { branches: [main, master] }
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
      preset: balanced     # strict | balanced | sensitive
    secrets: inherit
```

That's it. No scanner files, no tokens, no setup. Ready-made variants:
`examples/push-pr-consumer.yml`, `examples/manual-gating.yml`,
`examples/scheduled-nightly.yml`.

### Drop-in alternative

If you prefer triggers and permissions defined in your own file, copy
`.github/workflows/helix-secrets.yml` from this repo into your repo at the same
path. It behaves identically and also fetches the scanner centrally at runtime
(set `HELIX_SCANNER_REPO` / `HELIX_SCANNER_REF` at the top of the file if you
host a fork).

## Inputs (reusable workflow)

| Input | Type | Default | Description |
|---|---|---|---|
| `preset` | string | `balanced` | `strict` / `balanced` / `sensitive` |
| `paths` | string | `.` | Glob to limit scope (e.g. `src/**`) |
| `fail_on_high` | boolean | `false` | Fail job if High findings exist |
| `upload_sarif` | boolean | `true` | Upload SARIF to Code Scanning |
| `sarif_required` | boolean | `false` | Fail job if SARIF upload fails (default tolerates it, e.g. private repos without GHAS) |
| `comment_pr` | boolean | `true` | Post masked PR comment |
| `helix_repo` | string | auto-detected | Override central scanner repo (forks/renames) |
| `helix_ref` | string | caller's pinned ref | Override central scanner ref |

Secret: `token` (optional) — a PAT used to check out the scanner repo and as
`GITHUB_TOKEN`. Unneeded when the scanner repo is public (the caller token
suffices) or when the token's access already includes it.

> **This repo is public**, so the default caller `GITHUB_TOKEN` can check it
> out — the one-liner needs no PAT. Only if you fork `helix-workflows` as a
> *private* repo (or your org restricts cross-repo checkout) must consumers
> pass a PAT that can read your fork:
>
> ```yaml
>     uses: Infinitode/helix-workflows/.github/workflows/helix-secrets-reusable.yml@main
>     secrets:
>       token: ${{ secrets.HELIX_WORKFLOWS_TOKEN }}
> ```
>
> (store a PAT under the consumer secret name `HELIX_WORKFLOWS_TOKEN` and
> point `helix_repo` at your fork). The drop-in workflow accepts the same
> secret name.

## Permissions

The reusable workflow requests the minimum:

```yaml
permissions:
  contents: read
  actions: read            # codeql-action status reporting (GET workflow run)
  security-events: write   # SARIF → Code Scanning
  pull-requests: write     # PR comment
```

Grant these on the **calling job** in the consumer (see the example above) —
for a reusable workflow the caller's job permissions bound the token. If your
org restricts `pull-requests: write`, set `comment_pr: false` — SARIF and
artifacts still work.

## Branch protection gating

To block merges on High findings:

1. Set `fail_on_high: true` in the consumer (see `examples/manual-gating.yml`).
2. In repo Settings → Branch protection → Require status checks → select the
   check, reported as `<caller-job> / Helix Secrets Triage`
   (e.g. `helix / Helix Secrets Triage` for the examples above).

> Gating is advisory. Always pair with human review.

## Customizing scan scope

- Reusable workflow: pass `paths: "src/**"` (or any glob your scanner supports).
- Drop-in workflow: edit the `Run Helix Secrets scan` step to add `--paths "src/**"`.
- Permanent defaults: a caller-provided `./config/helix.config.json` overrides
  the central `config/helix.config.json` (`scan.exclude_globs` etc.). The
  scanner's own checkout (`.helix-secrets/`) is always excluded regardless.

## Model access

The frozen 1.0.0 model ships in this repo — `model/model.onnx` (opset 15,
fp32, ~307 KB), `model/config.json` (presets/thresholds — source of truth),
and `model/rules.json` (108 provider formats, evasion normalizers). Two ways
to use it, with different access:

- **GitHub Actions (this repo): model in the runner, no sign-in.** Both
  workflows `npm ci` the scanner checkout (`onnxruntime-node@1.22.0`, pinned
  in `package-lock.json`) and `scripts/scan.mjs` runs the reference
  preprocessor (`inference/preprocess.js`) + ONNX scoring
  (`inference/scorer.js` banding) entirely inside the runner — nothing is
  fetched from Infinitode at scan time and your source never leaves the
  runner. If the ONNX install/load fails, the step warns and the scanner
  continues in heuristic-proxy mode (check `ONNX: yes/no` in the summary);
  `scripts/scan-heuristics.mjs` is also available as a standalone
  zero-dependency heuristic scanner. Note the model file is part of this
  public repo by design (consumers' workflows check it out at runtime) —
  the workbench's gated delivery below is a separate deployment concern.
- **Interactive workbench (browser deployment of the same model):**
  <https://infinitode.netlify.app/experiments/helix-secrets/> — the page and
  scanner UI are public, but the model, rules, and inference runtime load
  only after a free Infinitode sign-in is confirmed (included in every plan,
  including Free). Scoring then runs locally in your browser tab.

No GitHub token beyond the defaults in the examples is needed for either path.

## Reading results: line-by-line diffs

Every finding carries a masked diff snippet — the flagged line plus two
lines of context on each side — so reviewers can jump straight to the exact
line without opening the workbench:

- **PR comment:** first 10 findings, one ```` ```diff ```` block each
  (`-` marks the flagged line, line numbers included).
- **Job summary** (workflow run page): first 25 findings, same format.
- **SARIF:** the flagged (masked) line is attached as the region snippet, so
  Code Scanning alerts show the exact location.

Masking is applied *inside* snippets: every candidate span on the shown
lines — including matches on context lines — is replaced with its masked
preview (`first4…last2 (len N)`), and lines are truncated. Raw secret values
never appear in comments, summaries, SARIF, or artifacts. A demo of the
consumer setup and the expected PR comment is in the README ("Demo").

## Reproducing locally

```bash
npm ci   # onnxruntime-node from the lockfile (skip to test the heuristic proxy fallback)
node scripts/scan.mjs --preset balanced --summary
npm test # scorer parity + smoke test (full model + heuristic fallback)
```

(from a checkout of this repo, or `.helix-secrets/scripts/scan.mjs` inside a
consumer Actions workspace.) Compare SARIF findings with the workbench —
same bands and reason codes.

## Verifying SARIF works

SARIF is checked at three levels; all three should pass on a normal run:

1. **Structural validation (in-workflow):** both workflows run a
   `Validate SARIF` step right after the scan. It parses `helix.sarif` and
   asserts SARIF 2.1.0 shape — tool driver `Helix Secrets`, at least one rule,
   and every result carrying `ruleId`, a message, and a location with
   line ≥ 1. A failure here is a scanner bug and fails the job.
2. **Upload acceptance:** the `Upload SARIF` step (`github/codeql-action`)
   must go green — that means the Code Scanning endpoint accepted the file.
   On a **public** repo this needs no Advanced Security licence. On a
   **private** repo it requires GHAS (see Troubleshooting); the step is
   non-fatal by default (`sarif_required`) so artifacts still land.
3. **Alerts:** after the code reaches the default branch, open
   **Security → Code scanning alerts** in the consumer repo (alerts are
   filed under category `helix-secrets`), or check via the API:
   `gh api repos/OWNER/REPO/code-scanning/alerts`. On PRs, results also
   appear in the PR's Code Scanning check. Zero findings uploads fine and
   simply produces no alerts — that is expected, not a failure.

Locally you can run the same structural check by generating SARIF and
validating it parses with the expected tool/results shape, e.g.:

```bash
node scripts/scan.mjs --format sarif --output helix.sarif --redacted-json helix.redacted.json --summary
node -e "const s=require('./helix.sarif'); console.log(s.runs[0].tool.driver.name, s.runs[0].results.length + ' result(s)')"
```

## Updating the scanner

Merge scanner changes here into `main` (or cut a `v1` tag). Consumers on `@main`
pick them up automatically; consumers pinned to `@v1`/a SHA stay frozen until
they bump. If dependencies change, regenerate `package-lock.json`
(`npm install`) in the same commit — workflows run `npm ci` against it.
Keep `.github/workflows/helix-secrets-reusable.yml` at that path —
the `uses:` reference and the `GITHUB_WORKFLOW_REF` self-detection depend on it.

## Troubleshooting

- **No SARIF in Code Scanning**: work through "Verifying SARIF works" above.
  First ensure `security-events: write` (and `actions: read`) are granted and
  not blocked by org policy; check workflow logs for `[helix] SARIF valid`
  and `[helix] SARIF → helix.sarif`.
- **Scanner checkout fails (404 / auth)**: the central repo must be reachable
  with the caller's token. This repo is public, so this only bites with a
  private fork — then pass a PAT via `secrets: { token: ... }` in the caller
  (see the `token` note above).
- **SARIF upload fails on a private repo**: Code Scanning SARIF upload on
  *private* repos requires GitHub Advanced Security (GHAS) — public repos
  upload without a licence. Without GHAS the upload step fails with
  "Advanced Security must be enabled". By default the
  job stays green (the step failure/annotation is still visible) and the
  redacted JSON/SARIF artifacts are uploaded; set `sarif_required: true` to
  make the upload fatal, or `upload_sarif: false` to skip it. Also ensure the
  caller grants `actions: read` (the CodeQL action reports status via the
  workflow-run API; without it the upload fails with "Resource not accessible
  by integration").
- **PR comment missing**: needs `pull-requests: write` and `comment_pr: true`;
  fork PRs use restricted tokens — SARIF still uploads.
- **Too noisy / too quiet**: switch presets — `strict` suppresses, `sensitive`
  broadens. Thresholds in `model/config.json`.
- **Summary says `ONNX: no (heuristic proxy)`**: the `Install ONNX runtime`
  step failed (see its `::warning::` annotation) or the model failed to load.
  The scan still completes with masked SARIF/JSON, but without ML scores.
  Check `npm ci` logs in the scanner checkout; locally, `npm ci` then
  `node scripts/scan.mjs --summary` should print `ONNX: yes`.

## Support

Advisory tool — no findings does not mean clean. For scanner issues, file an
issue in this repo with the (redacted) SARIF snippet and preset used.
