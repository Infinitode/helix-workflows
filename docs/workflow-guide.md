# Helix Secrets Workflow Guide

This repo (`Infinitode/helix-workflows`) hosts Helix Secrets centrally. Consumer
repos reference the reusable workflow — no workflow or scanner files need to be
copied into consumer repos.

Published documentation: [Infinitode Docs on GitBook](https://infinitode-docs.gitbook.io/documentation/ai-documentation).

## How the reusable workflow finds the scanner

A GitHub reusable workflow runs with the **caller's** checkout, not the
workflow's own repo. So `helix-secrets-reusable.yml`:

1. Takes its own repo and commit from `job.workflow_repository` and
   `job.workflow_sha`, so it always loads the scanner that belongs to the ref the
   consumer pinned (`@main`, `@v1`, a SHA, …), in forks too. Inputs
   `helix_repo` / `helix_ref` override this. GitHub Enterprise Server does not
   provide these values; there it uses `Infinitode/helix-workflows@main` unless
   you set the inputs.
2. Checks out the caller repo at the workspace root, and this central repo into
   `.helix-secrets/` beside it.
3. Installs the scanner's locked dependencies (`npm ci` in
   `.helix-secrets/` — onnxruntime-node for `model/model.onnx`), trying three
   times. If that fails the job fails: without the model there is no result.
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
    uses: Infinitode/helix-workflows/.github/workflows/helix-secrets-reusable.yml@v1
    with:
      preset: balanced     # strict | balanced | sensitive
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
| `paths` | string | `.` | Comma-separated files, folders or globs (e.g. `src/**/*.js,config`). Fails if nothing matches |
| `fail_on_high` | boolean | `false` | Fail job if High findings exist |
| `upload_sarif` | boolean | `true` | Upload SARIF to Code Scanning |
| `sarif_required` | boolean | `false` | Fail job if SARIF upload fails (default tolerates it, e.g. private repos without GHAS) |
| `comment_pr` | boolean | `true` | Post masked PR comment |
| `helix_repo` | string | auto-detected | Override central scanner repo (forks/renames) |
| `helix_ref` | string | commit of the pinned workflow | Override scanner branch, tag or full 40-character SHA |

Secret: `token` (optional) — a PAT used to check out the scanner repo. Unneeded when the scanner repo is public (the caller token
suffices) or when the token's access already includes it.

Don't use `secrets: inherit` in the caller: the workflow needs no caller
secrets — the scanner checkout uses the default caller token, and inheriting
would expose all of your repository's secrets to a third-party workflow for
no benefit. Pass only the explicit `token` secret, and only for a private
copy.

> **This repo is public**, so the default caller `GITHUB_TOKEN` can check it
> out — the one-liner needs no PAT. Only if you fork `helix-workflows` as a
> *private* repo (or your org restricts cross-repo checkout) must consumers
> pass a PAT that can read your fork. For a private fork, first allow
> other repositories to use its workflows (**Settings → Actions → General →
> Access** in the fork), and make sure the ref you pin (such as `v1`) exists
> there:
>
> ```yaml
>     uses: Infinitode/helix-workflows/.github/workflows/helix-secrets-reusable.yml@v1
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

Grant **all four** in the consumer, on the calling job (see the example above) or
at the top of the file, even with `comment_pr: false` or `upload_sarif: false`.
GitHub refuses to start a reusable workflow that requests more than its caller
allows: the run ends as "Startup failure" with no jobs and no logs. If you
cannot grant one of them, use the drop-in file and remove it there.

## Branch protection gating

To block merges on High findings:

1. Set `fail_on_high: true` in the consumer (see `examples/manual-gating.yml`).
2. In repo Settings → Branch protection → Require status checks → select the
   check, reported as `<caller-job> / Helix Secrets Triage`
   (e.g. `helix / Helix Secrets Triage` for the examples above).

> Gating is advisory. Always pair with human review.

## Customizing scan scope

By default the scan covers what the experiment covers: every text file up to
2 MiB in the repository, at most 12,000 files and 120 MiB of text (images and
other binary files do not count towards the 120 MiB). That includes
committed `dist/`, `vendor/`, minified files and lockfiles. Files that Git
ignores, the scanner's own checkout and its reports are left out.

- Reusable workflow: pass `paths`, for example `paths: "src/**/*.js,config"`.
  `*` stays inside one folder, `**` crosses folders, and a pattern without a
  slash (`*.py`) applies at any depth.
- Drop-in workflow: edit the `Run Helix Secrets scan` step to add `--paths "src/**"`.
- Permanent excludes: `scan.exclude_globs` in **your** repository's
  `config/helix.config.json`, with the same glob rules. A pull request can
  change that file, so every report states how many files it left out.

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
  runner. If the ONNX install or load fails, the job fails.
  `scripts/scan-heuristics.mjs` is a separate quick local scan that needs no
  npm packages; it does not use the model, so its findings differ. Note the model file is part of this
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

Masking is applied *inside* snippets: every candidate on the shown lines is
replaced with its masked preview — `first4…last2 (len N)`, or `*** (len N)` for
values under 16 characters. Repeats of a value, other random-looking tokens and
quoted passwords on those lines are masked as well, even if they were not
flagged, and long lines are shortened around the finding. A demo of the
consumer setup and the expected PR comment is in the README ("Demo").

## Reproducing locally

```bash
npm ci --ignore-scripts   # onnxruntime-node from the lockfile (as the workflow does)
node scripts/scan.mjs --preset balanced --summary
npm test # scorer vectors, parity with the experiment, behaviour of both scanners
```

(from a checkout of this repo, or `.helix-secrets/scripts/scan.mjs` inside a
consumer Actions workspace.) Findings match the workbench: same files, lines,
bands and reason codes. `tests/experiment-parity.mjs` checks this against
findings recorded from the workbench's own worker.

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
the `uses:` reference depends on it.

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
  make the upload fatal, or `upload_sarif: false` to skip it. In the drop-in
  file, also keep `actions: read` (the CodeQL action reports status via the
  workflow-run API; without it the upload fails with "Resource not accessible
  by integration").
- **"Startup failure", no jobs**: the calling job does not grant all four
  permissions, see "Permissions" above.
- **PR comment missing**: needs `pull-requests: write` and `comment_pr: true`;
  fork PRs use restricted tokens — SARIF still uploads.
- **Too noisy / too quiet**: switch presets — `strict` suppresses, `sensitive`
  broadens. Thresholds in `model/config.json`.
- **Job fails with "the model could not be loaded" or "ONNX runtime could not be
  installed"**: `npm ci` failed in the scanner checkout, usually because npm was
  unreachable. Re-run the job. Locally, run `npm ci` first.
- **Job fails with "matches no files"**: the `paths` input selects nothing.

## Support

Advisory tool — no findings does not mean clean. For scanner issues, file an
issue in this repo with the (redacted) SARIF snippet and preset used.
