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
3. Runs `.helix-secrets/scripts/scan.mjs` against the caller's working tree.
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

> **This repo is currently private.** The caller `GITHUB_TOKEN` is scoped to
> the caller repo, so consumers outside Infinitode / without access to
> `Infinitode/helix-workflows` must pass a PAT that can read it:
>
> ```yaml
>     uses: Infinitode/helix-workflows/.github/workflows/helix-secrets-reusable.yml@main
>     secrets:
>       token: ${{ secrets.HELIX_WORKFLOWS_TOKEN }}
> ```
>
> (store a PAT under the consumer secret name `HELIX_WORKFLOWS_TOKEN`), or
> make `helix-workflows` public for the zero-config one-liner. The drop-in
> workflow accepts the same secret name.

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

## Reproducing locally

```bash
node scripts/scan.mjs --preset balanced --summary
```

( from a checkout of this repo, or `.helix-secrets/scripts/scan.mjs` inside a
consumer Actions workspace.) Compare SARIF findings with the workbench at
`https://infinitode.netlify.app/experiments/helix-secrets/` — same bands and
reason codes.

## Updating the scanner

Merge scanner changes here into `main` (or cut a `v1` tag). Consumers on `@main`
pick them up automatically; consumers pinned to `@v1`/a SHA stay frozen until
they bump. Keep `.github/workflows/helix-secrets-reusable.yml` at that path —
the `uses:` reference and the `GITHUB_WORKFLOW_REF` self-detection depend on it.

## Troubleshooting

- **No SARIF in Code Scanning**: ensure `security-events: write` is not blocked
  by org policy; check workflow logs for `[helix] SARIF → helix.sarif`.
- **Scanner checkout fails (404 / auth)**: the central repo must be reachable
  with the caller's token. While `helix-workflows` is private, pass a PAT via
  `secrets: { token: ... }` in the caller (see the `token` note above).
- **SARIF upload fails on a private repo**: Code Scanning SARIF upload on
  private repos requires GitHub Advanced Security (GHAS) — without it the
  upload step fails with "Advanced Security must be enabled". By default the
  job stays green (the step failure/annotation is still visible) and the
  redacted JSON/SARIF artifacts are uploaded; set `sarif_required: true` to
  make the upload fatal, or `upload_sarif: false` to skip it. Also ensure the
  caller grants `actions: read` (the CodeQL action reports status via the
  workflow-run API; without it the upload fails with "Resource not accessible
  by integration").
- **PR comment missing**: needs `pull-requests: write` and `comment_pr: true`;
  fork PRs use restricted tokens — SARIF still uploads.
- **Too noisy / too quiet**: switch presets — `strict` suppresses, `sensitive`
  broadens. Thresholds in `config/helix.config.json`.

## Support

Advisory tool — no findings does not mean clean. For scanner issues, file an
issue in this repo with the (redacted) SARIF snippet and preset used.
