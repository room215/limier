# CLI Reference

Limier exposes five top-level commands:

- `limier run`
- `limier ci github`
- `limier inspect`
- `limier render`
- `limier version`

## `limier run`

Use this to compare one dependency upgrade in an isolated fixture.

```sh
limier run \
  --ecosystem npm \
  --package left-pad \
  --current 1.0.0 \
  --candidate 1.1.0 \
  --report out/limier/report.json \
  --summary out/limier/summary.md \
  --evidence out/limier/evidence
```

Flags:

- `--ecosystem`: ecosystem adapter to use
- `--package`: dependency name to compare
- `--current`: baseline version
- `--candidate`: candidate version
- `--fixture`: path to the sample application directory, or a preset. Defaults to `preset:<ecosystem>-require` for `npm`, `pip`, and `cargo`.
- `--scenario`: path to the scenario manifest, or a preset. Defaults to `preset:<ecosystem>-ci` for `npm`, `pip`, and `cargo`.
- `--rules`: path to the rules file, or a preset. Defaults to `preset:default`.
- `--report`: path for the JSON report, default `report.json`
- `--summary`: path for the Markdown summary, default `summary.md`
- `--evidence`: directory for evidence files, default `evidence`
- `--telemetry-mode`: optional telemetry override, either `required` or `off`. The scenario value applies when omitted.
- `--fail-on`: optional comma-separated recommendations that should fail the command. Empty preserves Limier's default exit-code behavior.

Supported ecosystems today:

- `cargo`
- `npm`
- `pip`

## `limier ci github`

Use this in GitHub Actions wrappers. It inspects pull request git diffs directly (working identically for human, Renovate, and single or grouped Dependabot PRs), applies CI defaults, writes rendered outputs, and exits according to `--fail-on`.

```sh
limier ci github \
  --output-dir out/limier \
  --fail-on block,rerun
```

The command writes:

- `out/limier/report.json` when Limier runs a single upgrade (grouped PRs with multiple upgrades leave `report-path` empty and write per-upgrade reports under `out/limier/updates/<index>-<ecosystem>-<package>/report.json`)
- `out/limier/summary.md`
- `out/limier/build-summary.md`
- `out/limier/comment.md`
- `out/limier/status.json`
- `out/limier/pr.txt` when a pull request number is available

Flags:

- `--output-dir`: directory for CI outputs, default `out/limier`
- `--fail-on`: comma-separated recommendations that should fail the command, default `block,rerun`
- `--ecosystem`, `--package`, `--current`, `--candidate`: explicit single-package overrides for non-PR manual runs (rejected with exit code `2` when combined with a pull request event or `--base-ref`)
- `--fixture`, `--scenario`, `--rules`: optional path or preset overrides
- `--telemetry-mode`: optional telemetry override, either `required` or `off`
- `--repo`: path to the Git repository for manifest/lockfile diff inspection (defaults to `LIMIER_CI_REPO` or `.`)
- `--base-ref`: base Git ref or SHA for diff inspection (defaults to `LIMIER_CI_BASE_REF`, then `pull_request.base.sha` from `GITHUB_EVENT_PATH`)
- `--head-ref`: head Git ref or SHA for diff inspection (defaults to `LIMIER_CI_HEAD_REF`, then `pull_request.head.sha` on PR events or `HEAD` on manual `--base-ref` runs)
- `--max-updates`: maximum number of dependency upgrades to evaluate in a grouped PR, default `10` (additional upgrades trigger `needs_review`)
- `--plan-only`: inspect the diff without running Docker; for skip/error outcomes (`not_applicable`, `needs_review` with no runnable upgrades, `rerun`), writes all outputs with `needs-run=false` and exits with the policy code; for runnable plans, writes `needs-run=true` and `resolved-base-sha`/`resolved-head-sha` without writing `status` or `policy-exit-code`

On pull request events, Limier requires both `pull_request.base.sha` and `pull_request.head.sha` (never falling back to `HEAD`) and refuses fork `pull_request_target` runs fail-closed (`rerun`). On non-PR events without `--base-ref` or explicit overrides (such as `push`, `merge_group`, or `workflow_dispatch`), Limier returns `not_applicable` (`good_to_go`).

Limier inspects every changed manifest and every changed lockfile across `npm` (`package.json`, `package-lock.json`, `npm-shrinkwrap.json`, `pnpm-lock.yaml`, `yarn.lock`), `pip` (`requirements*.txt`, `requirements/**/*.txt`, `requirements*.in`, `pyproject.toml`, `Pipfile`, `poetry.lock`, `uv.lock`, `Pipfile.lock`), and `cargo` (`Cargo.toml`, `Cargo.lock`). Lockfile entries are verified against default public registries (`registry.npmjs.org` / `registry.yarnpkg.com`, `pypi.org`, `crates.io`) and checked for source/integrity tampering. Non-default registries, unpinned ranges without a lockfile, added packages without a baseline, downgrades, whole-lockfile additions/deletions, resolution/override config edits, submodules, symlinks, vendored trees/archives, policy edits, and unsupported ecosystems floor the recommendation at `needs_review`.

When dependency upgrades are resolved, the GitHub CI integration has generic default presets for `npm`, `pip`, and `cargo`. Pass `--fixture` and `--scenario` when your project needs a richer, project-specific behavioral check.

## `limier inspect`

Use this when you already have a `report.json` file and want a concise explanation without rerunning the fixture.

```sh
limier inspect --input out/limier/report.json
```

Flags:

- `--input`: existing `report.json`
- `--output`: optional output file for the inspection text

## `limier render`

Use this to turn an existing report into a downstream surface such as a CI summary or PR comment.

```sh
limier render --format build-summary --input out/limier/report.json
```

Flags:

- `--format`: one of `github-comment`, `gitlab-note`, or `build-summary`
- `--input`: existing `report.json`
- `--output`: optional output file

## `limier version`

Print the current Limier version:

```sh
limier version
```

## Logging

Limier also supports simple logging controls through environment variables:

- `LIMIER_LOG_LEVEL`: `debug`, `info`, `warn`, or `error`
- `LIMIER_LOG_FORMAT`: set to `json` for structured output; any other value, or leaving it unset, uses the default text format

Example:

```sh
LIMIER_LOG_LEVEL=debug LIMIER_LOG_FORMAT=json limier run ...
```
