# Use Limier In CI

For GitHub Actions, use the first-party [`room215/limier-action`](https://github.com/room215/limier-action) wrapper. It installs Limier, detects dependency-relevant pull request changes, maps Dependabot metadata, publishes the build summary, uploads artifacts, and offers a companion comment action.

```yaml
name: dependency-review

on:
  pull_request:
    types: [opened, synchronize, reopened]

permissions:
  contents: read
  pull-requests: read

jobs:
  dependency-review:
    name: dependency-review
    runs-on: ubuntu-latest
    timeout-minutes: 30
    steps:
      - uses: actions/checkout@v6

      - name: Run Limier dependency review
        uses: room215/limier-action@v1
```

- A shallow checkout is enough. The action fetches the pull request base commit when it needs it.
- The action installs a pinned Limier release by default, so a new Limier release does not change your verdicts without a review. If you set `limier-version`, use a release tag, not `latest`.
- `timeout-minutes` stops a package that hangs from holding the runner for hours.

### Run In Advisory Mode First

Start with a non-blocking pilot. Let the step report its result, but do not fail the job, and do not make the check required:

```yaml
      - name: Run Limier dependency review
        uses: room215/limier-action@v1
        continue-on-error: true
```

Do not use `fail-on: ""` for this. An empty value falls back to the default `block,rerun`.

### Trust Boundaries

- Use `pull_request` only. Never run Limier on `pull_request_target`: that trigger gives the run a write token and secrets, while Limier installs and runs untrusted package code.
- Use GitHub-hosted runners. On a self-hosted runner, package code runs next to your runner, and the action can run Limier as root.
- Limier reads `fixture`, `scenario`, and `rules` from the pull request checkout. A `suppress` rule wins over a hard block, so a pull request that changes the rules can hide a `block`. Keep project config under `.limier/` and protect it with `CODEOWNERS`. A change under `.limier/` gives at least `needs_review`, but the run still uses the changed config, so a hidden `block` shows as `needs_review`. Review every `needs_review` that touches `.limier/` by hand, or add `needs_review` to `fail-on`.
- `limier ci github` rejects scenarios that declare host `mounts`, because the scenario file can come from the pull request.

Use raw `limier run`, `limier ci github`, and `limier render` when you are building a custom integration or using a CI system where you own metadata extraction and publishing.

## `limier ci github`

`limier ci github` is the CI-oriented command that GitHub wrappers call. It discovers dependency upgrades from explicit overrides, single-package Dependabot metadata, or directly from manifest/lockfile git diffs (supporting manual developer PRs, Renovate PRs, and grouped Dependabot PRs), decides whether Limier can safely run, writes CI-facing artifacts, and exits according to policy.

By default, it fails the job for `block` and `rerun` recommendations:

```sh
limier ci github --output-dir out/limier --fail-on block,rerun
```

That means an inconclusive run does not pass as safe. A `needs_review` result writes a review-required status and succeeds unless you add `needs_review` to `--fail-on`.

## What The Command Writes

`limier ci github` writes these files under `--output-dir`, which defaults to `out/limier`:

- `build-summary.md`: Markdown designed for `$GITHUB_STEP_SUMMARY`
- `comment.md`: Markdown suitable for a pull request comment
- `status.json`: machine-readable status, recommendation, discovery source, per-update results (when multiple upgrades are reviewed), paths, metadata, and policy exit code
- `summary.md`: the human-readable Limier summary
- `report.json`: the full structured report when Limier evaluates a single upgrade
- `evidence/`: raw stdout, stderr, and event evidence for single-upgrade runs
- `updates/<index>-<ecosystem>-<package>/`: per-upgrade `report.json`, `summary.md`, and `evidence/` when a grouped PR contains multiple upgrades
- `pr.txt`: the pull request number when GitHub event data is available

The command renders `build-summary.md`, `comment.md`, and `status.json` even when Limier skips the behavioral diff. That lets a wrapper publish a clear result for `not_applicable`, `needs_review`, and `rerun` paths.

`comment.md` is only an artifact. `limier ci github` does not post comments, label pull requests, approve changes, or merge anything.

## Metadata And Git Diff Discovery

`limier ci github` resolves upgrades in priority order:

1. **Explicit overrides** from CLI flags or neutral environment variables:
   - `LIMIER_CI_ECOSYSTEM`
   - `LIMIER_CI_PACKAGE` or `LIMIER_CI_DEPENDENCY_NAMES`
   - `LIMIER_CI_CURRENT` or `LIMIER_CI_PREVIOUS_VERSION`
   - `LIMIER_CI_CANDIDATE` or `LIMIER_CI_NEW_VERSION`
2. **Single-package Dependabot metadata** from `dependabot/fetch-metadata`:
   - `DEPENDABOT_METADATA_OUTCOME`
   - `DEPENDABOT_PACKAGE_ECOSYSTEM`
   - `DEPENDABOT_DEPENDENCY_NAMES`
   - `DEPENDABOT_PREVIOUS_VERSION`
   - `DEPENDABOT_NEW_VERSION`
3. **Manifest and lockfile git diff inspection** when single-package metadata is absent (manual PRs, Renovate PRs) or grouped (multiple Dependabot packages):
   - Uses `--base-ref` / `LIMIER_CI_BASE_REF` (defaulting to `pull_request.base.sha` from `GITHUB_EVENT_PATH`) and `--head-ref` / `LIMIER_CI_HEAD_REF` (defaulting to `HEAD`) against `--repo` / `LIMIER_CI_REPO` (default `.`).
   - Supports `npm` (`package.json`, `package-lock.json`, `npm-shrinkwrap.json`, `pnpm-lock.yaml`, `yarn.lock`), `pip` (`requirements*.txt`, `pyproject.toml`, `poetry.lock`, `uv.lock`, `Pipfile.lock`), and `cargo` (`Cargo.toml`, `Cargo.lock`).
   - Evaluates up to `--max-updates` (default `10`) comparable upgrades and aggregates verdicts by severity (`block > rerun > needs_review > good_to_go`).
   - Fails safe to `needs_review` for added dependencies, non-registry/git/path specs, registry config or `.limier/` policy edits, unsupported ecosystems, or changes exceeding `--max-updates`. Fails closed to `rerun` if the base commit is missing from the local checkout history. `room215/limier-action` fetches it for you; when you call `limier ci github` yourself, use `fetch-depth: 0` or fetch the PR base SHA first.

`DEPENDABOT_METADATA_OUTCOME` should be the step outcome from `dependabot/fetch-metadata`. If metadata lookup fails on a Dependabot-authored pull request, `limier ci github` returns `rerun` so the failure is visible instead of silently passing.

`LIMIER_CI_DEPENDENCY_FILES_CHANGED` should be `true`, `false`, or `unknown`:

- `false`: Limier writes `not_applicable` and exits successfully
- `true`: triggers git diff inspection when a base ref is available; otherwise becomes `needs_review`
- `unknown` or unset: falls back to git diff inspection when a base ref is available; otherwise becomes `needs_review`

When dependency upgrades are resolved, the GitHub CI integration has generic default presets for `npm`, `pip`, and `cargo`. Pass `--fixture` and `--scenario` when your project needs a richer, project-specific behavioral check.

## Custom CI Integrations

Use `limier run` directly when your CI system already knows the ecosystem, package name, current version, candidate version, fixture, scenario, and rules file.

```sh
limier run \
  --ecosystem npm \
  --package left-pad \
  --current 1.0.0 \
  --candidate 1.1.0 \
  --fixture fixtures/npm-app \
  --scenario scenarios/npm.yml \
  --rules rules/default.yml \
  --report out/limier/report.json \
  --summary out/limier/summary.md \
  --evidence out/limier/evidence

limier render \
  --format build-summary \
  --input out/limier/report.json \
  --output out/limier/build-summary.md

limier render \
  --format github-comment \
  --input out/limier/report.json \
  --output out/limier/comment.md
```

In this path, `report.json` is the source of truth. Rendered outputs are alternate presentations for CI summaries, comments, or chat notifications.

## Hosted Runners vs Self-Hosted Runners

Telemetry defaults to `required`. Install `bpftrace` and confirm the runner supports cgroup v2 and eBPF before relying on a `good_to_go` recommendation.

The reusable `room215/limier-action` performs this setup on GitHub-hosted Ubuntu runners: it verifies Docker and cgroup v2, installs `bpftrace` when necessary, and runs Limier with the privileges required for capture. Direct CLI and container-image users remain responsible for preparing the host.

Use output-only mode only when kernel telemetry is intentionally unavailable:

```yaml
telemetry:
  mode: off
```

Output-only comparisons always require human review. A required telemetry failure produces `rerun` rather than silently reducing coverage.

## Run Limier From The Container Image

Release tags also publish a container image:

```sh
ghcr.io/room215/limier:<version>
```

When you run Limier from the container against a host Docker daemon, mount your repository at the same absolute path inside the container that it has on the host, and set `LIMIER_WORKSPACE_DIR` to a directory inside that shared mount. That keeps temporary fixture workspaces visible to the host Docker daemon when Limier asks Docker to bind-mount them into review containers.

Mounting `/var/run/docker.sock` gives the Limier container control over the host Docker daemon so it can create the review containers. Treat that as runner-level container control, not as a sandbox for untrusted pull request code.

```sh
docker run --rm \
  --user "$(id -u):$(id -g)" \
  -v /var/run/docker.sock:/var/run/docker.sock \
  -v "$PWD:$PWD" \
  -w "$PWD" \
  -e LIMIER_WORKSPACE_DIR="$PWD/.limier-tmp" \
  ghcr.io/room215/limier:<version> \
  run \
  --ecosystem npm \
  --package left-pad \
  --current 1.0.0 \
  --candidate 1.1.0 \
  --fixture fixtures/npm-app \
  --scenario scenarios/npm.yml \
  --rules rules/default.yml \
  --telemetry-mode off \
  --report out/limier/report.json \
  --summary out/limier/summary.md \
  --evidence out/limier/evidence
```

If that command fails with a Docker socket permission error, make sure the host user already has access to `/var/run/docker.sock`. On Linux, a common fix is to add the Docker group inside the container with `--group-add "$(getent group docker | cut -d: -f3)"` alongside `--user`.

For the easiest containerized setup, use `telemetry.mode: off` and treat the result as requiring human review.
