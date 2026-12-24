# Use Limier In CI

For GitHub Actions, use the first-party [`room215/limier-action`](https://github.com/room215/limier-action) wrapper. It installs Limier, lets Limier inspect the pull request git diff directly, sets up kernel telemetry only when behavioral review is needed, publishes the build summary, uploads artifacts, and offers a companion comment action.

```yaml
name: dependency-review

on:
  pull_request:
    types: [opened, synchronize, reopened]

permissions:
  contents: read

jobs:
  dependency-review:
    name: dependency-review
    runs-on: ubuntu-latest
    timeout-minutes: 30
    steps:
      - uses: actions/checkout@v7

      - name: Run Limier dependency review
        uses: room215/limier-action@v2
```

- A shallow checkout is enough for standard PRs (the action fetches the pull request base and head commits when needed), though `fetch-depth: 0` avoids noisy reverse-diff warnings if the base branch moves ahead without a local merge-base.
- The action installs a pinned Limier release by default, so a new Limier release does not change your verdicts without a review. If you set `limier-version`, use a release tag, not `latest`.
- `timeout-minutes` stops a package that hangs from holding the runner for hours.

### Run In Advisory Mode First

Start with a non-blocking pilot. Let the step report its result, but do not fail the job, and do not make the check required:

```yaml
      - name: Run Limier dependency review
        uses: room215/limier-action@v2
        continue-on-error: true
```

Do not use `fail-on: ""` for this. An empty value falls back to the default `block,rerun`.

### Trust Boundaries

- Use `pull_request` only. Never run Limier on `pull_request_target`: that trigger gives the run a write token and secrets, while Limier installs and runs untrusted package code. `limier ci github` explicitly refuses fork `pull_request_target` events (`rerun`, exit `2`).
- Use GitHub-hosted runners. On a self-hosted runner, package code runs next to your runner, and the action can run Limier as root.
- `limier ci github` guards both `.limier/**` and any explicit repo-local `--rules`, `--scenario`, or `--fixture` paths in the PR diff (`needs_review`), and loads repo-local `--rules` files directly from the trusted base commit (`base.sha`) rather than the pull request checkout (falling back to `preset:default` with `needs_review` if the rules file does not exist on `base.sha`). Custom `--fixture` and `--scenario` files are still read from the pull request checkout, so keep project config under `.limier/` and protect it with `CODEOWNERS`, and review any `needs_review` that touches config paths by hand (or add `needs_review` to `fail-on`).
- `limier ci github` rejects scenarios that declare host `mounts`, because the scenario file can come from the pull request.

Use raw `limier run`, `limier ci github`, and `limier render` when you are building a custom integration or using a CI system where you own metadata extraction and publishing.

## `limier ci github`

`limier ci github` is the CI-oriented command that GitHub wrappers call. It uses the pull request git diff as the single source of truth (supporting manual developer PRs, Renovate PRs, and single or grouped Dependabot PRs identically), decides whether Limier can safely run, writes CI-facing artifacts, and exits according to policy.

By default, it fails the job for `block` and `rerun` recommendations:

```sh
limier ci github --output-dir out/limier --fail-on block,rerun
```

That means an inconclusive run does not pass as safe. A `needs_review` result writes a review-required status and succeeds unless you add `needs_review` to `--fail-on`.

## What The Command Writes

`limier ci github` writes these files under `--output-dir`, which defaults to `out/limier`:

- `build-summary.md`: Markdown designed for `$GITHUB_STEP_SUMMARY`
- `comment.md`: Markdown suitable for a pull request comment
- `status.json`: machine-readable status, recommendation, discovery source, per-update results (when multiple upgrades are reviewed), issues, warnings, paths, metadata, and policy exit code
- `summary.md`: the human-readable Limier summary
- `report.json`: the full structured report when Limier evaluates a single upgrade (for grouped/multi-upgrade runs, top-level `report.json` is omitted and `report-path` is empty)
- `evidence/`: raw stdout, stderr, and event evidence for single-upgrade runs
- `updates/<index>-<ecosystem>-<package>/`: per-upgrade `report.json`, `summary.md`, and `evidence/` when a grouped PR contains multiple upgrades (listed in `status.json`'s `updates[].report_path`)
- `pr.txt`: the pull request number when GitHub event data is available

The command renders `build-summary.md`, `comment.md`, and `status.json` even when Limier skips the behavioral diff. That lets a wrapper publish a clear result for `not_applicable`, `needs_review`, and `rerun` paths.

`comment.md` is only an artifact. `limier ci github` does not post comments, label pull requests, approve changes, or merge anything.

## Diff-First Discovery & Verification Rules

`limier ci github` resolves what to review directly from the pull request git diff:

- **Pull request events (`pull_request`)**: diffs `pull_request.base.sha` against `pull_request.head.sha` (never falling back to `HEAD`) using `git merge-base` when available. Passing explicit `--ecosystem`/`--package`/`--current`/`--candidate` overrides on a PR event or alongside `--base-ref` is rejected as a configuration error (`rerun`, exit `2`) so overrides cannot hide other changes in the diff.
- **Non-PR events (`push`, `merge_group`, `workflow_dispatch`)**: without `--base-ref` or explicit overrides, Limier writes `not_applicable` (`good_to_go`) with a "no PR context" explanation. Explicit overrides (`--ecosystem`, `--package`, `--current`, `--candidate` or `LIMIER_CI_ECOSYSTEM`, `LIMIER_CI_PACKAGE`, `LIMIER_CI_CURRENT`, `LIMIER_CI_CANDIDATE`) are supported for manual non-PR runs.
- **Supported ecosystems & files**: every changed manifest and every changed lockfile is diffed independently across `npm` (`package.json`, `package-lock.json`, `npm-shrinkwrap.json`, `pnpm-lock.yaml`, `yarn.lock`), `pip` (`requirements*.txt`, `requirements/**/*.txt`, `requirements*.in`, `pyproject.toml`, `Pipfile`, `poetry.lock`, `uv.lock`, `Pipfile.lock`), and `cargo` (`Cargo.toml`, `Cargo.lock`).
- **Two-step `--plan-only` workflow**: `limier-action` runs unprivileged `limier ci github --plan-only` first. Non-dependency PRs (including PRs whose only edits to manifests or lockfiles are verified benign non-dependency changes such as app `version`/`description` bumps—excluding unnamed `package.json` manifests, packages depended on by another tracked `package.json`, and non-root workspace member versions in repos using npm/pnpm workspaces—local workspace `version` bumps in `uv.lock`/`Cargo.lock` or root `version` bumps in `package-lock.json`, `[tool.pytest]`/`[tool.coverage]`/`[tool.ruff]`/`[tool.mypy]` config edits in `pyproject.toml`, or non-install `package.json` `scripts` when no tracked `package.json` in the repository outside `.limier/` defines an install-time lifecycle hook—except an unchanged exact `"prepare": "husky"` or `"husky install"`—and no added/modified script matches the best-effort package/code-fetch heuristic) and skip-only (`needs_review`/`rerun`) PRs finalize immediately without installing `bpftrace` or invoking `sudo`. When behavioral runs are needed, `--plan-only` emits `needs-run=true` with the resolved `base`/`head` commit SHAs and leaves `status`/`policy-exit-code` unset so a crashed privileged run step surfaces as `rerun`.
- **Fail-safe review rules (`needs_review`)**:
  - **Lockfile integrity & public registry enforcement**: only default public registries (`registry.npmjs.org` / `registry.yarnpkg.com`, `pypi.org`, `crates.io`) are eligible for `good_to_go`. Swapped URLs, integrity/checksum changes without a version change, custom registries/mirrors (including private Artifactory/Nexus mirrors), `git`/`path`/`file`/`url` sources, and user `patch:` specs trigger `needs_review`. Note that `pnpm-lock.yaml` does not embed the registry host — an unchanged `.npmrc` pointing at a private registry is a trust assumption (any edit to `.npmrc` triggers `needs_review`).
  - **Added packages in an existing lockfile**: any newly added package in a manifest or existing lockfile triggers `needs_review` (even alongside a benign upgrade), because Limier installs the upgraded package fresh from the public registry rather than executing the PR's lockfile graph. Real-world upgrades that introduce new transitive sub-dependencies will therefore surface as `needs_review`. Removing packages inside an existing lockfile is informational during upgrades; deleting or adding an entire lockfile triggers `needs_review`.
  - **Exact pins without a lockfile**: range specs (`^`, `~`, `>=`, `~=`, bare Cargo `1.2.3`) require a paired lockfile diff; without one, only exact pins (`1.2.3`, `==2.32.0`, `=1.0.219`) run automatically.
  - **Downgrades, install hooks, resolution configs, submodules, symlinks, vendoring, and policy files**: downgrades, changes to `package.json` install-time lifecycle scripts (`preinstall`/`install`/`postinstall`/`preprepare`/`prepare`/`postprepare`/`prepublish`/`dependencies`/`predependencies`/`postdependencies`/`pnpm:devPreinstall`) or `package.json` `scripts` edits when any tracked `package.json` in the repository has an active install-time hook or when an added/modified script triggers the best-effort code-fetch heuristic, `overrides`/`resolutions`/`packageManager`/`workspaces`/`[patch]`/`[replace]`/`[build-system]`/`[tool.uv]`/`[tool.pdm]`/`-r`/`-c`, `.npmrc`/`.yarnrc*`/`pip.conf`/`.cargo/config*`, git submodules, symlinks, `node_modules/**`, `vendor/**`, `.yarn/cache/**`, `.pnp.*`, committed `*.tgz`/`*.whl`/`*.crate` archives, `.limier/**`, and workflow edits always trigger `needs_review`. Unrecognized changes to manifests or lockfiles that do not match the benign non-dependency allowlist also fail closed with `needs_review`.
  - **Update cap (`--max-updates`, default `10`)**: grouped PRs (including platform-package fan-out such as `esbuild`, `swc`, or `rollup`) evaluate up to `--max-updates` upgrades and flag overflow as `needs_review`. Raise `--max-updates` if your workflow timeout allows more sequential container runs.
  - **Missing commits (`rerun`)**: missing base or head commits fail closed with `rerun`. If a shallow checkout has no common merge-base, Limier falls back to diffing from `base.sha` and prints a warning recommending `fetch-depth: 0`.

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
