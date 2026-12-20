# Understand Results

Limier produces a few different outputs on purpose. Each one serves a different audience.

## The Main Output Files

After `limier run`, you will usually have:

- `report.json`: the full structured result (`schema_version: 1`, with typed `findings[]` attributes such as `scope`, `executable`, `argv`, `process`, `path`, `access`, `protocol`, `address`, and `port`)
- `summary.md`: a short human-readable summary
- `evidence/`: raw stdout, stderr, and event evidence for each run and step

You may also generate additional rendered views with `limier render`.

## What To Read First

If you only have a minute:

1. open `summary.md`
2. look at the operator recommendation
3. open the evidence bundle if the recommendation is not `good_to_go`

## Operator Recommendation

This is the decision-oriented outcome most users care about:

- `good_to_go`: approve if this matches your expectations
- `needs_review`: inspect the change before approving
- `block`: treat the change as suspicious
- `rerun`: the run was inconclusive or unstable

## Technical Verdict

Limier also records a lower-level technical verdict in the report:

- `no_diff`
- `expected_diff`
- `unexpected_diff`
- `suspicious_diff`
- `inconclusive`

If you are triaging quickly, the operator recommendation is usually the more important field.

## Telemetry Coverage

Every completed report records its telemetry mode, status, and active sensors (`process.exec`, `network.connect`, and `file.access`). Required telemetry must complete successfully before Limier can recommend `good_to_go`. Output-only runs use `telemetry.mode: off` and always require human review.

## Exit Codes

Limier uses simple exit codes so CI can react without parsing JSON:

- `0`: `good_to_go`
- `1`: `needs_review` or `block`
- `2`: `rerun` or another inconclusive result

## Typical Review Flow

When a result is not `good_to_go`, a practical flow is:

1. read the summary
2. note which step changed
3. look at the matching stdout and stderr files in `evidence/`
4. inspect any recorded process or event evidence
5. decide whether the change is expected, suspicious, or just noisy

## Re-Explain An Existing Report

Use `inspect` when you already have `report.json` and want a compact explanation without rerunning the fixture:

```sh
limier inspect --input out/limier/report.json
```

That is especially useful for inconclusive runs because it highlights any structured diagnostic and suggested next action.

## Render For CI Surfaces

Use `render` when you want to reuse the same report in another surface:

```sh
limier render --format build-summary --input out/limier/report.json
limier render --format github-comment --input out/limier/report.json
limier render --format gitlab-note --input out/limier/report.json
```

Supported formats today are:

- `build-summary`
- `github-comment`
- `gitlab-note`

## What `rerun` Usually Means

`rerun` does not mean “safe.” It means Limier could not produce a trustworthy comparison.

Common causes include:

- Docker problems on the runner
- non-deterministic fixture behavior
- missing Linux kernel telemetry support when `telemetry.mode` is `required`
- scenario commands that fail before the review is complete

In those cases, fix the environment or scenario first, then run the review again.

## Detection Limits

`good_to_go` means Limier saw no new risky behavior in this run. It does not prove that the package is safe. Know these limits before you trust the result:

- **New hosts on known ports.** Limier compares external connections by step, protocol, and port, not by host. If the baseline install already uses HTTPS on port 443, a candidate that sends data to a new host on port 443 gives no finding. DNS lookups are also grouped together.
- **Direct-upgrade behavioral focus.** `limier ci github` inspects both manifests and lockfiles in the PR diff — flagging non-default registries, added transitive packages, and same-version `resolved` URL or integrity hash tampering for manual review (`needs_review`) — while version upgrades on the default public registry rely on per-package behavioral fixture runs rather than testing multi-package interaction effects across the full application.
- **Narrow hard blocks.** The default rules block only specific patterns: `curl`, `wget`, netcat, piping into a shell, cloud metadata endpoints, credential paths, and system persistence writes. Other new processes and connections give `needs_review`.
- **Shallow exercise.** The default presets only install and load the package (for example `require(pkg)` for npm). Code that runs only on specific calls, dates, inputs, or after a delay is not exercised.
- **Sandbox detection.** A package can see that it runs in a container, and Limier sets `LIMIER_*` environment variables in it. Malware that checks for this can hide its behavior.
- **No secrets in the container.** Behavior that only starts when CI tokens or cloud credentials exist is not triggered.

