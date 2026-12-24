package cmd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/room215/limier/internal/adapters"
	"github.com/room215/limier/internal/depdiff"
	"github.com/room215/limier/internal/render"
	"github.com/room215/limier/internal/report"
	"github.com/room215/limier/internal/verdict"
	"github.com/spf13/cobra"
)

const defaultMaxCIUpdates = 10

type githubCIOptions struct {
	outputDir        string
	failOn           string
	ecosystem        string
	packageName      string
	currentVersion   string
	candidateVersion string
	fixturePath      string
	scenarioPath     string
	rulesPath        string
	telemetryMode    string
	repoDir          string
	baseRef          string
	headRef          string
	maxUpdates       int
	planOnly         bool
	getenv           func(string) string
	runFn            func(context.Context, runOptions) (report.Report, error)
}

type dependencyUpgrade struct {
	Ecosystem        string
	Package          string
	CurrentVersion   string
	CandidateVersion string
	SourceFiles      []string
}

type dependencyPlan struct {
	Upgrades []dependencyUpgrade
	Issues   []string
	Removals []depdiff.Removal
	Warnings []string
	Source   string
	RepoDir  string
	BaseSHA  string
	HeadSHA  string
}

type ciUpdateStatus struct {
	Ecosystem              string   `json:"ecosystem"`
	Package                string   `json:"package"`
	CurrentVersion         string   `json:"current_version"`
	CandidateVersion       string   `json:"candidate_version"`
	Status                 string   `json:"status"`
	TechnicalVerdict       string   `json:"technical_verdict,omitempty"`
	OperatorRecommendation string   `json:"operator_recommendation"`
	Message                string   `json:"message,omitempty"`
	ReportPath             string   `json:"report_path,omitempty"`
	SummaryPath            string   `json:"summary_path,omitempty"`
	FindingCount           int      `json:"finding_count,omitempty"`
	SourceFiles            []string `json:"source_files,omitempty"`
}

type ciStatus struct {
	Status                 string           `json:"status"`
	OperatorRecommendation string           `json:"operator_recommendation"`
	Message                string           `json:"message,omitempty"`
	PRNumber               int              `json:"pr_number,omitempty"`
	DiscoverySource        string           `json:"discovery_source,omitempty"`
	Ecosystem              string           `json:"ecosystem,omitempty"`
	Package                string           `json:"package,omitempty"`
	CurrentVersion         string           `json:"current_version,omitempty"`
	CandidateVersion       string           `json:"candidate_version,omitempty"`
	Updates                []ciUpdateStatus `json:"updates,omitempty"`
	Issues                 []string         `json:"issues,omitempty"`
	Warnings               []string         `json:"warnings,omitempty"`
	ReportPath             string           `json:"report_path,omitempty"`
	SummaryPath            string           `json:"summary_path,omitempty"`
	BuildSummaryPath       string           `json:"build_summary_path,omitempty"`
	CommentPath            string           `json:"comment_path,omitempty"`
	StatusPath             string           `json:"status_path,omitempty"`
	PolicyExitCode         int              `json:"policy_exit_code"`
}

func newCICommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "ci",
		Short: "Run CI-oriented Limier integrations",
	}

	cmd.AddCommand(newGitHubCICommand())

	return cmd
}

func newGitHubCICommand() *cobra.Command {
	options := githubCIOptions{
		outputDir:  "out/limier",
		failOn:     "block,rerun",
		maxUpdates: defaultMaxCIUpdates,
	}

	cmd := &cobra.Command{
		Use:   "github",
		Short: "Run a GitHub Actions dependency review integration",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			return runGitHubCI(cmd.Context(), options)
		},
	}

	cmd.Flags().StringVar(&options.outputDir, "output-dir", options.outputDir, "Directory for CI outputs")
	cmd.Flags().StringVar(&options.failOn, "fail-on", options.failOn, "Comma-separated recommendations that should fail this command")
	cmd.Flags().StringVar(&options.ecosystem, "ecosystem", "", "Dependency ecosystem override (non-PR manual runs only)")
	cmd.Flags().StringVar(&options.packageName, "package", "", "Dependency package override (non-PR manual runs only)")
	cmd.Flags().StringVar(&options.currentVersion, "current", "", "Baseline dependency version override (non-PR manual runs only)")
	cmd.Flags().StringVar(&options.candidateVersion, "candidate", "", "Candidate dependency version override (non-PR manual runs only)")
	cmd.Flags().StringVar(&options.fixturePath, "fixture", "", "Path or preset for the sample application fixture")
	cmd.Flags().StringVar(&options.scenarioPath, "scenario", "", "Path or preset for the scenario manifest")
	cmd.Flags().StringVar(&options.rulesPath, "rules", "", "Path or preset for the rules file")
	cmd.Flags().StringVar(&options.telemetryMode, "telemetry-mode", "", "Telemetry mode override: required or off")
	cmd.Flags().StringVar(&options.repoDir, "repo", "", "Path to the Git repository for manifest/lockfile diff inspection (defaults to LIMIER_CI_REPO or \".\")")
	cmd.Flags().StringVar(&options.baseRef, "base-ref", "", "Base Git ref or SHA for manifest/lockfile diff inspection (defaults to LIMIER_CI_BASE_REF or pull_request.base.sha)")
	cmd.Flags().StringVar(&options.headRef, "head-ref", "", "Head Git ref or SHA for manifest/lockfile diff inspection (defaults to LIMIER_CI_HEAD_REF or pull_request.head.sha)")
	cmd.Flags().IntVar(&options.maxUpdates, "max-updates", options.maxUpdates, "Maximum number of dependency upgrades to evaluate in a grouped PR")
	cmd.Flags().BoolVar(&options.planOnly, "plan-only", false, "Inspect the diff without running Docker; finalize skip outcomes immediately and emit needs-run=true when behavioral review is required")

	return cmd
}

func runGitHubCI(ctx context.Context, options githubCIOptions) error {
	paths := ciOutputPaths(options.outputDir)
	if err := os.MkdirAll(options.outputDir, 0o755); err != nil {
		return &exitError{
			code: 2,
			err:  fmt.Errorf("create output directory %q: %w", options.outputDir, err),
		}
	}

	event := readGitHubPullRequestEvent(options.getEnv)
	prNumber := pullRequestNumberFromEvent(event, options.getEnv("GITHUB_EVENT_NAME"))

	plan, status, ok, err := resolveDependencyPlan(ctx, options, event, prNumber)
	if err != nil {
		cleanupStaleCIOutputs(paths, true)
		status.PolicyExitCode = 2
		finishErr := finishCIStatus(status, paths, options.getEnv, true, options.planOnly)
		if finishErr != nil {
			err = errors.Join(err, finishErr)
		}
		return &exitError{
			code: 2,
			err:  err,
		}
	}
	if !ok {
		cleanupStaleCIOutputs(paths, true)
		return finishSkippedCIStatus(status, paths, options.failOn, options.getEnv, options.planOnly)
	}

	if err := validateFailOn(options.failOn); err != nil {
		cleanupStaleCIOutputs(paths, true)
		var singleUpgrade dependencyUpgrade
		if len(plan.Upgrades) == 1 {
			singleUpgrade = plan.Upgrades[0]
		}
		finishErr := finishCIStatus(ciErrorStatus(err, paths, prNumber, singleUpgrade), paths, options.getEnv, true, options.planOnly)
		if finishErr != nil {
			err = errors.Join(err, finishErr)
		}
		return &exitError{
			code: 2,
			err:  err,
		}
	}

	if hasCustomFixtureOrScenario(options) && distinctEcosystemCount(plan.Upgrades) > 1 {
		cleanupStaleCIOutputs(paths, true)
		msg := "Custom --fixture or --scenario cannot be applied across multiple ecosystems in a grouped dependency PR; review manually or run per ecosystem."
		st := skippedStatus("needs_review", verdict.RecommendationNeedsReview, msg, prNumber)
		st.DiscoverySource = plan.Source
		st.Warnings = plan.Warnings
		return finishSkippedCIStatus(st, paths, options.failOn, options.getEnv, options.planOnly)
	}

	if options.planOnly {
		// Clean stale output files before emitting needs-run=true so a crash in telemetry
		// setup or the privileged run step cannot publish stale build-summary/comment/pr.txt.
		cleanupAllCIOutputs(paths)
		// Do not write status or policy-exit-code when needs-run=true so a crash in the
		// privileged run step cannot silently fall back to plan outputs.
		if err := writeGitHubPlanOutputs(plan, options.getEnv); err != nil {
			return &exitError{code: 2, err: err}
		}
		return nil
	}

	cleanupStaleCIOutputs(paths, len(plan.Upgrades) > 1)

	trustedRulesPath, rulesCleanup, err := resolveTrustedCIRules(ctx, options, &plan)
	if err != nil {
		var singleUpgrade dependencyUpgrade
		if len(plan.Upgrades) == 1 {
			singleUpgrade = plan.Upgrades[0]
		}
		finishErr := finishCIStatus(ciErrorStatus(err, paths, prNumber, singleUpgrade), paths, options.getEnv, true, false)
		if finishErr != nil {
			err = errors.Join(err, finishErr)
		}
		return &exitError{code: 2, err: err}
	}
	defer rulesCleanup()
	options.rulesPath = trustedRulesPath

	if len(plan.Upgrades) == 1 && len(plan.Issues) == 0 {
		return runSingleUpgradeCI(ctx, options, paths, prNumber, plan, plan.Upgrades[0])
	}

	return runMultiUpgradeCI(ctx, options, paths, prNumber, plan)
}

func cleanupAllCIOutputs(paths ciPaths) {
	cleanupStaleCIOutputs(paths, true)
	for _, p := range []string{
		paths.summaryPath,
		paths.buildSummaryPath,
		paths.commentPath,
		paths.statusPath,
		paths.prPath,
	} {
		_ = os.Remove(p)
	}
	_ = os.RemoveAll(paths.evidencePath)
}

func cleanupStaleCIOutputs(paths ciPaths, removeTopReport bool) {
	_ = os.RemoveAll(filepath.Join(paths.outputDir, "updates"))
	if removeTopReport {
		_ = os.Remove(paths.reportPath)
	}
}

func runSingleUpgradeCI(ctx context.Context, options githubCIOptions, paths ciPaths, prNumber int, plan dependencyPlan, upgrade dependencyUpgrade) error {
	runOpts := runOptions{
		ecosystem:        upgrade.Ecosystem,
		packageName:      upgrade.Package,
		currentVersion:   upgrade.CurrentVersion,
		candidateVersion: upgrade.CandidateVersion,
		fixturePath:      options.fixturePath,
		scenarioPath:     options.scenarioPath,
		rulesPath:        options.rulesPath,
		telemetryMode:    options.telemetryMode,
		reportPath:       paths.reportPath,
		summaryPath:      paths.summaryPath,
		evidencePath:     paths.evidencePath,
		denyMounts:       true,
	}

	runReport, err := options.execute(ctx, runOpts)
	if err != nil {
		finishErr := finishCIStatus(ciErrorStatus(err, paths, prNumber, upgrade), paths, options.getEnv, true, false)
		if finishErr != nil {
			err = errors.Join(err, finishErr)
		}
		return &exitError{
			code: 2,
			err:  err,
		}
	}

	if err := writeRenderedCIOutputs(runReport, plan.Removals, plan.Warnings, paths); err != nil {
		finishErr := finishCIStatus(ciErrorStatus(err, paths, prNumber, upgrade), paths, options.getEnv, true, false)
		if finishErr != nil {
			err = errors.Join(err, finishErr)
		}
		return &exitError{
			code: 2,
			err:  err,
		}
	}

	exitCode, err := policyExitCode(runReport.OperatorRecommendation, runReport.ExitCode, options.failOn)
	if err != nil {
		finishErr := finishCIStatus(ciErrorStatus(err, paths, prNumber, upgrade), paths, options.getEnv, false, false)
		if finishErr != nil {
			err = errors.Join(err, finishErr)
		}
		return &exitError{code: 2, err: err}
	}

	statusMessage := ""
	if runReport.Diagnostic != nil {
		statusMessage = strings.TrimSpace(runReport.Diagnostic.Summary)
	}
	status := ciStatus{
		Status:                 "ran",
		OperatorRecommendation: string(runReport.OperatorRecommendation),
		Message:                statusMessage,
		PRNumber:               prNumber,
		DiscoverySource:        plan.Source,
		Ecosystem:              upgrade.Ecosystem,
		Package:                upgrade.Package,
		CurrentVersion:         upgrade.CurrentVersion,
		CandidateVersion:       upgrade.CandidateVersion,
		Warnings:               plan.Warnings,
		ReportPath:             paths.reportPath,
		SummaryPath:            paths.summaryPath,
		BuildSummaryPath:       paths.buildSummaryPath,
		CommentPath:            paths.commentPath,
		StatusPath:             paths.statusPath,
		PolicyExitCode:         exitCode,
	}
	if err := finishCIStatus(status, paths, options.getEnv, false, false); err != nil {
		return err
	}

	if exitCode == 0 {
		return nil
	}
	if exitCode == 2 && statusMessage != "" {
		return &exitError{code: exitCode, err: errors.New(statusMessage)}
	}
	return &exitError{code: exitCode}
}

type evaluatedUpgrade struct {
	status ciUpdateStatus
	report *report.Report
}

func runMultiUpgradeCI(ctx context.Context, options githubCIOptions, paths ciPaths, prNumber int, plan dependencyPlan) error {
	evaluated := make([]evaluatedUpgrade, 0, len(plan.Upgrades))
	overallRec := verdict.RecommendationGoodToGo

	for i, upgrade := range plan.Upgrades {
		reportPath := paths.reportPath
		summaryPath := paths.summaryPath
		evidencePath := paths.evidencePath
		if len(plan.Upgrades) > 1 {
			slug := fmt.Sprintf("%02d-%s-%s", i+1, upgrade.Ecosystem, sanitizeCIPathSegment(upgrade.Package))
			updateDir := filepath.Join(paths.outputDir, "updates", slug)
			reportPath = filepath.Join(updateDir, "report.json")
			summaryPath = filepath.Join(updateDir, "summary.md")
			evidencePath = filepath.Join(updateDir, "evidence")
		}

		runOpts := runOptions{
			ecosystem:        upgrade.Ecosystem,
			packageName:      upgrade.Package,
			currentVersion:   upgrade.CurrentVersion,
			candidateVersion: upgrade.CandidateVersion,
			fixturePath:      options.fixturePath,
			scenarioPath:     options.scenarioPath,
			rulesPath:        options.rulesPath,
			telemetryMode:    options.telemetryMode,
			reportPath:       reportPath,
			summaryPath:      summaryPath,
			evidencePath:     evidencePath,
			denyMounts:       true,
		}

		runReport, err := options.execute(ctx, runOpts)
		if err != nil {
			rec := verdict.RecommendationRerun
			overallRec = worstRecommendation(overallRec, rec)
			evaluated = append(evaluated, evaluatedUpgrade{
				status: ciUpdateStatus{
					Ecosystem:              upgrade.Ecosystem,
					Package:                upgrade.Package,
					CurrentVersion:         upgrade.CurrentVersion,
					CandidateVersion:       upgrade.CandidateVersion,
					Status:                 "rerun",
					TechnicalVerdict:       string(verdict.TechnicalInconclusive),
					OperatorRecommendation: string(rec),
					Message:                err.Error(),
					SourceFiles:            upgrade.SourceFiles,
				},
			})
			continue
		}

		reportCopy := runReport
		overallRec = worstRecommendation(overallRec, runReport.OperatorRecommendation)
		updateMessage := ""
		if runReport.Diagnostic != nil {
			updateMessage = strings.TrimSpace(runReport.Diagnostic.Summary)
		}
		evaluated = append(evaluated, evaluatedUpgrade{
			report: &reportCopy,
			status: ciUpdateStatus{
				Ecosystem:              upgrade.Ecosystem,
				Package:                upgrade.Package,
				CurrentVersion:         upgrade.CurrentVersion,
				CandidateVersion:       upgrade.CandidateVersion,
				Status:                 "ran",
				TechnicalVerdict:       string(runReport.TechnicalVerdict),
				OperatorRecommendation: string(runReport.OperatorRecommendation),
				Message:                updateMessage,
				ReportPath:             reportPath,
				SummaryPath:            summaryPath,
				FindingCount:           len(runReport.Findings),
				SourceFiles:            upgrade.SourceFiles,
			},
		})
	}

	if len(plan.Issues) > 0 {
		overallRec = worstRecommendation(overallRec, verdict.RecommendationNeedsReview)
	}

	updates := make([]ciUpdateStatus, 0, len(evaluated))
	for _, item := range evaluated {
		updates = append(updates, item.status)
	}

	defaultExit := verdict.ExitCode(overallRec)
	exitCode, err := policyExitCode(overallRec, defaultExit, options.failOn)
	if err != nil {
		finishErr := finishCIStatus(ciErrorStatus(err, paths, prNumber, dependencyUpgrade{}), paths, options.getEnv, true, false)
		if finishErr != nil {
			err = errors.Join(err, finishErr)
		}
		return &exitError{code: 2, err: err}
	}

	buildSummary := renderMultiUpgradeMarkdown("# Limier Build Summary", plan, evaluated, overallRec, exitCode)
	comment := renderMultiUpgradeMarkdown("## Limier Dependency Review", plan, evaluated, overallRec, exitCode)
	summary := renderMultiUpgradeMarkdown("# Limier Summary", plan, evaluated, overallRec, exitCode)

	for _, writeTarget := range []struct {
		path    string
		content string
	}{
		{path: paths.buildSummaryPath, content: buildSummary},
		{path: paths.commentPath, content: comment},
		{path: paths.summaryPath, content: summary},
	} {
		if err := writeCommandOutput(writeTarget.path, writeTarget.content); err != nil {
			finishErr := finishCIStatus(ciErrorStatus(err, paths, prNumber, dependencyUpgrade{}), paths, options.getEnv, true, false)
			if finishErr != nil {
				err = errors.Join(err, finishErr)
			}
			return &exitError{code: 2, err: err}
		}
	}

	status := ciStatus{
		Status:                 "ran",
		OperatorRecommendation: string(overallRec),
		PRNumber:               prNumber,
		DiscoverySource:        plan.Source,
		Updates:                updates,
		Issues:                 plan.Issues,
		Warnings:               plan.Warnings,
		SummaryPath:            paths.summaryPath,
		BuildSummaryPath:       paths.buildSummaryPath,
		CommentPath:            paths.commentPath,
		StatusPath:             paths.statusPath,
		PolicyExitCode:         exitCode,
	}
	if len(plan.Upgrades) == 1 {
		status.Ecosystem = plan.Upgrades[0].Ecosystem
		status.Package = plan.Upgrades[0].Package
		status.CurrentVersion = plan.Upgrades[0].CurrentVersion
		status.CandidateVersion = plan.Upgrades[0].CandidateVersion
		if len(evaluated) == 1 && evaluated[0].report != nil {
			status.ReportPath = paths.reportPath
		}
	}

	if err := finishCIStatus(status, paths, options.getEnv, false, false); err != nil {
		return err
	}
	if exitCode == 0 {
		return nil
	}
	return &exitError{code: exitCode}
}

func (options githubCIOptions) execute(ctx context.Context, runOpts runOptions) (report.Report, error) {
	if options.runFn != nil {
		return options.runFn(ctx, runOpts)
	}
	return executeRun(ctx, runOpts)
}

func (options githubCIOptions) getEnv(name string) string {
	if options.getenv != nil {
		return options.getenv(name)
	}
	return os.Getenv(name)
}

func ciErrorStatus(err error, paths ciPaths, prNumber int, upgrade dependencyUpgrade) ciStatus {
	return ciStatus{
		Status:                 "rerun",
		OperatorRecommendation: string(verdict.RecommendationRerun),
		Message:                fmt.Sprintf("Limier CI did not complete: %v", err),
		PRNumber:               prNumber,
		Ecosystem:              upgrade.Ecosystem,
		Package:                upgrade.Package,
		CurrentVersion:         upgrade.CurrentVersion,
		CandidateVersion:       upgrade.CandidateVersion,
		SummaryPath:            paths.summaryPath,
		BuildSummaryPath:       paths.buildSummaryPath,
		CommentPath:            paths.commentPath,
		StatusPath:             paths.statusPath,
		PolicyExitCode:         2,
	}
}

func finishSkippedCIStatus(status ciStatus, paths ciPaths, failOn string, getenv func(string) string, planOnly bool) error {
	defaultExit := verdict.ExitCode(verdict.Recommendation(status.OperatorRecommendation))
	exitCode, err := policyExitCode(verdict.Recommendation(status.OperatorRecommendation), defaultExit, failOn)
	if err != nil {
		status.Status = "rerun"
		status.OperatorRecommendation = string(verdict.RecommendationRerun)
		status.PolicyExitCode = 2
		status.Message = err.Error()
		if finishErr := finishCIStatus(status, paths, getenv, true, planOnly); finishErr != nil {
			err = errors.Join(err, finishErr)
		}
		return &exitError{code: 2, err: err}
	}
	status.PolicyExitCode = exitCode

	if err := finishCIStatus(status, paths, getenv, true, planOnly); err != nil {
		return err
	}
	if exitCode == 0 {
		return nil
	}
	return &exitError{code: exitCode}
}

type ciPaths struct {
	outputDir        string
	reportPath       string
	summaryPath      string
	buildSummaryPath string
	commentPath      string
	statusPath       string
	evidencePath     string
	prPath           string
}

func ciOutputPaths(outputDir string) ciPaths {
	return ciPaths{
		outputDir:        outputDir,
		reportPath:       filepath.Join(outputDir, "report.json"),
		summaryPath:      filepath.Join(outputDir, "summary.md"),
		buildSummaryPath: filepath.Join(outputDir, "build-summary.md"),
		commentPath:      filepath.Join(outputDir, "comment.md"),
		statusPath:       filepath.Join(outputDir, "status.json"),
		evidencePath:     filepath.Join(outputDir, "evidence"),
		prPath:           filepath.Join(outputDir, "pr.txt"),
	}
}

func resolveDependencyPlan(ctx context.Context, options githubCIOptions, event githubPullRequestEvent, prNumber int) (dependencyPlan, ciStatus, bool, error) {
	eventName := strings.ToLower(strings.TrimSpace(options.getEnv("GITHUB_EVENT_NAME")))

	// Refuse pull_request_target from forks (untrusted fork changes must not drive privileged
	// review containers on a workflow that has base-repository secrets and write tokens).
	if eventName == "pull_request_target" {
		baseRepo := strings.TrimSpace(event.PullRequest.Base.Repo.FullName)
		headRepo := strings.TrimSpace(event.PullRequest.Head.Repo.FullName)
		if baseRepo == "" || headRepo == "" || !strings.EqualFold(baseRepo, headRepo) {
			msg := "Refusing to run Limier on a fork pull_request_target event because untrusted fork changes must not drive privileged review containers with base-repository secrets; trigger this workflow on pull_request instead."
			return dependencyPlan{}, skippedStatus("rerun", verdict.RecommendationRerun, msg, prNumber), false, errors.New(msg)
		}
	}

	overrideEcosystem := firstNonEmpty(options.ecosystem, options.getEnv("LIMIER_CI_ECOSYSTEM"))
	overridePackage := firstNonEmpty(options.packageName, options.getEnv("LIMIER_CI_PACKAGE"))
	overrideCurrent := firstNonEmpty(options.currentVersion, options.getEnv("LIMIER_CI_CURRENT"))
	overrideCandidate := firstNonEmpty(options.candidateVersion, options.getEnv("LIMIER_CI_CANDIDATE"))
	hasExplicitOverride := overrideEcosystem != "" || overridePackage != "" || overrideCurrent != "" || overrideCandidate != ""

	isPREvent := eventName == "pull_request" || eventName == "pull_request_target" ||
		event.PullRequest.Base.SHA != "" || event.PullRequest.Head.SHA != "" || event.PullRequest.Number != 0

	// B1: On pull request events, validate payload SHAs before applying flag/env precedence so
	// environment defaults such as LIMIER_CI_HEAD_REF=HEAD cannot mask a missing PR head SHA.
	if isPREvent && (strings.TrimSpace(event.PullRequest.Base.SHA) == "" || strings.TrimSpace(event.PullRequest.Head.SHA) == "") {
		msg := "Pull request event is missing pull_request.base.sha or pull_request.head.sha; cannot safely inspect the PR diff."
		return dependencyPlan{}, skippedStatus("rerun", verdict.RecommendationRerun, msg, prNumber), false, errors.New(msg)
	}

	baseRef := firstNonEmpty(
		options.baseRef,
		options.getEnv("LIMIER_CI_BASE_REF"),
		event.PullRequest.Base.SHA,
	)
	headRef := firstNonEmpty(
		options.headRef,
		options.getEnv("LIMIER_CI_HEAD_REF"),
		event.PullRequest.Head.SHA,
	)

	// B4: Never allow explicit single-package overrides to bypass PR/base-ref git diff inspection.
	if hasExplicitOverride && (baseRef != "" || isPREvent) {
		msg := "Explicit --ecosystem/--package/--current/--candidate overrides cannot be combined with pull request or --base-ref diff inspection; remove the overrides so Limier inspects the full PR diff."
		return dependencyPlan{}, skippedStatus("rerun", verdict.RecommendationRerun, msg, prNumber), false, errors.New(msg)
	}

	if hasExplicitOverride {
		return resolveSingleOverrideUpgrade(overrideEcosystem, overridePackage, overrideCurrent, overrideCandidate, prNumber)
	}

	if !isPREvent && baseRef != "" && headRef == "" {
		headRef = "HEAD"
	}

	if baseRef != "" {
		repoDir := firstNonEmpty(options.repoDir, options.getEnv("LIMIER_CI_REPO"), ".")
		if root, err := depdiff.ResolveRepoRoot(ctx, repoDir); err == nil {
			repoDir = root
		}
		policyPaths, exactPolicyPaths := guardedPolicyPaths(repoDir, options)
		return resolveGitDiffPlan(ctx, repoDir, baseRef, headRef, options.maxUpdates, prNumber, policyPaths, exactPolicyPaths)
	}

	// Non-PR context (for example push, merge_group, or workflow_dispatch without overrides or --base-ref).
	return dependencyPlan{}, skippedStatus("not_applicable", verdict.RecommendationGoodToGo, "No pull request or base ref context was provided, so Limier did not run.", prNumber), false, nil
}

func resolveSingleOverrideUpgrade(rawEcosystem string, rawPackage string, current string, candidate string, prNumber int) (dependencyPlan, ciStatus, bool, error) {
	ecosystem := normalizeEcosystem(rawEcosystem)
	if ecosystem == "" || rawPackage == "" || current == "" || candidate == "" {
		return dependencyPlan{}, skippedStatus("needs_review", verdict.RecommendationNeedsReview, "Dependency metadata override was incomplete; provide ecosystem, package, current, and candidate.", prNumber), false, nil
	}

	packages := dependencyNames(rawPackage)
	if len(packages) != 1 {
		return dependencyPlan{}, skippedStatus("needs_review", verdict.RecommendationNeedsReview, fmt.Sprintf("Limier override accepts exactly one dependency; got %d (%s).", len(packages), strings.Join(packages, ", ")), prNumber), false, nil
	}

	if _, err := adapters.Lookup(ecosystem); err != nil {
		return dependencyPlan{}, skippedStatus("needs_review", verdict.RecommendationNeedsReview, fmt.Sprintf("Ecosystem %q is not supported by this Limier integration.", rawEcosystem), prNumber), false, nil
	}

	return dependencyPlan{
		Source: "override",
		Upgrades: []dependencyUpgrade{{
			Ecosystem:        ecosystem,
			Package:          packages[0],
			CurrentVersion:   strings.TrimSpace(current),
			CandidateVersion: strings.TrimSpace(candidate),
		}},
	}, ciStatus{}, true, nil
}

func resolveGitDiffPlan(ctx context.Context, repoDir string, baseRef string, headRef string, maxUpdates int, prNumber int, policyPaths []string, exactPolicyPaths []string) (dependencyPlan, ciStatus, bool, error) {
	diffResult, err := depdiff.ExtractGitWithOptions(ctx, repoDir, baseRef, headRef, depdiff.ExtractOptions{
		PolicyPaths:      policyPaths,
		ExactPolicyPaths: exactPolicyPaths,
	})
	if err != nil {
		msg := fmt.Sprintf("Failed to inspect dependency changes in git diff (%s..%s): %v. Ensure both base and head commits are present in the checkout (for example fetch-depth: 0).", baseRef, headRef, err)
		return dependencyPlan{}, skippedStatus("rerun", verdict.RecommendationRerun, msg, prNumber), false, errors.New(msg)
	}

	plan := dependencyPlan{
		Source:   "git_diff",
		RepoDir:  repoDir,
		Removals: diffResult.Removals,
		Warnings: diffResult.Warnings,
		BaseSHA:  diffResult.BaseSHA,
		HeadSHA:  diffResult.HeadSHA,
	}
	for _, issue := range diffResult.Issues {
		plan.Issues = append(plan.Issues, issue.Message)
	}
	for _, u := range diffResult.Upgrades {
		if _, err := adapters.Lookup(u.Ecosystem); err != nil {
			plan.Issues = append(plan.Issues, fmt.Sprintf("ecosystem %q for %s (%s -> %s) is not supported by Limier", u.Ecosystem, u.Package, u.CurrentVersion, u.CandidateVersion))
			continue
		}
		plan.Upgrades = append(plan.Upgrades, dependencyUpgrade{
			Ecosystem:        u.Ecosystem,
			Package:          u.Package,
			CurrentVersion:   u.CurrentVersion,
			CandidateVersion: u.CandidateVersion,
			SourceFiles:      u.SourceFiles,
		})
	}

	if maxUpdates <= 0 {
		maxUpdates = defaultMaxCIUpdates
	}
	if len(plan.Upgrades) > maxUpdates {
		skipped := len(plan.Upgrades) - maxUpdates
		plan.Upgrades = plan.Upgrades[:maxUpdates]
		plan.Issues = append(plan.Issues, fmt.Sprintf("%d additional dependency upgrade(s) exceeded --max-updates=%d and require manual review", skipped, maxUpdates))
	}

	if len(plan.Upgrades) == 0 {
		if len(diffResult.DependencyFiles) == 0 && len(plan.Issues) == 0 {
			st := skippedStatus("not_applicable", verdict.RecommendationGoodToGo, "No dependency-relevant files changed in the git diff, so Limier did not run.", prNumber)
			st.DiscoverySource = "git_diff"
			st.Warnings = plan.Warnings
			return dependencyPlan{}, st, false, nil
		}
		if len(plan.Issues) > 0 {
			st := skippedStatus("needs_review", verdict.RecommendationNeedsReview, fmt.Sprintf("Dependency changes in the git diff require manual review: %s.", strings.Join(plan.Issues, "; ")), prNumber)
			st.DiscoverySource = "git_diff"
			st.Issues = plan.Issues
			st.Warnings = plan.Warnings
			return dependencyPlan{}, st, false, nil
		}
		if len(plan.Removals) > 0 {
			names := make([]string, 0, len(plan.Removals))
			for _, r := range plan.Removals {
				names = append(names, r.Ecosystem+":"+r.Package)
			}
			st := skippedStatus("needs_review", verdict.RecommendationNeedsReview, fmt.Sprintf("Only dependency removals were detected in the git diff (%s); review this update manually.", strings.Join(names, ", ")), prNumber)
			st.DiscoverySource = "git_diff"
			st.Warnings = plan.Warnings
			return dependencyPlan{}, st, false, nil
		}
		unverified := unverifiedDependencyFiles(diffResult.DependencyFiles, diffResult.BenignFiles)
		if len(unverified) == 0 {
			st := skippedStatus("not_applicable", verdict.RecommendationGoodToGo, fmt.Sprintf("Only non-dependency changes were detected in dependency files (%s), so Limier did not run.", strings.Join(diffResult.DependencyFiles, ", ")), prNumber)
			st.DiscoverySource = "git_diff"
			st.Warnings = plan.Warnings
			return dependencyPlan{}, st, false, nil
		}
		st := skippedStatus("needs_review", verdict.RecommendationNeedsReview, fmt.Sprintf("Dependency-relevant files changed (%s), but no comparable package version upgrades were detected in the git diff; review this update manually.", strings.Join(unverified, ", ")), prNumber)
		st.DiscoverySource = "git_diff"
		st.Warnings = plan.Warnings
		return dependencyPlan{}, st, false, nil
	}

	return plan, ciStatus{}, true, nil
}

func unverifiedDependencyFiles(dependencyFiles []string, benignFiles []string) []string {
	if len(dependencyFiles) == 0 {
		return nil
	}
	benign := make(map[string]struct{}, len(benignFiles))
	for _, f := range benignFiles {
		benign[f] = struct{}{}
	}
	var out []string
	for _, f := range dependencyFiles {
		if _, ok := benign[f]; !ok {
			out = append(out, f)
		}
	}
	return out
}

func worstRecommendation(a verdict.Recommendation, b verdict.Recommendation) verdict.Recommendation {
	rank := func(r verdict.Recommendation) int {
		switch r {
		case verdict.RecommendationBlock:
			return 4
		case verdict.RecommendationRerun:
			return 3
		case verdict.RecommendationNeedsReview:
			return 2
		case verdict.RecommendationGoodToGo:
			return 1
		default:
			return 3
		}
	}
	if rank(b) > rank(a) {
		return b
	}
	return a
}

func hasCustomFixtureOrScenario(options githubCIOptions) bool {
	isCustom := func(val string) bool {
		trimmed := strings.TrimSpace(val)
		return trimmed != "" && !strings.HasPrefix(strings.ToLower(trimmed), "preset:")
	}
	return isCustom(options.fixturePath) || isCustom(options.scenarioPath)
}

func guardedPolicyPaths(repoDir string, options githubCIOptions) ([]string, []string) {
	seenPolicy := map[string]struct{}{}
	seenExact := map[string]struct{}{}
	var policyOut []string
	var exactOut []string

	inputs := []struct {
		raw       string
		allowRoot bool
	}{
		{raw: options.rulesPath, allowRoot: false},
		{raw: options.scenarioPath, allowRoot: false},
		{raw: options.fixturePath, allowRoot: true},
	}

	for _, in := range inputs {
		policies, exacts := resolveGuardedRepoPaths(repoDir, in.raw, in.allowRoot)
		for _, rel := range policies {
			if _, ok := seenPolicy[rel]; ok {
				continue
			}
			seenPolicy[rel] = struct{}{}
			policyOut = append(policyOut, rel)
		}
		for _, exact := range exacts {
			if _, ok := seenExact[exact]; ok {
				continue
			}
			seenExact[exact] = struct{}{}
			exactOut = append(exactOut, exact)
		}
	}
	return policyOut, exactOut
}

func resolveGuardedRepoPaths(repoDir string, rawPath string, allowRoot bool) ([]string, []string) {
	trimmed := strings.TrimSpace(rawPath)
	if trimmed == "" || strings.HasPrefix(strings.ToLower(trimmed), "preset:") {
		return nil, nil
	}
	if strings.TrimSpace(repoDir) == "" {
		repoDir = "."
	}
	absRepo, err := filepath.Abs(repoDir)
	if err != nil {
		return nil, nil
	}
	absTarget, err := filepath.Abs(trimmed)
	if err != nil {
		return nil, nil
	}
	evalRepo := resolveExistingPath(absRepo)

	var policyOut []string
	var exactOut []string
	seenPolicy := map[string]struct{}{}
	seenExact := map[string]struct{}{}

	addExact := func(slashPath string) {
		if slashPath == "" || slashPath == "." {
			return
		}
		if _, ok := seenExact[slashPath]; ok {
			return
		}
		seenExact[slashPath] = struct{}{}
		exactOut = append(exactOut, slashPath)
	}

	addPolicyRel := func(rel string) {
		if rel == "" || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
			return
		}
		if rel == "." && !allowRoot {
			return
		}
		slashRel := filepath.ToSlash(rel)
		if _, ok := seenPolicy[slashRel]; !ok {
			seenPolicy[slashRel] = struct{}{}
			policyOut = append(policyOut, slashRel)
		}
		if slashRel == "." {
			return
		}
		// Record every strict ancestor path as an exact-match policy guard.
		// Normal directories never appear in git diff, so exact ancestor matches
		// catch symlink or submodule retargeting without flagging sibling files.
		parts := strings.Split(slashRel, "/")
		for i := 1; i < len(parts); i++ {
			addExact(strings.Join(parts[:i], "/"))
		}
	}

	addIfWithin := func(root string, target string) (string, bool) {
		rel, err := filepath.Rel(root, target)
		if err != nil {
			return "", false
		}
		if rel == "" || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
			return "", false
		}
		if rel == "." && !allowRoot {
			return "", false
		}
		addPolicyRel(rel)
		return filepath.ToSlash(rel), true
	}

	rawRel, foundRaw := addIfWithin(absRepo, absTarget)
	if !foundRaw {
		// Handle symlinked OS temp/workspace prefixes (for example /var -> /private/var
		// on macOS) without expanding symlinks that live inside the repository itself.
		if matchedRel, ok := relativePathViaCanonicalRepoRoot(evalRepo, absTarget, allowRoot); ok {
			addPolicyRel(matchedRel)
			rawRel = matchedRel
			foundRaw = true
		}
	}

	// Walk intermediate symlinks inside the repository so chained symlink ancestors
	// (for example a -> mid, mid/b -> target) are all guarded.
	if foundRaw && rawRel != "." {
		walkInRepoSymlinkAncestors(evalRepo, rawRel, addPolicyRel, 0)
	}

	evalTarget := resolveExistingPath(absTarget)
	addIfWithin(evalRepo, evalTarget)

	return policyOut, exactOut
}

func relativePathViaCanonicalRepoRoot(evalRepo string, absTarget string, allowRoot bool) (string, bool) {
	current := filepath.Clean(absTarget)
	for {
		if resolveExistingPath(current) == evalRepo {
			rel, err := filepath.Rel(current, absTarget)
			if err != nil {
				return "", false
			}
			if rel == "" || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
				return "", false
			}
			if rel == "." && !allowRoot {
				return "", false
			}
			return filepath.ToSlash(rel), true
		}
		parent := filepath.Dir(current)
		if parent == current {
			return "", false
		}
		current = parent
	}
}

func walkInRepoSymlinkAncestors(evalRepo string, slashRel string, addPolicyRel func(string), depth int) {
	if depth >= 16 || slashRel == "" || slashRel == "." {
		return
	}
	parts := strings.Split(slashRel, "/")
	for i := 0; i < len(parts); i++ {
		prefixAbs := filepath.Join(evalRepo, filepath.FromSlash(strings.Join(parts[:i+1], "/")))
		info, err := os.Lstat(prefixAbs)
		if err != nil {
			return
		}
		if info.Mode()&os.ModeSymlink == 0 {
			continue
		}
		linkTarget, err := os.Readlink(prefixAbs)
		if err != nil {
			return
		}
		resolvedPrefix := linkTarget
		if !filepath.IsAbs(resolvedPrefix) {
			resolvedPrefix = filepath.Join(filepath.Dir(prefixAbs), resolvedPrefix)
		}
		resolvedPrefix = filepath.Clean(resolvedPrefix)
		candidate := resolvedPrefix
		if i+1 < len(parts) {
			candidate = filepath.Join(resolvedPrefix, filepath.FromSlash(strings.Join(parts[i+1:], "/")))
		}
		rel, err := filepath.Rel(evalRepo, candidate)
		if err != nil || rel == "" || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
			return
		}
		addPolicyRel(rel)
		if rel != "." {
			walkInRepoSymlinkAncestors(evalRepo, filepath.ToSlash(rel), addPolicyRel, depth+1)
		}
		return
	}
}

func resolveExistingPath(target string) string {
	cleaned := filepath.Clean(target)
	current := cleaned
	var missing []string
	for {
		resolved, err := filepath.EvalSymlinks(current)
		if err == nil {
			for i := len(missing) - 1; i >= 0; i-- {
				resolved = filepath.Join(resolved, missing[i])
			}
			return filepath.Clean(resolved)
		}
		if !os.IsNotExist(err) {
			return cleaned
		}
		parent := filepath.Dir(current)
		if parent == current {
			return cleaned
		}
		missing = append(missing, filepath.Base(current))
		current = parent
	}
}

func resolveTrustedCIRules(ctx context.Context, options githubCIOptions, plan *dependencyPlan) (string, func(), error) {
	noop := func() {}
	trimmed := strings.TrimSpace(options.rulesPath)
	if trimmed == "" || strings.HasPrefix(strings.ToLower(trimmed), "preset:") {
		return options.rulesPath, noop, nil
	}
	if plan == nil || plan.Source != "git_diff" || strings.TrimSpace(plan.BaseSHA) == "" {
		return options.rulesPath, noop, nil
	}

	relPaths, _ := resolveGuardedRepoPaths(plan.RepoDir, trimmed, false)
	if len(relPaths) == 0 {
		// Rules path lives outside the repository checkout (e.g. runner-provided org policy).
		return options.rulesPath, noop, nil
	}

	relPath := relPaths[0]
	data, exists, err := depdiff.ReadGitRegularFile(ctx, plan.RepoDir, plan.BaseSHA, relPath)
	if err != nil {
		return "", noop, fmt.Errorf("load trusted rules %q from base commit %s: %w", relPath, shortSHA(plan.BaseSHA), err)
	}
	if !exists {
		warn := fmt.Sprintf("Configured rules file %q does not exist at base commit %s; using preset:default instead of PR checkout rules.", relPath, shortSHA(plan.BaseSHA))
		plan.Warnings = append(plan.Warnings, warn)
		issue := fmt.Sprintf("configured rules file %q does not exist at base commit %s and requires manual review", relPath, shortSHA(plan.BaseSHA))
		hasPolicyIssue := false
		for _, existing := range plan.Issues {
			if strings.Contains(existing, relPath) {
				hasPolicyIssue = true
				break
			}
		}
		if !hasPolicyIssue {
			plan.Issues = append(plan.Issues, issue)
		}
		return "preset:default", noop, nil
	}

	tmpFile, err := os.CreateTemp("", "limier-base-rules-*.yml")
	if err != nil {
		return "", noop, fmt.Errorf("materialize trusted base rules %q: %w", relPath, err)
	}
	tmpPath := tmpFile.Name()
	if _, err := tmpFile.Write(data); err != nil {
		_ = tmpFile.Close()
		_ = os.Remove(tmpPath)
		return "", noop, fmt.Errorf("write trusted base rules %q: %w", tmpPath, err)
	}
	if err := tmpFile.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return "", noop, fmt.Errorf("close trusted base rules %q: %w", tmpPath, err)
	}

	return tmpPath, func() { _ = os.Remove(tmpPath) }, nil
}

func shortSHA(sha string) string {
	trimmed := strings.TrimSpace(sha)
	if len(trimmed) > 12 {
		return trimmed[:12]
	}
	return trimmed
}

func distinctEcosystemCount(upgrades []dependencyUpgrade) int {
	seen := map[string]struct{}{}
	for _, u := range upgrades {
		seen[u.Ecosystem] = struct{}{}
	}
	return len(seen)
}

func sanitizeCIPathSegment(value string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(value) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			b.WriteRune(r)
		default:
			b.WriteByte('-')
		}
	}
	out := strings.Trim(b.String(), "-")
	if out == "" {
		return "package"
	}
	return out
}

func renderMultiUpgradeMarkdown(title string, plan dependencyPlan, evaluated []evaluatedUpgrade, overallRec verdict.Recommendation, exitCode int) string {
	var lines []string
	lines = append(lines, title, "")
	lines = append(lines, fmt.Sprintf("- Discovery source: `%s`", plan.Source))
	lines = append(lines, fmt.Sprintf("- Reviewed upgrades: `%d`", len(evaluated)))
	lines = append(lines, fmt.Sprintf("- Operator recommendation: `%s`", overallRec))
	lines = append(lines, fmt.Sprintf("- Exit code: `%d`", exitCode))
	lines = append(lines, "")
	lines = append(lines, "### Dependency Reviews", "")
	lines = append(lines, "| Ecosystem | Package | Version | Verdict | Recommendation | Findings |")
	lines = append(lines, "| --- | --- | --- | --- | --- | --- |")
	for _, item := range evaluated {
		st := item.status
		verdictVal := st.TechnicalVerdict
		if verdictVal == "" {
			verdictVal = "unavailable"
		}
		lines = append(lines, fmt.Sprintf("| `%s` | `%s` | `%s` -> `%s` | `%s` | `%s` | %d |",
			st.Ecosystem, st.Package, st.CurrentVersion, st.CandidateVersion, verdictVal, st.OperatorRecommendation, st.FindingCount))
	}

	var detailLines []string
	for _, item := range evaluated {
		if item.status.OperatorRecommendation == string(verdict.RecommendationGoodToGo) {
			continue
		}
		header := fmt.Sprintf("- **%s `%s` (`%s` -> `%s`)**: `%s`",
			report.SanitizeMarkdownLine(item.status.Ecosystem),
			report.SanitizeMarkdownLine(item.status.Package),
			report.SanitizeMarkdownLine(item.status.CurrentVersion),
			report.SanitizeMarkdownLine(item.status.CandidateVersion),
			report.SanitizeMarkdownLine(item.status.OperatorRecommendation),
		)
		if item.status.Message != "" {
			header += " — " + report.SanitizeMarkdownLine(item.status.Message)
		}
		detailLines = append(detailLines, header)
		if item.report != nil {
			if item.report.Diagnostic != nil && strings.TrimSpace(item.report.Diagnostic.SuggestedAction) != "" {
				detailLines = append(detailLines, "  - Suggested action: "+report.SanitizeMarkdownLine(strings.TrimSpace(item.report.Diagnostic.SuggestedAction)))
			}
			limit := len(item.report.Findings)
			if limit > 3 {
				limit = 3
			}
			for _, f := range item.report.Findings[:limit] {
				detailLines = append(detailLines, "  - "+report.DisplayFinding(f))
			}
			if len(item.report.Findings) > limit {
				detailLines = append(detailLines, fmt.Sprintf("  - %d more finding(s) in `%s`.", len(item.report.Findings)-limit, report.SanitizeMarkdownLine(item.status.ReportPath)))
			}
			for _, hit := range item.report.RuleHits {
				detailLines = append(detailLines, "  "+hit.FormatLine())
			}
		}
	}
	if len(detailLines) > 0 {
		lines = append(lines, "", "### Attention Required", "")
		lines = append(lines, detailLines...)
	}

	if len(plan.Issues) > 0 {
		lines = append(lines, "", "### Manual Review Items", "")
		for _, issue := range plan.Issues {
			lines = append(lines, "- "+report.SanitizeMarkdownLine(issue))
		}
	}

	if len(plan.Removals) > 0 {
		lines = append(lines, "", strings.TrimRight(formatRemovalsMarkdown(plan.Removals), "\n"))
	}

	if len(plan.Warnings) > 0 {
		lines = append(lines, "", strings.TrimRight(formatWarningsMarkdown(plan.Warnings), "\n"))
	}

	lines = append(lines, "")
	return strings.Join(lines, "\n")
}

func skippedStatus(status string, recommendation verdict.Recommendation, message string, prNumber int) ciStatus {
	return ciStatus{
		Status:                 status,
		OperatorRecommendation: string(recommendation),
		Message:                message,
		PRNumber:               prNumber,
	}
}

func normalizeEcosystem(value string) string {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "npm", "npm_and_yarn":
		return "npm"
	case "pip", "pip-compile", "pipenv", "poetry", "uv":
		return "pip"
	case "cargo":
		return "cargo"
	default:
		return strings.ToLower(strings.TrimSpace(value))
	}
}

func dependencyNames(value string) []string {
	var names []string
	for _, part := range strings.Split(value, ",") {
		name := strings.TrimSpace(part)
		if name != "" {
			names = append(names, name)
		}
	}
	return names
}

func writeRenderedCIOutputs(runReport report.Report, removals []depdiff.Removal, warnings []string, paths ciPaths) error {
	buildSummary, err := render.Render(runReport, render.FormatBuildSummary)
	if err != nil {
		return fmt.Errorf("render build summary: %w", err)
	}
	comment, err := render.Render(runReport, render.FormatGitHubComment)
	if err != nil {
		return fmt.Errorf("render GitHub comment: %w", err)
	}
	var extraBlocks []string
	if len(removals) > 0 {
		extraBlocks = append(extraBlocks, formatRemovalsMarkdown(removals))
	}
	if len(warnings) > 0 {
		extraBlocks = append(extraBlocks, formatWarningsMarkdown(warnings))
	}
	if len(extraBlocks) > 0 {
		extra := strings.Join(extraBlocks, "\n")
		buildSummary = strings.TrimRight(buildSummary, "\n") + "\n\n" + extra
		comment = strings.TrimRight(comment, "\n") + "\n\n" + extra
		if existingSummary, readErr := os.ReadFile(paths.summaryPath); readErr == nil {
			updatedSummary := strings.TrimRight(string(existingSummary), "\n") + "\n\n" + extra
			if err := writeCommandOutput(paths.summaryPath, updatedSummary); err != nil {
				return err
			}
		}
	}
	if err := writeCommandOutput(paths.buildSummaryPath, buildSummary); err != nil {
		return err
	}
	if err := writeCommandOutput(paths.commentPath, comment); err != nil {
		return err
	}
	return nil
}

func formatRemovalsMarkdown(removals []depdiff.Removal) string {
	var lines []string
	lines = append(lines, "### Removed Dependencies", "")
	for _, r := range removals {
		eco := report.SanitizeMarkdownLine(r.Ecosystem)
		pkg := report.SanitizeMarkdownLine(r.Package)
		file := report.SanitizeMarkdownLine(r.File)
		if r.Version != "" {
			ver := report.SanitizeMarkdownLine(r.Version)
			lines = append(lines, fmt.Sprintf("- `%s` `%s` (`%s`, `%s`)", eco, pkg, ver, file))
		} else {
			lines = append(lines, fmt.Sprintf("- `%s` `%s` (`%s`)", eco, pkg, file))
		}
	}
	lines = append(lines, "")
	return strings.Join(lines, "\n")
}

func formatWarningsMarkdown(warnings []string) string {
	var lines []string
	lines = append(lines, "### Warnings", "")
	for _, w := range warnings {
		lines = append(lines, "- "+report.SanitizeMarkdownLine(w))
	}
	lines = append(lines, "")
	return strings.Join(lines, "\n")
}

func finishCIStatus(status ciStatus, paths ciPaths, getenv func(string) string, overwriteMarkdown bool, emitNeedsRunFalse bool) error {
	status.StatusPath = paths.statusPath
	if status.BuildSummaryPath == "" {
		status.BuildSummaryPath = paths.buildSummaryPath
	}
	if status.CommentPath == "" {
		status.CommentPath = paths.commentPath
	}
	if status.SummaryPath == "" {
		status.SummaryPath = paths.summaryPath
	}

	if status.PRNumber != 0 {
		if err := os.WriteFile(paths.prPath, []byte(strconv.Itoa(status.PRNumber)+"\n"), 0o644); err != nil {
			return &exitError{code: 2, err: fmt.Errorf("write PR number: %w", err)}
		}
	} else {
		_ = os.Remove(paths.prPath)
	}

	fallback := skippedMarkdown(status)
	for _, target := range []string{paths.buildSummaryPath, paths.summaryPath, paths.commentPath} {
		if !overwriteMarkdown {
			if _, err := os.Stat(target); err == nil {
				continue
			}
		}
		if err := writeCommandOutput(target, fallback); err != nil {
			return &exitError{code: 2, err: err}
		}
	}

	data, err := json.MarshalIndent(status, "", "  ")
	if err != nil {
		return &exitError{code: 2, err: fmt.Errorf("encode CI status: %w", err)}
	}
	data = append(data, '\n')
	if err := os.WriteFile(paths.statusPath, data, 0o644); err != nil {
		return &exitError{code: 2, err: fmt.Errorf("write CI status: %w", err)}
	}

	if err := writeGitHubStepOutputs(status, getenv, emitNeedsRunFalse); err != nil {
		return &exitError{code: 2, err: err}
	}

	return nil
}

func skippedMarkdown(status ciStatus) string {
	var lines []string
	lines = append(lines, "# Limier Build Summary", "")
	lines = append(lines, fmt.Sprintf("- Status: `%s`", report.SanitizeMarkdownLine(status.Status)))
	lines = append(lines, fmt.Sprintf("- Operator recommendation: `%s`", report.SanitizeMarkdownLine(status.OperatorRecommendation)))
	if strings.TrimSpace(status.Message) != "" {
		lines = append(lines, fmt.Sprintf("- Why: %s", report.SanitizeMarkdownLine(status.Message)))
	}
	if len(status.Issues) > 0 {
		lines = append(lines, "", "### Manual Review Items", "")
		for _, issue := range status.Issues {
			lines = append(lines, "- "+report.SanitizeMarkdownLine(issue))
		}
	}
	if len(status.Warnings) > 0 {
		lines = append(lines, "", strings.TrimRight(formatWarningsMarkdown(status.Warnings), "\n"))
	}
	lines = append(lines, "")
	return strings.Join(lines, "\n")
}

func sanitizeGitHubOutput(value string) string {
	value = strings.ReplaceAll(value, "\r", " ")
	value = strings.ReplaceAll(value, "\n", " ")
	return value
}

func writeGitHubPlanOutputs(plan dependencyPlan, getenv func(string) string) error {
	if getenv == nil {
		getenv = os.Getenv
	}
	outputPath := strings.TrimSpace(getenv("GITHUB_OUTPUT"))
	if outputPath == "" {
		return nil
	}

	lines := []string{
		"needs-run=true",
		"resolved-base-sha=" + sanitizeGitHubOutput(plan.BaseSHA),
		"resolved-head-sha=" + sanitizeGitHubOutput(plan.HeadSHA),
		"planned-upgrades=" + strconv.Itoa(len(plan.Upgrades)),
		"discovery-source=" + sanitizeGitHubOutput(plan.Source),
	}

	file, err := os.OpenFile(outputPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return fmt.Errorf("open GITHUB_OUTPUT %q: %w", outputPath, err)
	}
	if _, err := file.WriteString(strings.Join(lines, "\n") + "\n"); err != nil {
		_ = file.Close()
		return err
	}
	return file.Close()
}

func writeGitHubStepOutputs(status ciStatus, getenv func(string) string, emitNeedsRunFalse bool) error {
	if getenv == nil {
		getenv = os.Getenv
	}
	outputPath := strings.TrimSpace(getenv("GITHUB_OUTPUT"))
	if outputPath == "" {
		return nil
	}

	var lines []string
	if emitNeedsRunFalse {
		lines = append(lines, "needs-run=false")
	}
	lines = append(lines,
		"status="+sanitizeGitHubOutput(status.Status),
		"operator-recommendation="+sanitizeGitHubOutput(status.OperatorRecommendation),
		"report-path="+sanitizeGitHubOutput(status.ReportPath),
		"summary-path="+sanitizeGitHubOutput(status.SummaryPath),
		"build-summary-path="+sanitizeGitHubOutput(status.BuildSummaryPath),
		"comment-path="+sanitizeGitHubOutput(status.CommentPath),
		"status-path="+sanitizeGitHubOutput(status.StatusPath),
		"policy-exit-code="+strconv.Itoa(status.PolicyExitCode),
	)

	file, err := os.OpenFile(outputPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return fmt.Errorf("open GITHUB_OUTPUT %q: %w", outputPath, err)
	}

	if _, err := file.WriteString(strings.Join(lines, "\n") + "\n"); err != nil {
		_ = file.Close()
		return err
	}
	return file.Close()
}

func pullRequestNumberFromEvent(event githubPullRequestEvent, eventName string) int {
	if event.PullRequest.Number != 0 {
		return event.PullRequest.Number
	}
	normalized := strings.ToLower(strings.TrimSpace(eventName))
	if normalized == "pull_request" || normalized == "pull_request_target" {
		return event.Number
	}
	return 0
}

type githubPullRequestEvent struct {
	Number      int `json:"number"`
	PullRequest struct {
		Number int `json:"number"`
		Base   struct {
			SHA  string `json:"sha"`
			Repo struct {
				FullName string `json:"full_name"`
			} `json:"repo"`
		} `json:"base"`
		Head struct {
			SHA  string `json:"sha"`
			Repo struct {
				FullName string `json:"full_name"`
			} `json:"repo"`
		} `json:"head"`
	} `json:"pull_request"`
}

func readGitHubPullRequestEvent(getenv func(string) string) githubPullRequestEvent {
	if getenv == nil {
		getenv = os.Getenv
	}

	eventPath := strings.TrimSpace(getenv("GITHUB_EVENT_PATH"))
	if eventPath == "" {
		return githubPullRequestEvent{}
	}

	data, err := os.ReadFile(eventPath)
	if err != nil {
		return githubPullRequestEvent{}
	}

	var event githubPullRequestEvent
	if err := json.Unmarshal(data, &event); err != nil {
		return githubPullRequestEvent{}
	}

	return event
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return strings.TrimSpace(value)
		}
	}
	return ""
}
