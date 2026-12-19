package limier

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/room215/limier/internal/adapter"
	"github.com/room215/limier/internal/adapters"
	"github.com/room215/limier/internal/analysis"
	"github.com/room215/limier/internal/collector"
	"github.com/room215/limier/internal/env/docker"
	"github.com/room215/limier/internal/fsutil"
	"github.com/room215/limier/internal/report"
	"github.com/room215/limier/internal/rules"
	"github.com/room215/limier/internal/scenario"
	"github.com/room215/limier/internal/verdict"
)

type Options struct {
	LimierVersion    string
	Ecosystem        string
	PackageName      string
	CurrentVersion   string
	CandidateVersion string
	FixturePath      string
	ScenarioPath     string
	RulesPath        string
	EvidencePath     string
	TelemetryMode    string
	// DenyMounts rejects scenarios that declare host mounts. CI sets it because the
	// scenario file can come from the pull request under review.
	DenyMounts bool
}

type Result struct {
	Report report.Report
}

func Run(ctx context.Context, options Options) Result {
	runReport := report.Report{
		SchemaVersion:          report.SchemaVersion,
		LimierVersion:          options.LimierVersion,
		GeneratedAt:            time.Now().UTC(),
		TechnicalVerdict:       verdict.TechnicalInconclusive,
		OperatorRecommendation: verdict.RecommendationRerun,
		ExitCode:               verdict.ExitCode(verdict.RecommendationRerun),
	}

	normalized, err := normalizeOptions(options)
	if err != nil {
		return resultWithDiagnostic(runReport, report.NewDiagnostic(
			report.DiagnosticCategoryInput,
			"input_invalid",
			err.Error(),
			"Fix the CLI inputs and rerun Limier.",
		))
	}

	runReport.Input = report.Input{
		Ecosystem:        normalized.Ecosystem,
		Package:          normalized.PackageName,
		CurrentVersion:   normalized.CurrentVersion,
		CandidateVersion: normalized.CandidateVersion,
		FixturePath:      normalized.FixturePath,
		ScenarioPath:     normalized.ScenarioPath,
		RulesPath:        normalized.RulesPath,
	}
	runReport.Evidence = report.Evidence{RootPath: normalized.EvidencePath}

	manifest, err := scenario.Load(normalized.ScenarioPath)
	if err != nil {
		return resultWithDiagnostic(runReport, classifyLoadDiagnostic("scenario", normalized.ScenarioPath, err))
	}
	if options.DenyMounts && len(manifest.Mounts) > 0 {
		return resultWithDiagnostic(runReport, report.NewDiagnostic(
			report.DiagnosticCategoryInput,
			"scenario_mounts_denied",
			fmt.Sprintf("scenario %q declares host mounts, which limier ci github does not allow", normalized.ScenarioPath),
			"Remove mounts from the scenario, or run it with limier run on a trusted machine.",
			normalized.ScenarioPath,
		))
	}

	telemetryMode, err := resolveTelemetryMode(manifest.Telemetry.Mode, normalized.TelemetryMode)
	if err != nil {
		runReport.Telemetry.Mode = strings.TrimSpace(normalized.TelemetryMode)
		return resultWithDiagnostic(runReport, report.NewDiagnostic(
			report.DiagnosticCategoryInput,
			"telemetry_mode_invalid",
			err.Error(),
			"Use required or off for --telemetry-mode, then rerun Limier.",
		))
	}
	manifest.Telemetry.Mode = telemetryMode
	runReport.Telemetry.Mode = string(telemetryMode)
	if telemetryMode == scenario.TelemetryModeOff {
		runReport.Telemetry.Status = report.TelemetryStatusDisabled
	}

	ruleSet, err := rules.Load(normalized.RulesPath)
	if err != nil {
		return resultWithDiagnostic(runReport, classifyLoadDiagnostic("rules", normalized.RulesPath, err))
	}

	adapter, err := adapters.Lookup(normalized.Ecosystem)
	if err != nil {
		return resultWithDiagnostic(runReport, report.NewDiagnostic(
			report.DiagnosticCategoryInput,
			"unsupported_ecosystem",
			err.Error(),
			fmt.Sprintf("Choose one of the supported ecosystem adapters (%s) and rerun Limier.", strings.Join(adapters.Supported(), ", ")),
		))
	}
	runReport.Input.Ecosystem = adapter.Ecosystem()

	selectedImage := manifest.Image
	if strings.TrimSpace(selectedImage) == "" {
		selectedImage = adapter.DefaultImage()
	}

	runReport.Scenario = report.ScenarioIdentity{
		Name:    manifest.Name,
		Path:    normalized.ScenarioPath,
		Repeats: manifest.Repeats,
		Image:   selectedImage,
		Workdir: manifest.Workdir,
		Steps:   manifest.StepNames(),
	}
	runReport.Rules = report.RulesIdentity{
		Path:           normalized.RulesPath,
		HardBlockCount: len(ruleSet.HardBlock),
		ReviewCount:    len(ruleSet.Review),
		SuppressCount:  len(ruleSet.Suppress),
	}

	if err := os.MkdirAll(normalized.EvidencePath, 0o755); err != nil {
		return resultWithDiagnostic(runReport, report.NewDiagnostic(
			report.DiagnosticCategoryInternal,
			"evidence_directory_create_failed",
			fmt.Sprintf("create evidence directory %q: %v", normalized.EvidencePath, err),
			"Fix the evidence output path or permissions and rerun Limier.",
			normalized.EvidencePath,
		))
	}

	var collectorFactory collector.Factory
	if telemetryMode == scenario.TelemetryModeRequired {
		collectorFactory = collector.NewFactory()
	}
	manager := docker.NewManager("docker")
	mounts := resolveMounts(filepath.Dir(normalized.ScenarioPath), manifest.Mounts)

	baseline, candidate, evidenceFiles, diagnostic := executeSides(ctx,
		sideRequest{
			Name:             "baseline",
			Version:          normalized.CurrentVersion,
			FixturePath:      normalized.FixturePath,
			PackageName:      normalized.PackageName,
			Scenario:         manifest,
			Image:            selectedImage,
			EvidenceRoot:     normalized.EvidencePath,
			Mounts:           mounts,
			Adapter:          adapter,
			CollectorFactory: collectorFactory,
			Manager:          manager,
		},
		sideRequest{
			Name:             "candidate",
			Version:          normalized.CandidateVersion,
			FixturePath:      normalized.FixturePath,
			PackageName:      normalized.PackageName,
			Scenario:         manifest,
			Image:            selectedImage,
			EvidenceRoot:     normalized.EvidencePath,
			Mounts:           mounts,
			Adapter:          adapter,
			CollectorFactory: collectorFactory,
			Manager:          manager,
		},
	)

	runReport.Baseline = baseline
	runReport.Candidate = candidate
	runReport.Evidence.Files = append(runReport.Evidence.Files, evidenceFiles...)
	sort.Strings(runReport.Evidence.Files)
	if diagnostic != nil {
		return resultWithDiagnostic(runReport, diagnostic)
	}
	if telemetryMode == scenario.TelemetryModeRequired {
		runReport.Telemetry.Status = report.TelemetryStatusActive
		runReport.Telemetry.Sensors = collector.DefaultSensors()
	}

	evaluation := analysis.Evaluate(baseline, candidate, manifest.Success.ExitCode, ruleSet)
	runReport.Findings = evaluation.Findings
	runReport.RuleHits = evaluation.RuleHits
	runReport.TechnicalVerdict = evaluation.TechnicalVerdict
	runReport.OperatorRecommendation = evaluation.OperatorRecommendation
	runReport.ExitCode = verdict.ExitCode(evaluation.OperatorRecommendation)
	runReport.Diagnostic = evaluation.Diagnostic
	applyTelemetryCoverage(&runReport)

	return Result{Report: runReport}
}

func resultWithDiagnostic(runReport report.Report, diagnostic *report.Diagnostic) Result {
	runReport.Diagnostic = diagnostic
	if diagnostic != nil && strings.HasSuffix(diagnostic.Code, "_telemetry_capture_failed") {
		runReport.Telemetry.Status = report.TelemetryStatusFailed
		runReport.Telemetry.Sensors = nil
	}
	return Result{Report: runReport}
}

func resolveTelemetryMode(configured scenario.TelemetryMode, override string) (scenario.TelemetryMode, error) {
	if strings.TrimSpace(override) == "" {
		return configured, nil
	}

	mode, err := scenario.ParseTelemetryMode(override)
	if err != nil {
		return "", fmt.Errorf("invalid --telemetry-mode %q: %w", override, err)
	}
	return mode, nil
}

func applyTelemetryCoverage(runReport *report.Report) {
	if runReport == nil || runReport.Telemetry.Status != report.TelemetryStatusDisabled {
		return
	}

	runReport.Findings = append(runReport.Findings, report.Finding{
		ID:      fmt.Sprintf("finding-%d", len(runReport.Findings)+1),
		Kind:    "telemetry_coverage_incomplete",
		Message: "Kernel-level telemetry was disabled for this comparison.",
	})
	if runReport.OperatorRecommendation == verdict.RecommendationGoodToGo {
		runReport.OperatorRecommendation = verdict.RecommendationNeedsReview
		runReport.ExitCode = verdict.ExitCode(verdict.RecommendationNeedsReview)
	}
}

type normalizedOptions struct {
	LimierVersion    string
	Ecosystem        string
	PackageName      string
	CurrentVersion   string
	CandidateVersion string
	FixturePath      string
	ScenarioPath     string
	RulesPath        string
	EvidencePath     string
	TelemetryMode    string
}

func normalizeOptions(options Options) (normalizedOptions, error) {
	var problems []string

	required := []struct {
		flag  string
		value string
	}{
		{flag: "--ecosystem", value: options.Ecosystem},
		{flag: "--package", value: options.PackageName},
		{flag: "--current", value: options.CurrentVersion},
		{flag: "--candidate", value: options.CandidateVersion},
		{flag: "--fixture", value: options.FixturePath},
		{flag: "--scenario", value: options.ScenarioPath},
		{flag: "--rules", value: options.RulesPath},
		{flag: "--evidence", value: options.EvidencePath},
	}

	for _, item := range required {
		if strings.TrimSpace(item.value) == "" {
			problems = append(problems, item.flag+" is required")
		}
	}

	if len(problems) > 0 {
		return normalizedOptions{}, fmt.Errorf("%s", strings.Join(problems, "; "))
	}

	fixturePath, err := filepath.Abs(options.FixturePath)
	if err != nil {
		return normalizedOptions{}, fmt.Errorf("resolve fixture path: %w", err)
	}

	fixtureInfo, err := os.Stat(fixturePath)
	if err != nil {
		return normalizedOptions{}, fmt.Errorf("stat fixture path %q: %w", fixturePath, err)
	}

	if !fixtureInfo.IsDir() {
		return normalizedOptions{}, fmt.Errorf("fixture path %q must be a directory", fixturePath)
	}

	scenarioPath, err := filepath.Abs(options.ScenarioPath)
	if err != nil {
		return normalizedOptions{}, fmt.Errorf("resolve scenario path: %w", err)
	}

	rulesPath, err := filepath.Abs(options.RulesPath)
	if err != nil {
		return normalizedOptions{}, fmt.Errorf("resolve rules path: %w", err)
	}

	evidencePath, err := filepath.Abs(options.EvidencePath)
	if err != nil {
		return normalizedOptions{}, fmt.Errorf("resolve evidence path: %w", err)
	}

	return normalizedOptions{
		LimierVersion:    options.LimierVersion,
		Ecosystem:        options.Ecosystem,
		PackageName:      options.PackageName,
		CurrentVersion:   options.CurrentVersion,
		CandidateVersion: options.CandidateVersion,
		FixturePath:      fixturePath,
		ScenarioPath:     scenarioPath,
		RulesPath:        rulesPath,
		EvidencePath:     evidencePath,
		TelemetryMode:    strings.TrimSpace(options.TelemetryMode),
	}, nil
}

type sideRequest struct {
	Name             string
	Version          string
	FixturePath      string
	PackageName      string
	Scenario         scenario.Manifest
	Image            string
	EvidenceRoot     string
	Mounts           []docker.Mount
	Adapter          adapter.Adapter
	CollectorFactory collector.Factory
	Manager          runManager
}

type runManager interface {
	Run(context.Context, docker.RunRequest) (docker.RunResult, error)
}

func executeSides(ctx context.Context, baselineReq sideRequest, candidateReq sideRequest) (report.Side, report.Side, []string, *report.Diagnostic) {
	// Scenarios with writable extra mounts share host directories between sides;
	// keep those sequential so baseline and candidate cannot race on shared files.
	if hasWritableMount(baselineReq.Mounts) || hasWritableMount(candidateReq.Mounts) {
		baseline, baselineFiles, baselineDiagnostic := runSide(ctx, baselineReq)
		if baselineDiagnostic != nil {
			return baseline, report.Side{RequestedVersion: candidateReq.Version}, baselineFiles, baselineDiagnostic
		}

		candidate, candidateFiles, candidateDiagnostic := runSide(ctx, candidateReq)
		evidenceFiles := make([]string, 0, len(baselineFiles)+len(candidateFiles))
		evidenceFiles = append(evidenceFiles, baselineFiles...)
		evidenceFiles = append(evidenceFiles, candidateFiles...)
		return baseline, candidate, evidenceFiles, candidateDiagnostic
	}

	runCtx, cancelRun := context.WithCancel(ctx)
	defer cancelRun()

	var (
		baseline           report.Side
		baselineFiles      []string
		baselineDiagnostic *report.Diagnostic

		candidate           report.Side
		candidateFiles      []string
		candidateDiagnostic *report.Diagnostic

		firstFailMu   sync.Mutex
		firstFailSide string

		wg sync.WaitGroup
	)

	recordFailure := func(side string) {
		firstFailMu.Lock()
		if firstFailSide == "" {
			firstFailSide = side
		}
		firstFailMu.Unlock()
		cancelRun()
	}

	wg.Add(2)
	go func() {
		defer wg.Done()
		baseline, baselineFiles, baselineDiagnostic = runSide(runCtx, baselineReq)
		if baselineDiagnostic != nil {
			recordFailure("baseline")
		}
	}()

	go func() {
		defer wg.Done()
		candidate, candidateFiles, candidateDiagnostic = runSide(runCtx, candidateReq)
		if candidateDiagnostic != nil {
			recordFailure("candidate")
		}
	}()

	wg.Wait()

	evidenceFiles := make([]string, 0, len(baselineFiles)+len(candidateFiles))
	evidenceFiles = append(evidenceFiles, baselineFiles...)
	evidenceFiles = append(evidenceFiles, candidateFiles...)

	if firstFailSide == "candidate" && candidateDiagnostic != nil {
		return baseline, candidate, evidenceFiles, candidateDiagnostic
	}
	if baselineDiagnostic != nil {
		return baseline, candidate, evidenceFiles, baselineDiagnostic
	}
	return baseline, candidate, evidenceFiles, candidateDiagnostic
}

func hasWritableMount(mounts []docker.Mount) bool {
	for _, mount := range mounts {
		if !mount.ReadOnly {
			return true
		}
	}
	return false
}

func runSide(ctx context.Context, request sideRequest) (report.Side, []string, *report.Diagnostic) {
	sideReport := report.Side{
		RequestedVersion: request.Version,
	}

	var evidenceFiles []string
	var installedVersion string
	var cleanupWG sync.WaitGroup
	defer cleanupWG.Wait()

	cleanupAsync := func(fn func()) {
		if fn == nil {
			return
		}
		cleanupWG.Add(1)
		go func() {
			defer cleanupWG.Done()
			fn()
		}()
	}

	for runIndex := 1; runIndex <= request.Scenario.Repeats; runIndex++ {
		// Wait for the prior repeat's workspace removal before cloning the next repeat so
		// peak disk usage stays bounded to one workspace per side.
		cleanupWG.Wait()
		workspace, cleanup, err := cloneFixture(request.FixturePath, request.Adapter.Ecosystem())
		if err != nil {
			var symlinkErr *fsutil.SymlinkError
			if errors.As(err, &symlinkErr) {
				return sideReport, evidenceFiles, sideDiagnostic(
					request.Name,
					report.DiagnosticCategoryValidation,
					"fixture_contains_symlink",
					fmt.Sprintf("prepare %s workspace: %v", request.Name, err),
					"Remove symlinked fixture entries or disable the unsafe fixture layout, then rerun Limier.",
					symlinkErr.Path,
				)
			}
			return sideReport, evidenceFiles, sideDiagnostic(
				request.Name,
				report.DiagnosticCategoryInternal,
				"workspace_prepare_failed",
				fmt.Sprintf("prepare %s workspace: %v", request.Name, err),
				"Fix the fixture contents or local filesystem permissions and rerun Limier.",
			)
		}

		prepared, err := request.Adapter.PrepareWorkspace(ctx, workspace, adapter.DependencySpec{
			Package: request.PackageName,
			Version: request.Version,
		})
		if err != nil {
			cleanup()
			return sideReport, evidenceFiles, sideDiagnostic(
				request.Name,
				report.DiagnosticCategoryExecution,
				"dependency_materialization_failed",
				fmt.Sprintf("prepare %s dependency materialization: %v", request.Name, err),
				"Inspect the fixture and dependency coordinates, then rerun Limier.",
			)
		}

		if len(sideReport.AdapterMetadata) == 0 {
			sideReport.AdapterMetadata = prepared.ReportMetadata()
		}

		steps, err := resolveSteps(request.Scenario, request.Adapter, prepared)
		if err != nil {
			cleanup()
			return sideReport, evidenceFiles, sideDiagnostic(
				request.Name,
				report.DiagnosticCategoryValidation,
				"step_resolution_failed",
				fmt.Sprintf("resolve %s steps: %v", request.Name, err),
				"Fix the scenario steps or adapter-specific step configuration and rerun Limier.",
			)
		}

		runEvidenceDir := filepath.Join(request.EvidenceRoot, request.Name, fmt.Sprintf("run-%d", runIndex))
		var runCollector collector.RunCollector
		if request.CollectorFactory != nil {
			runCollector, err = request.CollectorFactory.Start(collector.RunContext{
				Side:     request.Name,
				RunIndex: runIndex,
			})
			if err != nil {
				cleanup()
				return sideReport, evidenceFiles, sideDiagnostic(
					request.Name,
					report.DiagnosticCategoryExecution,
					"telemetry_capture_failed",
					fmt.Sprintf("start %s telemetry capture: %v", request.Name, err),
					"Run Limier on Linux with bpftrace available, or set telemetry.mode to off for an output-only comparison.",
				)
			}
		}

		runResult, err := request.Manager.Run(ctx, docker.RunRequest{
			Side:        request.Name,
			RunIndex:    runIndex,
			Image:       request.Image,
			Workdir:     request.Scenario.Workdir,
			Workspace:   workspace,
			Env:         sideEnv(request, runIndex),
			Mounts:      request.Mounts,
			NetworkMode: request.Scenario.Network.Mode,
			Steps:       steps,
			EvidenceDir: runEvidenceDir,
			Collector:   runCollector,
		})
		if err != nil {
			cleanup()
			return sideReport, evidenceFiles, classifyRuntimeDiagnostic(request.Name, runEvidenceDir, err)
		}

		sideReport.Runs = append(sideReport.Runs, convertRun(runResult))
		evidenceFiles = append(evidenceFiles, runResult.EvidenceFiles...)

		if runResult.ExitCode != request.Scenario.Success.ExitCode {
			cleanupAsync(cleanup)
			continue
		}

		readVersion, err := request.Adapter.ReadInstalledVersion(workspace, adapter.DependencySpec{
			Package: request.PackageName,
			Version: request.Version,
		}, prepared)
		if err != nil {
			cleanup()
			return sideReport, evidenceFiles, sideDiagnostic(
				request.Name,
				report.DiagnosticCategoryExecution,
				"installed_version_read_failed",
				fmt.Sprintf("read %s installed version: %v", request.Name, err),
				"Inspect the fixture output and adapter metadata, then rerun Limier.",
				runEvidenceDir,
			)
		}

		versionPath := filepath.Join(runEvidenceDir, "installed-version.txt")
		if err := os.WriteFile(versionPath, []byte(readVersion+"\n"), 0o644); err != nil {
			cleanup()
			return sideReport, evidenceFiles, sideDiagnostic(
				request.Name,
				report.DiagnosticCategoryInternal,
				"installed_version_evidence_write_failed",
				fmt.Sprintf("write installed version evidence %q: %v", versionPath, err),
				"Fix the evidence output path or permissions and rerun Limier.",
				versionPath,
			)
		}
		evidenceFiles = append(evidenceFiles, versionPath)

		if installedVersion == "" {
			installedVersion = readVersion
		} else if installedVersion != readVersion {
			cleanup()
			return sideReport, evidenceFiles, sideDiagnostic(
				request.Name,
				report.DiagnosticCategoryStability,
				"installed_version_changed_between_runs",
				fmt.Sprintf("%s installed version changed between runs: %q vs %q", request.Name, installedVersion, readVersion),
				"Rerun after making dependency installation deterministic enough to produce the same installed version each time.",
				versionPath,
			)
		}

		cleanupAsync(cleanup)
	}

	sideReport.InstalledVersion = installedVersion
	sideReport.Summary, sideReport.Stable = analysis.AssessSide(sideReport.Runs)

	return sideReport, evidenceFiles, nil
}

func sideDiagnostic(side string, category report.DiagnosticCategory, codeSuffix string, summary string, suggestedAction string, evidence ...string) *report.Diagnostic {
	return report.NewDiagnostic(category, side+"_"+codeSuffix, summary, suggestedAction, evidence...)
}

func classifyLoadDiagnostic(subject string, path string, err error) *report.Diagnostic {
	lower := strings.ToLower(err.Error())
	codePrefix := subject

	switch {
	case strings.Contains(lower, "invalid "+subject), strings.Contains(lower, "parse "+subject):
		return report.NewDiagnostic(
			report.DiagnosticCategoryValidation,
			codePrefix+"_invalid",
			err.Error(),
			fmt.Sprintf("Fix the %s file contents and rerun Limier.", subject),
			path,
		)
	default:
		return report.NewDiagnostic(
			report.DiagnosticCategoryInput,
			codePrefix+"_load_failed",
			err.Error(),
			fmt.Sprintf("Fix the %s path or permissions and rerun Limier.", subject),
			path,
		)
	}
}

func classifyRuntimeDiagnostic(side string, runEvidenceDir string, err error) *report.Diagnostic {
	var captureErr *collector.CaptureError
	if errors.As(err, &captureErr) {
		return report.NewDiagnostic(
			report.DiagnosticCategoryExecution,
			side+"_telemetry_capture_failed",
			fmt.Sprintf("run %s scenario: %v", side, err),
			"Run Limier on Linux with bpftrace available, or set telemetry.mode to off for an output-only comparison.",
			runEvidenceDir,
		)
	}

	summary := fmt.Sprintf("run %s scenario: %v", side, err)
	lower := strings.ToLower(err.Error())

	if strings.Contains(lower, "docker ") || strings.Contains(lower, "container") {
		return report.NewDiagnostic(
			report.DiagnosticCategoryDocker,
			side+"_docker_run_failed",
			summary,
			"Confirm Docker is available and healthy on the runner, then rerun Limier.",
			runEvidenceDir,
		)
	}

	return report.NewDiagnostic(
		report.DiagnosticCategoryExecution,
		side+"_scenario_execution_failed",
		summary,
		"Inspect the fixture, scenario commands, and evidence for the failing run, then rerun Limier.",
		runEvidenceDir,
	)
}

func cloneFixture(fixturePath string, ecosystem string) (string, func(), error) {
	baseDir := strings.TrimSpace(os.Getenv("LIMIER_WORKSPACE_DIR"))
	if baseDir != "" {
		absBaseDir, err := filepath.Abs(baseDir)
		if err != nil {
			return "", nil, fmt.Errorf("resolve LIMIER_WORKSPACE_DIR %q: %w", baseDir, err)
		}
		baseDir = filepath.Clean(absBaseDir)

		resolvedFixture, err := resolvePathWithExistingAncestor(fixturePath)
		if err != nil {
			return "", nil, fmt.Errorf("resolve fixture path %q: %w", fixturePath, err)
		}
		resolvedBase, err := resolvePathWithExistingAncestor(baseDir)
		if err != nil {
			return "", nil, fmt.Errorf("resolve LIMIER_WORKSPACE_DIR %q: %w", baseDir, err)
		}
		if pathWithinDir(resolvedFixture, resolvedBase) {
			return "", nil, fmt.Errorf("LIMIER_WORKSPACE_DIR %q must not be equal to or inside fixture %q", baseDir, fixturePath)
		}

		if err := os.MkdirAll(baseDir, 0o755); err != nil {
			return "", nil, fmt.Errorf("create workspace base directory %q: %w", baseDir, err)
		}
	}

	workspace, err := os.MkdirTemp(baseDir, "limier-workspace-")
	if err != nil {
		return "", nil, fmt.Errorf("create temp workspace: %w", err)
	}

	var copyOpts fsutil.CopyOptions
	if ecosystem == "cargo" {
		copyOpts.SkipTopLevelDirs = []string{"target"}
	}

	if err := fsutil.CopyTreeWithOptions(fixturePath, workspace, copyOpts); err != nil {
		_ = os.RemoveAll(workspace)
		return "", nil, fmt.Errorf("copy fixture into temp workspace: %w", err)
	}

	return workspace, func() {
		_ = os.RemoveAll(workspace)
	}, nil
}

func resolvePathWithExistingAncestor(path string) (string, error) {
	absPath, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	absPath = filepath.Clean(absPath)

	current := absPath
	var missing []string
	for {
		resolved, err := filepath.EvalSymlinks(current)
		if err == nil {
			for i := len(missing) - 1; i >= 0; i-- {
				resolved = filepath.Join(resolved, missing[i])
			}
			return filepath.Clean(resolved), nil
		}
		if !os.IsNotExist(err) {
			return absPath, nil
		}
		parent := filepath.Dir(current)
		if parent == current {
			return absPath, nil
		}
		missing = append(missing, filepath.Base(current))
		current = parent
	}
}

func pathWithinDir(dir string, candidate string) bool {
	rel, err := filepath.Rel(dir, candidate)
	if err != nil {
		return false
	}
	return rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)))
}

func resolveSteps(manifest scenario.Manifest, adapter adapter.Adapter, prepared adapter.PreparedWorkspace) ([]docker.Step, error) {
	steps := make([]docker.Step, 0, len(manifest.Steps))
	for _, step := range manifest.Steps {
		resolved, err := adapter.ResolveStep(step, prepared)
		if err != nil {
			return nil, err
		}

		steps = append(steps, docker.Step{
			Name:    resolved.Name,
			Intent:  resolved.Intent,
			Command: resolved.Command,
		})
	}

	return steps, nil
}

func convertRun(run docker.RunResult) report.Run {
	converted := report.Run{
		RunIndex:             run.RunIndex,
		ExitCode:             run.ExitCode,
		DurationMilliseconds: run.DurationMilliseconds,
		Events:               run.Events,
		EventsPath:           run.EventsPath,
	}

	for _, step := range run.Steps {
		converted.Steps = append(converted.Steps, report.Step{
			Name:                 step.Name,
			Intent:               step.Intent,
			Command:              step.Command,
			ExitCode:             step.ExitCode,
			DurationMilliseconds: step.DurationMilliseconds,
			Stdout: report.Output{
				Preview:    step.Stdout.Preview,
				TotalBytes: step.Stdout.TotalBytes,
				SHA256:     step.Stdout.SHA256,
				Truncated:  step.Stdout.Truncated,
			},
			Stderr: report.Output{
				Preview:    step.Stderr.Preview,
				TotalBytes: step.Stderr.TotalBytes,
				SHA256:     step.Stderr.SHA256,
				Truncated:  step.Stderr.Truncated,
			},
			Evidence: report.StepEvidence{
				Stdout: report.OutputFile{
					Path:        step.Evidence.Stdout.Path,
					StoredBytes: step.Evidence.Stdout.StoredBytes,
					Truncated:   step.Evidence.Stdout.Truncated,
				},
				Stderr: report.OutputFile{
					Path:        step.Evidence.Stderr.Path,
					StoredBytes: step.Evidence.Stderr.StoredBytes,
					Truncated:   step.Evidence.Stderr.Truncated,
				},
			},
		})
	}

	return converted
}

func sideEnv(request sideRequest, runIndex int) map[string]string {
	env := map[string]string{}
	for key, value := range request.Scenario.Env {
		env[key] = value
	}

	env["LIMIER_SIDE"] = request.Name
	env["LIMIER_RUN_INDEX"] = fmt.Sprintf("%d", runIndex)
	env["LIMIER_PACKAGE"] = request.PackageName
	env["LIMIER_VERSION_UNDER_TEST"] = request.Version

	return env
}

func resolveMounts(baseDir string, mounts []scenario.Mount) []docker.Mount {
	resolved := make([]docker.Mount, 0, len(mounts))
	for _, mount := range mounts {
		source := mount.Source
		if !filepath.IsAbs(source) {
			source = filepath.Join(baseDir, source)
		}

		resolved = append(resolved, docker.Mount{
			Source:   source,
			Target:   mount.Target,
			ReadOnly: mount.ReadOnly,
		})
	}

	return resolved
}
