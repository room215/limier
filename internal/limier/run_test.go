package limier

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/room215/limier/internal/adapter"
	"github.com/room215/limier/internal/env/docker"
	"github.com/room215/limier/internal/report"
	"github.com/room215/limier/internal/scenario"
	"github.com/room215/limier/internal/verdict"
)

func TestResolveTelemetryModeUsesScenarioDefaultAndCLIOverride(t *testing.T) {
	t.Parallel()

	mode, err := resolveTelemetryMode(scenario.TelemetryModeRequired, "")
	if err != nil {
		t.Fatalf("resolveTelemetryMode(default) error = %v", err)
	}
	if mode != scenario.TelemetryModeRequired {
		t.Fatalf("resolveTelemetryMode(default) = %q, want required", mode)
	}

	mode, err = resolveTelemetryMode(scenario.TelemetryModeRequired, "off")
	if err != nil {
		t.Fatalf("resolveTelemetryMode(override) error = %v", err)
	}
	if mode != scenario.TelemetryModeOff {
		t.Fatalf("resolveTelemetryMode(override) = %q, want off", mode)
	}
}

func TestResolveTelemetryModeRejectsInvalidOverride(t *testing.T) {
	t.Parallel()

	if _, err := resolveTelemetryMode(scenario.TelemetryModeRequired, "sometimes"); err == nil {
		t.Fatal("resolveTelemetryMode() error = nil, want invalid override error")
	}
}

func TestApplyTelemetryCoverageRequiresReviewWhenDisabled(t *testing.T) {
	t.Parallel()

	runReport := report.Report{
		Telemetry: report.Telemetry{
			Mode:   "off",
			Status: report.TelemetryStatusDisabled,
		},
		TechnicalVerdict:       verdict.TechnicalNoDiff,
		OperatorRecommendation: verdict.RecommendationGoodToGo,
		ExitCode:               0,
	}

	applyTelemetryCoverage(&runReport)

	if runReport.OperatorRecommendation != verdict.RecommendationNeedsReview {
		t.Fatalf("recommendation = %q, want needs_review", runReport.OperatorRecommendation)
	}
	if runReport.ExitCode != 1 {
		t.Fatalf("exit code = %d, want 1", runReport.ExitCode)
	}
	if len(runReport.Findings) != 1 || runReport.Findings[0].Kind != "telemetry_coverage_incomplete" {
		t.Fatalf("findings = %#v, want telemetry coverage finding", runReport.Findings)
	}
}

func TestResultWithDiagnosticMarksTelemetryCaptureFailed(t *testing.T) {
	t.Parallel()

	result := resultWithDiagnostic(report.Report{
		Telemetry: report.Telemetry{Mode: "required"},
	}, report.NewDiagnostic(
		report.DiagnosticCategoryExecution,
		"candidate_telemetry_capture_failed",
		"capture failed",
		"rerun",
	))

	if result.Report.Telemetry.Status != report.TelemetryStatusFailed {
		t.Fatalf("telemetry status = %q, want failed", result.Report.Telemetry.Status)
	}
}

func TestSideEnvUsesLimierKeys(t *testing.T) {
	t.Parallel()

	env := sideEnv(sideRequest{
		Name:        "baseline",
		PackageName: "requests",
		Version:     "2.32.0",
		Scenario: scenario.Manifest{
			Env: map[string]string{
				"KEEP": "value",
			},
		},
	}, 3)

	if got := env["LIMIER_SIDE"]; got != "baseline" {
		t.Fatalf("LIMIER_SIDE = %q, want %q", got, "baseline")
	}
	if got := env["LIMIER_RUN_INDEX"]; got != "3" {
		t.Fatalf("LIMIER_RUN_INDEX = %q, want %q", got, "3")
	}
	if got := env["LIMIER_PACKAGE"]; got != "requests" {
		t.Fatalf("LIMIER_PACKAGE = %q, want %q", got, "requests")
	}
	if got := env["LIMIER_VERSION_UNDER_TEST"]; got != "2.32.0" {
		t.Fatalf("LIMIER_VERSION_UNDER_TEST = %q, want %q", got, "2.32.0")
	}
	if got := env["KEEP"]; got != "value" {
		t.Fatalf("KEEP = %q, want %q", got, "value")
	}
	legacySideKey := "HAR" + "NESS_SIDE"
	if _, ok := env[legacySideKey]; ok {
		t.Fatalf("env = %#v, want no legacy env keys", env)
	}
}

func TestRunSideRejectsSymlinkedFixtureEntries(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	outsidePath := filepath.Join(root, "outside-package.json")
	if err := os.WriteFile(outsidePath, []byte("original\n"), 0o644); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}

	fixturePath := filepath.Join(root, "fixture")
	if err := os.MkdirAll(fixturePath, 0o755); err != nil {
		t.Fatalf("MkdirAll() error = %v", err)
	}
	if err := os.Symlink(outsidePath, filepath.Join(fixturePath, "package.json")); err != nil {
		t.Fatalf("Symlink() error = %v", err)
	}

	side, evidenceFiles, diagnostic := runSide(context.Background(), sideRequest{
		Name:         "baseline",
		Version:      "1.0.0",
		FixturePath:  fixturePath,
		PackageName:  "left-pad",
		Scenario:     scenario.Manifest{Repeats: 1},
		Adapter:      &fakeAdapter{},
		EvidenceRoot: filepath.Join(root, "evidence"),
	})

	if diagnostic == nil {
		t.Fatal("diagnostic = nil, want fixture symlink diagnostic")
	}
	if diagnostic.Code != "baseline_fixture_contains_symlink" {
		t.Fatalf("diagnostic.Code = %q, want %q", diagnostic.Code, "baseline_fixture_contains_symlink")
	}
	if diagnostic.Category != "validation_failure" {
		t.Fatalf("diagnostic.Category = %q, want %q", diagnostic.Category, "validation_failure")
	}
	if len(side.Runs) != 0 {
		t.Fatalf("len(side.Runs) = %d, want 0", len(side.Runs))
	}
	if len(evidenceFiles) != 0 {
		t.Fatalf("evidenceFiles = %#v, want none", evidenceFiles)
	}

	data, err := os.ReadFile(outsidePath)
	if err != nil {
		t.Fatalf("ReadFile() error = %v", err)
	}
	if string(data) != "original\n" {
		t.Fatalf("outside file = %q, want unchanged content", string(data))
	}
}

func TestRunSideSkipsInstalledVersionReadAfterFailedRun(t *testing.T) {
	t.Parallel()

	fixturePath := t.TempDir()
	fakeDocker := writeFakeDockerBinary(t, `case "$1" in`,
		`  run|rm) exit 0 ;;`,
		`  exec) /bin/sh -lc "$5"; exit $? ;;`,
		`  *) exit 1 ;;`,
		`esac`,
	)

	testAdapter := &fakeAdapter{
		prepared: adapter.PreparedWorkspace{
			InstallCommand: "exit 1",
		},
		readInstalledVersionErr: os.ErrNotExist,
	}

	side, _, diagnostic := runSide(context.Background(), sideRequest{
		Name:         "candidate",
		Version:      "2.0.0",
		FixturePath:  fixturePath,
		PackageName:  "left-pad",
		EvidenceRoot: filepath.Join(t.TempDir(), "evidence"),
		Scenario: scenario.Manifest{
			Repeats: 1,
			Workdir: "/workspace",
			Success: scenario.Success{ExitCode: 0},
			Steps: []scenario.Step{
				{Name: "install dependency", Run: "install"},
			},
		},
		Adapter: testAdapter,
		Manager: docker.NewManager(fakeDocker),
	})

	if diagnostic != nil {
		t.Fatalf("diagnostic = %#v, want nil", diagnostic)
	}
	if testAdapter.readInstalledVersionCalls != 0 {
		t.Fatalf("ReadInstalledVersion() calls = %d, want 0", testAdapter.readInstalledVersionCalls)
	}
	if len(side.Runs) != 1 {
		t.Fatalf("len(side.Runs) = %d, want 1", len(side.Runs))
	}
	if side.Runs[0].ExitCode != 1 {
		t.Fatalf("side.Runs[0].ExitCode = %d, want 1", side.Runs[0].ExitCode)
	}
	if side.InstalledVersion != "" {
		t.Fatalf("side.InstalledVersion = %q, want empty", side.InstalledVersion)
	}
}

func TestExecuteSidesReportsFirstFailingCandidateOverCancelledBaseline(t *testing.T) {
	t.Parallel()

	fixturePath := t.TempDir()
	evidenceRoot := filepath.Join(t.TempDir(), "evidence")
	manifest := scenario.Manifest{
		Repeats: 1,
		Workdir: "/workspace",
		Success: scenario.Success{ExitCode: 0},
		Steps:   []scenario.Step{{Name: "install", Run: "install"}},
	}

	mgr := cancelObservingManager{
		baselineStarted: make(chan struct{}),
	}

	_, _, _, diagnostic := executeSides(context.Background(),
		sideRequest{
			Name:         "baseline",
			Version:      "1.0.0",
			FixturePath:  fixturePath,
			PackageName:  "demo",
			Scenario:     manifest,
			EvidenceRoot: evidenceRoot,
			Adapter:      &fakeAdapter{prepared: adapter.PreparedWorkspace{InstallCommand: "ok"}, readInstalledVersion: "1.0.0"},
			Manager:      mgr,
		},
		sideRequest{
			Name:         "candidate",
			Version:      "2.0.0",
			FixturePath:  fixturePath,
			PackageName:  "demo",
			Scenario:     manifest,
			EvidenceRoot: evidenceRoot,
			Adapter:      &fakeAdapter{prepared: adapter.PreparedWorkspace{InstallCommand: "ok"}, readInstalledVersionErr: errors.New("missing manifest")},
			Manager:      mgr,
		},
	)

	if diagnostic == nil {
		t.Fatal("diagnostic = nil, want candidate diagnostic")
	}
	if diagnostic.Code != "candidate_installed_version_read_failed" {
		t.Fatalf("diagnostic.Code = %q, want %q", diagnostic.Code, "candidate_installed_version_read_failed")
	}
}

func TestExecuteSidesRunsSequentiallyWithWritableMounts(t *testing.T) {
	t.Parallel()

	fixturePath := t.TempDir()
	evidenceRoot := filepath.Join(t.TempDir(), "evidence")
	manifest := scenario.Manifest{
		Repeats: 1,
		Workdir: "/workspace",
		Success: scenario.Success{ExitCode: 0},
		Steps:   []scenario.Step{{Name: "install", Run: "install"}},
	}

	mgr := &serialCheckManager{}
	mounts := []docker.Mount{{Source: t.TempDir(), Target: "/shared", ReadOnly: false}}

	_, _, _, diagnostic := executeSides(context.Background(),
		sideRequest{
			Name:         "baseline",
			Version:      "1.0.0",
			FixturePath:  fixturePath,
			PackageName:  "demo",
			Scenario:     manifest,
			EvidenceRoot: evidenceRoot,
			Mounts:       mounts,
			Adapter:      &fakeAdapter{prepared: adapter.PreparedWorkspace{InstallCommand: "ok"}, readInstalledVersion: "1.0.0"},
			Manager:      mgr,
		},
		sideRequest{
			Name:         "candidate",
			Version:      "2.0.0",
			FixturePath:  fixturePath,
			PackageName:  "demo",
			Scenario:     manifest,
			EvidenceRoot: evidenceRoot,
			Mounts:       mounts,
			Adapter:      &fakeAdapter{prepared: adapter.PreparedWorkspace{InstallCommand: "ok"}, readInstalledVersion: "2.0.0"},
			Manager:      mgr,
		},
	)
	if diagnostic != nil {
		t.Fatalf("diagnostic = %#v, want nil", diagnostic)
	}
	if mgr.maxConcurrent != 1 {
		t.Fatalf("maxConcurrent = %d, want 1 when writable extra mounts are configured", mgr.maxConcurrent)
	}
}

func TestCloneFixtureResolvesRelativeWorkspaceDirAndRejectsInsideFixture(t *testing.T) {
	root := t.TempDir()
	fixturePath := filepath.Join(root, "fixture")
	if err := os.MkdirAll(fixturePath, 0o755); err != nil {
		t.Fatalf("MkdirAll() error = %v", err)
	}
	if err := os.WriteFile(filepath.Join(fixturePath, "index.js"), []byte("ok\n"), 0o644); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}

	// Relative sibling workspace override must resolve to an absolute path.
	origWD, err := os.Getwd()
	if err != nil {
		t.Fatalf("Getwd() error = %v", err)
	}
	if err := os.Chdir(root); err != nil {
		t.Fatalf("Chdir() error = %v", err)
	}
	defer func() { _ = os.Chdir(origWD) }()

	t.Setenv("LIMIER_WORKSPACE_DIR", "work-relative")
	workspace, cleanup, err := cloneFixture(fixturePath, "npm")
	if err != nil {
		t.Fatalf("cloneFixture(relative) error = %v", err)
	}
	defer cleanup()
	if !filepath.IsAbs(workspace) {
		t.Fatalf("workspace = %q, want absolute path", workspace)
	}

	// Override equal to fixture, beneath fixture (non-existent), or symlinked into fixture must fail.
	linkIntoFixture := filepath.Join(root, "fixture-link")
	if err := os.Symlink(fixturePath, linkIntoFixture); err != nil {
		t.Fatalf("Symlink() error = %v", err)
	}

	for _, badDir := range []string{
		fixturePath,
		filepath.Join(fixturePath, "nested", "work"),
		linkIntoFixture,
	} {
		t.Setenv("LIMIER_WORKSPACE_DIR", badDir)
		if ws, clean, err := cloneFixture(fixturePath, "npm"); err == nil {
			clean()
			t.Fatalf("cloneFixture(%q) succeeded with %q, want error", badDir, ws)
		}
	}
	if _, err := os.Stat(filepath.Join(fixturePath, "nested")); !os.IsNotExist(err) {
		t.Fatalf("expected nested dir inside fixture not to be created, stat err = %v", err)
	}
}

type serialCheckManager struct {
	mu            sync.Mutex
	active        int
	maxConcurrent int
}

func (m *serialCheckManager) Run(_ context.Context, req docker.RunRequest) (docker.RunResult, error) {
	if err := os.MkdirAll(req.EvidenceDir, 0o755); err != nil {
		return docker.RunResult{}, err
	}

	m.mu.Lock()
	m.active++
	if m.active > m.maxConcurrent {
		m.maxConcurrent = m.active
	}
	m.mu.Unlock()

	time.Sleep(25 * time.Millisecond)

	m.mu.Lock()
	m.active--
	m.mu.Unlock()
	return docker.RunResult{RunIndex: req.RunIndex, ExitCode: 0}, nil
}

type cancelObservingManager struct {
	baselineStarted chan struct{}
}

func (m cancelObservingManager) Run(ctx context.Context, req docker.RunRequest) (docker.RunResult, error) {
	if req.Side == "baseline" {
		close(m.baselineStarted)
		select {
		case <-ctx.Done():
			return docker.RunResult{}, errors.New("docker exec cancelled: " + ctx.Err().Error())
		case <-time.After(2 * time.Second):
			return docker.RunResult{RunIndex: req.RunIndex}, nil
		}
	}

	<-m.baselineStarted
	return docker.RunResult{RunIndex: req.RunIndex, ExitCode: 0}, nil
}

type fakeAdapter struct {
	prepared                  adapter.PreparedWorkspace
	readInstalledVersionErr   error
	readInstalledVersion      string
	readInstalledVersionCalls int
}

func (a *fakeAdapter) Ecosystem() string {
	return "fake"
}

func (a *fakeAdapter) DefaultImage() string {
	return "alpine:3.20"
}

func (a *fakeAdapter) PrepareWorkspace(context.Context, string, adapter.DependencySpec) (adapter.PreparedWorkspace, error) {
	return a.prepared, nil
}

func (a *fakeAdapter) ResolveStep(step scenario.Step, prepared adapter.PreparedWorkspace) (adapter.StepPlan, error) {
	command := step.Command
	if step.Run == "install" {
		command = prepared.InstallCommand
	}
	return adapter.StepPlan{
		Name:    step.Name,
		Intent:  step.Run,
		Command: command,
	}, nil
}

func (a *fakeAdapter) ReadInstalledVersion(string, adapter.DependencySpec, adapter.PreparedWorkspace) (string, error) {
	a.readInstalledVersionCalls++
	if a.readInstalledVersionErr != nil {
		return "", a.readInstalledVersionErr
	}
	return a.readInstalledVersion, nil
}

func writeFakeDockerBinary(t *testing.T, commands ...string) string {
	t.Helper()

	path := filepath.Join(t.TempDir(), "docker")
	lines := append([]string{"#!/bin/sh"}, commands...)
	script := strings.Join(append(lines, ""), "\n")

	if err := os.WriteFile(path, []byte(script), 0o755); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}

	return path
}

func TestRunDeniesScenarioHostMountsInCI(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	fixture := filepath.Join(dir, "fixture")
	if err := os.Mkdir(fixture, 0o755); err != nil {
		t.Fatal(err)
	}
	scenarioPath := filepath.Join(dir, "scenario.yml")
	manifest := `version: 1
name: pr controlled scenario
steps:
  - name: install dependency
    run: install
mounts:
  - source: /
    target: /host
`
	if err := os.WriteFile(scenarioPath, []byte(manifest), 0o644); err != nil {
		t.Fatal(err)
	}

	result := Run(context.Background(), Options{
		Ecosystem:        "npm",
		PackageName:      "left-pad",
		CurrentVersion:   "1.0.0",
		CandidateVersion: "1.1.0",
		FixturePath:      fixture,
		ScenarioPath:     scenarioPath,
		RulesPath:        filepath.Join(dir, "rules.yml"),
		EvidencePath:     filepath.Join(dir, "evidence"),
		DenyMounts:       true,
	})

	if result.Report.Diagnostic == nil || result.Report.Diagnostic.Code != "scenario_mounts_denied" {
		t.Fatalf("diagnostic = %+v, want scenario_mounts_denied", result.Report.Diagnostic)
	}
	if result.Report.OperatorRecommendation == verdict.RecommendationGoodToGo {
		t.Fatalf("recommendation = %s, want a non-passing result", result.Report.OperatorRecommendation)
	}
}
