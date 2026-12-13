package cmd

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRunGitHubCIWritesNotApplicableStatusWithoutMetadataOrDependencyFiles(t *testing.T) {
	t.Parallel()

	outputDir := filepath.Join(t.TempDir(), "limier")
	if err := runGitHubCI(t.Context(), githubCIOptions{
		outputDir:              outputDir,
		failOn:                 "block,rerun",
		dependencyFilesChanged: "false",
		getenv:                 emptyCIEnv,
	}); err != nil {
		t.Fatalf("runGitHubCI() error = %v", err)
	}

	status := readCIStatus(t, filepath.Join(outputDir, "status.json"))
	if status.Status != "not_applicable" {
		t.Fatalf("status.Status = %q, want not_applicable", status.Status)
	}
	if status.OperatorRecommendation != "good_to_go" {
		t.Fatalf("status.OperatorRecommendation = %q, want good_to_go", status.OperatorRecommendation)
	}

	data, err := os.ReadFile(filepath.Join(outputDir, "build-summary.md"))
	if err != nil {
		t.Fatalf("ReadFile(build-summary.md) error = %v", err)
	}
	if !strings.Contains(string(data), "No dependency-relevant files changed") {
		t.Fatalf("build summary = %q, want no dependency files message", string(data))
	}
}

func TestRunGitHubCIRequiresReviewWithoutMetadataWhenDependencyFilesChanged(t *testing.T) {
	t.Parallel()

	outputDir := filepath.Join(t.TempDir(), "limier")
	err := runGitHubCI(t.Context(), githubCIOptions{
		outputDir:              outputDir,
		failOn:                 "needs_review,block,rerun",
		dependencyFilesChanged: "true",
		getenv:                 emptyCIEnv,
	})
	requireExitCode(t, err, 1)

	status := readCIStatus(t, filepath.Join(outputDir, "status.json"))
	if status.Status != "needs_review" {
		t.Fatalf("status.Status = %q, want needs_review", status.Status)
	}
	if status.OperatorRecommendation != "needs_review" {
		t.Fatalf("status.OperatorRecommendation = %q, want needs_review", status.OperatorRecommendation)
	}
	if !strings.Contains(status.Message, "Dependency-relevant files changed") {
		t.Fatalf("status.Message = %q, want dependency file change message", status.Message)
	}
}

func TestRunGitHubCIRequiresReviewWithoutDependencyFileSignal(t *testing.T) {
	t.Parallel()

	outputDir := filepath.Join(t.TempDir(), "limier")
	err := runGitHubCI(t.Context(), githubCIOptions{
		outputDir: outputDir,
		failOn:    "needs_review,block,rerun",
		getenv:    emptyCIEnv,
	})
	requireExitCode(t, err, 1)

	status := readCIStatus(t, filepath.Join(outputDir, "status.json"))
	if status.Status != "needs_review" {
		t.Fatalf("status.Status = %q, want needs_review", status.Status)
	}
	if !strings.Contains(status.Message, "dependency-file changes were not classified") {
		t.Fatalf("status.Message = %q, want unclassified dependency file message", status.Message)
	}
}

func TestRunGitHubCIFailsInvalidDependencyFileSignalOutsidePolicy(t *testing.T) {
	t.Parallel()

	outputDir := filepath.Join(t.TempDir(), "limier")
	err := runGitHubCI(t.Context(), githubCIOptions{
		outputDir:              outputDir,
		failOn:                 "block",
		dependencyFilesChanged: "treu",
		getenv:                 emptyCIEnv,
	})
	requireExitCode(t, err, 2)

	status := readCIStatus(t, filepath.Join(outputDir, "status.json"))
	if status.Status != "rerun" {
		t.Fatalf("status.Status = %q, want rerun", status.Status)
	}
	if status.PolicyExitCode != 2 {
		t.Fatalf("status.PolicyExitCode = %d, want 2", status.PolicyExitCode)
	}
	if !strings.Contains(status.Message, "Unsupported dependency file change signal") {
		t.Fatalf("status.Message = %q, want unsupported signal message", status.Message)
	}
}

func TestRunGitHubCIFailOnNeedsReviewFailsGroupedUpdate(t *testing.T) {
	t.Parallel()

	outputDir := filepath.Join(t.TempDir(), "limier")
	err := runGitHubCI(t.Context(), githubCIOptions{
		outputDir:        outputDir,
		failOn:           "needs_review,block,rerun",
		ecosystem:        "npm",
		packageName:      "a,b",
		currentVersion:   "1.0.0",
		candidateVersion: "1.1.0",
		getenv:           emptyCIEnv,
	})
	requireExitCode(t, err, 1)

	status := readCIStatus(t, filepath.Join(outputDir, "status.json"))
	if status.Status != "needs_review" {
		t.Fatalf("status.Status = %q, want needs_review", status.Status)
	}
}

func TestRunGitHubCIFailsClosedWhenDependabotMetadataFails(t *testing.T) {
	t.Parallel()

	outputDir := filepath.Join(t.TempDir(), "limier")
	err := runGitHubCI(t.Context(), githubCIOptions{
		outputDir:       outputDir,
		failOn:          "block,rerun",
		metadataOutcome: "failure",
		prAuthor:        "dependabot[bot]",
		getenv:          emptyCIEnv,
	})
	requireExitCode(t, err, 2)

	status := readCIStatus(t, filepath.Join(outputDir, "status.json"))
	if status.Status != "rerun" {
		t.Fatalf("status.Status = %q, want rerun", status.Status)
	}
	if status.OperatorRecommendation != "rerun" {
		t.Fatalf("status.OperatorRecommendation = %q, want rerun", status.OperatorRecommendation)
	}
}

func TestRunGitHubCIPreservesRerunExitCodeWhenFailOnEmpty(t *testing.T) {
	t.Parallel()

	outputDir := filepath.Join(t.TempDir(), "limier")
	err := runGitHubCI(t.Context(), githubCIOptions{
		outputDir:       outputDir,
		failOn:          "",
		metadataOutcome: "failure",
		prAuthor:        "dependabot[bot]",
		getenv:          emptyCIEnv,
	})
	requireExitCode(t, err, 2)
}

func TestRunGitHubCIOverwritesStaleOutputsInReusedOutputDir(t *testing.T) {
	t.Parallel()

	outputDir := filepath.Join(t.TempDir(), "limier")
	if err := os.MkdirAll(outputDir, 0o755); err != nil {
		t.Fatalf("MkdirAll() error = %v", err)
	}
	for _, name := range []string{"build-summary.md", "summary.md", "comment.md"} {
		if err := os.WriteFile(filepath.Join(outputDir, name), []byte("stale output from old run\n"), 0o644); err != nil {
			t.Fatalf("WriteFile(%q) error = %v", name, err)
		}
	}
	if err := os.WriteFile(filepath.Join(outputDir, "pr.txt"), []byte("999\n"), 0o644); err != nil {
		t.Fatalf("WriteFile(pr.txt) error = %v", err)
	}

	if err := runGitHubCI(t.Context(), githubCIOptions{
		outputDir:              outputDir,
		failOn:                 "block,rerun",
		dependencyFilesChanged: "false",
		getenv:                 emptyCIEnv,
	}); err != nil {
		t.Fatalf("runGitHubCI() error = %v", err)
	}

	for _, name := range []string{"build-summary.md", "summary.md", "comment.md"} {
		data, err := os.ReadFile(filepath.Join(outputDir, name))
		if err != nil {
			t.Fatalf("ReadFile(%q) error = %v", name, err)
		}
		if strings.Contains(string(data), "stale output") || !strings.Contains(string(data), "not_applicable") {
			t.Fatalf("%s = %q, want fresh not_applicable output", name, string(data))
		}
	}
	if _, err := os.Stat(filepath.Join(outputDir, "pr.txt")); !os.IsNotExist(err) {
		t.Fatalf("stale pr.txt still exists (err=%v)", err)
	}
}

func TestRunGitHubCIWritesStatusWhenRunFails(t *testing.T) {
	t.Parallel()

	outputDir := filepath.Join(t.TempDir(), "limier")
	err := runGitHubCI(t.Context(), githubCIOptions{
		outputDir:        outputDir,
		failOn:           "block,rerun",
		ecosystem:        "npm",
		packageName:      "left-pad",
		currentVersion:   "1.1.0",
		candidateVersion: "1.3.0",
		rulesPath:        "preset:missing",
		getenv:           emptyCIEnv,
	})
	requireExitCode(t, err, 2)

	status := readCIStatus(t, filepath.Join(outputDir, "status.json"))
	if status.Status != "rerun" {
		t.Fatalf("status.Status = %q, want rerun", status.Status)
	}
	if status.OperatorRecommendation != "rerun" {
		t.Fatalf("status.OperatorRecommendation = %q, want rerun", status.OperatorRecommendation)
	}
	if !strings.Contains(status.Message, "unsupported rules preset") {
		t.Fatalf("status.Message = %q, want unsupported rules preset", status.Message)
	}
}

func TestRunGitHubCIUsesDefaultPresetsForSupportedNonNpmEcosystems(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name      string
		ecosystem string
		pkg       string
		current   string
		candidate string
	}{
		{
			name:      "pip",
			ecosystem: "pip",
			pkg:       "requests",
			current:   "2.31.0",
			candidate: "2.32.0",
		},
		{
			name:      "cargo",
			ecosystem: "cargo",
			pkg:       "serde",
			current:   "1.0.217",
			candidate: "1.0.219",
		},
	}

	for _, testCase := range testCases {
		testCase := testCase
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			outputDir := filepath.Join(t.TempDir(), "limier")
			err := runGitHubCI(t.Context(), githubCIOptions{
				outputDir:        outputDir,
				failOn:           "block,rerun",
				ecosystem:        testCase.ecosystem,
				packageName:      testCase.pkg,
				currentVersion:   testCase.current,
				candidateVersion: testCase.candidate,
				rulesPath:        "preset:missing",
				getenv:           emptyCIEnv,
			})
			requireExitCode(t, err, 2)

			status := readCIStatus(t, filepath.Join(outputDir, "status.json"))
			if status.Status != "rerun" {
				t.Fatalf("status.Status = %q, want rerun", status.Status)
			}
			if status.Ecosystem != testCase.ecosystem {
				t.Fatalf("status.Ecosystem = %q, want %q", status.Ecosystem, testCase.ecosystem)
			}
			if !strings.Contains(status.Message, "unsupported rules preset") {
				t.Fatalf("status.Message = %q, want unsupported rules preset", status.Message)
			}
			if strings.Contains(status.Message, "default GitHub CI preset currently supports npm") {
				t.Fatalf("status.Message = %q, want no npm-only preset message", status.Message)
			}
		})
	}
}

func emptyCIEnv(string) string {
	return ""
}

func requireExitCode(t *testing.T, err error, want int) {
	t.Helper()

	if err == nil {
		t.Fatal("runGitHubCI() error = nil, want exit error")
	}

	var exitErr interface {
		ExitCode() int
	}
	if !errors.As(err, &exitErr) {
		t.Fatalf("runGitHubCI() error = %T, want exit error", err)
	}
	if exitErr.ExitCode() != want {
		t.Fatalf("ExitCode() = %d, want %d", exitErr.ExitCode(), want)
	}
}

func readCIStatus(t *testing.T, path string) ciStatus {
	t.Helper()

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile(%q) error = %v", path, err)
	}

	var status ciStatus
	if err := json.Unmarshal(data, &status); err != nil {
		t.Fatalf("json.Unmarshal() error = %v", err)
	}

	return status
}
