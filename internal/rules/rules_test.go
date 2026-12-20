package rules

import (
	"bytes"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestValidateRejectsDuplicateRuleIDsInStableOrder(t *testing.T) {
	t.Parallel()

	file := File{
		Version: 1,
		HardBlock: []Rule{
			{ID: "dup", Finding: "new_process_exec"},
		},
		Review: []Rule{
			{ID: " dup ", Finding: "step_stdout_changed"},
		},
		Suppress: []Rule{
			{ID: "dup", Finding: "step_stderr_changed"},
		},
	}

	want := "invalid rules: review[0].id duplicates hard_block[0]; suppress[0].id duplicates hard_block[0]"

	for range 50 {
		err := file.Validate()
		if err == nil {
			t.Fatal("Validate() error = nil, want error")
		}
		if got := err.Error(); got != want {
			t.Fatalf("Validate() error = %q, want %q", got, want)
		}
	}
}

func TestLoadRejectsUnknownFieldAndInvalidRegex(t *testing.T) {
	t.Parallel()

	unknownPath := filepath.Join(t.TempDir(), "unknown.yml")
	if err := os.WriteFile(unknownPath, []byte("version: 1\nhard_block:\n  - id: r1\n    finding: new_process_exec\n    message_contain: curl\n"), 0o644); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}
	if _, err := Load(unknownPath); err == nil || !strings.Contains(err.Error(), "field message_contain not found") {
		t.Fatalf("Load(unknown) error = %v, want unknown field error", err)
	}

	badRegexPath := filepath.Join(t.TempDir(), "bad-regex.yml")
	if err := os.WriteFile(badRegexPath, []byte("version: 1\nhard_block:\n  - id: r1\n    finding: new_process_exec\n    message_regex: '[unterminated'\n"), 0o644); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}
	if _, err := Load(badRegexPath); err == nil || !strings.Contains(err.Error(), "message_regex is invalid") {
		t.Fatalf("Load(badRegex) error = %v, want invalid message_regex error", err)
	}
}

func TestRepositoryRuleFilesLoadAndMatchEmbeddedDefault(t *testing.T) {
	t.Parallel()

	paths := []string{
		"../../rules/default.yml",
		"../../rules/default-with-sample-noise.yml",
	}

	for _, path := range paths {
		path := path
		t.Run(path, func(t *testing.T) {
			t.Parallel()

			file, err := Load(path)
			if err != nil {
				t.Fatalf("Load(%q) error = %v", path, err)
			}
			if file.Version != 1 {
				t.Fatalf("Load(%q).Version = %d, want 1", path, file.Version)
			}
		})
	}

	repoDefault, err := os.ReadFile("../../rules/default.yml")
	if err != nil {
		t.Fatalf("ReadFile(repo default) error = %v", err)
	}
	embeddedDefault, err := os.ReadFile("../preset/assets/rules/default.yml")
	if err != nil {
		t.Fatalf("ReadFile(embedded default) error = %v", err)
	}
	if !bytes.Equal(repoDefault, embeddedDefault) {
		t.Fatal("rules/default.yml and internal/preset/assets/rules/default.yml have diverged")
	}

	defaultRules, err := Load("../../rules/default.yml")
	if err != nil {
		t.Fatalf("Load(default.yml) error = %v", err)
	}
	sampleNoiseRules, err := Load("../../rules/default-with-sample-noise.yml")
	if err != nil {
		t.Fatalf("Load(default-with-sample-noise.yml) error = %v", err)
	}
	if !reflect.DeepEqual(defaultRules.HardBlock, sampleNoiseRules.HardBlock) || !reflect.DeepEqual(defaultRules.Review, sampleNoiseRules.Review) {
		t.Fatal("rules/default-with-sample-noise.yml hard_block/review rules have diverged from rules/default.yml")
	}
}

func TestValidateNormalizesWhitespaceInRuleFields(t *testing.T) {
	t.Parallel()

	file := File{
		Version: 1,
		Review: []Rule{
			{ID: " r1 ", Finding: " new_process_exec ", Step: " exercise "},
		},
	}
	if err := file.Validate(); err != nil {
		t.Fatalf("Validate() error = %v", err)
	}
	got := file.Review[0]
	if got.ID != "r1" || got.Finding != "new_process_exec" || got.Step != "exercise" {
		t.Fatalf("normalized rule = %#v, want trimmed ID/Finding/Step", got)
	}
}
