package cmd

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/room215/limier/internal/report"
	"github.com/room215/limier/internal/verdict"
)

func TestRunGitHubCISupplyChainDiffDetection(t *testing.T) {
	t.Parallel()

	planOnlyCases := []struct {
		name           string
		baseFiles      map[string]string
		headFiles      map[string]string
		wantIssueMatch string
	}{
		{
			name: "same-version lockfile integrity swap",
			baseFiles: map[string]string{
				"package.json": `{"name":"demo","version":"1.0.0","dependencies":{"left-pad":"1.0.0"}}` + "\n",
				"package-lock.json": `{
  "lockfileVersion": 3,
  "packages": {
    "": {"name": "demo", "version": "1.0.0"},
    "node_modules/left-pad": {
      "version": "1.0.0",
      "resolved": "https://registry.npmjs.org/left-pad/-/left-pad-1.0.0.tgz",
      "integrity": "sha512-original-digest"
    }
  }
}` + "\n",
			},
			headFiles: map[string]string{
				"package.json": `{"name":"demo","version":"1.0.0","dependencies":{"left-pad":"1.0.0"}}` + "\n",
				"package-lock.json": `{
  "lockfileVersion": 3,
  "packages": {
    "": {"name": "demo", "version": "1.0.0"},
    "node_modules/left-pad": {
      "version": "1.0.0",
      "resolved": "https://registry.npmjs.org/left-pad/-/left-pad-1.0.0.tgz",
      "integrity": "sha512-modified-digest"
    }
  }
}` + "\n",
			},
			wantIssueMatch: "left-pad",
		},
		{
			name: "same-version lockfile resolved URL redirect",
			baseFiles: map[string]string{
				"package.json": `{"name":"demo","version":"1.0.0","dependencies":{"left-pad":"1.0.0"}}` + "\n",
				"package-lock.json": `{
  "lockfileVersion": 3,
  "packages": {
    "": {"name": "demo", "version": "1.0.0"},
    "node_modules/left-pad": {
      "version": "1.0.0",
      "resolved": "https://registry.npmjs.org/left-pad/-/left-pad-1.0.0.tgz",
      "integrity": "sha512-original-digest"
    }
  }
}` + "\n",
			},
			headFiles: map[string]string{
				"package.json": `{"name":"demo","version":"1.0.0","dependencies":{"left-pad":"1.0.0"}}` + "\n",
				"package-lock.json": `{
  "lockfileVersion": 3,
  "packages": {
    "": {"name": "demo", "version": "1.0.0"},
    "node_modules/left-pad": {
      "version": "1.0.0",
      "resolved": "https://registry.example.test/left-pad/-/left-pad-1.0.0.tgz",
      "integrity": "sha512-original-digest"
    }
  }
}` + "\n",
			},
			wantIssueMatch: "registry.example.test",
		},
		{
			name: "upgrade pointing to non-default registry in lockfile",
			baseFiles: map[string]string{
				"package.json": `{"name":"demo","version":"1.0.0","dependencies":{"left-pad":"^1.0.0"}}` + "\n",
				"package-lock.json": `{
  "lockfileVersion": 3,
  "packages": {
    "": {"name": "demo", "version": "1.0.0"},
    "node_modules/left-pad": {
      "version": "1.0.0",
      "resolved": "https://registry.npmjs.org/left-pad/-/left-pad-1.0.0.tgz",
      "integrity": "sha512-base"
    }
  }
}` + "\n",
			},
			headFiles: map[string]string{
				"package.json": `{"name":"demo","version":"1.0.0","dependencies":{"left-pad":"^1.1.0"}}` + "\n",
				"package-lock.json": `{
  "lockfileVersion": 3,
  "packages": {
    "": {"name": "demo", "version": "1.0.0"},
    "node_modules/left-pad": {
      "version": "1.1.0",
      "resolved": "https://registry.example.test/left-pad/-/left-pad-1.1.0.tgz",
      "integrity": "sha512-cand"
    }
  }
}` + "\n",
			},
			wantIssueMatch: "registry.example.test",
		},
		{
			name: "pip registry config hijack",
			baseFiles: map[string]string{
				"pip.conf": "[global]\nindex-url = https://pypi.org/simple\n",
			},
			headFiles: map[string]string{
				"pip.conf": "[global]\nindex-url = https://pypi.example.test/simple\n",
			},
			wantIssueMatch: "pip.conf",
		},
		{
			name: "cargo registry config hijack",
			baseFiles: map[string]string{
				".cargo/config.toml": "[net]\noffline = false\n",
			},
			headFiles: map[string]string{
				".cargo/config.toml": "[source.crates-io]\nreplace-with = \"custom\"\n[source.custom]\nregistry = \"sparse+https://crates.example.test/\"\n",
			},
			wantIssueMatch: ".cargo/config.toml",
		},
		{
			name: "vendored node_modules addition",
			baseFiles: map[string]string{
				"README.md": "demo\n",
			},
			headFiles: map[string]string{
				"README.md":                  "demo\n",
				"node_modules/demo/index.js": "module.exports = {};\n",
			},
			wantIssueMatch: "node_modules/demo/index.js",
		},
		{
			name: "vendored directory addition",
			baseFiles: map[string]string{
				"README.md": "demo\n",
			},
			headFiles: map[string]string{
				"README.md":        "demo\n",
				"vendor/helper.py": "VALUE = 1\n",
			},
			wantIssueMatch: "vendor/helper.py",
		},
		{
			name: "committed package archive",
			baseFiles: map[string]string{
				"README.md": "demo\n",
			},
			headFiles: map[string]string{
				"README.md":              "demo\n",
				"packages/dep-1.1.0.tgz": "placeholder-archive\n",
			},
			wantIssueMatch: "packages/dep-1.1.0.tgz",
		},
		{
			name: "limier workflow policy edit",
			baseFiles: map[string]string{
				".github/workflows/limier.yml": "name: limier\non: [pull_request]\n",
			},
			headFiles: map[string]string{
				".github/workflows/limier.yml": "name: limier\non: [workflow_dispatch]\n",
			},
			wantIssueMatch: ".github/workflows/limier.yml",
		},
		{
			name: "new npm postinstall script added in manifest",
			baseFiles: map[string]string{
				"package.json": `{"name":"demo","version":"1.0.0","scripts":{"test":"node test.js"}}` + "\n",
			},
			headFiles: map[string]string{
				"package.json": `{"name":"demo","version":"1.0.0","scripts":{"test":"node test.js","postinstall":"node setup.js"}}` + "\n",
			},
			wantIssueMatch: "postinstall",
		},
	}

	for _, tc := range planOnlyCases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			repo, baseSHA, headSHA := initTestGitRepo(t, tc.baseFiles, tc.headFiles)
			eventPath := filepath.Join(t.TempDir(), "event.json")
			writeCITestFile(t, eventPath, `{"pull_request":{"number":90,"base":{"sha":"`+baseSHA+`"},"head":{"sha":"`+headSHA+`"}}}`)
			ghOut := filepath.Join(t.TempDir(), "github_output.txt")
			outputDir := filepath.Join(t.TempDir(), "limier")

			ranDocker := false
			err := runGitHubCI(t.Context(), githubCIOptions{
				outputDir: outputDir,
				failOn:    "needs_review,block,rerun",
				repoDir:   repo,
				planOnly:  true,
				getenv: mapCIEnv(map[string]string{
					"GITHUB_EVENT_NAME": "pull_request",
					"GITHUB_EVENT_PATH": eventPath,
					"GITHUB_OUTPUT":     ghOut,
				}),
				runFn: func(_ context.Context, _ runOptions) (report.Report, error) {
					ranDocker = true
					return report.Report{}, nil
				},
			})
			requireExitCode(t, err, 1)
			if ranDocker {
				t.Fatal("plan-only unexpectedly executed runFn")
			}

			status := readCIStatus(t, filepath.Join(outputDir, "status.json"))
			if status.Status != "needs_review" || status.OperatorRecommendation != "needs_review" {
				t.Fatalf("status = %#v, want needs_review", status)
			}
			if status.PolicyExitCode != 1 {
				t.Fatalf("status.PolicyExitCode = %d, want 1", status.PolicyExitCode)
			}

			comment := readFileText(t, filepath.Join(outputDir, "comment.md"))
			buildSummary := readFileText(t, filepath.Join(outputDir, "build-summary.md"))
			if !strings.Contains(comment, tc.wantIssueMatch) {
				t.Fatalf("comment.md does not mention %q:\n%s", tc.wantIssueMatch, comment)
			}
			if !strings.Contains(buildSummary, tc.wantIssueMatch) {
				t.Fatalf("build-summary.md does not mention %q:\n%s", tc.wantIssueMatch, buildSummary)
			}

			ghText := readFileText(t, ghOut)
			if !strings.Contains(ghText, "needs-run=false") || !strings.Contains(ghText, "operator-recommendation=needs_review") {
				t.Fatalf("GITHUB_OUTPUT = %q, want needs-run=false and operator-recommendation=needs_review", ghText)
			}
		})
	}

	t.Run("added transitive dependency alongside clean direct upgrade floors PR at needs_review", func(t *testing.T) {
		t.Parallel()

		repo, baseSHA, headSHA := initTestGitRepo(t, map[string]string{
			"package.json": `{"name":"demo","version":"1.0.0","dependencies":{"left-pad":"^1.0.0"}}` + "\n",
			"package-lock.json": `{
  "lockfileVersion": 3,
  "packages": {
    "": {"name": "demo", "version": "1.0.0"},
    "node_modules/left-pad": {
      "version": "1.0.0",
      "resolved": "https://registry.npmjs.org/left-pad/-/left-pad-1.0.0.tgz",
      "integrity": "sha512-base"
    }
  }
}` + "\n",
		}, map[string]string{
			"package.json": `{"name":"demo","version":"1.0.0","dependencies":{"left-pad":"^1.1.0"}}` + "\n",
			"package-lock.json": `{
  "lockfileVersion": 3,
  "packages": {
    "": {"name": "demo", "version": "1.0.0"},
    "node_modules/left-pad": {
      "version": "1.1.0",
      "resolved": "https://registry.npmjs.org/left-pad/-/left-pad-1.1.0.tgz",
      "integrity": "sha512-cand"
    },
    "node_modules/helper-leaf": {
      "version": "1.0.0",
      "resolved": "https://registry.npmjs.org/helper-leaf/-/helper-leaf-1.0.0.tgz",
      "integrity": "sha512-leaf"
    }
  }
}` + "\n",
		})
		eventPath := filepath.Join(t.TempDir(), "event.json")
		writeCITestFile(t, eventPath, `{"pull_request":{"number":91,"base":{"sha":"`+baseSHA+`"},"head":{"sha":"`+headSHA+`"}}}`)
		outputDir := filepath.Join(t.TempDir(), "limier")

		var reviewed []string
		err := runGitHubCI(t.Context(), githubCIOptions{
			outputDir: outputDir,
			failOn:    "needs_review,block,rerun",
			repoDir:   repo,
			getenv: mapCIEnv(map[string]string{
				"GITHUB_EVENT_NAME": "pull_request",
				"GITHUB_EVENT_PATH": eventPath,
			}),
			runFn: func(_ context.Context, opts runOptions) (report.Report, error) {
				reviewed = append(reviewed, opts.ecosystem+":"+opts.packageName+"@"+opts.currentVersion+"->"+opts.candidateVersion)
				return fakeRunReport(opts, verdict.TechnicalNoDiff, verdict.RecommendationGoodToGo, 0), nil
			},
		})
		requireExitCode(t, err, 1)

		if len(reviewed) != 1 || reviewed[0] != "npm:left-pad@1.0.0->1.1.0" {
			t.Fatalf("reviewed upgrades = %v, want [npm:left-pad@1.0.0->1.1.0]", reviewed)
		}

		status := readCIStatus(t, filepath.Join(outputDir, "status.json"))
		if status.Status != "ran" || status.OperatorRecommendation != "needs_review" {
			t.Fatalf("status = %#v, want ran/needs_review", status)
		}
		if len(status.Issues) == 0 || !strings.Contains(strings.Join(status.Issues, "\n"), "helper-leaf") {
			t.Fatalf("status.Issues = %#v, want issue naming added transitive package helper-leaf", status.Issues)
		}
		comment := readFileText(t, filepath.Join(outputDir, "comment.md"))
		if !strings.Contains(comment, "helper-leaf") {
			t.Fatalf("comment.md does not surface added transitive package helper-leaf:\n%s", comment)
		}
	})
}
