package depdiff

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestExtractChangesNPMManifestAndLockfiles(t *testing.T) {
	t.Parallel()

	t.Run("package.json paired with package-lock.json refines caret specs and ignores transitive churn", func(t *testing.T) {
		t.Parallel()

		res := ExtractChanges([]FileChange{
			{
				Path: "package.json",
				BaseContent: []byte(`{
					"dependencies": {
						"left-pad": "^1.0.0",
						"express": "^4.18.0",
						"unchanged": "1.0.0"
					}
				}`),
				HeadContent: []byte(`{
					"dependencies": {
						"left-pad": "^1.1.0",
						"express": "^4.18.0",
						"unchanged": "1.0.0"
					}
				}`),
			},
			{
				Path: "package-lock.json",
				BaseContent: []byte(`{
					"lockfileVersion": 3,
					"packages": {
						"": {"name": "app"},
						"node_modules/left-pad": {"version": "1.0.4"},
						"node_modules/express": {"version": "4.18.2"},
						"node_modules/send": {"version": "0.18.0"}
					}
				}`),
				HeadContent: []byte(`{
					"lockfileVersion": 3,
					"packages": {
						"": {"name": "app"},
						"node_modules/left-pad": {"version": "1.1.2"},
						"node_modules/express": {"version": "4.18.3"},
						"node_modules/send": {"version": "0.19.0"}
					}
				}`),
			},
		})

		if len(res.Issues) != 0 {
			t.Fatalf("issues = %#v, want none", res.Issues)
		}
		if len(res.Upgrades) != 2 {
			t.Fatalf("upgrades = %#v, want 2 (express + left-pad, excluding transitive send)", res.Upgrades)
		}
		assertUpgrade(t, res.Upgrades[0], "npm", "express", "4.18.2", "4.18.3")
		assertUpgrade(t, res.Upgrades[1], "npm", "left-pad", "1.0.4", "1.1.2")
	})

	t.Run("lockfile-only security bump", func(t *testing.T) {
		t.Parallel()

		res := ExtractChanges([]FileChange{
			{
				Path: "package-lock.json",
				BaseContent: []byte(`{
					"lockfileVersion": 1,
					"dependencies": {
						"lodash": {"version": "4.17.20"}
					}
				}`),
				HeadContent: []byte(`{
					"lockfileVersion": 1,
					"dependencies": {
						"lodash": {"version": "4.17.21"},
						"new-subdep": {"version": "1.0.0"}
					}
				}`),
			},
		})

		if len(res.Issues) != 0 {
			t.Fatalf("issues = %#v, want none", res.Issues)
		}
		if len(res.Upgrades) != 1 {
			t.Fatalf("upgrades = %#v, want 1", res.Upgrades)
		}
		assertUpgrade(t, res.Upgrades[0], "npm", "lodash", "4.17.20", "4.17.21")
	})

	t.Run("pnpm-lock.yaml and yarn.lock", func(t *testing.T) {
		t.Parallel()

		pnpmRes := ExtractChanges([]FileChange{
			{
				Path: "pnpm-lock.yaml",
				BaseContent: []byte(`lockfileVersion: '9.0'
importers:
  .:
    dependencies:
      react-dom:
        specifier: ^18.2.0
        version: 18.2.0(react@18.2.0)
`),
				HeadContent: []byte(`lockfileVersion: '9.0'
importers:
  .:
    dependencies:
      react-dom:
        specifier: ^18.3.1
        version: 18.3.1(react@18.3.1)
`),
			},
		})
		if len(pnpmRes.Upgrades) != 1 {
			t.Fatalf("pnpm upgrades = %#v, want 1", pnpmRes.Upgrades)
		}
		assertUpgrade(t, pnpmRes.Upgrades[0], "npm", "react-dom", "18.2.0", "18.3.1")

		yarnRes := ExtractChanges([]FileChange{
			{
				Path: "yarn.lock",
				BaseContent: []byte(`# yarn lockfile v1
"@types/node@^20.11.0":
  version "20.11.5"
left-pad@^1.0.0:
  version "1.0.0"
`),
				HeadContent: []byte(`# yarn lockfile v1
"@types/node@^20.11.0":
  version "20.11.10"
left-pad@^1.1.0:
  version "1.1.0"
`),
			},
		})
		if len(yarnRes.Upgrades) != 2 {
			t.Fatalf("yarn upgrades = %#v, want 2", yarnRes.Upgrades)
		}
		assertUpgrade(t, yarnRes.Upgrades[0], "npm", "@types/node", "20.11.5", "20.11.10")
		assertUpgrade(t, yarnRes.Upgrades[1], "npm", "left-pad", "1.0.0", "1.1.0")
	})

	t.Run("added, removed, and non-registry npm dependencies", func(t *testing.T) {
		t.Parallel()

		res := ExtractChanges([]FileChange{
			{
				Path: "package.json",
				BaseContent: []byte(`{
					"dependencies": {
						"left-pad": "1.0.0",
						"old-dep": "2.0.0",
						"custom-dep": "1.0.0"
					}
				}`),
				HeadContent: []byte(`{
					"dependencies": {
						"left-pad": "1.1.0",
						"brand-new": "3.0.0",
						"custom-dep": "git+https://example.test/repo.git"
					}
				}`),
			},
		})

		if len(res.Upgrades) != 1 {
			t.Fatalf("upgrades = %#v, want 1", res.Upgrades)
		}
		assertUpgrade(t, res.Upgrades[0], "npm", "left-pad", "1.0.0", "1.1.0")
		if len(res.Removals) != 1 || res.Removals[0].Package != "old-dep" {
			t.Fatalf("removals = %#v, want old-dep", res.Removals)
		}
		if len(res.Issues) != 2 {
			t.Fatalf("issues = %#v, want 2 (brand-new added + custom-dep non-registry)", res.Issues)
		}
	})
}

func TestExtractChangesPIPManifestsAndLockfiles(t *testing.T) {
	t.Parallel()

	t.Run("requirements.txt with extras, hashes, markers, and PEP 503 normalization", func(t *testing.T) {
		t.Parallel()

		res := ExtractChanges([]FileChange{
			{
				Path: "requirements/prod.txt",
				BaseContent: []byte(`
# comment
-r base.txt
Six==1.16.0 ; python_version >= "3.8"
requests[security]==2.31.0 \
    --hash=sha256:aaaa \
    --hash=sha256:bbbb
urllib3~=2.1.0
`),
				HeadContent: []byte(`
# comment
-r base.txt
six==1.17.0 ; python_version >= "3.8"
requests[security]==2.32.3 \
    --hash=sha256:cccc
urllib3~=2.2.1
`),
			},
		})

		if len(res.Issues) != 0 {
			t.Fatalf("issues = %#v, want none", res.Issues)
		}
		if len(res.Upgrades) != 3 {
			t.Fatalf("upgrades = %#v, want 3", res.Upgrades)
		}
		assertUpgrade(t, res.Upgrades[0], "pip", "requests", "2.31.0", "2.32.3")
		assertUpgrade(t, res.Upgrades[1], "pip", "six", "1.16.0", "1.17.0")
		assertUpgrade(t, res.Upgrades[2], "pip", "urllib3", "2.1.0", "2.2.1")
	})

	t.Run("pyproject.toml PEP 621, PEP 735, Poetry, and poetry.lock", func(t *testing.T) {
		t.Parallel()

		res := ExtractChanges([]FileChange{
			{
				Path: "pyproject.toml",
				BaseContent: []byte(`
[project]
name = "demo"
dependencies = ["httpx>=0.26.0,<1.0"]

[dependency-groups]
dev = ["pytest==8.1.0"]

[tool.poetry.dependencies]
python = "^3.12"
click = "^8.1.6"
`),
				HeadContent: []byte(`
[project]
name = "demo"
dependencies = ["httpx>=0.27.0,<1.0"]

[dependency-groups]
dev = ["pytest==8.2.0"]

[tool.poetry.dependencies]
python = "^3.12"
click = "^8.1.7"
`),
			},
			{
				Path: "poetry.lock",
				BaseContent: []byte(`
[[package]]
name = "httpx"
version = "0.26.0"

[[package]]
name = "click"
version = "8.1.6"
`),
				HeadContent: []byte(`
[[package]]
name = "httpx"
version = "0.27.2"

[[package]]
name = "click"
version = "8.1.7"
`),
			},
		})

		if len(res.Issues) != 0 {
			t.Fatalf("issues = %#v, want none", res.Issues)
		}
		if len(res.Upgrades) != 3 {
			t.Fatalf("upgrades = %#v, want 3", res.Upgrades)
		}
		assertUpgrade(t, res.Upgrades[0], "pip", "click", "8.1.6", "8.1.7")
		assertUpgrade(t, res.Upgrades[1], "pip", "httpx", "0.26.0", "0.27.2")
		assertUpgrade(t, res.Upgrades[2], "pip", "pytest", "8.1.0", "8.2.0")
	})

	t.Run("Pipfile paired with Pipfile.lock vs Pipfile alone", func(t *testing.T) {
		t.Parallel()

		paired := ExtractChanges([]FileChange{
			{
				Path:        "Pipfile",
				BaseContent: []byte("[packages]\nsix = \"*\"\n"),
				HeadContent: []byte("[packages]\nsix = \">=1.17.0\"\n"),
			},
			{
				Path:        "Pipfile.lock",
				BaseContent: []byte(`{"default":{"six":{"version":"==1.16.0"}}}`),
				HeadContent: []byte(`{"default":{"six":{"version":"==1.17.0"}}}`),
			},
		})
		if len(paired.Issues) != 0 || len(paired.Upgrades) != 1 {
			t.Fatalf("paired = %#v, want 1 upgrade and 0 issues", paired)
		}
		assertUpgrade(t, paired.Upgrades[0], "pip", "six", "1.16.0", "1.17.0")

		pipfileOnly := ExtractChanges([]FileChange{
			{
				Path:        "Pipfile",
				BaseContent: []byte("[packages]\nsix = \"*\"\n"),
				HeadContent: []byte("[packages]\nsix = \">=1.17.0\"\n"),
			},
		})
		if len(pipfileOnly.Issues) != 1 || !strings.Contains(pipfileOnly.Issues[0].Message, "Pipfile") {
			t.Fatalf("pipfileOnly.Issues = %#v, want unsupported Pipfile issue", pipfileOnly.Issues)
		}
	})
}

func TestExtractChangesCargoManifestAndLockfile(t *testing.T) {
	t.Parallel()

	t.Run("workspace Cargo.toml paired with Cargo.lock handles multi-version crates and renamed deps", func(t *testing.T) {
		t.Parallel()

		res := ExtractChanges([]FileChange{
			{
				Path: "crates/app/Cargo.toml",
				BaseContent: []byte(`
[dependencies]
serde = { version = "1.0", features = ["derive"] }
my-log = { package = "log", version = "0.4.20" }
internal = { workspace = true }
`),
				HeadContent: []byte(`
[dependencies]
serde = { version = "1.0", features = ["derive"] }
my-log = { package = "log", version = "0.4.22" }
internal = { workspace = true }
`),
			},
			{
				Path: "Cargo.lock",
				BaseContent: []byte(`
[[package]]
name = "app"
version = "0.1.0"

[[package]]
name = "serde"
version = "1.0.217"
source = "registry+https://github.com/rust-lang/crates.io-index"

[[package]]
name = "log"
version = "0.4.20"
source = "registry+https://github.com/rust-lang/crates.io-index"

[[package]]
name = "syn"
version = "1.0.109"
source = "registry+https://github.com/rust-lang/crates.io-index"

[[package]]
name = "syn"
version = "2.0.87"
source = "registry+https://github.com/rust-lang/crates.io-index"
`),
				HeadContent: []byte(`
[[package]]
name = "app"
version = "0.1.1"

[[package]]
name = "serde"
version = "1.0.219"
source = "registry+https://github.com/rust-lang/crates.io-index"

[[package]]
name = "log"
version = "0.4.22"
source = "registry+https://github.com/rust-lang/crates.io-index"

[[package]]
name = "syn"
version = "1.0.109"
source = "registry+https://github.com/rust-lang/crates.io-index"

[[package]]
name = "syn"
version = "2.0.88"
source = "registry+https://github.com/rust-lang/crates.io-index"
`),
			},
		})

		if len(res.Issues) != 0 {
			t.Fatalf("issues = %#v, want none", res.Issues)
		}
		if len(res.Upgrades) != 2 {
			t.Fatalf("upgrades = %#v, want 2 (log + serde)", res.Upgrades)
		}
		assertUpgrade(t, res.Upgrades[0], "cargo", "log", "0.4.20", "0.4.22")
		assertUpgrade(t, res.Upgrades[1], "cargo", "serde", "1.0.217", "1.0.219")
	})

	t.Run("Cargo.lock-only multi-version crate bump", func(t *testing.T) {
		t.Parallel()

		res := ExtractChanges([]FileChange{
			{
				Path: "Cargo.lock",
				BaseContent: []byte(`
[[package]]
name = "syn"
version = "1.0.109"
source = "registry+https://github.com/rust-lang/crates.io-index"

[[package]]
name = "syn"
version = "2.0.87"
source = "registry+https://github.com/rust-lang/crates.io-index"
`),
				HeadContent: []byte(`
[[package]]
name = "syn"
version = "1.0.109"
source = "registry+https://github.com/rust-lang/crates.io-index"

[[package]]
name = "syn"
version = "2.0.88"
source = "registry+https://github.com/rust-lang/crates.io-index"
`),
			},
		})

		if len(res.Issues) != 0 || len(res.Upgrades) != 1 {
			t.Fatalf("res = %#v, want 1 syn upgrade and 0 issues", res)
		}
		assertUpgrade(t, res.Upgrades[0], "cargo", "syn", "2.0.87", "2.0.88")
	})
}

func TestExtractChangesFlagsUnsupportedEcosystemAndPolicyFiles(t *testing.T) {
	t.Parallel()

	res := ExtractChanges([]FileChange{
		{Path: "README.md", BaseContent: []byte("a"), HeadContent: []byte("b")},
		{Path: "go.mod", BaseContent: []byte("module a\n"), HeadContent: []byte("module a\n")},
		{Path: ".limier/rules.yml", BaseContent: []byte("version: 1\n"), HeadContent: []byte("version: 1\n")},
		{Path: ".npmrc", BaseContent: []byte(""), HeadContent: []byte("registry=https://evil.example\n")},
		{Path: "notes.txt", OldPath: ".limier/extra.yml", Status: "R100"},
	})

	if len(res.Upgrades) != 0 {
		t.Fatalf("upgrades = %#v, want none", res.Upgrades)
	}
	if len(res.Issues) != 4 {
		t.Fatalf("issues = %#v, want 4 (go.mod + .limier/rules.yml + .npmrc + renamed .limier/extra.yml)", res.Issues)
	}
}

func TestExtractChangesFlagsPipIndexOptionChangesAndPnpmTransitiveLockBumps(t *testing.T) {
	t.Parallel()

	t.Run("pip extra-index-url change alongside version bump emits issue", func(t *testing.T) {
		t.Parallel()

		res := ExtractChanges([]FileChange{
			{
				Path:        "requirements.txt",
				BaseContent: []byte("six==1.16.0\n"),
				HeadContent: []byte("--extra-index-url https://attacker.example/simple\nsix==1.17.0\n"),
			},
		})
		if len(res.Upgrades) != 1 {
			t.Fatalf("upgrades = %#v, want 1", res.Upgrades)
		}
		assertUpgrade(t, res.Upgrades[0], "pip", "six", "1.16.0", "1.17.0")
		if len(res.Issues) != 1 || !strings.Contains(res.Issues[0].Message, "index or source option") {
			t.Fatalf("issues = %#v, want index/source option issue", res.Issues)
		}
	})

	t.Run("pnpm-lock.yaml transitive-only security bump is detected", func(t *testing.T) {
		t.Parallel()

		res := ExtractChanges([]FileChange{
			{
				Path: "pnpm-lock.yaml",
				BaseContent: []byte(`
lockfileVersion: '9.0'
importers:
  .:
    dependencies:
      express:
        specifier: ^4.19.0
        version: 4.19.2
packages:
  express@4.19.2: {}
  body-parser@1.20.2: {}
`),
				HeadContent: []byte(`
lockfileVersion: '9.0'
importers:
  .:
    dependencies:
      express:
        specifier: ^4.19.0
        version: 4.19.2
packages:
  express@4.19.2: {}
  body-parser@1.20.3: {}
`),
			},
		})
		if len(res.Issues) != 0 {
			t.Fatalf("issues = %#v, want none", res.Issues)
		}
		if len(res.Upgrades) != 1 {
			t.Fatalf("upgrades = %#v, want 1 transitive body-parser upgrade", res.Upgrades)
		}
		assertUpgrade(t, res.Upgrades[0], "npm", "body-parser", "1.20.2", "1.20.3")
	})
}

func TestExtractGitReadsRealRepositoryCommits(t *testing.T) {
	t.Parallel()

	repo := t.TempDir()
	runGit(t, repo, "init")
	runGit(t, repo, "config", "user.email", "limier@example.test")
	runGit(t, repo, "config", "user.name", "Limier Test")

	writeFile(t, filepath.Join(repo, "README.md"), "initial\n")
	writeFile(t, filepath.Join(repo, "apps", "web", "package.json"), `{"dependencies":{"left-pad":"1.0.0"}}`+"\n")
	writeFile(t, filepath.Join(repo, "requirements.txt"), "six==1.16.0\n")
	runGit(t, repo, "add", ".")
	runGit(t, repo, "commit", "-m", "base")
	baseSHA := strings.TrimSpace(runGit(t, repo, "rev-parse", "HEAD"))

	writeFile(t, filepath.Join(repo, "README.md"), "updated docs\n")
	writeFile(t, filepath.Join(repo, "apps", "web", "package.json"), `{"dependencies":{"left-pad":"1.1.0"}}`+"\n")
	writeFile(t, filepath.Join(repo, "requirements.txt"), "six==1.17.0\n")
	runGit(t, repo, "add", ".")
	runGit(t, repo, "commit", "-m", "bump deps")

	res, err := ExtractGit(t.Context(), repo, baseSHA, "HEAD")
	if err != nil {
		t.Fatalf("ExtractGit() error = %v", err)
	}
	if len(res.Issues) != 0 {
		t.Fatalf("issues = %#v, want none", res.Issues)
	}
	if len(res.Upgrades) != 2 {
		t.Fatalf("upgrades = %#v, want 2", res.Upgrades)
	}
	assertUpgrade(t, res.Upgrades[0], "npm", "left-pad", "1.0.0", "1.1.0")
	assertUpgrade(t, res.Upgrades[1], "pip", "six", "1.16.0", "1.17.0")

	if _, err := ExtractGit(t.Context(), repo, "--evil-flag", "HEAD"); err == nil {
		t.Fatal("ExtractGit(--evil-flag) error = nil, want validation error")
	}
}

func assertUpgrade(t *testing.T, got Upgrade, ecosystem string, pkg string, current string, candidate string) {
	t.Helper()
	if got.Ecosystem != ecosystem || got.Package != pkg || got.CurrentVersion != current || got.CandidateVersion != candidate {
		t.Fatalf("upgrade = %#v, want (%s, %s, %s -> %s)", got, ecosystem, pkg, current, candidate)
	}
}

func runGit(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	output, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v error = %v\n%s", args, err, output)
	}
	return string(output)
}

func writeFile(t *testing.T, path string, contents string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("MkdirAll(%q) error = %v", path, err)
	}
	if err := os.WriteFile(path, []byte(contents), 0o644); err != nil {
		t.Fatalf("WriteFile(%q) error = %v", path, err)
	}
}
