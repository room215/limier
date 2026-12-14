package depdiff

import (
	"fmt"
	"path"
	"sort"
	"strings"

	toml "github.com/pelletier/go-toml/v2"
)

type cargoDepSpec struct {
	section     string
	alias       string
	name        string
	rawSpec     string
	sourceSig   string // canonical source fields for non-registry entries (not printed to avoid leaking credentials)
	version     string
	hasExact    bool
	nonRegistry bool
	workspace   bool
}

func extractCargoChanges(changes []FileChange) Result {
	if len(changes) == 0 {
		return Result{}
	}

	var result Result
	var manifests []FileChange
	lockUpgradesByDir := map[string][]Upgrade{}

	// 1. Parse and diff EVERY changed Cargo.lock independently (C2a, C2b, C2c, H5).
	for _, change := range changes {
		c := classifyFilePath(change.Path)
		switch c.role {
		case roleManifest:
			manifests = append(manifests, change)
		case roleLockfile:
			dir := path.Dir(change.Path)
			parsed, parseIssues := parseCargoLockChange(change)
			result.Issues = append(result.Issues, parseIssues...)
			if len(parseIssues) > 0 && change.Status != "A" && change.Status != "D" {
				continue
			}
			lockRes := diffParsedLock("cargo", parsed)
			mergeResult(&result, lockRes)
			lockUpgradesByDir[dir] = append(lockUpgradesByDir[dir], lockRes.Upgrades...)
		}
	}

	// 2. Diff every changed Cargo.toml manifest (H3, H4, M1, M4, Low renamed deps).
	for _, mf := range manifests {
		baseDeps, baseRaw, baseErr := parseCargoTOML(mf.BaseContent)
		headDeps, headRaw, headErr := parseCargoTOML(mf.HeadContent)
		if baseErr != nil || headErr != nil {
			errMsg := baseErr
			if errMsg == nil {
				errMsg = headErr
			}
			result.Issues = append(result.Issues, Issue{
				Ecosystem: "cargo",
				File:      mf.Path,
				Message:   fmt.Sprintf("parse %s: %v", mf.Path, errMsg),
			})
			continue
		}

		// Flag [patch.*] and [replace] changes (H3).
		for _, section := range []string{"patch", "replace"} {
			if !canonicalValuesEqual(baseRaw[section], headRaw[section]) {
				result.Issues = append(result.Issues, Issue{
					Ecosystem: "cargo",
					File:      mf.Path,
					Message:   fmt.Sprintf("Cargo.toml [%s] section changed in %s", section, mf.Path),
				})
			}
		}

		nearbyUpgrades := nearestDirMatchSlice(path.Dir(mf.Path), lockUpgradesByDir)
		lockByCrate := map[string][]Upgrade{}
		for _, u := range nearbyUpgrades {
			lockByCrate[u.Package] = append(lockByCrate[u.Package], u)
		}

		allKeys := unionCargoSlotKeys(baseDeps, headDeps)
		for _, slotKey := range allKeys {
			baseSpec, inBase := baseDeps[slotKey]
			headSpec, inHead := headDeps[slotKey]

			crateName := headSpec.name
			if crateName == "" {
				crateName = baseSpec.name
			}

			if inHead && !validatePackageName("cargo", crateName) {
				if !inBase || baseSpec != headSpec {
					result.Issues = append(result.Issues, Issue{
						Ecosystem: "cargo",
						Package:   crateName,
						File:      mf.Path,
						Message:   fmt.Sprintf("invalid cargo crate name %q in %s", crateName, mf.Path),
					})
				}
				continue
			}

			// Workspace-inherited entry unchanged on both sides: nothing to do.
			if inBase && inHead && baseSpec.workspace && headSpec.workspace && !baseSpec.nonRegistry && !headSpec.nonRegistry {
				continue
			}

			switch {
			case !inBase && inHead:
				if headSpec.workspace && !headSpec.nonRegistry {
					// Member crate started inheriting an existing workspace dependency;
					// if the workspace root Cargo.toml or Cargo.lock added a new crate, that file flags it.
					// Still flag if no lockfile upgrade covered it? Wait: adding a dep to a member crate
					// can pull in a crate from workspace.dependencies that wasn't used before -> Issue.
					result.Issues = append(result.Issues, Issue{
						Ecosystem: "cargo",
						Package:   crateName,
						File:      mf.Path,
						Message:   fmt.Sprintf("added workspace-inherited cargo dependency %s in %s has no baseline in this manifest", crateName, mf.Path),
					})
					continue
				}
				result.Issues = append(result.Issues, Issue{
					Ecosystem: "cargo",
					Package:   crateName,
					File:      mf.Path,
					Message:   fmt.Sprintf("added cargo dependency %s (%s) in %s has no baseline version to compare", crateName, headSpec.rawSpec, mf.Path),
				})

			case inBase && !inHead:
				result.Removals = append(result.Removals, Removal{
					Ecosystem: "cargo",
					Package:   crateName,
					Version:   baseSpec.version,
					File:      mf.Path,
				})

			case inBase && inHead && baseSpec != headSpec:
				if baseSpec.nonRegistry || headSpec.nonRegistry {
					result.Issues = append(result.Issues, Issue{
						Ecosystem: "cargo",
						Package:   crateName,
						File:      mf.Path,
						Message:   fmt.Sprintf("cargo dependency %s uses non-registry or custom source (%q -> %q) in %s", crateName, baseSpec.rawSpec, headSpec.rawSpec, mf.Path),
					})
					continue
				}
				if baseSpec.name != headSpec.name {
					result.Issues = append(result.Issues, Issue{
						Ecosystem: "cargo",
						Package:   crateName,
						File:      mf.Path,
						Message:   fmt.Sprintf("cargo dependency alias %s changed target crate (%s -> %s) in %s", headSpec.alias, baseSpec.name, headSpec.name, mf.Path),
					})
					continue
				}
				if baseSpec.workspace != headSpec.workspace {
					// Switching between workspace = true and an inline spec: validate inline constraint against lockfile.
					if len(lockByCrate[crateName]) == 1 {
						lu := lockByCrate[crateName][0]
						inlineMatches := true
						if headSpec.hasExact && lu.CandidateVersion != headSpec.version {
							inlineMatches = false
						} else if !headSpec.workspace && !headSpec.hasExact && !semverRangeCompatible(headSpec.rawSpec, lu.CandidateVersion, true) {
							inlineMatches = false
						}
						if inlineMatches {
							result.Upgrades = append(result.Upgrades, Upgrade{
								Ecosystem:        "cargo",
								Package:          crateName,
								CurrentVersion:   lu.CurrentVersion,
								CandidateVersion: lu.CandidateVersion,
								SourceFiles:      []string{mf.Path},
							})
							continue
						}
					}
					result.Issues = append(result.Issues, Issue{
						Ecosystem: "cargo",
						Package:   crateName,
						File:      mf.Path,
						Message:   fmt.Sprintf("cargo dependency %s changed workspace inheritance in %s without a matching Cargo.lock transition", crateName, mf.Path),
					})
					continue
				}

				matchingLock := lockByCrate[crateName]
				if baseSpec.hasExact && headSpec.hasExact {
					if baseSpec.version == headSpec.version {
						continue
					}
					if cmp, ok := compareVersion("cargo", headSpec.version, baseSpec.version); ok && cmp < 0 {
						result.Issues = append(result.Issues, Issue{
							Ecosystem: "cargo",
							Package:   crateName,
							File:      mf.Path,
							Message:   fmt.Sprintf("cargo dependency %s downgraded from %s to %s in %s", crateName, baseSpec.version, headSpec.version, mf.Path),
						})
					}
					if len(matchingLock) > 0 {
						for _, lu := range matchingLock {
							if lu.CandidateVersion != headSpec.version {
								result.Issues = append(result.Issues, Issue{
									Ecosystem: "cargo",
									Package:   crateName,
									File:      mf.Path,
									Message:   fmt.Sprintf("cargo manifest pin %s=%s in %s does not match Cargo.lock candidate version %s", crateName, headSpec.version, mf.Path, lu.CandidateVersion),
								})
								goto nextSlot
							}
						}
						result.Upgrades = append(result.Upgrades, Upgrade{
							Ecosystem:        "cargo",
							Package:          crateName,
							CurrentVersion:   matchingLock[0].CurrentVersion,
							CandidateVersion: matchingLock[0].CandidateVersion,
							SourceFiles:      []string{mf.Path},
						})
						continue
					}
					result.Upgrades = append(result.Upgrades, Upgrade{
						Ecosystem:        "cargo",
						Package:          crateName,
						CurrentVersion:   baseSpec.version,
						CandidateVersion: headSpec.version,
						SourceFiles:      []string{mf.Path},
					})
					continue
				}

				// Range spec (including bare "1.2.3" which means "^1.2.3"): accepted ONLY when Cargo.lock resolved a compatible clean Upgrade (H4).
				if len(matchingLock) == 1 && semverRangeCompatible(headSpec.rawSpec, matchingLock[0].CandidateVersion, true) {
					result.Upgrades = append(result.Upgrades, Upgrade{
						Ecosystem:        "cargo",
						Package:          crateName,
						CurrentVersion:   matchingLock[0].CurrentVersion,
						CandidateVersion: matchingLock[0].CandidateVersion,
						SourceFiles:      []string{mf.Path},
					})
					continue
				}
				result.Issues = append(result.Issues, Issue{
					Ecosystem: "cargo",
					Package:   crateName,
					File:      mf.Path,
					Message:   fmt.Sprintf("cargo dependency %s changed from %q to %q in %s, which is not an exact '=x.y.z' pin and was not resolved by Cargo.lock", crateName, baseSpec.rawSpec, headSpec.rawSpec, mf.Path),
				})
			}
		nextSlot:
		}
	}

	return result
}

func parseCargoTOML(data []byte) (map[string]cargoDepSpec, map[string]any, error) {
	if len(bytesTrimSpace(data)) == 0 {
		return map[string]cargoDepSpec{}, map[string]any{}, nil
	}

	var doc map[string]any
	if err := toml.Unmarshal(data, &doc); err != nil {
		return nil, nil, err
	}
	if doc == nil {
		doc = map[string]any{}
	}

	deps := map[string]cargoDepSpec{}
	addSection := func(sectionLabel string, raw any) {
		section, ok := raw.(map[string]any)
		if !ok {
			return
		}
		for aliasKey, entry := range section {
			slotKey := sectionLabel + "::" + aliasKey
			switch v := entry.(type) {
			case string:
				trimmed := strings.TrimSpace(v)
				ver, exact := normalizeExactCargoManifestPin(trimmed)
				deps[slotKey] = cargoDepSpec{
					section:  sectionLabel,
					alias:    aliasKey,
					name:     aliasKey,
					rawSpec:  trimmed,
					version:  ver,
					hasExact: exact,
				}
			case map[string]any:
				pkgName := aliasKey
				if renamed, ok := v["package"].(string); ok && strings.TrimSpace(renamed) != "" {
					pkgName = strings.TrimSpace(renamed)
				}
				cargoSourceKeys := []string{"path", "git", "branch", "tag", "rev", "registry", "registry-index"}
				badKey := ""
				for _, k := range cargoSourceKeys {
					if _, has := v[k]; has {
						badKey = k
						break
					}
				}
				if badKey != "" {
					deps[slotKey] = cargoDepSpec{
						section:     sectionLabel,
						alias:       aliasKey,
						name:        pkgName,
						rawSpec:     badKey,
						sourceSig:   canonicalSourceSignature(v, cargoSourceKeys),
						nonRegistry: true,
					}
					continue
				}
				if ws, ok := v["workspace"].(bool); ok && ws {
					deps[slotKey] = cargoDepSpec{
						section:   sectionLabel,
						alias:     aliasKey,
						name:      pkgName,
						rawSpec:   "workspace=true",
						workspace: true,
					}
					continue
				}
				if verStr, ok := v["version"].(string); ok {
					trimmed := strings.TrimSpace(verStr)
					ver, exact := normalizeExactCargoManifestPin(trimmed)
					deps[slotKey] = cargoDepSpec{
						section:  sectionLabel,
						alias:    aliasKey,
						name:     pkgName,
						rawSpec:  trimmed,
						version:  ver,
						hasExact: exact,
					}
				} else {
					deps[slotKey] = cargoDepSpec{
						section:     sectionLabel,
						alias:       aliasKey,
						name:        pkgName,
						rawSpec:     "missing-version",
						nonRegistry: true,
					}
				}
			}
		}
	}

	for _, sectionName := range []string{"dependencies", "dev-dependencies", "build-dependencies"} {
		addSection(sectionName, doc[sectionName])
	}
	if ws, ok := doc["workspace"].(map[string]any); ok {
		addSection("workspace.dependencies", ws["dependencies"])
	}
	if targets, ok := doc["target"].(map[string]any); ok {
		for targetName, rawTarget := range targets {
			if target, ok := rawTarget.(map[string]any); ok {
				for _, sectionName := range []string{"dependencies", "dev-dependencies", "build-dependencies"} {
					addSection("target."+targetName+"."+sectionName, target[sectionName])
				}
			}
		}
	}

	return deps, doc, nil
}

func parseCargoLockChange(change FileChange) (parsedLock, []Issue) {
	out := parsedLock{
		file:   change.Path,
		status: change.Status,
	}
	if change.Status == "A" || change.Status == "D" {
		return out, nil
	}

	baseEntries, baseErr := parseCargoLockEntries(change.BaseContent)
	headEntries, headErr := parseCargoLockEntries(change.HeadContent)
	if baseErr != nil || headErr != nil {
		errMsg := baseErr
		if errMsg == nil {
			errMsg = headErr
		}
		return out, []Issue{{
			Ecosystem: "cargo",
			File:      change.Path,
			Message:   fmt.Sprintf("parse %s: %v", change.Path, errMsg),
		}}
	}
	out.baseEntries = baseEntries
	out.headEntries = headEntries
	return out, nil
}

func parseCargoLockEntries(data []byte) ([]lockEntry, error) {
	if len(bytesTrimSpace(data)) == 0 {
		return nil, nil
	}
	var doc struct {
		Package []struct {
			Name     string `toml:"name"`
			Version  string `toml:"version"`
			Source   string `toml:"source"`
			Checksum string `toml:"checksum"`
		} `toml:"package"`
	}
	if err := toml.Unmarshal(data, &doc); err != nil {
		return nil, err
	}

	var entries []lockEntry
	for _, pkg := range doc.Package {
		name := strings.TrimSpace(pkg.Name)
		ver := strings.TrimSpace(pkg.Version)
		src := strings.TrimSpace(pkg.Source)
		checksum := strings.TrimSpace(pkg.Checksum)

		le := lockEntry{
			Package:   name,
			Version:   ver,
			Source:    src,
			Integrity: checksum,
		}

		// Local workspace crates have no source and no checksum in Cargo.lock.
		if src == "" && checksum == "" {
			le.Workspace = true
			le.WorkspaceTarget = "workspace:" + name
			entries = append(entries, le)
			continue
		}
		if src == "" && checksum != "" {
			le.RawReason = "Cargo.lock entry has checksum without registry source"
			entries = append(entries, le)
			continue
		}
		if !validatePackageName("cargo", name) {
			le.RawReason = fmt.Sprintf("invalid cargo crate name %q", name)
			entries = append(entries, le)
			continue
		}
		exactVer, ok := normalizeExactCargoVersion(ver)
		if !ok {
			le.RawReason = fmt.Sprintf("non-semver cargo version %q", ver)
			entries = append(entries, le)
			continue
		}
		le.Version = exactVer

		if !isDefaultCratesIOSource(src) {
			le.RawReason = fmt.Sprintf("non-crates.io source %q", src)
			entries = append(entries, le)
			continue
		}
		if src == "sparse+https://index.crates.io" {
			le.Source = "sparse+https://index.crates.io/"
		}
		le.Registry = true
		entries = append(entries, le)
	}
	return entries, nil
}

func unionCargoSlotKeys(a map[string]cargoDepSpec, b map[string]cargoDepSpec) []string {
	seen := make(map[string]struct{}, len(a)+len(b))
	for k := range a {
		seen[k] = struct{}{}
	}
	for k := range b {
		seen[k] = struct{}{}
	}
	out := make([]string, 0, len(seen))
	for k := range seen {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
