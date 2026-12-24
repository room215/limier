package depdiff

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/url"
	"path"
	"reflect"
	"sort"
	"strings"

	"go.yaml.in/yaml/v4"
)

func extractNPMChanges(changes []FileChange, otherInstallHooks map[string]bool) Result {
	if len(changes) == 0 {
		return Result{}
	}

	var result Result
	var manifests []FileChange
	lockUpgradesByDir := map[string][]Upgrade{}

	// 1. Parse and diff EVERY changed lockfile independently (C2a, C2b, C2c, C2e, H5).
	for _, change := range changes {
		c := classifyFilePath(change.Path)
		switch c.role {
		case roleManifest:
			manifests = append(manifests, change)
		case roleLockfile:
			dir := path.Dir(change.Path)
			parsed, parseIssues := parseNPMLockChange(c.kind, change)
			result.Issues = append(result.Issues, parseIssues...)
			if len(parseIssues) > 0 && change.Status != "A" && change.Status != "D" {
				continue
			}
			lockRes := diffParsedLock("npm", parsed)
			mergeResult(&result, lockRes)
			lockUpgradesByDir[dir] = append(lockUpgradesByDir[dir], lockRes.Upgrades...)
		}
	}

	// 2. Diff every changed package.json manifest (H3, H4, M1, M4).
	for _, mf := range manifests {
		baseDoc, baseErr := parsePackageJSONDoc(mf.BaseContent)
		headDoc, headErr := parsePackageJSONDoc(mf.HeadContent)
		if baseErr != nil || headErr != nil {
			errMsg := baseErr
			if errMsg == nil {
				errMsg = headErr
			}
			result.Issues = append(result.Issues, Issue{
				Ecosystem: "npm",
				File:      mf.Path,
				Message:   fmt.Sprintf("parse %s: %v", mf.Path, errMsg),
			})
			continue
		}

		// Flag resolution/tooling-altering sections in package.json (H3 + Medium).
		for _, field := range []string{
			"overrides",
			"resolutions",
			"pnpm",
			"bundledDependencies",
			"bundleDependencies",
			"dependenciesMeta",
			"packageManager",
			"workspaces",
		} {
			if !canonicalValuesEqual(baseDoc.raw[field], headDoc.raw[field]) {
				result.Issues = append(result.Issues, Issue{
					Ecosystem: "npm",
					File:      mf.Path,
					Message:   fmt.Sprintf("package.json %q section changed in %s", field, mf.Path),
				})
			}
		}

		// Flag rejected package.json scripts changes (changed install-time hooks,
		// scripts edits while a local or other repo package.json install-time hook
		// is present, malformed scripts, or script commands that look like
		// package/code fetches) even when paired with an otherwise clean upgrade.
		_, scriptIssues := validatePackageJSONScriptsChange(mf.Path, baseDoc.raw, headDoc.raw, otherInstallHooks[mf.Path])
		result.Issues = append(result.Issues, scriptIssues...)

		nearbyUpgrades := nearestDirMatchSlice(path.Dir(mf.Path), lockUpgradesByDir)
		lockByPkg := map[string][]Upgrade{}
		for _, u := range nearbyUpgrades {
			lockByPkg[u.Package] = append(lockByPkg[u.Package], u)
		}

		allSlots := unionMapKeys(baseDoc.deps, headDoc.deps)
		for _, slotKey := range allSlots {
			_, name, _ := strings.Cut(slotKey, "::")
			baseSpec, inBase := baseDoc.deps[slotKey]
			headSpec, inHead := headDoc.deps[slotKey]

			if !isValidNPMPackageName(name) {
				if inHead && (!inBase || baseSpec != headSpec) {
					result.Issues = append(result.Issues, Issue{
						Ecosystem: "npm",
						Package:   name,
						File:      mf.Path,
						Message:   fmt.Sprintf("invalid npm package name %q in %s", name, mf.Path),
					})
				}
				continue
			}

			switch {
			case !inBase && inHead:
				result.Issues = append(result.Issues, Issue{
					Ecosystem: "npm",
					Package:   name,
					File:      mf.Path,
					Message:   fmt.Sprintf("added npm dependency %s (%s) in %s has no baseline version to compare", name, headSpec, mf.Path),
				})

			case inBase && !inHead:
				result.Removals = append(result.Removals, Removal{
					Ecosystem: "npm",
					Package:   name,
					Version:   baseSpec,
					File:      mf.Path,
				})

			case inBase && inHead && baseSpec != headSpec:
				if isNPMNonRegistrySpec(baseSpec) || isNPMNonRegistrySpec(headSpec) {
					result.Issues = append(result.Issues, Issue{
						Ecosystem: "npm",
						Package:   name,
						File:      mf.Path,
						Message:   fmt.Sprintf("npm dependency %s changed between non-registry/aliased specs (%q -> %q) in %s", name, baseSpec, headSpec, mf.Path),
					})
					continue
				}

				cur, curExact := normalizeExactNPMVersion(baseSpec)
				cand, candExact := normalizeExactNPMVersion(headSpec)
				matchingLock := lockByPkg[name]

				if curExact && candExact {
					if cur == cand {
						continue
					}
					if cmp, ok := compareVersion("npm", cand, cur); ok && cmp < 0 {
						result.Issues = append(result.Issues, Issue{
							Ecosystem: "npm",
							Package:   name,
							File:      mf.Path,
							Message:   fmt.Sprintf("npm dependency %s downgraded from %s to %s in %s", name, cur, cand, mf.Path),
						})
					}
					if len(matchingLock) > 0 {
						// Cross-check exact pin against lockfile candidate(s).
						mismatch := false
						for _, lu := range matchingLock {
							if lu.CandidateVersion != cand {
								mismatch = true
							}
						}
						if mismatch {
							result.Issues = append(result.Issues, Issue{
								Ecosystem: "npm",
								Package:   name,
								File:      mf.Path,
								Message:   fmt.Sprintf("npm manifest pin %s=%s in %s does not match lockfile candidate version", name, cand, mf.Path),
							})
							continue
						}
						// Lockfile already emitted the Upgrade; add manifest to SourceFiles via dedup.
						result.Upgrades = append(result.Upgrades, Upgrade{
							Ecosystem:        "npm",
							Package:          name,
							CurrentVersion:   matchingLock[0].CurrentVersion,
							CandidateVersion: matchingLock[0].CandidateVersion,
							SourceFiles:      []string{mf.Path},
						})
						continue
					}
					result.Upgrades = append(result.Upgrades, Upgrade{
						Ecosystem:        "npm",
						Package:          name,
						CurrentVersion:   cur,
						CandidateVersion: cand,
						SourceFiles:      []string{mf.Path},
					})
					continue
				}

				// Range spec (e.g., ^1.0.0 -> ^1.1.0): accepted ONLY when changed lockfile(s) resolved a unique compatible clean Upgrade (H4).
				if lockUpgrade, ok := uniqueMatchingLockUpgrade(matchingLock); ok && semverRangeCompatible(headSpec, lockUpgrade.CandidateVersion, false) {
					result.Upgrades = append(result.Upgrades, Upgrade{
						Ecosystem:        "npm",
						Package:          name,
						CurrentVersion:   lockUpgrade.CurrentVersion,
						CandidateVersion: lockUpgrade.CandidateVersion,
						SourceFiles:      []string{mf.Path},
					})
					continue
				}
				result.Issues = append(result.Issues, Issue{
					Ecosystem: "npm",
					Package:   name,
					File:      mf.Path,
					Message:   fmt.Sprintf("npm dependency %s changed from %q to %q in %s, which is not an exact pin and was not resolved by a changed lockfile", name, baseSpec, headSpec, mf.Path),
				})
			}
		}
	}

	return result
}

type packageJSONDoc struct {
	raw  map[string]any
	deps map[string]string
}

func isNPMInstallTimeHook(name string) bool {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "preinstall", "install", "postinstall",
		"preprepare", "prepare", "postprepare",
		"prepublish",
		"dependencies", "predependencies", "postdependencies",
		"pnpm:devpreinstall":
		return true
	default:
		return false
	}
}

// validatePackageJSONScriptsChange is the single source of truth for package.json
// scripts checks shared by both extractNPMChanges and benignOnly so adding a
// dependency upgrade can never weaken a rejected scripts edit.
func validatePackageJSONScriptsChange(filePath string, baseRaw map[string]any, headRaw map[string]any, otherHasInstallHook bool) (changed bool, issues []Issue) {
	baseScriptsRaw, baseHas := baseRaw["scripts"]
	headScriptsRaw, headHas := headRaw["scripts"]
	if !baseHas && !headHas {
		return false, nil
	}
	if baseHas == headHas && reflect.DeepEqual(baseScriptsRaw, headScriptsRaw) {
		return false, nil
	}

	baseScripts, baseOK := parseStrictStringMap(baseScriptsRaw, baseHas)
	headScripts, headOK := parseStrictStringMap(headScriptsRaw, headHas)
	if !baseOK || !headOK {
		return true, []Issue{{
			Ecosystem: "npm",
			File:      filePath,
			Message:   fmt.Sprintf("package.json \"scripts\" section is malformed in %s", filePath),
		}}
	}

	for _, name := range unionMapKeys(baseScripts, headScripts) {
		if !isNPMInstallTimeHook(name) {
			continue
		}
		bVal, inBase := baseScripts[name]
		hVal, inHead := headScripts[name]
		if inBase != inHead || bVal != hVal {
			issues = append(issues, Issue{
				Ecosystem: "npm",
				File:      filePath,
				Message:   fmt.Sprintf("package.json install-time lifecycle script %q changed in %s", name, filePath),
			})
			continue
		}
		if isExemptUnchangedHuskyPrepare(name, bVal, hVal) {
			continue
		}
		issues = append(issues, Issue{
			Ecosystem: "npm",
			File:      filePath,
			Message:   fmt.Sprintf("package.json \"scripts\" changed while install-time lifecycle script %q is present in %s", name, filePath),
		})
	}

	if otherHasInstallHook {
		issues = append(issues, Issue{
			Ecosystem: "npm",
			File:      filePath,
			Message:   fmt.Sprintf("package.json \"scripts\" changed in %s while another package.json in the repository defines an install-time lifecycle script", filePath),
		})
	}

	for _, name := range unionMapKeys(baseScripts, headScripts) {
		if isNPMInstallTimeHook(name) {
			continue
		}
		hVal, inHead := headScripts[name]
		if !inHead {
			continue
		}
		if bVal, inBase := baseScripts[name]; inBase && bVal == hVal {
			continue
		}
		if scriptLooksLikeCodeFetch(hVal) {
			issues = append(issues, Issue{
				Ecosystem: "npm",
				File:      filePath,
				Message:   fmt.Sprintf("package.json script %q in %s may fetch external packages or remote code", name, filePath),
			})
		}
	}

	return true, issues
}

func parsePackageJSONDoc(data []byte) (packageJSONDoc, error) {
	if len(bytes.TrimSpace(data)) == 0 {
		return packageJSONDoc{raw: map[string]any{}, deps: map[string]string{}}, nil
	}
	var raw map[string]any
	if err := json.Unmarshal(data, &raw); err != nil {
		return packageJSONDoc{}, err
	}
	if raw == nil {
		raw = map[string]any{}
	}

	deps := map[string]string{}
	for _, sectionName := range []string{
		"dependencies",
		"optionalDependencies",
		"devDependencies",
		"peerDependencies",
	} {
		rawSection, ok := raw[sectionName]
		if !ok || rawSection == nil {
			continue
		}
		section, ok := rawSection.(map[string]any)
		if !ok {
			return packageJSONDoc{}, fmt.Errorf("%s is not an object", sectionName)
		}
		for name, rawVal := range section {
			trimmedName := strings.TrimSpace(name)
			if trimmedName == "" {
				continue
			}
			valStr, ok := rawVal.(string)
			if !ok {
				return packageJSONDoc{}, fmt.Errorf("%s.%s is not a string", sectionName, trimmedName)
			}
			deps[sectionName+"::"+trimmedName] = strings.TrimSpace(valStr)
		}
	}
	return packageJSONDoc{raw: raw, deps: deps}, nil
}

var npmNonRegistryPrefixes = []string{
	"npm:",
	"git+",
	"git:",
	"github:",
	"gitlab:",
	"bitbucket:",
	"file:",
	"link:",
	"http:",
	"https:",
	"workspace:",
	"catalog:",
	"patch:",
	"portal:",
	"exec:",
}

func isNPMNonRegistrySpec(spec string) bool {
	lower := strings.ToLower(strings.TrimSpace(spec))
	for _, prefix := range npmNonRegistryPrefixes {
		if strings.HasPrefix(lower, prefix) {
			return true
		}
	}
	// GitHub shorthand like "user/repo" or "user/repo#branch".
	if strings.Contains(lower, "/") {
		return true
	}
	return false
}

func parseNPMLockChange(kind string, change FileChange) (parsedLock, []Issue) {
	out := parsedLock{
		file:   change.Path,
		status: change.Status,
	}
	if change.Status == "A" || change.Status == "D" {
		return out, nil
	}

	switch kind {
	case "package_lock":
		baseEntries, baseIssues, baseErr := parsePackageLockEntries(change.Path, change.BaseContent)
		headEntries, headIssues, headErr := parsePackageLockEntries(change.Path, change.HeadContent)
		if baseErr != nil || headErr != nil {
			errMsg := baseErr
			if errMsg == nil {
				errMsg = headErr
			}
			return out, []Issue{{
				Ecosystem: "npm",
				File:      change.Path,
				Message:   fmt.Sprintf("parse %s: %v", change.Path, errMsg),
			}}
		}
		out.baseEntries = baseEntries
		out.headEntries = headEntries
		// Only surface head-side structural issues (e.g. v2 dependencies/packages mismatch).
		_ = baseIssues
		out.fileWideIssues = append(out.fileWideIssues, headIssues...)
		return out, nil

	case "pnpm_lock":
		baseEntries, baseMeta, baseErr := parsePnpmLockEntries(change.BaseContent)
		headEntries, headMeta, headErr := parsePnpmLockEntries(change.HeadContent)
		if baseErr != nil || headErr != nil {
			errMsg := baseErr
			if errMsg == nil {
				errMsg = headErr
			}
			return out, []Issue{{
				Ecosystem: "npm",
				File:      change.Path,
				Message:   fmt.Sprintf("parse %s: %v", change.Path, errMsg),
			}}
		}
		out.baseEntries = baseEntries
		out.headEntries = headEntries
		for _, field := range []string{"overrides", "patchedDependencies", "packageExtensions", "onlyBuiltDependencies", "catalog", "catalogs"} {
			if !canonicalValuesEqual(baseMeta[field], headMeta[field]) {
				out.fileWideIssues = append(out.fileWideIssues, Issue{
					Ecosystem: "npm",
					File:      change.Path,
					Message:   fmt.Sprintf("pnpm-lock.yaml %q section changed in %s", field, change.Path),
				})
			}
		}
		return out, nil

	case "yarn_lock":
		baseEntries, baseMeta := parseYarnLockEntries(change.BaseContent)
		headEntries, headMeta := parseYarnLockEntries(change.HeadContent)
		out.baseEntries = baseEntries
		out.headEntries = headEntries
		if baseMeta.isBerry && headMeta.isBerry && (baseMeta.cacheKey != headMeta.cacheKey || baseMeta.version != headMeta.version) {
			out.ignoreIntegrity = true
			out.fileWideIssues = append(out.fileWideIssues, Issue{
				Ecosystem: "npm",
				File:      change.Path,
				Message:   fmt.Sprintf("yarn.lock __metadata (version/cacheKey) changed in %s; review checksum updates manually", change.Path),
			})
		}
		return out, nil

	default:
		return out, nil
	}
}

type npmLockV1Dep struct {
	Version      string                  `json:"version"`
	Resolved     string                  `json:"resolved"`
	Integrity    string                  `json:"integrity"`
	Bundled      bool                    `json:"bundled"`
	Dependencies map[string]npmLockV1Dep `json:"dependencies"`
}

func parsePackageLockEntries(filePath string, data []byte) ([]lockEntry, []Issue, error) {
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, nil, nil
	}
	var doc struct {
		Packages map[string]struct {
			Name      string `json:"name"`
			Version   string `json:"version"`
			Resolved  string `json:"resolved"`
			Integrity string `json:"integrity"`
			Link      bool   `json:"link"`
			InBundle  bool   `json:"inBundle"`
			Bundled   bool   `json:"bundled"`
		} `json:"packages"`
		Dependencies map[string]npmLockV1Dep `json:"dependencies"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, nil, err
	}

	var entries []lockEntry
	var issues []Issue

	if len(doc.Packages) > 0 {
		paths := make([]string, 0, len(doc.Packages))
		for k := range doc.Packages {
			paths = append(paths, k)
		}
		sort.Strings(paths)

		pkgIdentities := map[string]struct{}{}
		pkgWorkspaces := map[string]struct{}{}
		for _, pkgPath := range paths {
			if pkgPath == "" {
				continue
			}
			entry := doc.Packages[pkgPath]

			// Workspace symlink or workspace member directory outside node_modules/.
			if entry.Link {
				name := strings.TrimSpace(entry.Name)
				if name == "" {
					if idx := strings.LastIndex(pkgPath, "node_modules/"); idx >= 0 {
						name = pkgPath[idx+len("node_modules/"):]
					} else {
						name = pkgPath
					}
				}
				resolved := strings.TrimSpace(entry.Resolved)
				if resolved != "" {
					pkgWorkspaces[name+"|"+path.Clean(strings.TrimPrefix(resolved, "file:"))] = struct{}{}
				}
				entries = append(entries, lockEntry{
					Package:         name,
					Version:         strings.TrimSpace(entry.Version),
					Location:        pkgPath,
					Workspace:       true,
					WorkspaceTarget: "link:" + resolved,
				})
				continue
			}
			if !strings.Contains(pkgPath, "node_modules/") {
				name := strings.TrimSpace(entry.Name)
				if name == "" {
					name = pkgPath
				}
				pkgWorkspaces[name+"|"+path.Clean(pkgPath)] = struct{}{}
				entries = append(entries, lockEntry{
					Package:         name,
					Version:         strings.TrimSpace(entry.Version),
					Location:        pkgPath,
					Workspace:       true,
					WorkspaceTarget: "workspace:" + pkgPath,
				})
				continue
			}

			idx := strings.LastIndex(pkgPath, "node_modules/")
			pathPkg := pkgPath[idx+len("node_modules/"):]
			pkgName := strings.TrimSpace(entry.Name)
			if pkgName == "" {
				pkgName = pathPkg
			}

			le := buildPackageLockRegistryEntry(pkgName, entry.Version, entry.Resolved, entry.Integrity, pkgPath, entry.InBundle || entry.Bundled)
			entries = append(entries, le)
			if le.Registry {
				pkgIdentities[le.Package+"|"+le.Version+"|"+le.Source+"|"+le.Integrity] = struct{}{}
			}
			// Non-link file: tarball entries live under node_modules/<pkg> with resolved: "file:...".
			// Record them so matching legacy v2 "dependencies" entries do not trigger false mismatch issues.
			if resolvedTrimmed := strings.TrimSpace(entry.Resolved); strings.HasPrefix(strings.ToLower(resolvedTrimmed), "file:") {
				pkgWorkspaces[pkgName+"|"+path.Clean(resolvedTrimmed[len("file:"):])] = struct{}{}
			}
		}

		// Lockfile v2 includes both "packages" and legacy "dependencies".
		// Guard against smuggling divergent entries into legacy "dependencies".
		if len(doc.Dependencies) > 0 {
			var v1Entries []lockEntry
			collectNPMV1Deps(doc.Dependencies, "dependencies", &v1Entries)
			for _, v1 := range v1Entries {
				if v1.Workspace {
					relTarget := path.Clean(strings.TrimPrefix(v1.WorkspaceTarget, "file:"))
					if _, ok := pkgWorkspaces[v1.Package+"|"+relTarget]; ok {
						continue
					}
					issues = append(issues, Issue{
						Ecosystem: "npm",
						Package:   v1.Package,
						File:      filePath,
						Message:   fmt.Sprintf("npm lockfile %s has legacy dependencies file entry %s@%s that does not match packages section", filePath, v1.Package, v1.Version),
					})
					continue
				}
				if !v1.Registry || v1.RawReason != "" {
					entries = append(entries, v1)
					continue
				}
				key := v1.Package + "|" + v1.Version + "|" + v1.Source + "|" + v1.Integrity
				if _, ok := pkgIdentities[key]; !ok {
					issues = append(issues, Issue{
						Ecosystem: "npm",
						Package:   v1.Package,
						File:      filePath,
						Message:   fmt.Sprintf("npm lockfile %s has legacy dependencies entry %s@%s that does not match packages section", filePath, v1.Package, v1.Version),
					})
				}
			}
		}
		return entries, issues, nil
	}

	collectNPMV1Deps(doc.Dependencies, "dependencies", &entries)
	return entries, nil, nil
}

func collectNPMV1Deps(deps map[string]npmLockV1Dep, prefix string, out *[]lockEntry) {
	if len(deps) == 0 {
		return
	}
	names := make([]string, 0, len(deps))
	for k := range deps {
		names = append(names, k)
	}
	sort.Strings(names)

	for _, name := range names {
		dep := deps[name]
		loc := prefix + "/" + name
		pkgName := strings.TrimSpace(name)
		rawVer := strings.TrimSpace(dep.Version)
		if strings.HasPrefix(rawVer, "npm:") {
			if aliasedName, aliasedVer, ok := splitNPMAliasSpec(rawVer); ok {
				pkgName = aliasedName
				rawVer = aliasedVer
			}
		}
		if strings.HasPrefix(rawVer, "file:") {
			*out = append(*out, lockEntry{
				Package:         pkgName,
				Version:         rawVer,
				Location:        loc,
				Workspace:       true,
				WorkspaceTarget: rawVer,
			})
		} else {
			*out = append(*out, buildPackageLockRegistryEntry(pkgName, rawVer, dep.Resolved, dep.Integrity, loc, dep.Bundled))
		}
		if len(dep.Dependencies) > 0 {
			collectNPMV1Deps(dep.Dependencies, loc+"/dependencies", out)
		}
	}
}

func splitNPMAliasSpec(spec string) (string, string, bool) {
	rest := strings.TrimPrefix(strings.TrimSpace(spec), "npm:")
	start := 0
	if strings.HasPrefix(rest, "@") {
		start = 1
	}
	at := strings.IndexByte(rest[start:], '@')
	if at <= 0 {
		return "", "", false
	}
	return rest[:start+at], rest[start+at+1:], true
}

func buildPackageLockRegistryEntry(pkgName string, rawVersion string, rawResolved string, rawIntegrity string, location string, bundled bool) lockEntry {
	pkgName = strings.TrimSpace(pkgName)
	ver := strings.TrimSpace(rawVersion)
	resolved := strings.TrimSpace(rawResolved)
	integrity := strings.TrimSpace(rawIntegrity)

	le := lockEntry{
		Package:   pkgName,
		Version:   ver,
		Location:  location,
		Source:    resolved,
		Integrity: integrity,
	}
	if !isValidNPMPackageName(pkgName) {
		le.RawReason = fmt.Sprintf("invalid npm package name %q", pkgName)
		return le
	}
	if bundled {
		le.RawReason = "bundled dependency cannot be verified against the public npm registry"
		return le
	}
	exactVer, ok := normalizeExactNPMVersion(ver)
	if !ok {
		le.RawReason = fmt.Sprintf("non-semver or non-registry version %q", ver)
		return le
	}
	le.Version = exactVer
	if resolved == "" {
		le.RawReason = "missing resolved registry URL"
		return le
	}
	canonicalURL, _, ok := validateNPMTarballURL(resolved, pkgName, exactVer, false)
	if !ok {
		le.RawReason = fmt.Sprintf("non-default or mismatched resolved URL %q", resolved)
		return le
	}
	le.Source = canonicalURL
	le.Registry = true
	return le
}

func parsePnpmLockEntries(data []byte) ([]lockEntry, map[string]any, error) {
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, map[string]any{}, nil
	}
	var raw map[string]any
	if err := yaml.Unmarshal(data, &raw); err != nil {
		return nil, nil, err
	}
	if raw == nil {
		raw = map[string]any{}
	}

	var doc struct {
		Importers map[string]struct {
			Dependencies         map[string]any `yaml:"dependencies"`
			DevDependencies      map[string]any `yaml:"devDependencies"`
			OptionalDependencies map[string]any `yaml:"optionalDependencies"`
		} `yaml:"importers"`
		Dependencies         map[string]any `yaml:"dependencies"`
		DevDependencies      map[string]any `yaml:"devDependencies"`
		OptionalDependencies map[string]any `yaml:"optionalDependencies"`
		Packages             map[string]struct {
			Resolution struct {
				Integrity string `yaml:"integrity"`
				Tarball   string `yaml:"tarball"`
				Directory string `yaml:"directory"`
				Type      string `yaml:"type"`
				Repo      string `yaml:"repo"`
				Commit    string `yaml:"commit"`
			} `yaml:"resolution"`
		} `yaml:"packages"`
	}
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return nil, nil, err
	}

	var entries []lockEntry

	// Always inspect importers / top-level dependencies for link/file/patch/url/git/alias/workspace references.
	inspectImporterSection := func(importerPath string, section map[string]any) {
		for name, val := range section {
			var verStr string
			switch v := val.(type) {
			case string:
				verStr = strings.TrimSpace(v)
			case map[string]any:
				if s, ok := v["version"].(string); ok {
					verStr = strings.TrimSpace(s)
				}
			}
			if verStr == "" {
				continue
			}
			lower := strings.ToLower(verStr)
			switch {
			case strings.HasPrefix(lower, "link:"):
				entries = append(entries, lockEntry{
					Package:         name,
					Version:         verStr,
					Location:        "importers/" + importerPath + "/" + name,
					Workspace:       true,
					WorkspaceTarget: verStr,
				})
			case isPnpmNonRegistryImporterSpec(verStr):
				entries = append(entries, lockEntry{
					Package:   name,
					Version:   verStr,
					Location:  "importers/" + importerPath + "/" + name,
					Source:    verStr,
					RawReason: fmt.Sprintf("non-registry pnpm specifier %q", verStr),
				})
			}
		}
	}
	for impPath, imp := range doc.Importers {
		inspectImporterSection(impPath, imp.Dependencies)
		inspectImporterSection(impPath, imp.OptionalDependencies)
		inspectImporterSection(impPath, imp.DevDependencies)
	}
	inspectImporterSection(".", doc.Dependencies)
	inspectImporterSection(".", doc.OptionalDependencies)
	inspectImporterSection(".", doc.DevDependencies)

	if len(doc.Packages) > 0 {
		keys := make([]string, 0, len(doc.Packages))
		for k := range doc.Packages {
			keys = append(keys, k)
		}
		sort.Strings(keys)

		for _, pkgKey := range keys {
			pkg := doc.Packages[pkgKey]
			res := pkg.Resolution
			trimmedKey := strings.TrimSpace(pkgKey)

			// Detect non-registry key prefixes before parsing.
			lowerKey := strings.ToLower(trimmedKey)
			if strings.HasPrefix(lowerKey, "file:") || strings.HasPrefix(lowerKey, "link:") || strings.HasPrefix(lowerKey, "patch:") || strings.HasPrefix(lowerKey, "http:") || strings.HasPrefix(lowerKey, "https:") || strings.HasPrefix(lowerKey, "git+") {
				entries = append(entries, lockEntry{
					Package:   trimmedKey,
					Location:  trimmedKey,
					Source:    trimmedKey,
					Integrity: strings.TrimSpace(res.Integrity),
					RawReason: fmt.Sprintf("non-registry pnpm package key %q", trimmedKey),
				})
				continue
			}

			name, rawVer, ok := parsePnpmPackageKey(trimmedKey)
			if !ok {
				entries = append(entries, lockEntry{
					Package:   trimmedKey,
					Location:  trimmedKey,
					Source:    trimmedKey,
					Integrity: strings.TrimSpace(res.Integrity),
					RawReason: fmt.Sprintf("unparseable pnpm package key %q", trimmedKey),
				})
				continue
			}

			le := lockEntry{
				Package:   name,
				Version:   rawVer,
				Location:  trimmedKey,
				Source:    "pnpm-default-registry",
				Integrity: strings.TrimSpace(res.Integrity),
			}
			if !isValidNPMPackageName(name) {
				le.RawReason = fmt.Sprintf("invalid npm package name %q in pnpm key %q", name, trimmedKey)
				entries = append(entries, le)
				continue
			}
			exactVer, ok := normalizeExactNPMVersion(rawVer)
			if !ok {
				le.RawReason = fmt.Sprintf("non-semver version %q in pnpm key %q", rawVer, trimmedKey)
				entries = append(entries, le)
				continue
			}
			le.Version = exactVer

			if res.Type != "" || res.Directory != "" || res.Repo != "" || res.Commit != "" {
				le.Source = strings.TrimSpace(res.Type + ":" + res.Directory + res.Repo + "@" + res.Commit)
				le.RawReason = fmt.Sprintf("non-registry pnpm resolution (type=%q, directory=%q, repo=%q)", res.Type, res.Directory, res.Repo)
				entries = append(entries, le)
				continue
			}
			if strings.TrimSpace(res.Tarball) != "" {
				canonicalURL, _, ok := validateNPMTarballURL(res.Tarball, name, exactVer, false)
				if !ok {
					le.Source = strings.TrimSpace(res.Tarball)
					le.RawReason = fmt.Sprintf("non-default pnpm tarball URL %q", res.Tarball)
					entries = append(entries, le)
					continue
				}
				le.Source = canonicalURL
			}
			le.Registry = true
			entries = append(entries, le)
		}
		return entries, raw, nil
	}

	// Fallback when pnpm-lock.yaml has no packages section (minimal/importers-only lockfile).
	collectFallbackSection := func(section map[string]any) {
		for name, val := range section {
			var rawVer string
			switch v := val.(type) {
			case string:
				rawVer = strings.TrimSpace(v)
			case map[string]any:
				if s, ok := v["version"].(string); ok {
					rawVer = strings.TrimSpace(s)
				}
			}
			if rawVer == "" || strings.HasPrefix(strings.ToLower(rawVer), "link:") || isPnpmNonRegistryImporterSpec(rawVer) {
				continue
			}
			cleanVer := stripPnpmVersionSuffix(rawVer)
			exactVer, ok := normalizeExactNPMVersion(cleanVer)
			if !ok || !isValidNPMPackageName(name) {
				entries = append(entries, lockEntry{
					Package:   name,
					Version:   rawVer,
					Source:    rawVer,
					RawReason: fmt.Sprintf("unparseable pnpm importer version %q", rawVer),
				})
				continue
			}
			entries = append(entries, lockEntry{
				Package:  name,
				Version:  exactVer,
				Source:   "pnpm-default-registry",
				Registry: true,
			})
		}
	}
	for _, imp := range doc.Importers {
		collectFallbackSection(imp.Dependencies)
		collectFallbackSection(imp.OptionalDependencies)
		collectFallbackSection(imp.DevDependencies)
	}
	collectFallbackSection(doc.Dependencies)
	collectFallbackSection(doc.OptionalDependencies)
	collectFallbackSection(doc.DevDependencies)
	return entries, raw, nil
}

// parsePnpmPackageKey parses pnpm v5 (/pkg/1.2.3_peer@1.0, /@scope/pkg/1.2.3_peer@1.0),
// v6 (/pkg@1.2.3(peer@1.0), /@scope/pkg@1.2.3), and v9 (pkg@1.2.3, @scope/pkg@1.2.3) keys.
// It splits the package name before stripping peer suffixes so package names with '_'
// and v5 peer keys like /react-dom/18.2.0_react@18.3.1 are both handled accurately (M3).
func parsePnpmPackageKey(pkgKey string) (string, string, bool) {
	trimmed := strings.TrimPrefix(strings.TrimSpace(pkgKey), "/")
	if trimmed == "" {
		return "", "", false
	}
	// Strip pnpm v6/v9 parenthesized peer suffix first.
	if idx := strings.IndexByte(trimmed, '('); idx >= 0 {
		trimmed = trimmed[:idx]
	}

	if strings.HasPrefix(trimmed, "@") {
		// Scoped package: @scope/name@ver... or @scope/name/ver...
		firstSlash := strings.IndexByte(trimmed, '/')
		if firstSlash <= 1 || firstSlash >= len(trimmed)-1 {
			return "", "", false
		}
		afterScope := trimmed[firstSlash+1:]
		atIdx := strings.IndexByte(afterScope, '@')
		slashIdx := strings.IndexByte(afterScope, '/')
		switch {
		case atIdx > 0 && (slashIdx < 0 || atIdx < slashIdx):
			name := trimmed[:firstSlash+1+atIdx]
			ver := stripPnpmVersionSuffix(afterScope[atIdx+1:])
			return name, ver, name != "" && ver != ""
		case slashIdx > 0:
			name := trimmed[:firstSlash+1+slashIdx]
			ver := stripPnpmVersionSuffix(afterScope[slashIdx+1:])
			return name, ver, name != "" && ver != ""
		default:
			return "", "", false
		}
	}

	// Unscoped package: name@ver... or name/ver... (v5)
	atIdx := strings.IndexByte(trimmed, '@')
	slashIdx := strings.IndexByte(trimmed, '/')
	switch {
	case atIdx > 0 && (slashIdx < 0 || atIdx < slashIdx):
		name := trimmed[:atIdx]
		ver := stripPnpmVersionSuffix(trimmed[atIdx+1:])
		return name, ver, name != "" && ver != ""
	case slashIdx > 0:
		name := trimmed[:slashIdx]
		ver := stripPnpmVersionSuffix(trimmed[slashIdx+1:])
		return name, ver, name != "" && ver != ""
	default:
		return "", "", false
	}
}

func stripPnpmVersionSuffix(rawVer string) string {
	v := strings.TrimSpace(rawVer)
	if idx := strings.IndexByte(v, '('); idx >= 0 {
		v = v[:idx]
	}
	if idx := strings.IndexByte(v, '_'); idx >= 0 {
		v = v[:idx]
	}
	return strings.TrimSpace(v)
}

type yarnLockMeta struct {
	isBerry  bool
	version  string
	cacheKey string
}

type yarnBlock struct {
	header     string
	version    string
	resolved   string
	resolution string
	integrity  string
	checksum   string
}

func isPnpmNonRegistryImporterSpec(spec string) bool {
	lower := strings.ToLower(strings.TrimSpace(spec))
	for _, prefix := range npmNonRegistryPrefixes {
		if prefix == "link:" {
			continue
		}
		if strings.HasPrefix(lower, prefix) {
			return true
		}
	}
	return false
}

func parseYarnLockEntries(data []byte) ([]lockEntry, yarnLockMeta) {
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, yarnLockMeta{}
	}

	lines := strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n")
	var meta yarnLockMeta
	var blocks []yarnBlock
	var current *yarnBlock
	inMetadata := false

	flush := func() {
		if current != nil {
			blocks = append(blocks, *current)
			current = nil
		}
	}

	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			flush()
			inMetadata = false
			continue
		}
		if strings.HasPrefix(trimmed, "#") {
			continue
		}
		if !strings.HasPrefix(line, " ") && !strings.HasPrefix(line, "\t") && strings.HasSuffix(trimmed, ":") {
			flush()
			header := strings.TrimSuffix(trimmed, ":")
			if header == "__metadata" {
				inMetadata = true
				meta.isBerry = true
				continue
			}
			inMetadata = false
			current = &yarnBlock{header: header}
			continue
		}

		if inMetadata {
			if k, v, ok := parseYarnKV(trimmed); ok {
				switch k {
				case "version":
					meta.version = v
				case "cacheKey":
					meta.cacheKey = v
				}
			}
			continue
		}

		if current == nil {
			continue
		}
		// Only inspect top-level indented fields (2 spaces), skipping nested dependencies maps (4+ spaces).
		indent := len(line) - len(strings.TrimLeft(line, " \t"))
		if indent > 2 {
			continue
		}
		k, v, ok := parseYarnKV(trimmed)
		if !ok {
			continue
		}
		switch k {
		case "version":
			current.version = v
		case "resolved":
			current.resolved = v
		case "resolution":
			meta.isBerry = true
			current.resolution = v
		case "integrity":
			current.integrity = v
		case "checksum":
			meta.isBerry = true
			current.checksum = v
		}
	}
	flush()

	var entries []lockEntry
	for _, block := range blocks {
		if block.resolution != "" {
			entries = append(entries, parseYarnBerryBlock(block))
			continue
		}
		entries = append(entries, parseYarnClassicBlock(block)...)
	}
	return entries, meta
}

func parseYarnKV(trimmed string) (string, string, bool) {
	if colon := strings.IndexByte(trimmed, ':'); colon > 0 {
		key := strings.TrimSpace(trimmed[:colon])
		if !strings.ContainsAny(key, " \t\"") {
			val := strings.Trim(strings.TrimSpace(trimmed[colon+1:]), `"'`)
			return key, val, true
		}
	}
	if space := strings.IndexByte(trimmed, ' '); space > 0 {
		key := strings.TrimSpace(trimmed[:space])
		val := strings.Trim(strings.TrimSpace(trimmed[space+1:]), `"'`)
		return key, val, true
	}
	return "", "", false
}

func parseYarnClassicBlock(block yarnBlock) []lockEntry {
	names := parseYarnClassicSelectorNames(block.header)
	if len(names) == 0 {
		return []lockEntry{{
			Package:   block.header,
			Version:   block.version,
			Source:    block.resolved,
			Integrity: block.integrity,
			RawReason: fmt.Sprintf("unparseable yarn.lock selector %q", block.header),
		}}
	}

	var out []lockEntry
	for _, name := range names {
		le := lockEntry{
			Package:   name,
			Version:   block.version,
			Location:  block.header,
			Source:    block.resolved,
			Integrity: block.integrity,
		}
		if !isValidNPMPackageName(name) {
			le.RawReason = fmt.Sprintf("invalid npm package name %q", name)
			out = append(out, le)
			continue
		}
		exactVer, ok := normalizeExactNPMVersion(block.version)
		if !ok {
			le.RawReason = fmt.Sprintf("non-semver yarn version %q", block.version)
			out = append(out, le)
			continue
		}
		le.Version = exactVer

		if block.resolved == "" {
			le.RawReason = "missing resolved URL in yarn.lock"
			out = append(out, le)
			continue
		}
		canonicalURL, frag, ok := validateNPMTarballURL(block.resolved, name, exactVer, true)
		if !ok {
			le.RawReason = fmt.Sprintf("non-default or mismatched yarn resolved URL %q", block.resolved)
			out = append(out, le)
			continue
		}
		le.Source = canonicalURL
		if le.Integrity == "" && frag != "" {
			le.Integrity = "sha1:" + frag
		}
		le.Registry = true
		out = append(out, le)
	}
	return out
}

func parseYarnClassicSelectorNames(header string) []string {
	parts := strings.Split(header, ",")
	seen := map[string]struct{}{}
	for _, part := range parts {
		selector := strings.Trim(strings.TrimSpace(part), `"'`)
		if selector == "" {
			continue
		}
		searchStart := 0
		if strings.HasPrefix(selector, "@") {
			searchStart = 1
		}
		at := strings.IndexByte(selector[searchStart:], '@')
		if at <= 0 {
			continue
		}
		name := selector[:searchStart+at]
		spec := selector[searchStart+at+1:]
		if strings.HasPrefix(spec, "npm:") {
			if aliasedName, _, ok := splitNPMAliasSpec(spec); ok {
				name = aliasedName
			}
		}
		seen[name] = struct{}{}
	}
	return sortedKeys(seen)
}

func parseYarnBerryBlock(block yarnBlock) lockEntry {
	res := strings.TrimSpace(block.resolution)
	ver := strings.TrimSpace(block.version)
	le := lockEntry{
		Package:   block.header,
		Version:   ver,
		Location:  block.header,
		Source:    res,
		Integrity: strings.TrimSpace(block.checksum),
	}

	// Resolution format: "<pkg>@<protocol>:<rest>"
	start := 0
	if strings.HasPrefix(res, "@") {
		start = 1
	}
	at := strings.IndexByte(res[start:], '@')
	if at <= 0 {
		le.RawReason = fmt.Sprintf("unparseable yarn berry resolution %q", res)
		return le
	}
	pkgName := res[:start+at]
	descriptor := res[start+at+1:]
	le.Package = pkgName

	if strings.HasPrefix(descriptor, "workspace:") {
		le.Workspace = true
		le.WorkspaceTarget = descriptor
		return le
	}

	if !isValidNPMPackageName(pkgName) {
		le.RawReason = fmt.Sprintf("invalid npm package name %q in yarn resolution", pkgName)
		return le
	}
	exactVer, ok := normalizeExactNPMVersion(ver)
	if !ok {
		le.RawReason = fmt.Sprintf("non-semver yarn version %q", ver)
		return le
	}
	le.Version = exactVer

	if strings.HasPrefix(descriptor, "npm:") {
		resVer := strings.TrimPrefix(descriptor, "npm:")
		if resVer != exactVer {
			le.RawReason = fmt.Sprintf("yarn resolution version %q does not match version %q", resVer, exactVer)
			return le
		}
		le.Source = pkgName + "@npm:" + exactVer
		le.Registry = true
		return le
	}

	// Allow Yarn Berry's built-in compat patches (e.g., typescript, fsevents, resolve) per B6:
	// Yarn 4: patch:<urlEncodedPkg>@npm%3A<ver>#optional!builtin<compat/...> (or #builtin<compat/...>)
	// Yarn 3: patch:<urlEncodedPkg>@npm%3A<ver>#~builtin<compat/...>
	if strings.HasPrefix(descriptor, "patch:") {
		if builtinID, ok := parseAllowedYarnBuiltinCompatPatch(descriptor, pkgName, exactVer); ok {
			le.Source = pkgName + "@npm:" + exactVer + "#builtin<compat/" + builtinID + ">"
			le.Registry = true
			return le
		}
		le.RawReason = fmt.Sprintf("non-builtin yarn patch resolution %q", res)
		return le
	}

	le.RawReason = fmt.Sprintf("non-registry yarn berry resolution %q", res)
	return le
}

func parseAllowedYarnBuiltinCompatPatch(descriptor string, pkgName string, exactVer string) (string, bool) {
	body := strings.TrimPrefix(descriptor, "patch:")
	hashIdx := strings.IndexByte(body, '#')
	if hashIdx <= 0 {
		return "", false
	}
	encodedInner := body[:hashIdx]
	patchSpec := body[hashIdx+1:]
	// Reject chained patches (multiple '#').
	if strings.Contains(patchSpec, "#") {
		return "", false
	}
	inner, err := url.PathUnescape(encodedInner)
	if err != nil {
		return "", false
	}
	if inner != pkgName+"@npm:"+exactVer {
		return "", false
	}
	// Strip optional Yarn ::version=...&hash=...&locator=... suffix before checking builtin prefix.
	patchPath := patchSpec
	if dblColon := strings.Index(patchPath, "::"); dblColon >= 0 {
		patchPath = patchPath[:dblColon]
	}
	var builtinName string
	switch {
	case strings.HasPrefix(patchPath, "optional!builtin<compat/") && strings.HasSuffix(patchPath, ">"):
		builtinName = strings.TrimSuffix(strings.TrimPrefix(patchPath, "optional!builtin<compat/"), ">")
	case strings.HasPrefix(patchPath, "~builtin<compat/") && strings.HasSuffix(patchPath, ">"):
		builtinName = strings.TrimSuffix(strings.TrimPrefix(patchPath, "~builtin<compat/"), ">")
	case strings.HasPrefix(patchPath, "builtin<compat/") && strings.HasSuffix(patchPath, ">"):
		builtinName = strings.TrimSuffix(strings.TrimPrefix(patchPath, "builtin<compat/"), ">")
	default:
		return "", false
	}
	if builtinName == "" || strings.Contains(builtinName, "..") {
		return "", false
	}
	for _, r := range builtinName {
		if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '.' || r == '_' || r == '-' || r == '/') {
			return "", false
		}
	}
	return builtinName, true
}

func unionMapKeys(a map[string]string, b map[string]string) []string {
	seen := make(map[string]struct{}, len(a)+len(b))
	for k := range a {
		seen[k] = struct{}{}
	}
	for k := range b {
		seen[k] = struct{}{}
	}
	return sortedKeys(seen)
}
