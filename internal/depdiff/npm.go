package depdiff

import (
	"encoding/json"
	"fmt"
	"path"
	"regexp"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

var npmConcreteVersionPattern = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$`)

type lockDiff struct {
	file    string
	base    map[string][]string
	head    map[string][]string
	parseOk bool
}

func extractNPMChanges(changes []FileChange) Result {
	if len(changes) == 0 {
		return Result{}
	}

	var result Result
	var manifests []FileChange
	locksByDir := map[string]*lockDiff{}
	var lockOrder []string

	for _, change := range changes {
		c := classifyFilePath(change.Path)
		switch c.role {
		case roleManifest:
			manifests = append(manifests, change)
		case roleLockfile:
			dir := path.Dir(change.Path)
			ld, issues := parseNPMLockChange(c.kind, change)
			result.Issues = append(result.Issues, issues...)
			if ld.parseOk {
				// Prefer package-lock.json / npm-shrinkwrap.json over yarn/pnpm if multiple exist.
				if _, exists := locksByDir[dir]; !exists || c.kind == "package_lock" {
					locksByDir[dir] = ld
					lockOrder = append(lockOrder, dir)
				}
			}
		}
	}

	pairedLocks := map[string]bool{}
	for _, mf := range manifests {
		baseDeps, baseErr := parsePackageJSON(mf.BaseContent)
		headDeps, headErr := parsePackageJSON(mf.HeadContent)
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

		lock, hasLock := nearestDirMatch(path.Dir(mf.Path), locksByDir)
		allNames := unionMapKeys(baseDeps, headDeps)
		manifestHadDepChange := false

		for _, name := range allNames {
			baseSpec, inBase := baseDeps[name]
			headSpec, inHead := headDeps[name]

			switch {
			case inBase && inHead && baseSpec != headSpec:
				manifestHadDepChange = true
				sourceFiles := []string{mf.Path}
				if hasLock {
					if cur, cand, ok := singleVersionTransition(lock.base[name], lock.head[name]); ok {
						sourceFiles = append(sourceFiles, lock.file)
						result.Upgrades = append(result.Upgrades, Upgrade{
							Ecosystem:        "npm",
							Package:          name,
							CurrentVersion:   cur,
							CandidateVersion: cand,
							SourceFiles:      sourceFiles,
						})
						continue
					}
				}
				cur, curOK := normalizeNPMVersion(baseSpec)
				cand, candOK := normalizeNPMVersion(headSpec)
				if curOK && candOK {
					if cur != cand {
						result.Upgrades = append(result.Upgrades, Upgrade{
							Ecosystem:        "npm",
							Package:          name,
							CurrentVersion:   cur,
							CandidateVersion: cand,
							SourceFiles:      sourceFiles,
						})
					}
					continue
				}
				result.Issues = append(result.Issues, Issue{
					Ecosystem: "npm",
					Package:   name,
					File:      mf.Path,
					Message:   fmt.Sprintf("npm dependency %s changed from %q to %q, which cannot be resolved to exact registry versions without a lockfile", name, baseSpec, headSpec),
				})

			case inBase && inHead && hasLock:
				// Manifest spec stayed the same (e.g., ^1.0.0) while lockfile resolved a new version.
				if cur, cand, ok := singleVersionTransition(lock.base[name], lock.head[name]); ok {
					manifestHadDepChange = true
					result.Upgrades = append(result.Upgrades, Upgrade{
						Ecosystem:        "npm",
						Package:          name,
						CurrentVersion:   cur,
						CandidateVersion: cand,
						SourceFiles:      []string{mf.Path, lock.file},
					})
				}

			case !inBase && inHead:
				manifestHadDepChange = true
				result.Issues = append(result.Issues, Issue{
					Ecosystem: "npm",
					Package:   name,
					File:      mf.Path,
					Message:   fmt.Sprintf("added npm dependency %s (%s) has no baseline version to compare", name, headSpec),
				})

			case inBase && !inHead:
				manifestHadDepChange = true
				result.Removals = append(result.Removals, Removal{
					Ecosystem: "npm",
					Package:   name,
					Version:   baseSpec,
					File:      mf.Path,
				})
			}
		}

		if hasLock && manifestHadDepChange {
			pairedLocks[lock.file] = true
		}
	}

	seenLockFile := map[string]bool{}
	for _, dir := range lockOrder {
		lock := locksByDir[dir]
		if lock == nil || seenLockFile[lock.file] || pairedLocks[lock.file] {
			continue
		}
		seenLockFile[lock.file] = true
		mergeResult(&result, diffLockOnly("npm", lock))
	}

	return result
}

func parsePackageJSON(data []byte) (map[string]string, error) {
	if len(bytesTrimSpace(data)) == 0 {
		return map[string]string{}, nil
	}
	var doc struct {
		Dependencies         map[string]string `json:"dependencies"`
		OptionalDependencies map[string]string `json:"optionalDependencies"`
		DevDependencies      map[string]string `json:"devDependencies"`
		PeerDependencies     map[string]string `json:"peerDependencies"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, err
	}

	deps := map[string]string{}
	// Apply in reverse precedence order so dependencies wins over dev/peer.
	for _, section := range []map[string]string{
		doc.PeerDependencies,
		doc.DevDependencies,
		doc.OptionalDependencies,
		doc.Dependencies,
	} {
		for name, version := range section {
			trimmedName := strings.TrimSpace(name)
			if trimmedName == "" {
				continue
			}
			deps[trimmedName] = strings.TrimSpace(version)
		}
	}
	return deps, nil
}

func normalizeNPMVersion(spec string) (string, bool) {
	s := strings.TrimSpace(spec)
	if s == "" {
		return "", false
	}
	if strings.ContainsAny(s, " \t|:/*") {
		return "", false
	}
	s = strings.TrimPrefix(s, "^")
	s = strings.TrimPrefix(s, "~")
	s = strings.TrimPrefix(s, "=")
	s = strings.TrimPrefix(s, "v")
	if !npmConcreteVersionPattern.MatchString(s) {
		return "", false
	}
	return s, true
}

func parseNPMLockChange(kind string, change FileChange) (*lockDiff, []Issue) {
	parse := func(data []byte) (map[string][]string, error) {
		if len(bytesTrimSpace(data)) == 0 {
			return map[string][]string{}, nil
		}
		switch kind {
		case "package_lock":
			return parsePackageLockJSON(data)
		case "pnpm_lock":
			return parsePnpmLockYAML(data)
		case "yarn_lock":
			return parseYarnLock(data)
		default:
			return map[string][]string{}, nil
		}
	}

	baseVersions, baseErr := parse(change.BaseContent)
	headVersions, headErr := parse(change.HeadContent)
	if baseErr != nil || headErr != nil {
		errMsg := baseErr
		if errMsg == nil {
			errMsg = headErr
		}
		return &lockDiff{file: change.Path}, []Issue{{
			Ecosystem: "npm",
			File:      change.Path,
			Message:   fmt.Sprintf("parse %s: %v", change.Path, errMsg),
		}}
	}

	return &lockDiff{
		file:    change.Path,
		base:    baseVersions,
		head:    headVersions,
		parseOk: true,
	}, nil
}

func parsePackageLockJSON(data []byte) (map[string][]string, error) {
	var doc struct {
		Packages map[string]struct {
			Name    string `json:"name"`
			Version string `json:"version"`
			Link    bool   `json:"link"`
		} `json:"packages"`
		Dependencies map[string]struct {
			Version string `json:"version"`
		} `json:"dependencies"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, err
	}

	versions := map[string]map[string]struct{}{}
	addVersion := func(name string, ver string) {
		name = strings.TrimSpace(name)
		ver, ok := normalizeNPMVersion(ver)
		if name == "" || !ok {
			return
		}
		if versions[name] == nil {
			versions[name] = map[string]struct{}{}
		}
		versions[name][ver] = struct{}{}
	}

	if len(doc.Packages) > 0 {
		// Prefer top-level node_modules/<pkg> entries; record nested ones only when no top-level exists.
		topLevel := map[string]bool{}
		for pkgPath, entry := range doc.Packages {
			if pkgPath == "" || entry.Link {
				continue
			}
			if !strings.HasPrefix(pkgPath, "node_modules/") || strings.Contains(strings.TrimPrefix(pkgPath, "node_modules/"), "node_modules/") {
				continue
			}
			name := entry.Name
			if name == "" {
				name = strings.TrimPrefix(pkgPath, "node_modules/")
			}
			topLevel[name] = true
			addVersion(name, entry.Version)
		}
		for pkgPath, entry := range doc.Packages {
			if pkgPath == "" || entry.Link {
				continue
			}
			idx := strings.LastIndex(pkgPath, "node_modules/")
			if idx < 0 {
				continue
			}
			name := entry.Name
			if name == "" {
				name = pkgPath[idx+len("node_modules/"):]
			}
			if topLevel[name] {
				continue
			}
			addVersion(name, entry.Version)
		}
	} else {
		for name, entry := range doc.Dependencies {
			addVersion(name, entry.Version)
		}
	}

	return flattenVersionSets(versions), nil
}

func parsePnpmLockYAML(data []byte) (map[string][]string, error) {
	var doc struct {
		Importers map[string]struct {
			Dependencies         map[string]any `yaml:"dependencies"`
			DevDependencies      map[string]any `yaml:"devDependencies"`
			OptionalDependencies map[string]any `yaml:"optionalDependencies"`
		} `yaml:"importers"`
		Dependencies         map[string]any `yaml:"dependencies"`
		DevDependencies      map[string]any `yaml:"devDependencies"`
		OptionalDependencies map[string]any `yaml:"optionalDependencies"`
		Packages             map[string]any `yaml:"packages"`
		Snapshots            map[string]any `yaml:"snapshots"`
	}
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return nil, err
	}

	versions := map[string]map[string]struct{}{}
	directNames := map[string]bool{}
	addVersion := func(name string, rawVer string, isDirect bool) {
		rawVer = strings.TrimSpace(rawVer)
		if idx := strings.IndexByte(rawVer, '('); idx >= 0 {
			rawVer = rawVer[:idx]
		}
		if idx := strings.IndexByte(rawVer, '_'); idx >= 0 {
			rawVer = rawVer[:idx]
		}
		ver, ok := normalizeNPMVersion(rawVer)
		if name == "" || !ok {
			return
		}
		if !isDirect && directNames[name] {
			return
		}
		if isDirect {
			directNames[name] = true
		}
		if versions[name] == nil {
			versions[name] = map[string]struct{}{}
		}
		versions[name][ver] = struct{}{}
	}

	collectSection := func(section map[string]any) {
		for name, raw := range section {
			switch v := raw.(type) {
			case string:
				addVersion(name, v, true)
			case map[string]any:
				if verStr, ok := v["version"].(string); ok {
					addVersion(name, verStr, true)
				}
			}
		}
	}

	for _, imp := range doc.Importers {
		collectSection(imp.Dependencies)
		collectSection(imp.OptionalDependencies)
		collectSection(imp.DevDependencies)
	}
	collectSection(doc.Dependencies)
	collectSection(doc.OptionalDependencies)
	collectSection(doc.DevDependencies)

	collectPackageKeys := func(entries map[string]any) {
		for pkgKey := range entries {
			name, ver, ok := parsePnpmPackageKey(pkgKey)
			if !ok {
				continue
			}
			addVersion(name, ver, false)
		}
	}
	collectPackageKeys(doc.Packages)
	collectPackageKeys(doc.Snapshots)

	return flattenVersionSets(versions), nil
}

func parsePnpmPackageKey(pkgKey string) (string, string, bool) {
	trimmed := strings.TrimPrefix(strings.TrimSpace(pkgKey), "/")
	if trimmed == "" {
		return "", "", false
	}
	if idx := strings.IndexByte(trimmed, '('); idx >= 0 {
		trimmed = trimmed[:idx]
	}
	// pnpm v6/v9: pkg@1.2.3 or @scope/pkg@1.2.3
	if at := strings.LastIndexByte(trimmed, '@'); at > 0 {
		return trimmed[:at], trimmed[at+1:], true
	}
	// pnpm v5: pkg/1.2.3 or @scope/pkg/1.2.3
	if slash := strings.LastIndexByte(trimmed, '/'); slash > 0 {
		name := trimmed[:slash]
		ver := trimmed[slash+1:]
		if strings.HasPrefix(name, "@") && !strings.Contains(name, "/") {
			return "", "", false
		}
		return name, ver, true
	}
	return "", "", false
}

func parseYarnLock(data []byte) (map[string][]string, error) {
	versions := map[string]map[string]struct{}{}
	lines := strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n")

	var currentNames []string
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			if trimmed == "" {
				currentNames = nil
			}
			continue
		}
		if !strings.HasPrefix(line, " ") && !strings.HasPrefix(line, "\t") && strings.HasSuffix(trimmed, ":") {
			header := strings.TrimSuffix(trimmed, ":")
			if header == "__metadata" {
				currentNames = nil
				continue
			}
			currentNames = parseYarnSelectors(header)
			continue
		}
		if len(currentNames) == 0 {
			continue
		}
		var rawVer string
		switch {
		case strings.HasPrefix(trimmed, "version "):
			rawVer = strings.Trim(strings.TrimSpace(strings.TrimPrefix(trimmed, "version ")), `"'`)
		case strings.HasPrefix(trimmed, "version:"):
			rawVer = strings.Trim(strings.TrimSpace(strings.TrimPrefix(trimmed, "version:")), `"'`)
		default:
			continue
		}
		ver, ok := normalizeNPMVersion(rawVer)
		if !ok {
			continue
		}
		for _, name := range currentNames {
			if versions[name] == nil {
				versions[name] = map[string]struct{}{}
			}
			versions[name][ver] = struct{}{}
		}
	}

	return flattenVersionSets(versions), nil
}

func parseYarnSelectors(header string) []string {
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
		seen[name] = struct{}{}
	}
	return sortedKeys(seen)
}

func diffLockOnly(ecosystem string, lock *lockDiff) Result {
	var result Result
	allNames := unionVersionMapKeys(lock.base, lock.head)
	var addedOnly []Issue

	for _, name := range allNames {
		baseVers := lock.base[name]
		headVers := lock.head[name]
		removed, added := diffVersionSlices(baseVers, headVers)
		if len(removed) == 0 && len(added) == 0 {
			continue
		}

		switch {
		case len(removed) == 1 && len(added) == 1:
			result.Upgrades = append(result.Upgrades, Upgrade{
				Ecosystem:        ecosystem,
				Package:          name,
				CurrentVersion:   removed[0],
				CandidateVersion: added[0],
				SourceFiles:      []string{lock.file},
			})
		case len(removed) == 0 && len(added) > 0:
			addedOnly = append(addedOnly, Issue{
				Ecosystem: ecosystem,
				Package:   name,
				File:      lock.file,
				Message:   fmt.Sprintf("added %s dependency %s (%s) in %s has no baseline version to compare", ecosystem, name, strings.Join(added, ", "), lock.file),
			})
		case len(removed) > 0 && len(added) == 0:
			for _, v := range removed {
				result.Removals = append(result.Removals, Removal{
					Ecosystem: ecosystem,
					Package:   name,
					Version:   v,
					File:      lock.file,
				})
			}
		default:
			result.Issues = append(result.Issues, Issue{
				Ecosystem: ecosystem,
				Package:   name,
				File:      lock.file,
				Message:   fmt.Sprintf("ambiguous multi-version %s change for %s in %s (%s -> %s)", ecosystem, name, lock.file, strings.Join(removed, ", "), strings.Join(added, ", ")),
			})
		}
	}

	// Only surface lockfile-only additions when no upgrades were extracted from the lockfile;
	// otherwise newly introduced transitive sub-dependencies of an upgraded package would spuriously block good_to_go.
	if len(result.Upgrades) == 0 {
		result.Issues = append(result.Issues, addedOnly...)
	}

	return result
}

func singleVersionTransition(baseVers []string, headVers []string) (string, string, bool) {
	removed, added := diffVersionSlices(baseVers, headVers)
	if len(removed) == 1 && len(added) == 1 && removed[0] != added[0] {
		return removed[0], added[0], true
	}
	return "", "", false
}

func diffVersionSlices(baseVers []string, headVers []string) (removed []string, added []string) {
	baseSet := make(map[string]struct{}, len(baseVers))
	headSet := make(map[string]struct{}, len(headVers))
	for _, v := range baseVers {
		baseSet[v] = struct{}{}
	}
	for _, v := range headVers {
		headSet[v] = struct{}{}
	}
	for v := range baseSet {
		if _, ok := headSet[v]; !ok {
			removed = append(removed, v)
		}
	}
	for v := range headSet {
		if _, ok := baseSet[v]; !ok {
			added = append(added, v)
		}
	}
	sort.Strings(removed)
	sort.Strings(added)
	return removed, added
}

func flattenVersionSets(sets map[string]map[string]struct{}) map[string][]string {
	out := make(map[string][]string, len(sets))
	for name, set := range sets {
		out[name] = sortedKeys(set)
	}
	return out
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

func unionVersionMapKeys(a map[string][]string, b map[string][]string) []string {
	seen := make(map[string]struct{}, len(a)+len(b))
	for k := range a {
		seen[k] = struct{}{}
	}
	for k := range b {
		seen[k] = struct{}{}
	}
	return sortedKeys(seen)
}

func bytesTrimSpace(data []byte) []byte {
	return []byte(strings.TrimSpace(string(data)))
}
