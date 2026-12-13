package depdiff

import (
	"fmt"
	"path"
	"regexp"
	"sort"
	"strings"

	toml "github.com/pelletier/go-toml/v2"
)

var cargoConcreteVersionPattern = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$`)

type cargoDepSpec struct {
	name        string
	rawSpec     string
	version     string
	hasVersion  bool
	nonRegistry bool
}

func extractCargoChanges(changes []FileChange) Result {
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
			ld, issues := parseCargoLockChange(change)
			result.Issues = append(result.Issues, issues...)
			if ld.parseOk {
				if _, exists := locksByDir[dir]; !exists {
					locksByDir[dir] = ld
					lockOrder = append(lockOrder, dir)
				}
			}
		}
	}

	pairedLocks := map[string]bool{}
	for _, mf := range manifests {
		baseDeps, baseErr := parseCargoTOML(mf.BaseContent)
		headDeps, headErr := parseCargoTOML(mf.HeadContent)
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

		lock, hasLock := nearestDirMatch(path.Dir(mf.Path), locksByDir)
		allNames := unionCargoKeys(baseDeps, headDeps)
		manifestHadDepChange := false

		for _, name := range allNames {
			baseSpec, inBase := baseDeps[name]
			headSpec, inHead := headDeps[name]

			switch {
			case inBase && inHead && (baseSpec.rawSpec != headSpec.rawSpec || baseSpec.nonRegistry != headSpec.nonRegistry):
				manifestHadDepChange = true
				sourceFiles := []string{mf.Path}
				if hasLock && !baseSpec.nonRegistry && !headSpec.nonRegistry {
					if cur, cand, ok := singleVersionTransition(lock.base[name], lock.head[name]); ok {
						sourceFiles = append(sourceFiles, lock.file)
						result.Upgrades = append(result.Upgrades, Upgrade{
							Ecosystem:        "cargo",
							Package:          name,
							CurrentVersion:   cur,
							CandidateVersion: cand,
							SourceFiles:      sourceFiles,
						})
						continue
					}
				}
				if !baseSpec.nonRegistry && !headSpec.nonRegistry && baseSpec.hasVersion && headSpec.hasVersion {
					if baseSpec.version != headSpec.version {
						result.Upgrades = append(result.Upgrades, Upgrade{
							Ecosystem:        "cargo",
							Package:          name,
							CurrentVersion:   baseSpec.version,
							CandidateVersion: headSpec.version,
							SourceFiles:      sourceFiles,
						})
					}
					continue
				}
				result.Issues = append(result.Issues, Issue{
					Ecosystem: "cargo",
					Package:   name,
					File:      mf.Path,
					Message:   fmt.Sprintf("cargo dependency %s changed from %q to %q, which cannot be resolved to exact crates.io versions without Cargo.lock", name, baseSpec.rawSpec, headSpec.rawSpec),
				})

			case inBase && inHead && hasLock && !baseSpec.nonRegistry && !headSpec.nonRegistry:
				if cur, cand, ok := singleVersionTransition(lock.base[name], lock.head[name]); ok {
					manifestHadDepChange = true
					result.Upgrades = append(result.Upgrades, Upgrade{
						Ecosystem:        "cargo",
						Package:          name,
						CurrentVersion:   cur,
						CandidateVersion: cand,
						SourceFiles:      []string{mf.Path, lock.file},
					})
				}

			case !inBase && inHead:
				manifestHadDepChange = true
				result.Issues = append(result.Issues, Issue{
					Ecosystem: "cargo",
					Package:   name,
					File:      mf.Path,
					Message:   fmt.Sprintf("added cargo dependency %s (%s) has no baseline version to compare", name, headSpec.rawSpec),
				})

			case inBase && !inHead:
				manifestHadDepChange = true
				result.Removals = append(result.Removals, Removal{
					Ecosystem: "cargo",
					Package:   name,
					Version:   baseSpec.version,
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
		mergeResult(&result, diffLockOnly("cargo", lock))
	}

	return result
}

func parseCargoTOML(data []byte) (map[string]cargoDepSpec, error) {
	if len(bytesTrimSpace(data)) == 0 {
		return map[string]cargoDepSpec{}, nil
	}

	var doc map[string]any
	if err := toml.Unmarshal(data, &doc); err != nil {
		return nil, err
	}

	deps := map[string]cargoDepSpec{}
	addSection := func(raw any) {
		section, ok := raw.(map[string]any)
		if !ok {
			return
		}
		for key, entry := range section {
			switch v := entry.(type) {
			case string:
				ver, ok := normalizeCargoVersion(v)
				deps[key] = cargoDepSpec{
					name:       key,
					rawSpec:    strings.TrimSpace(v),
					version:    ver,
					hasVersion: ok,
				}
			case map[string]any:
				if ws, ok := v["workspace"].(bool); ok && ws {
					// Workspace-inherited dependencies are resolved in the workspace root Cargo.toml.
					continue
				}
				pkgName := key
				if renamed, ok := v["package"].(string); ok && strings.TrimSpace(renamed) != "" {
					pkgName = strings.TrimSpace(renamed)
				}
				if _, hasPath := v["path"]; hasPath {
					deps[pkgName] = cargoDepSpec{name: pkgName, rawSpec: "path", nonRegistry: true}
					continue
				}
				if _, hasGit := v["git"]; hasGit {
					deps[pkgName] = cargoDepSpec{name: pkgName, rawSpec: "git", nonRegistry: true}
					continue
				}
				if verStr, ok := v["version"].(string); ok {
					ver, ok := normalizeCargoVersion(verStr)
					deps[pkgName] = cargoDepSpec{
						name:       pkgName,
						rawSpec:    strings.TrimSpace(verStr),
						version:    ver,
						hasVersion: ok,
					}
				}
			}
		}
	}

	for _, sectionName := range []string{"dev-dependencies", "build-dependencies", "dependencies"} {
		addSection(doc[sectionName])
	}
	if ws, ok := doc["workspace"].(map[string]any); ok {
		addSection(ws["dependencies"])
	}
	if targets, ok := doc["target"].(map[string]any); ok {
		for _, rawTarget := range targets {
			if target, ok := rawTarget.(map[string]any); ok {
				for _, sectionName := range []string{"dev-dependencies", "build-dependencies", "dependencies"} {
					addSection(target[sectionName])
				}
			}
		}
	}

	return deps, nil
}

func normalizeCargoVersion(spec string) (string, bool) {
	s := strings.TrimSpace(spec)
	if s == "" || strings.ContainsAny(s, ",*<> \t") {
		return "", false
	}
	s = strings.TrimPrefix(s, "^")
	s = strings.TrimPrefix(s, "~")
	s = strings.TrimPrefix(s, "=")
	s = strings.TrimSpace(s)
	if !cargoConcreteVersionPattern.MatchString(s) {
		return "", false
	}
	return s, true
}

func parseCargoLockChange(change FileChange) (*lockDiff, []Issue) {
	parse := func(data []byte) (map[string][]string, error) {
		if len(bytesTrimSpace(data)) == 0 {
			return map[string][]string{}, nil
		}
		var doc struct {
			Package []struct {
				Name    string `toml:"name"`
				Version string `toml:"version"`
				Source  string `toml:"source"`
			} `toml:"package"`
		}
		if err := toml.Unmarshal(data, &doc); err != nil {
			return nil, err
		}

		versions := map[string]map[string]struct{}{}
		for _, pkg := range doc.Package {
			if !strings.HasPrefix(strings.TrimSpace(pkg.Source), "registry+") {
				continue
			}
			name := strings.TrimSpace(pkg.Name)
			ver := strings.TrimSpace(pkg.Version)
			if name == "" || !cargoConcreteVersionPattern.MatchString(ver) {
				continue
			}
			if versions[name] == nil {
				versions[name] = map[string]struct{}{}
			}
			versions[name][ver] = struct{}{}
		}
		return flattenVersionSets(versions), nil
	}

	baseVersions, baseErr := parse(change.BaseContent)
	headVersions, headErr := parse(change.HeadContent)
	if baseErr != nil || headErr != nil {
		errMsg := baseErr
		if errMsg == nil {
			errMsg = headErr
		}
		return &lockDiff{file: change.Path}, []Issue{{
			Ecosystem: "cargo",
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

func unionCargoKeys(a map[string]cargoDepSpec, b map[string]cargoDepSpec) []string {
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
