package depdiff

import (
	"encoding/json"
	"fmt"
	"path"
	"regexp"
	"sort"
	"strings"

	toml "github.com/pelletier/go-toml/v2"
)

var (
	pep503SepPattern     = regexp.MustCompile(`[-_.]+`)
	pep508ReqPattern     = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9._-]*)(\[[^]]+\])?\s*(.*)$`)
	pep440VersionPattern = regexp.MustCompile(`^[0-9]+(?:\.[0-9]+)*(?:(?:a|b|rc|alpha|beta)[0-9]+)?(?:\.post[0-9]+)?(?:\.dev[0-9]+)?$`)
)

type pipDepSpec struct {
	name        string
	rawSpec     string
	version     string
	hasVersion  bool
	nonRegistry bool
}

func normalizePEP503Name(name string) string {
	return strings.ToLower(pep503SepPattern.ReplaceAllString(strings.TrimSpace(name), "-"))
}

func extractPIPChanges(changes []FileChange) Result {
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
			ld, issues := parsePIPLockChange(c.kind, change)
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
		c := classifyFilePath(mf.Path)
		var (
			baseDeps     map[string]pipDepSpec
			headDeps     map[string]pipDepSpec
			baseIndexOpt []string
			headIndexOpt []string
			baseErr      error
			headErr      error
		)
		switch c.kind {
		case "requirements_txt":
			baseDeps, baseIndexOpt, baseErr = parseRequirementsTXT(mf.BaseContent)
			headDeps, headIndexOpt, headErr = parseRequirementsTXT(mf.HeadContent)
		case "pyproject_toml":
			baseDeps, baseErr = parsePyprojectTOML(mf.BaseContent)
			headDeps, headErr = parsePyprojectTOML(mf.HeadContent)
		default:
			continue
		}
		if baseErr != nil || headErr != nil {
			errMsg := baseErr
			if errMsg == nil {
				errMsg = headErr
			}
			result.Issues = append(result.Issues, Issue{
				Ecosystem: "pip",
				File:      mf.Path,
				Message:   fmt.Sprintf("parse %s: %v", mf.Path, errMsg),
			})
			continue
		}
		if !stringSlicesEqual(baseIndexOpt, headIndexOpt) {
			result.Issues = append(result.Issues, Issue{
				Ecosystem: "pip",
				File:      mf.Path,
				Message:   fmt.Sprintf("pip package index or source option changed in %s", mf.Path),
			})
		}

		lock, hasLock := nearestDirMatch(path.Dir(mf.Path), locksByDir)
		allKeys := unionPipKeys(baseDeps, headDeps)
		manifestHadDepChange := false

		for _, key := range allKeys {
			baseSpec, inBase := baseDeps[key]
			headSpec, inHead := headDeps[key]
			displayName := headSpec.name
			if displayName == "" {
				displayName = baseSpec.name
			}

			switch {
			case inBase && inHead && (baseSpec.rawSpec != headSpec.rawSpec || baseSpec.nonRegistry != headSpec.nonRegistry):
				manifestHadDepChange = true
				sourceFiles := []string{mf.Path}
				if hasLock && !baseSpec.nonRegistry && !headSpec.nonRegistry {
					if cur, cand, ok := singleVersionTransition(lock.base[key], lock.head[key]); ok {
						sourceFiles = append(sourceFiles, lock.file)
						result.Upgrades = append(result.Upgrades, Upgrade{
							Ecosystem:        "pip",
							Package:          displayName,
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
							Ecosystem:        "pip",
							Package:          displayName,
							CurrentVersion:   baseSpec.version,
							CandidateVersion: headSpec.version,
							SourceFiles:      sourceFiles,
						})
					}
					continue
				}
				result.Issues = append(result.Issues, Issue{
					Ecosystem: "pip",
					Package:   displayName,
					File:      mf.Path,
					Message:   fmt.Sprintf("pip dependency %s changed from %q to %q, which cannot be resolved to exact PyPI versions", displayName, baseSpec.rawSpec, headSpec.rawSpec),
				})

			case inBase && inHead && hasLock && !baseSpec.nonRegistry && !headSpec.nonRegistry:
				if cur, cand, ok := singleVersionTransition(lock.base[key], lock.head[key]); ok {
					manifestHadDepChange = true
					result.Upgrades = append(result.Upgrades, Upgrade{
						Ecosystem:        "pip",
						Package:          displayName,
						CurrentVersion:   cur,
						CandidateVersion: cand,
						SourceFiles:      []string{mf.Path, lock.file},
					})
				}

			case !inBase && inHead:
				manifestHadDepChange = true
				result.Issues = append(result.Issues, Issue{
					Ecosystem: "pip",
					Package:   displayName,
					File:      mf.Path,
					Message:   fmt.Sprintf("added pip dependency %s (%s) has no baseline version to compare", displayName, headSpec.rawSpec),
				})

			case inBase && !inHead:
				manifestHadDepChange = true
				result.Removals = append(result.Removals, Removal{
					Ecosystem: "pip",
					Package:   displayName,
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
		mergeResult(&result, diffLockOnly("pip", lock))
	}

	return result
}

func parseRequirementsTXT(data []byte) (map[string]pipDepSpec, []string, error) {
	if len(bytesTrimSpace(data)) == 0 {
		return map[string]pipDepSpec{}, nil, nil
	}

	rawLines := strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n")
	var logicalLines []string
	var buf strings.Builder
	for _, line := range rawLines {
		trimmed := strings.TrimSpace(line)
		if strings.HasSuffix(trimmed, `\`) {
			buf.WriteString(strings.TrimSpace(strings.TrimSuffix(trimmed, `\`)))
			buf.WriteByte(' ')
			continue
		}
		if buf.Len() > 0 {
			buf.WriteString(trimmed)
			logicalLines = append(logicalLines, buf.String())
			buf.Reset()
		} else {
			logicalLines = append(logicalLines, trimmed)
		}
	}
	if buf.Len() > 0 {
		logicalLines = append(logicalLines, buf.String())
	}

	deps := map[string]pipDepSpec{}
	var indexOptions []string
	for _, line := range logicalLines {
		line = stripInlineHashComment(line)
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "-e ") || strings.HasPrefix(line, "--editable ") {
			spec := pipDepSpec{
				name:        line,
				rawSpec:     line,
				nonRegistry: true,
			}
			deps[normalizePEP503Name(line)] = spec
			continue
		}
		if strings.HasPrefix(line, "-") {
			if isPipIndexOption(line) {
				indexOptions = append(indexOptions, strings.Join(strings.Fields(line), " "))
			}
			continue
		}
		// Strip trailing --hash=... options (common in pip-compile / Dependabot requirements).
		line = stripTrailingPipOptions(line)
		if line == "" {
			continue
		}
		spec, ok := parsePEP508Requirement(line)
		if !ok {
			continue
		}
		deps[normalizePEP503Name(spec.name)] = spec
	}

	sort.Strings(indexOptions)
	return deps, indexOptions, nil
}

func isPipIndexOption(line string) bool {
	fields := strings.Fields(line)
	if len(fields) == 0 {
		return false
	}
	flag := strings.ToLower(fields[0])
	for _, prefix := range []string{
		"-i",
		"--index-url",
		"--extra-index-url",
		"-f",
		"--find-links",
		"--trusted-host",
	} {
		if flag == prefix || strings.HasPrefix(flag, prefix+"=") {
			return true
		}
	}
	return false
}

func stringSlicesEqual(a []string, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func stripInlineHashComment(line string) string {
	for i := 0; i < len(line); i++ {
		if line[i] == '#' && (i == 0 || line[i-1] == ' ' || line[i-1] == '\t') {
			return line[:i]
		}
	}
	return line
}

func stripTrailingPipOptions(line string) string {
	fields := strings.Fields(line)
	var kept []string
	for _, field := range fields {
		if strings.HasPrefix(field, "--") {
			break
		}
		kept = append(kept, field)
	}
	return strings.Join(kept, " ")
}

func parsePEP508Requirement(raw string) (pipDepSpec, bool) {
	cleaned := strings.TrimSpace(raw)
	if cleaned == "" {
		return pipDepSpec{}, false
	}
	// Strip PEP 508 environment markers (; python_version < "3.12").
	if semi := strings.IndexByte(cleaned, ';'); semi >= 0 {
		cleaned = strings.TrimSpace(cleaned[:semi])
	}
	if strings.Contains(cleaned, "://") || strings.Contains(cleaned, " @ ") || strings.HasPrefix(cleaned, "git+") || strings.HasPrefix(cleaned, ".") || strings.HasPrefix(cleaned, "/") {
		name := cleaned
		if at := strings.Index(cleaned, "@"); at > 0 {
			name = strings.TrimSpace(cleaned[:at])
		}
		if bracket := strings.IndexByte(name, '['); bracket > 0 {
			name = strings.TrimSpace(name[:bracket])
		}
		return pipDepSpec{
			name:        name,
			rawSpec:     cleaned,
			nonRegistry: true,
		}, true
	}

	matches := pep508ReqPattern.FindStringSubmatch(cleaned)
	if len(matches) < 4 {
		return pipDepSpec{}, false
	}

	name := strings.TrimSpace(matches[1])
	rest := strings.TrimSpace(matches[3])
	ver, ok := normalizePIPVersionSpec(rest)
	return pipDepSpec{
		name:       name,
		rawSpec:    rest,
		version:    ver,
		hasVersion: ok,
	}, true
}

func normalizePIPVersionSpec(spec string) (string, bool) {
	s := strings.TrimSpace(spec)
	if s == "" || strings.Contains(s, ",") || strings.Contains(s, "*") {
		return "", false
	}
	for _, prefix := range []string{"===", "==", "~=", ">="} {
		if strings.HasPrefix(s, prefix) {
			candidate := strings.TrimSpace(strings.TrimPrefix(s, prefix))
			if pep440VersionPattern.MatchString(candidate) {
				return candidate, true
			}
			return "", false
		}
	}
	return "", false
}

func normalizePoetryVersionSpec(spec string) (string, bool) {
	s := strings.TrimSpace(spec)
	if s == "" || strings.Contains(s, ",") || strings.Contains(s, "*") || strings.Contains(s, "||") {
		return "", false
	}
	for _, prefix := range []string{"===", "==", "~=", ">=", "^", "~", "="} {
		if strings.HasPrefix(s, prefix) {
			s = strings.TrimSpace(strings.TrimPrefix(s, prefix))
			break
		}
	}
	if pep440VersionPattern.MatchString(s) {
		return s, true
	}
	return "", false
}

func parsePyprojectTOML(data []byte) (map[string]pipDepSpec, error) {
	if len(bytesTrimSpace(data)) == 0 {
		return map[string]pipDepSpec{}, nil
	}

	var doc map[string]any
	if err := toml.Unmarshal(data, &doc); err != nil {
		return nil, err
	}

	deps := map[string]pipDepSpec{}
	addPEP508List := func(raw any) {
		items, ok := raw.([]any)
		if !ok {
			return
		}
		for _, item := range items {
			str, ok := item.(string)
			if !ok {
				continue
			}
			spec, ok := parsePEP508Requirement(str)
			if !ok {
				continue
			}
			deps[normalizePEP503Name(spec.name)] = spec
		}
	}

	// PEP 621 [project].dependencies and [project.optional-dependencies]
	if project, ok := doc["project"].(map[string]any); ok {
		addPEP508List(project["dependencies"])
		if optDeps, ok := project["optional-dependencies"].(map[string]any); ok {
			for _, list := range optDeps {
				addPEP508List(list)
			}
		}
	}

	// PEP 735 [dependency-groups]
	if depGroups, ok := doc["dependency-groups"].(map[string]any); ok {
		for _, list := range depGroups {
			addPEP508List(list)
		}
	}

	// Poetry [tool.poetry.dependencies], [tool.poetry.dev-dependencies], [tool.poetry.group.*.dependencies]
	if tool, ok := doc["tool"].(map[string]any); ok {
		if poetry, ok := tool["poetry"].(map[string]any); ok {
			addPoetrySection := func(raw any) {
				section, ok := raw.(map[string]any)
				if !ok {
					return
				}
				for name, entry := range section {
					if strings.EqualFold(name, "python") {
						continue
					}
					key := normalizePEP503Name(name)
					switch v := entry.(type) {
					case string:
						ver, ok := normalizePoetryVersionSpec(v)
						deps[key] = pipDepSpec{
							name:       name,
							rawSpec:    strings.TrimSpace(v),
							version:    ver,
							hasVersion: ok,
						}
					case map[string]any:
						if _, hasPath := v["path"]; hasPath {
							deps[key] = pipDepSpec{name: name, rawSpec: "path", nonRegistry: true}
							continue
						}
						if _, hasGit := v["git"]; hasGit {
							deps[key] = pipDepSpec{name: name, rawSpec: "git", nonRegistry: true}
							continue
						}
						if _, hasURL := v["url"]; hasURL {
							deps[key] = pipDepSpec{name: name, rawSpec: "url", nonRegistry: true}
							continue
						}
						if verStr, ok := v["version"].(string); ok {
							ver, ok := normalizePoetryVersionSpec(verStr)
							deps[key] = pipDepSpec{
								name:       name,
								rawSpec:    strings.TrimSpace(verStr),
								version:    ver,
								hasVersion: ok,
							}
						}
					}
				}
			}

			addPoetrySection(poetry["dependencies"])
			addPoetrySection(poetry["dev-dependencies"])
			if groups, ok := poetry["group"].(map[string]any); ok {
				for _, rawGroup := range groups {
					if group, ok := rawGroup.(map[string]any); ok {
						addPoetrySection(group["dependencies"])
					}
				}
			}
		}
	}

	return deps, nil
}

func parsePIPLockChange(kind string, change FileChange) (*lockDiff, []Issue) {
	parse := func(data []byte) (map[string][]string, error) {
		if len(bytesTrimSpace(data)) == 0 {
			return map[string][]string{}, nil
		}
		switch kind {
		case "poetry_lock", "uv_lock":
			return parseTOMLPythonLock(data)
		case "pipfile_lock":
			return parsePipfileLockJSON(data)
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
			Ecosystem: "pip",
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

func parseTOMLPythonLock(data []byte) (map[string][]string, error) {
	var doc struct {
		Package []struct {
			Name    string         `toml:"name"`
			Version string         `toml:"version"`
			Source  map[string]any `toml:"source"`
		} `toml:"package"`
	}
	if err := toml.Unmarshal(data, &doc); err != nil {
		return nil, err
	}

	versions := map[string]map[string]struct{}{}
	for _, pkg := range doc.Package {
		name := normalizePEP503Name(pkg.Name)
		ver := strings.TrimSpace(pkg.Version)
		if name == "" || !pep440VersionPattern.MatchString(ver) {
			continue
		}
		if pkg.Source != nil {
			if _, isEditable := pkg.Source["editable"]; isEditable {
				continue
			}
			if _, isVirtual := pkg.Source["virtual"]; isVirtual {
				continue
			}
			if _, isPath := pkg.Source["path"]; isPath {
				continue
			}
			if srcType, ok := pkg.Source["type"].(string); ok {
				switch strings.ToLower(srcType) {
				case "directory", "file", "git", "url":
					continue
				}
			}
		}
		if versions[name] == nil {
			versions[name] = map[string]struct{}{}
		}
		versions[name][ver] = struct{}{}
	}
	return flattenVersionSets(versions), nil
}

func parsePipfileLockJSON(data []byte) (map[string][]string, error) {
	var doc struct {
		Default map[string]struct {
			Version string `json:"version"`
		} `json:"default"`
		Develop map[string]struct {
			Version string `json:"version"`
		} `json:"develop"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, err
	}

	versions := map[string]map[string]struct{}{}
	collect := func(section map[string]struct {
		Version string `json:"version"`
	}) {
		for rawName, entry := range section {
			name := normalizePEP503Name(rawName)
			ver, ok := normalizePIPVersionSpec(entry.Version)
			if name == "" || !ok {
				continue
			}
			if versions[name] == nil {
				versions[name] = map[string]struct{}{}
			}
			versions[name][ver] = struct{}{}
		}
	}
	collect(doc.Default)
	collect(doc.Develop)
	return flattenVersionSets(versions), nil
}

func unionPipKeys(a map[string]pipDepSpec, b map[string]pipDepSpec) []string {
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
