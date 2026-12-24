package depdiff

import (
	"bytes"
	"encoding/json"
	"fmt"
	"path"
	"regexp"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	toml "github.com/pelletier/go-toml/v2"
)

var (
	pep508ReqPattern = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9._-]*)(\[[^]]+\])?\s*(.*)$`)
	pep263CodingRe   = regexp.MustCompile(`coding[:=]\s*([-\w.]+)`)
)

type pipDepSpec struct {
	name        string
	extras      string // normalized sorted comma-separated extras, e.g. "socks,security"
	rawSpec     string
	sourceSig   string // canonical source fields for non-registry tables (not printed to avoid leaking credentials)
	marker      string
	hashes      string // sorted comma-joined --hash=... values
	version     string
	hasExact    bool
	nonRegistry bool
}

func extractPIPChanges(changes []FileChange) Result {
	if len(changes) == 0 {
		return Result{}
	}

	var result Result
	var manifests []FileChange
	lockUpgradesByDir := map[string][]Upgrade{}

	// 1. Parse and diff EVERY changed lockfile independently (C2a, C2b, C2c, H5).
	for _, change := range changes {
		c := classifyFilePath(change.Path)
		switch c.role {
		case roleManifest:
			manifests = append(manifests, change)
		case roleLockfile:
			dir := path.Dir(change.Path)
			parsed, parseIssues := parsePIPLockChange(c.kind, change)
			result.Issues = append(result.Issues, parseIssues...)
			if len(parseIssues) > 0 && change.Status != "A" && change.Status != "D" {
				continue
			}
			lockRes := diffParsedLock("pip", parsed)
			mergeResult(&result, lockRes)
			lockUpgradesByDir[dir] = append(lockUpgradesByDir[dir], lockRes.Upgrades...)
		}
	}

	// 2. Diff every changed manifest (requirements*.txt/*.in, pyproject.toml, Pipfile).
	for _, mf := range manifests {
		c := classifyFilePath(mf.Path)
		var (
			baseDeps   map[string][]pipDepSpec
			headDeps   map[string][]pipDepSpec
			metaIssues []Issue
			baseErr    error
			headErr    error
		)

		switch c.kind {
		case "requirements_txt":
			var baseDash, headDash []string
			baseDeps, baseDash, baseErr = parseRequirementsTXT(mf.BaseContent)
			headDeps, headDash, headErr = parseRequirementsTXT(mf.HeadContent)
			if baseErr == nil && headErr == nil && !stringSlicesEqual(baseDash, headDash) {
				metaIssues = append(metaIssues, Issue{
					Ecosystem: "pip",
					File:      mf.Path,
					Message:   fmt.Sprintf("pip option or include line changed in %s", mf.Path),
				})
			}
		case "pyproject_toml":
			var baseRaw, headRaw map[string]any
			baseDeps, baseRaw, baseErr = parsePyprojectTOML(mf.BaseContent)
			headDeps, headRaw, headErr = parsePyprojectTOML(mf.HeadContent)
			if baseErr == nil && headErr == nil {
				metaIssues = append(metaIssues, diffPyprojectConfigSections(mf.Path, baseRaw, headRaw)...)
			}
		case "pipfile":
			var baseRaw, headRaw map[string]any
			baseDeps, baseRaw, baseErr = parsePipfileTOML(mf.BaseContent)
			headDeps, headRaw, headErr = parsePipfileTOML(mf.HeadContent)
			if baseErr == nil && headErr == nil {
				metaIssues = append(metaIssues, diffPipfileSources(mf.Path, baseRaw, headRaw)...)
			}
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
		result.Issues = append(result.Issues, metaIssues...)

		nearbyUpgrades := nearestDirMatchSlice(path.Dir(mf.Path), lockUpgradesByDir)
		lockByPkg := map[string][]Upgrade{}
		for _, u := range nearbyUpgrades {
			key := normalizePEP503Name(u.Package)
			lockByPkg[key] = append(lockByPkg[key], u)
		}

		allKeys := unionPipSliceKeys(baseDeps, headDeps)
		for _, key := range allKeys {
			diffPIPManifestPackage(&result, mf.Path, key, baseDeps[key], headDeps[key], lockByPkg[key])
		}
	}

	return result
}

func diffPIPManifestPackage(result *Result, filePath string, canonKey string, baseSpecs []pipDepSpec, headSpecs []pipDepSpec, matchingLock []Upgrade) {
	baseOnly, headOnly := diffPipSpecSlices(baseSpecs, headSpecs)
	if len(baseOnly) == 0 && len(headOnly) == 0 {
		return
	}

	displayName := canonKey
	for _, s := range headOnly {
		if s.name != "" {
			displayName = s.name
			break
		}
	}
	if displayName == canonKey {
		for _, s := range baseOnly {
			if s.name != "" {
				displayName = s.name
				break
			}
		}
	}

	// Validate package name for any head spec.
	for _, h := range headOnly {
		if !h.nonRegistry && !validatePackageName("pip", h.name) {
			result.Issues = append(result.Issues, Issue{
				Ecosystem: "pip",
				Package:   h.name,
				File:      filePath,
				Message:   fmt.Sprintf("invalid pip package name %q in %s", h.name, filePath),
			})
			return
		}
	}

	// Added-only specs (package not present in base at all, or extra marker line added).
	if len(baseOnly) == 0 && len(headOnly) > 0 {
		for _, h := range headOnly {
			result.Issues = append(result.Issues, Issue{
				Ecosystem: "pip",
				Package:   displayName,
				File:      filePath,
				Message:   fmt.Sprintf("added pip dependency %s (%s) in %s has no baseline version to compare", displayName, h.rawSpec, filePath),
			})
		}
		return
	}

	// Removed-only specs.
	if len(baseOnly) > 0 && len(headOnly) == 0 {
		for _, b := range baseOnly {
			result.Removals = append(result.Removals, Removal{
				Ecosystem: "pip",
				Package:   displayName,
				Version:   b.version,
				File:      filePath,
			})
		}
		return
	}

	// Non-registry specs on either side always produce an Issue.
	for _, s := range append(append([]pipDepSpec{}, baseOnly...), headOnly...) {
		if s.nonRegistry {
			result.Issues = append(result.Issues, Issue{
				Ecosystem: "pip",
				Package:   displayName,
				File:      filePath,
				Message:   fmt.Sprintf("pip dependency %s uses non-registry or unsupported option/source (%q) in %s", displayName, s.rawSpec, filePath),
			})
			return
		}
	}

	// Multiple simultaneous changed entries for the same package (e.g. multiple markers changed together).
	if len(baseOnly) != 1 || len(headOnly) != 1 {
		result.Issues = append(result.Issues, Issue{
			Ecosystem: "pip",
			Package:   displayName,
			File:      filePath,
			Message:   fmt.Sprintf("pip dependency %s has multiple changed requirement entries in %s; review manually", displayName, filePath),
		})
		return
	}

	b, h := baseOnly[0], headOnly[0]
	if b.marker != h.marker {
		result.Issues = append(result.Issues, Issue{
			Ecosystem: "pip",
			Package:   displayName,
			File:      filePath,
			Message:   fmt.Sprintf("pip dependency %s changed environment marker (%q -> %q) in %s", displayName, b.marker, h.marker, filePath),
		})
		return
	}
	if b.extras != h.extras {
		result.Issues = append(result.Issues, Issue{
			Ecosystem: "pip",
			Package:   displayName,
			File:      filePath,
			Message:   fmt.Sprintf("pip dependency %s changed extras ([%s] -> [%s]) in %s", displayName, b.extras, h.extras, filePath),
		})
		return
	}

	// Same exact version with changed --hash values -> tampering / needs_review (Opus Medium).
	if b.hasExact && h.hasExact && b.version == h.version {
		if b.hashes != h.hashes {
			result.Issues = append(result.Issues, Issue{
				Ecosystem: "pip",
				Package:   displayName,
				File:      filePath,
				Message:   fmt.Sprintf("pip dependency %s==%s changed --hash values without changing version in %s", displayName, h.version, filePath),
			})
		}
		return
	}

	if b.hasExact && h.hasExact {
		if cmp, ok := compareVersion("pip", h.version, b.version); ok && cmp < 0 {
			result.Issues = append(result.Issues, Issue{
				Ecosystem: "pip",
				Package:   displayName,
				File:      filePath,
				Message:   fmt.Sprintf("pip dependency %s downgraded from %s to %s in %s", displayName, b.version, h.version, filePath),
			})
		}
		if len(matchingLock) > 0 {
			for _, lu := range matchingLock {
				if lu.CandidateVersion != h.version {
					result.Issues = append(result.Issues, Issue{
						Ecosystem: "pip",
						Package:   displayName,
						File:      filePath,
						Message:   fmt.Sprintf("pip manifest pin %s==%s in %s does not match lockfile candidate version %s", displayName, h.version, filePath, lu.CandidateVersion),
					})
					return
				}
			}
			result.Upgrades = append(result.Upgrades, Upgrade{
				Ecosystem:        "pip",
				Package:          matchingLock[0].Package,
				CurrentVersion:   matchingLock[0].CurrentVersion,
				CandidateVersion: matchingLock[0].CandidateVersion,
				SourceFiles:      []string{filePath},
			})
			return
		}
		result.Upgrades = append(result.Upgrades, Upgrade{
			Ecosystem:        "pip",
			Package:          displayName,
			CurrentVersion:   b.version,
			CandidateVersion: h.version,
			SourceFiles:      []string{filePath},
		})
		return
	}

	// Non-exact range (e.g. >=2.31.0 -> >=2.32.0, ~=, ^): accepted ONLY when changed lockfile(s) resolved a unique compatible clean Upgrade (H4).
	if lockUpgrade, ok := uniqueMatchingLockUpgrade(matchingLock); ok && pipRangeCompatible(h.rawSpec, lockUpgrade.CandidateVersion) {
		result.Upgrades = append(result.Upgrades, Upgrade{
			Ecosystem:        "pip",
			Package:          lockUpgrade.Package,
			CurrentVersion:   lockUpgrade.CurrentVersion,
			CandidateVersion: lockUpgrade.CandidateVersion,
			SourceFiles:      []string{filePath},
		})
		return
	}

	result.Issues = append(result.Issues, Issue{
		Ecosystem: "pip",
		Package:   displayName,
		File:      filePath,
		Message:   fmt.Sprintf("pip dependency %s changed from %q to %q in %s, which is not an exact pin and was not resolved by a changed lockfile", displayName, b.rawSpec, h.rawSpec, filePath),
	})
}

func diffPipSpecSlices(baseSpecs []pipDepSpec, headSpecs []pipDepSpec) (baseOnly []pipDepSpec, headOnly []pipDepSpec) {
	baseCounts := map[pipDepSpec]int{}
	headCounts := map[pipDepSpec]int{}
	for _, s := range baseSpecs {
		baseCounts[s]++
	}
	for _, s := range headSpecs {
		headCounts[s]++
	}
	for _, s := range baseSpecs {
		if headCounts[s] > 0 {
			headCounts[s]--
		} else {
			baseOnly = append(baseOnly, s)
		}
	}
	// Recompute headOnly against fresh baseCounts.
	baseCounts = map[pipDepSpec]int{}
	for _, s := range baseSpecs {
		baseCounts[s]++
	}
	for _, s := range headSpecs {
		if baseCounts[s] > 0 {
			baseCounts[s]--
		} else {
			headOnly = append(headOnly, s)
		}
	}
	return baseOnly, headOnly
}

func parseRequirementsTXT(data []byte) (map[string][]pipDepSpec, []string, error) {
	if len(data) == 0 {
		return map[string][]pipDepSpec{}, nil, nil
	}

	decoded, err := validateRequirementsUTF8(data)
	if err != nil {
		return nil, nil, err
	}
	if strings.TrimFunc(decoded, isPythonSpace) == "" {
		return map[string][]pipDepSpec{}, nil, nil
	}

	rawLines := splitPythonLines(decoded)
	var logicalLines []string
	var buf strings.Builder
	for _, line := range rawLines {
		if !strings.HasSuffix(line, `\`) || isFullLineComment(line) {
			if isFullLineComment(line) {
				// Match pip's join_lines: a full-line comment terminates any pending
				// continuation and never absorbs the following line, even if it ends in '\'.
				line = " " + line
			}
			if buf.Len() > 0 {
				buf.WriteString(line)
				logicalLines = append(logicalLines, buf.String())
				buf.Reset()
			} else {
				logicalLines = append(logicalLines, line)
			}
			continue
		}
		buf.WriteString(strings.Trim(line, `\`))
	}
	if buf.Len() > 0 {
		logicalLines = append(logicalLines, buf.String())
	}

	deps := map[string][]pipDepSpec{}
	var dashLines []string

	for _, line := range logicalLines {
		line = stripInlineHashComment(line)
		line = strings.TrimFunc(line, isPythonSpace)
		if line == "" {
			continue
		}
		// Allowlist approach for '-' lines: record ALL changed '-' lines in order
		// (including -r, -c, -e, -i, --index-url, --no-binary, --only-binary, --config-settings).
		if strings.HasPrefix(line, "-") {
			dashLines = append(dashLines, strings.Join(strings.FieldsFunc(line, isPythonSpace), " "))
			continue
		}

		reqPart, hashes, hasUnsupportedOpt := splitRequirementInlineOptions(line)

		spec, ok := parsePEP508Requirement(reqPart)
		if !ok {
			// Unparseable requirement line: record as nonRegistry so it can never be silently skipped.
			spec = pipDepSpec{
				name:        reqPart,
				rawSpec:     line,
				nonRegistry: true,
			}
		}
		spec.hashes = hashes
		if hasUnsupportedOpt {
			spec.nonRegistry = true
			spec.rawSpec = line
		}
		key := normalizePEP503Name(spec.name)
		deps[key] = append(deps[key], spec)
	}

	return deps, dashLines, nil
}

// validateRequirementsUTF8 enforces UTF-8 decoding aligned with pip's _decode_req_file:
// strip a UTF-8 BOM, reject UTF-16/UTF-32 BOMs, reject invalid UTF-8 bytes, and reject
// non-UTF-8 PEP 263 coding declarations in the first two lines.
func validateRequirementsUTF8(data []byte) (string, error) {
	switch {
	case bytes.HasPrefix(data, []byte{0xef, 0xbb, 0xbf}):
		data = data[3:]
	case bytes.HasPrefix(data, []byte{0xff, 0xfe, 0x00, 0x00}),
		bytes.HasPrefix(data, []byte{0x00, 0x00, 0xfe, 0xff}),
		bytes.HasPrefix(data, []byte{0xff, 0xfe}),
		bytes.HasPrefix(data, []byte{0xfe, 0xff}):
		return "", fmt.Errorf("non-UTF-8 BOM in requirements file is not supported")
	}

	if !utf8.Valid(data) {
		return "", fmt.Errorf("requirements file contains invalid UTF-8 bytes")
	}

	text := string(data)
	// Check first two lines using both LF-splitting (pip's exact split(b"\n")[:2])
	// and Python splitlines() so a non-UTF-8 coding comment cannot hide behind \r/\f.
	checkCodingLines := func(lines []string) error {
		limit := len(lines)
		if limit > 2 {
			limit = 2
		}
		for _, line := range lines[:limit] {
			if !isFullLineComment(line) {
				continue
			}
			m := pep263CodingRe.FindStringSubmatch(line)
			if len(m) < 2 {
				continue
			}
			if !isUTF8CodingName(m[1]) {
				return fmt.Errorf("non-UTF-8 encoding declaration %q in requirements file is not supported", m[1])
			}
		}
		return nil
	}
	if err := checkCodingLines(strings.SplitN(text, "\n", 3)); err != nil {
		return "", err
	}
	if err := checkCodingLines(splitPythonLines(text)); err != nil {
		return "", err
	}

	return text, nil
}

func isUTF8CodingName(name string) bool {
	normalized := strings.ToLower(strings.TrimSpace(name))
	switch normalized {
	case "utf-8", "utf_8", "utf8":
		return true
	default:
		return false
	}
}

func splitPythonLines(s string) []string {
	var lines []string
	start := 0
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		if isPythonLineBreak(r) {
			lines = append(lines, s[start:i])
			i += size
			if r == '\r' && i < len(s) && s[i] == '\n' {
				i++
			}
			start = i
			continue
		}
		i += size
	}
	if start < len(s) {
		lines = append(lines, s[start:])
	}
	return lines
}

func isPythonLineBreak(r rune) bool {
	switch r {
	case '\n', '\r', '\v', '\f', '\x1c', '\x1d', '\x1e', '\u0085', '\u2028', '\u2029':
		return true
	default:
		return false
	}
}

func isPythonSpace(r rune) bool {
	return unicode.IsSpace(r) || (r >= '\x1c' && r <= '\x1f')
}

func isFullLineComment(line string) bool {
	return strings.HasPrefix(strings.TrimLeftFunc(line, isPythonSpace), "#")
}

func stripInlineHashComment(line string) string {
	prevSpace := true
	for i, r := range line {
		if r == '#' && prevSpace {
			return line[:i]
		}
		prevSpace = isPythonSpace(r)
	}
	return line
}

// splitRequirementInlineOptions separates inline --hash=... options from the requirement spec.
// Any other inline option (e.g. --global-option, --install-option, --config-settings) sets hasUnsupportedOpt=true.
func splitRequirementInlineOptions(line string) (reqPart string, hashes string, hasUnsupportedOpt bool) {
	fields := strings.Fields(line)
	var kept []string
	var hashVals []string
	for i := 0; i < len(fields); i++ {
		f := fields[i]
		if strings.HasPrefix(f, "--hash=") {
			hashVals = append(hashVals, strings.TrimSpace(strings.TrimPrefix(f, "--hash=")))
			continue
		}
		if f == "--hash" && i+1 < len(fields) {
			i++
			hashVals = append(hashVals, strings.TrimSpace(fields[i]))
			continue
		}
		if strings.HasPrefix(f, "-") {
			hasUnsupportedOpt = true
			break
		}
		kept = append(kept, f)
	}
	sort.Strings(hashVals)
	return strings.Join(kept, " "), strings.Join(hashVals, ","), hasUnsupportedOpt
}

func parsePEP508Requirement(raw string) (pipDepSpec, bool) {
	cleaned := strings.TrimSpace(raw)
	if cleaned == "" {
		return pipDepSpec{}, false
	}

	var marker string
	if semi := strings.IndexByte(cleaned, ';'); semi >= 0 {
		marker = strings.TrimSpace(cleaned[semi+1:])
		cleaned = strings.TrimSpace(cleaned[:semi])
	}

	if strings.Contains(cleaned, "://") || strings.Contains(cleaned, "@") || strings.HasPrefix(cleaned, "git+") || strings.HasPrefix(cleaned, ".") || strings.HasPrefix(cleaned, "/") {
		name := cleaned
		if at := strings.IndexByte(cleaned, '@'); at > 0 {
			name = strings.TrimSpace(cleaned[:at])
		}
		if bracket := strings.IndexByte(name, '['); bracket > 0 {
			name = strings.TrimSpace(name[:bracket])
		}
		return pipDepSpec{
			name:        name,
			rawSpec:     cleaned,
			marker:      marker,
			nonRegistry: true,
		}, true
	}

	matches := pep508ReqPattern.FindStringSubmatch(cleaned)
	if len(matches) < 4 {
		return pipDepSpec{}, false
	}

	name := strings.TrimSpace(matches[1])
	extras := normalizePEP508Extras(matches[2])
	rest := strings.TrimSpace(matches[3])
	ver, exact := normalizeExactPIPManifestPin(rest)
	return pipDepSpec{
		name:     name,
		extras:   extras,
		rawSpec:  rest,
		marker:   marker,
		version:  ver,
		hasExact: exact,
	}, true
}

func normalizePEP508Extras(rawBracket string) string {
	trimmed := strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(rawBracket), "["), "]"))
	if trimmed == "" {
		return ""
	}
	parts := strings.Split(trimmed, ",")
	cleaned := make([]string, 0, len(parts))
	for _, p := range parts {
		n := normalizePEP503Name(p)
		if n != "" {
			cleaned = append(cleaned, n)
		}
	}
	sort.Strings(cleaned)
	return strings.Join(cleaned, ",")
}

func parsePyprojectTOML(data []byte) (map[string][]pipDepSpec, map[string]any, error) {
	if len(bytes.TrimSpace(data)) == 0 {
		return map[string][]pipDepSpec{}, map[string]any{}, nil
	}

	var doc map[string]any
	if err := toml.Unmarshal(data, &doc); err != nil {
		return nil, nil, err
	}
	if doc == nil {
		doc = map[string]any{}
	}

	deps := map[string][]pipDepSpec{}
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
				spec = pipDepSpec{name: str, rawSpec: str, nonRegistry: true}
			}
			key := normalizePEP503Name(spec.name)
			deps[key] = append(deps[key], spec)
		}
	}

	if project, ok := doc["project"].(map[string]any); ok {
		addPEP508List(project["dependencies"])
		if optDeps, ok := project["optional-dependencies"].(map[string]any); ok {
			for _, list := range optDeps {
				addPEP508List(list)
			}
		}
	}

	if depGroups, ok := doc["dependency-groups"].(map[string]any); ok {
		for _, list := range depGroups {
			addPEP508List(list)
		}
	}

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
					addPoetryEntry := func(entryVal any) {
						switch v := entryVal.(type) {
						case string:
							trimmed := strings.TrimSpace(v)
							ver, exact := normalizeExactPoetryPin(trimmed)
							deps[key] = append(deps[key], pipDepSpec{
								name:     name,
								rawSpec:  trimmed,
								version:  ver,
								hasExact: exact,
							})
						case map[string]any:
							extras := normalizeExtrasAny(v["extras"])
							poetrySourceKeys := []string{"path", "git", "url", "source", "rev", "branch", "tag", "subdirectory"}
							for _, badKey := range poetrySourceKeys {
								if _, has := v[badKey]; has {
									deps[key] = append(deps[key], pipDepSpec{
										name:        name,
										extras:      extras,
										rawSpec:     badKey,
										sourceSig:   canonicalSourceSignature(v, poetrySourceKeys),
										nonRegistry: true,
									})
									return
								}
							}
							if verStr, ok := v["version"].(string); ok {
								trimmed := strings.TrimSpace(verStr)
								ver, exact := normalizeExactPoetryPin(trimmed)
								deps[key] = append(deps[key], pipDepSpec{
									name:     name,
									extras:   extras,
									rawSpec:  trimmed,
									version:  ver,
									hasExact: exact,
								})
							} else {
								deps[key] = append(deps[key], pipDepSpec{
									name:    name,
									extras:  extras,
									rawSpec: "*",
								})
							}
						}
					}
					if list, isList := entry.([]any); isList {
						for _, item := range list {
							addPoetryEntry(item)
						}
					} else {
						addPoetryEntry(entry)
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

	return deps, doc, nil
}

// normalizeExactPoetryPin accepts only exact pins in Poetry (==1.2.3, ===1.2.3, =1.2.3, or bare 1.2.3).
// Caret (^), tilde (~), and range operators (>=, <=, <, >, !=, *, ||, ,) return false (H4).
func normalizeExactPoetryPin(spec string) (string, bool) {
	s := strings.TrimSpace(spec)
	if s == "" || strings.ContainsAny(s, ",*<>^~| ") {
		return "", false
	}
	for _, prefix := range []string{"===", "==", "="} {
		if strings.HasPrefix(s, prefix) {
			s = strings.TrimSpace(strings.TrimPrefix(s, prefix))
			break
		}
	}
	return normalizeExactPIPVersion(s)
}

func diffPyprojectConfigSections(filePath string, baseDoc map[string]any, headDoc map[string]any) []Issue {
	var issues []Issue
	if !canonicalValuesEqual(baseDoc["build-system"], headDoc["build-system"]) {
		issues = append(issues, Issue{
			Ecosystem: "pip",
			File:      filePath,
			Message:   fmt.Sprintf("pyproject.toml [build-system] changed in %s", filePath),
		})
	}

	baseTool, _ := baseDoc["tool"].(map[string]any)
	headTool, _ := headDoc["tool"].(map[string]any)
	var baseUV, headUV, basePDM, headPDM, basePoetrySrc, headPoetrySrc any
	if baseTool != nil {
		baseUV = baseTool["uv"]
		basePDM = baseTool["pdm"]
		if poetry, ok := baseTool["poetry"].(map[string]any); ok {
			basePoetrySrc = poetry["source"]
		}
	}
	if headTool != nil {
		headUV = headTool["uv"]
		headPDM = headTool["pdm"]
		if poetry, ok := headTool["poetry"].(map[string]any); ok {
			headPoetrySrc = poetry["source"]
		}
	}

	if !canonicalValuesEqual(baseUV, headUV) {
		issues = append(issues, Issue{
			Ecosystem: "pip",
			File:      filePath,
			Message:   fmt.Sprintf("pyproject.toml [tool.uv] changed in %s", filePath),
		})
	}
	if !canonicalValuesEqual(basePDM, headPDM) {
		issues = append(issues, Issue{
			Ecosystem: "pip",
			File:      filePath,
			Message:   fmt.Sprintf("pyproject.toml [tool.pdm] changed in %s", filePath),
		})
	}
	if !canonicalValuesEqual(basePoetrySrc, headPoetrySrc) {
		issues = append(issues, Issue{
			Ecosystem: "pip",
			File:      filePath,
			Message:   fmt.Sprintf("pyproject.toml [[tool.poetry.source]] changed in %s", filePath),
		})
	}
	return issues
}

func parsePipfileTOML(data []byte) (map[string][]pipDepSpec, map[string]any, error) {
	if len(bytes.TrimSpace(data)) == 0 {
		return map[string][]pipDepSpec{}, map[string]any{}, nil
	}
	var doc map[string]any
	if err := toml.Unmarshal(data, &doc); err != nil {
		return nil, nil, err
	}
	if doc == nil {
		doc = map[string]any{}
	}

	deps := map[string][]pipDepSpec{}
	for _, sectionName := range []string{"packages", "dev-packages"} {
		section, ok := doc[sectionName].(map[string]any)
		if !ok {
			continue
		}
		for name, entry := range section {
			key := normalizePEP503Name(name)
			switch v := entry.(type) {
			case string:
				trimmed := strings.TrimSpace(v)
				ver, exact := normalizeExactPIPManifestPin(trimmed)
				deps[key] = append(deps[key], pipDepSpec{
					name:     name,
					rawSpec:  trimmed,
					version:  ver,
					hasExact: exact,
				})
			case map[string]any:
				extras := normalizeExtrasAny(v["extras"])
				pipfileSourceKeys := []string{"git", "path", "file", "editable", "index", "ref", "vcs", "hg", "svn", "bzr", "subdirectory"}
				bad := false
				for _, badKey := range pipfileSourceKeys {
					if _, has := v[badKey]; has {
						deps[key] = append(deps[key], pipDepSpec{
							name:        name,
							extras:      extras,
							rawSpec:     badKey,
							sourceSig:   canonicalSourceSignature(v, pipfileSourceKeys),
							nonRegistry: true,
						})
						bad = true
						break
					}
				}
				if bad {
					continue
				}
				if verStr, ok := v["version"].(string); ok {
					trimmed := strings.TrimSpace(verStr)
					ver, exact := normalizeExactPIPManifestPin(trimmed)
					deps[key] = append(deps[key], pipDepSpec{
						name:     name,
						extras:   extras,
						rawSpec:  trimmed,
						version:  ver,
						hasExact: exact,
					})
				} else {
					// Pipenv treats a table entry without version (e.g. {extras = ["x"]}) as "*".
					deps[key] = append(deps[key], pipDepSpec{
						name:    name,
						extras:  extras,
						rawSpec: "*",
					})
				}
			}
		}
	}
	return deps, doc, nil
}

func diffPipfileSources(filePath string, baseDoc map[string]any, headDoc map[string]any) []Issue {
	var issues []Issue
	if !canonicalValuesEqual(baseDoc["source"], headDoc["source"]) {
		issues = append(issues, Issue{
			Ecosystem: "pip",
			File:      filePath,
			Message:   fmt.Sprintf("Pipfile [[source]] changed in %s", filePath),
		})
	}
	if sources, ok := headDoc["source"].([]any); ok {
		for _, rawSrc := range sources {
			src, ok := rawSrc.(map[string]any)
			if !ok {
				continue
			}
			urlStr, _ := src["url"].(string)
			verifySSL, hasVerify := src["verify_ssl"].(bool)
			if !isDefaultPyPISimpleURL(urlStr) || (hasVerify && !verifySSL) {
				issues = append(issues, Issue{
					Ecosystem: "pip",
					File:      filePath,
					Message:   fmt.Sprintf("Pipfile uses non-default or unverified package source %q in %s", urlStr, filePath),
				})
			}
		}
	}
	return issues
}

func parsePIPLockChange(kind string, change FileChange) (parsedLock, []Issue) {
	out := parsedLock{
		file:   change.Path,
		status: change.Status,
	}
	if change.Status == "A" || change.Status == "D" {
		return out, nil
	}

	switch kind {
	case "uv_lock":
		baseEntries, baseErr := parseUVLockEntries(change.BaseContent)
		headEntries, headErr := parseUVLockEntries(change.HeadContent)
		if baseErr != nil || headErr != nil {
			errMsg := baseErr
			if errMsg == nil {
				errMsg = headErr
			}
			return out, []Issue{{
				Ecosystem: "pip",
				File:      change.Path,
				Message:   fmt.Sprintf("parse %s: %v", change.Path, errMsg),
			}}
		}
		out.baseEntries = baseEntries
		out.headEntries = headEntries
		return out, nil

	case "poetry_lock":
		baseEntries, baseErr := parsePoetryLockEntries(change.BaseContent)
		headEntries, headErr := parsePoetryLockEntries(change.HeadContent)
		if baseErr != nil || headErr != nil {
			errMsg := baseErr
			if errMsg == nil {
				errMsg = headErr
			}
			return out, []Issue{{
				Ecosystem: "pip",
				File:      change.Path,
				Message:   fmt.Sprintf("parse %s: %v", change.Path, errMsg),
			}}
		}
		out.baseEntries = baseEntries
		out.headEntries = headEntries
		return out, nil

	case "pipfile_lock":
		baseEntries, baseSources, baseErr := parsePipfileLockEntries(change.BaseContent)
		headEntries, headSources, headErr := parsePipfileLockEntries(change.HeadContent)
		if baseErr != nil || headErr != nil {
			errMsg := baseErr
			if errMsg == nil {
				errMsg = headErr
			}
			return out, []Issue{{
				Ecosystem: "pip",
				File:      change.Path,
				Message:   fmt.Sprintf("parse %s: %v", change.Path, errMsg),
			}}
		}
		out.baseEntries = baseEntries
		out.headEntries = headEntries
		if !canonicalValuesEqual(baseSources, headSources) {
			out.fileWideIssues = append(out.fileWideIssues, Issue{
				Ecosystem: "pip",
				File:      change.Path,
				Message:   fmt.Sprintf("Pipfile.lock _meta.sources changed in %s", change.Path),
			})
		}
		return out, nil

	default:
		return out, nil
	}
}

func parseUVLockEntries(data []byte) ([]lockEntry, error) {
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, nil
	}
	var doc struct {
		Package []struct {
			Name    string           `toml:"name"`
			Version string           `toml:"version"`
			Source  map[string]any   `toml:"source"`
			SDist   map[string]any   `toml:"sdist"`
			Wheels  []map[string]any `toml:"wheels"`
		} `toml:"package"`
	}
	if err := toml.Unmarshal(data, &doc); err != nil {
		return nil, err
	}

	var entries []lockEntry
	for _, pkg := range doc.Package {
		rawName := strings.TrimSpace(pkg.Name)
		ver := strings.TrimSpace(pkg.Version)
		le := lockEntry{
			Package: rawName,
			Version: ver,
		}

		// Workspace editable/virtual members (B6 + workspace target check).
		if pkg.Source != nil {
			if ed, ok := pkg.Source["editable"].(string); ok {
				le.Workspace = true
				le.WorkspaceTarget = "editable:" + strings.TrimSpace(ed)
				entries = append(entries, le)
				continue
			}
			if virt, ok := pkg.Source["virtual"].(string); ok {
				le.Workspace = true
				le.WorkspaceTarget = "virtual:" + strings.TrimSpace(virt)
				entries = append(entries, le)
				continue
			}
		}

		if !validatePackageName("pip", rawName) {
			le.RawReason = fmt.Sprintf("invalid pip package name %q", rawName)
			entries = append(entries, le)
			continue
		}
		if strings.Contains(ver, "+") {
			le.RawReason = fmt.Sprintf("non-PyPI local version %q", ver)
			entries = append(entries, le)
			continue
		}
		exactVer, ok := normalizeExactPIPVersion(ver)
		if !ok {
			le.RawReason = fmt.Sprintf("unparseable PEP 440 version %q", ver)
			entries = append(entries, le)
			continue
		}
		le.Version = exactVer

		regURL, _ := pkg.Source["registry"].(string)
		if regURL == "" || len(pkg.Source) != 1 || !isDefaultPyPISimpleURL(regURL) {
			le.Source = fmt.Sprintf("%v", pkg.Source)
			le.RawReason = fmt.Sprintf("non-PyPI uv.lock source %v", pkg.Source)
			entries = append(entries, le)
			continue
		}
		le.Source = "https://pypi.org/simple"

		// Fingerprint sdist and wheels (URL + hash) and verify file URLs point to files.pythonhosted.org.
		var fileFingerprints []string
		badFileURL := ""
		inspectArtifact := func(art map[string]any) {
			if art == nil {
				return
			}
			u, _ := art["url"].(string)
			h, _ := art["hash"].(string)
			if u != "" && !isDefaultPyPIFilesURL(u) {
				badFileURL = u
			}
			if u != "" || h != "" {
				fileFingerprints = append(fileFingerprints, strings.TrimSpace(u)+"|"+strings.TrimSpace(h))
			}
		}
		inspectArtifact(pkg.SDist)
		for _, w := range pkg.Wheels {
			inspectArtifact(w)
		}
		sort.Strings(fileFingerprints)
		le.Integrity = strings.Join(fileFingerprints, ";")

		if badFileURL != "" {
			le.RawReason = fmt.Sprintf("non-PyPI artifact URL %q in uv.lock", badFileURL)
			entries = append(entries, le)
			continue
		}

		le.Registry = true
		entries = append(entries, le)
	}
	return entries, nil
}

func parsePoetryLockEntries(data []byte) ([]lockEntry, error) {
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, nil
	}
	var doc struct {
		Package []struct {
			Name    string         `toml:"name"`
			Version string         `toml:"version"`
			Source  map[string]any `toml:"source"`
			Files   []struct {
				File string `toml:"file"`
				Hash string `toml:"hash"`
			} `toml:"files"`
		} `toml:"package"`
		Metadata struct {
			Files map[string][]struct {
				File string `toml:"file"`
				Hash string `toml:"hash"`
			} `toml:"files"`
		} `toml:"metadata"`
	}
	if err := toml.Unmarshal(data, &doc); err != nil {
		return nil, err
	}

	var entries []lockEntry
	for _, pkg := range doc.Package {
		rawName := strings.TrimSpace(pkg.Name)
		ver := strings.TrimSpace(pkg.Version)
		le := lockEntry{
			Package: rawName,
			Version: ver,
			Source:  "https://pypi.org/simple",
		}

		if len(pkg.Source) > 0 {
			le.Source = fmt.Sprintf("%v", pkg.Source)
			le.RawReason = fmt.Sprintf("non-PyPI poetry.lock package source %v", pkg.Source)
			entries = append(entries, le)
			continue
		}
		if !validatePackageName("pip", rawName) {
			le.RawReason = fmt.Sprintf("invalid pip package name %q", rawName)
			entries = append(entries, le)
			continue
		}
		if strings.Contains(ver, "+") {
			le.RawReason = fmt.Sprintf("non-PyPI local version %q", ver)
			entries = append(entries, le)
			continue
		}
		exactVer, ok := normalizeExactPIPVersion(ver)
		if !ok {
			le.RawReason = fmt.Sprintf("unparseable PEP 440 version %q", ver)
			entries = append(entries, le)
			continue
		}
		le.Version = exactVer

		var fingerprints []string
		for _, f := range pkg.Files {
			fingerprints = append(fingerprints, strings.TrimSpace(f.File)+"="+strings.TrimSpace(f.Hash))
		}
		if len(fingerprints) == 0 && len(doc.Metadata.Files) > 0 {
			for metaKey, list := range doc.Metadata.Files {
				if normalizePEP503Name(metaKey) == normalizePEP503Name(rawName) {
					for _, f := range list {
						fingerprints = append(fingerprints, strings.TrimSpace(f.File)+"="+strings.TrimSpace(f.Hash))
					}
				}
			}
		}
		sort.Strings(fingerprints)
		le.Integrity = strings.Join(fingerprints, ";")
		le.Registry = true
		entries = append(entries, le)
	}
	return entries, nil
}

type pipfileLockSource struct {
	URL       string `json:"url"`
	Name      string `json:"name"`
	VerifySSL *bool  `json:"verify_ssl"`
}

func parsePipfileLockEntries(data []byte) ([]lockEntry, []pipfileLockSource, error) {
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, nil, nil
	}
	var doc struct {
		Meta struct {
			Sources []pipfileLockSource `json:"sources"`
		} `json:"_meta"`
		Default map[string]struct {
			Version  string   `json:"version"`
			Hashes   []string `json:"hashes"`
			Index    string   `json:"index"`
			Git      string   `json:"git"`
			Ref      string   `json:"ref"`
			File     string   `json:"file"`
			Path     string   `json:"path"`
			Editable bool     `json:"editable"`
		} `json:"default"`
		Develop map[string]struct {
			Version  string   `json:"version"`
			Hashes   []string `json:"hashes"`
			Index    string   `json:"index"`
			Git      string   `json:"git"`
			Ref      string   `json:"ref"`
			File     string   `json:"file"`
			Path     string   `json:"path"`
			Editable bool     `json:"editable"`
		} `json:"develop"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, nil, err
	}

	sourceOKByName := map[string]bool{}
	allSourcesDefaultPyPI := true
	for _, s := range doc.Meta.Sources {
		ok := isDefaultPyPISimpleURL(s.URL) && (s.VerifySSL == nil || *s.VerifySSL)
		sourceOKByName[strings.TrimSpace(s.Name)] = ok
		if !ok {
			allSourcesDefaultPyPI = false
		}
	}

	var entries []lockEntry
	collect := func(sectionName string, section map[string]struct {
		Version  string   `json:"version"`
		Hashes   []string `json:"hashes"`
		Index    string   `json:"index"`
		Git      string   `json:"git"`
		Ref      string   `json:"ref"`
		File     string   `json:"file"`
		Path     string   `json:"path"`
		Editable bool     `json:"editable"`
	}) {
		names := make([]string, 0, len(section))
		for k := range section {
			names = append(names, k)
		}
		sort.Strings(names)
		for _, rawName := range names {
			item := section[rawName]
			hashes := append([]string(nil), item.Hashes...)
			sort.Strings(hashes)
			le := lockEntry{
				Package:   strings.TrimSpace(rawName),
				Version:   strings.TrimSpace(item.Version),
				Location:  sectionName + "/" + rawName,
				Source:    "https://pypi.org/simple",
				Integrity: strings.Join(hashes, ","),
			}
			if !validatePackageName("pip", le.Package) {
				le.RawReason = fmt.Sprintf("invalid pip package name %q", rawName)
				entries = append(entries, le)
				continue
			}
			if item.Git != "" || item.File != "" || item.Path != "" || item.Editable || item.Ref != "" {
				le.Source = strings.TrimSpace(item.Git + item.File + item.Path)
				le.RawReason = "non-PyPI Pipfile.lock source (git/file/path/editable)"
				entries = append(entries, le)
				continue
			}
			idxName := strings.TrimSpace(item.Index)
			if idxName != "" {
				if ok, exists := sourceOKByName[idxName]; exists {
					if !ok {
						le.Source = "index:" + idxName
						le.RawReason = fmt.Sprintf("non-default Pipfile.lock index %q", idxName)
						entries = append(entries, le)
						continue
					}
				} else if !strings.EqualFold(idxName, "pypi") {
					le.Source = "index:" + idxName
					le.RawReason = fmt.Sprintf("unknown Pipfile.lock index %q", idxName)
					entries = append(entries, le)
					continue
				}
			} else if len(doc.Meta.Sources) > 0 && !allSourcesDefaultPyPI {
				le.RawReason = "Pipfile.lock _meta.sources includes a non-PyPI or unverified source"
				entries = append(entries, le)
				continue
			}
			exactVer, ok := normalizeExactPIPManifestPin(item.Version)
			if !ok {
				le.RawReason = fmt.Sprintf("non-exact or non-PyPI Pipfile.lock version %q", item.Version)
				entries = append(entries, le)
				continue
			}
			le.Version = exactVer
			le.Registry = true
			entries = append(entries, le)
		}
	}

	collect("default", doc.Default)
	collect("develop", doc.Develop)
	return entries, doc.Meta.Sources, nil
}

func unionPipSliceKeys(a map[string][]pipDepSpec, b map[string][]pipDepSpec) []string {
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

func normalizeExtrasAny(raw any) string {
	items, ok := raw.([]any)
	if !ok || len(items) == 0 {
		return ""
	}
	cleaned := make([]string, 0, len(items))
	for _, item := range items {
		if s, ok := item.(string); ok {
			if n := normalizePEP503Name(s); n != "" {
				cleaned = append(cleaned, n)
			}
		}
	}
	sort.Strings(cleaned)
	return strings.Join(cleaned, ",")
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
