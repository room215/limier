package depdiff

import (
	"bytes"
	"encoding/json"
	"io"
	"path"
	"reflect"
	"strings"

	toml "github.com/pelletier/go-toml/v2"
)

// benignOnly reports whether a modified regular manifest or lockfile contains
// strictly allowlisted non-dependency changes.
//
// It intentionally never strips dependency sections: every field outside the
// explicit benign allowlist is compared raw via reflect.DeepEqual so parser-ignored
// dependency attributes (such as markers, features, include-group, hasInstallScript,
// or lockfile overrides) always fail closed.
func benignOnly(kind string, base []byte, head []byte, ancestorHasNPMInstallHook bool) bool {
	if len(bytes.TrimSpace(base)) == 0 || len(bytes.TrimSpace(head)) == 0 {
		return false
	}

	switch kind {
	case "pyproject_toml":
		return isBenignPyprojectDiff(base, head)
	case "package_json":
		return isBenignPackageJSONDiff(base, head, ancestorHasNPMInstallHook)
	case "cargo_toml":
		return isBenignCargoTOMLDiff(base, head)
	case "uv_lock":
		return isBenignLocalPackageVersionLockDiff(base, head, isUVLocalWorkspacePackage)
	case "cargo_lock":
		return isBenignLocalPackageVersionLockDiff(base, head, isCargoLocalWorkspacePackage)
	case "package_lock":
		return isBenignPackageLockDiff(base, head)
	default:
		return false
	}
}

func isBenignPyprojectDiff(base []byte, head []byte) bool {
	baseDoc, ok := decodeTOMLObject(base)
	if !ok {
		return false
	}
	headDoc, ok := decodeTOMLObject(head)
	if !ok {
		return false
	}

	if !stripAllowedStringKeysInSubmap(baseDoc, headDoc, "project", "version", "description") {
		return false
	}

	baseTool, baseHasTool := asMap(baseDoc["tool"])
	headTool, headHasTool := asMap(headDoc["tool"])
	if baseHasTool && headHasTool {
		if !stripAllowedStringKeysInSubmap(baseTool, headTool, "poetry", "version", "description") {
			return false
		}
	}

	// Allow only narrow dev/lint/test/typecheck tool configs that operate on
	// already-installed or in-repo code (consistent with Limier ignoring conftest.py),
	// excluding tools that invoke external installers or command hooks (e.g. tox, pylint,
	// hatch, setuptools, semantic_release).
	stripBenignToolTables(baseDoc, "pytest", "coverage", "ruff", "mypy")
	stripBenignToolTables(headDoc, "pytest", "coverage", "ruff", "mypy")

	return reflect.DeepEqual(baseDoc, headDoc)
}

func isBenignPackageJSONDiff(base []byte, head []byte, ancestorHasInstallHook bool) bool {
	baseDoc, ok := decodeJSONObject(base)
	if !ok {
		return false
	}
	headDoc, ok := decodeJSONObject(head)
	if !ok {
		return false
	}

	if !stripAllowedStringKeys(baseDoc, headDoc, "version", "description") {
		return false
	}

	if !stripAllowedPackageJSONScripts(baseDoc, headDoc, ancestorHasInstallHook) {
		return false
	}

	return reflect.DeepEqual(baseDoc, headDoc)
}

func isBenignCargoTOMLDiff(base []byte, head []byte) bool {
	baseDoc, ok := decodeTOMLObject(base)
	if !ok {
		return false
	}
	headDoc, ok := decodeTOMLObject(head)
	if !ok {
		return false
	}

	if !stripAllowedStringKeysInSubmap(baseDoc, headDoc, "package", "version", "description") {
		return false
	}
	baseWS, baseHasWS := asMap(baseDoc["workspace"])
	headWS, headHasWS := asMap(headDoc["workspace"])
	if baseHasWS && headHasWS {
		if !stripAllowedStringKeysInSubmap(baseWS, headWS, "package", "version", "description") {
			return false
		}
	}

	return reflect.DeepEqual(baseDoc, headDoc)
}

func isBenignLocalPackageVersionLockDiff(base []byte, head []byte, isLocal func(map[string]any) bool) bool {
	baseDoc, ok := decodeTOMLObject(base)
	if !ok {
		return false
	}
	headDoc, ok := decodeTOMLObject(head)
	if !ok {
		return false
	}

	basePkgs, baseHasPkgs := baseDoc["package"].([]any)
	headPkgs, headHasPkgs := headDoc["package"].([]any)
	if baseHasPkgs && headHasPkgs && len(basePkgs) == len(headPkgs) {
		for i := range basePkgs {
			bPkg, okB := asMap(basePkgs[i])
			hPkg, okH := asMap(headPkgs[i])
			if !okB || !okH {
				continue
			}
			bName, okBN := bPkg["name"].(string)
			hName, okHN := hPkg["name"].(string)
			if !okBN || !okHN || bName == "" || bName != hName {
				continue
			}
			if !isLocal(bPkg) || !isLocal(hPkg) {
				continue
			}
			if !stripAllowedStringKeys(bPkg, hPkg, "version") {
				return false
			}
		}
	}

	return reflect.DeepEqual(baseDoc, headDoc)
}

func isUVLocalWorkspacePackage(pkg map[string]any) bool {
	src, ok := asMap(pkg["source"])
	if !ok || len(src) != 1 {
		return false
	}
	if v, ok := src["editable"].(string); ok && strings.TrimSpace(v) != "" {
		return true
	}
	if v, ok := src["virtual"].(string); ok && strings.TrimSpace(v) != "" {
		return true
	}
	return false
}

func isCargoLocalWorkspacePackage(pkg map[string]any) bool {
	if _, hasSource := pkg["source"]; hasSource {
		return false
	}
	if _, hasChecksum := pkg["checksum"]; hasChecksum {
		return false
	}
	return true
}

func isBenignPackageLockDiff(base []byte, head []byte) bool {
	baseDoc, ok := decodeJSONObject(base)
	if !ok {
		return false
	}
	headDoc, ok := decodeJSONObject(head)
	if !ok {
		return false
	}

	if !stripAllowedStringKeys(baseDoc, headDoc, "version") {
		return false
	}

	basePkgs, baseHasPkgs := asMap(baseDoc["packages"])
	headPkgs, headHasPkgs := asMap(headDoc["packages"])
	if baseHasPkgs && headHasPkgs {
		for k, bRaw := range basePkgs {
			hRaw, inHead := headPkgs[k]
			if !inHead {
				continue
			}
			bEntry, okB := asMap(bRaw)
			hEntry, okH := asMap(hRaw)
			if !okB || !okH {
				continue
			}
			if k != "" && hasNodeModulesSegment(k) {
				continue
			}
			if !isNonLinkWorkspacePackageLockEntry(bEntry) || !isNonLinkWorkspacePackageLockEntry(hEntry) {
				continue
			}
			if !stripAllowedStringKeys(bEntry, hEntry, "version") {
				return false
			}
		}
	}

	return reflect.DeepEqual(baseDoc, headDoc)
}

func hasNodeModulesSegment(pkgPath string) bool {
	for _, seg := range strings.Split(pkgPath, "/") {
		if seg == "node_modules" {
			return true
		}
	}
	return false
}

func isNonLinkWorkspacePackageLockEntry(entry map[string]any) bool {
	if rawLink, hasLink := entry["link"]; hasLink {
		link, isBool := rawLink.(bool)
		if !isBool || link {
			return false
		}
	}
	if _, hasResolved := entry["resolved"]; hasResolved {
		return false
	}
	if _, hasIntegrity := entry["integrity"]; hasIntegrity {
		return false
	}
	return true
}

func stripAllowedPackageJSONScripts(baseDoc map[string]any, headDoc map[string]any, ancestorHasInstallHook bool) bool {
	changed, issues := validatePackageJSONScriptsChange("", baseDoc, headDoc, ancestorHasInstallHook)
	if !changed {
		return true
	}
	if len(issues) > 0 {
		return false
	}
	delete(baseDoc, "scripts")
	delete(headDoc, "scripts")
	return true
}

func packageJSONDocHasBlockingInstallHook(data []byte) bool {
	doc, ok := decodeJSONObject(data)
	if !ok {
		return true
	}
	raw, has := doc["scripts"]
	if !has {
		return false
	}
	scripts, ok := parseStrictStringMap(raw, true)
	if !ok {
		return true
	}
	for name, val := range scripts {
		if !isNPMInstallTimeHook(name) {
			continue
		}
		if isExemptUnchangedHuskyPrepare(name, val, val) {
			continue
		}
		return true
	}
	return false
}

func isExemptUnchangedHuskyPrepare(name string, baseVal string, headVal string) bool {
	if name != "prepare" || baseVal != headVal {
		return false
	}
	trimmed := strings.TrimSpace(baseVal)
	return trimmed == "husky" || trimmed == "husky install"
}

// scriptLooksLikeCodeFetch is a best-effort heuristic that rejects package.json
// script commands likely to fetch external packages or remote code. For JS package
// managers it uses a strict allowlist on the direct next token (run, run-script,
// test, start) so value-taking flags (e.g. --prefix, -C, --cwd) and install/exec
// subcommands fail closed.
func scriptLooksLikeCodeFetch(script string) bool {
	lower := strings.ToLower(script)
	if strings.Contains(lower, "://") || strings.Contains(lower, "git@") {
		return true
	}

	// Split into shell command segments so a command at the end of a segment
	// (for example "yarn && test") cannot borrow the next segment's command word.
	segments := strings.FieldsFunc(lower, func(r rune) bool {
		switch r {
		case ';', '&', '|', '(', ')', '`', '\n', '\r':
			return true
		default:
			return false
		}
	})

	for _, seg := range segments {
		tokens := strings.FieldsFunc(seg, func(r rune) bool {
			switch r {
			case ' ', '\t', '\'', '"':
				return true
			default:
				return false
			}
		})

		for i, tok := range tokens {
			cmd := path.Base(tok)
			if cmd == "" || cmd == "." || cmd == "/" {
				continue
			}
			next := ""
			if i+1 < len(tokens) {
				next = tokens[i+1]
			}

			switch {
			case isUnconditionalFetchTool(cmd):
				return true
			case cmd == "npm" || cmd == "pnpm" || cmd == "yarn" || cmd == "bun":
				switch next {
				case "run", "run-script", "test", "start":
				default:
					return true
				}
			case cmd == "poetry":
				if next != "run" {
					return true
				}
			case cmd == "cargo":
				switch {
				case next == "install", next == "add", next == "update", next == "fetch", next == "binstall",
					strings.HasPrefix(next, "-"), strings.HasPrefix(next, "+"):
					return true
				}
			case cmd == "go":
				switch {
				case next == "run", next == "install", next == "get", next == "mod",
					strings.HasPrefix(next, "-"):
					return true
				}
			case cmd == "git":
				switch {
				case next == "clone", next == "fetch", next == "pull", next == "submodule", next == "ls-remote", next == "archive",
					strings.HasPrefix(next, "-"):
					return true
				}
			case cmd == "python" || strings.HasPrefix(cmd, "python3") || strings.HasPrefix(cmd, "python2"):
				for j := i + 1; j < len(tokens); j++ {
					t := tokens[j]
					if t == "-m" && j+1 < len(tokens) {
						mod := tokens[j+1]
						if mod == "pip" || mod == "pipx" || mod == "uv" || mod == "ensurepip" {
							return true
						}
						break
					}
					if strings.HasPrefix(t, "-m") && len(t) > 2 {
						mod := t[2:]
						if mod == "pip" || mod == "pipx" || mod == "uv" || mod == "ensurepip" {
							return true
						}
						break
					}
					if !strings.HasPrefix(t, "-") {
						break
					}
				}
			}
		}
	}
	return false
}

func isUnconditionalFetchTool(cmd string) bool {
	switch cmd {
	case "npx", "dlx", "bunx", "uvx", "pipx", "curl", "wget", "corepack", "uv", "deno", "pip":
		return true
	}
	return strings.HasPrefix(cmd, "pip3") || strings.HasPrefix(cmd, "pip2")
}

func parseStrictStringMap(raw any, present bool) (map[string]string, bool) {
	if !present {
		return map[string]string{}, true
	}
	m, ok := raw.(map[string]any)
	if !ok {
		return nil, false
	}
	out := make(map[string]string, len(m))
	for k, v := range m {
		s, ok := v.(string)
		if !ok {
			return nil, false
		}
		out[k] = s
	}
	return out, true
}

func stripBenignToolTables(doc map[string]any, allowed ...string) {
	tool, ok := asMap(doc["tool"])
	if !ok {
		return
	}
	stripped := false
	for _, name := range allowed {
		if _, exists := tool[name]; exists {
			delete(tool, name)
			stripped = true
		}
	}
	if stripped && len(tool) == 0 {
		delete(doc, "tool")
	}
}

func stripAllowedStringKeysInSubmap(baseDoc map[string]any, headDoc map[string]any, submapKey string, keys ...string) bool {
	baseSub, baseHas := asMap(baseDoc[submapKey])
	headSub, headHas := asMap(headDoc[submapKey])
	if !baseHas || !headHas {
		return true
	}
	return stripAllowedStringKeys(baseSub, headSub, keys...)
}

func stripAllowedStringKeys(baseMap map[string]any, headMap map[string]any, keys ...string) bool {
	for _, k := range keys {
		bVal, bHas := baseMap[k]
		hVal, hHas := headMap[k]
		if !bHas && !hHas {
			continue
		}
		if bHas == hHas && reflect.DeepEqual(bVal, hVal) {
			continue
		}
		if bHas {
			if _, ok := bVal.(string); !ok {
				return false
			}
		}
		if hHas {
			if _, ok := hVal.(string); !ok {
				return false
			}
		}
		delete(baseMap, k)
		delete(headMap, k)
	}
	return true
}

func asMap(v any) (map[string]any, bool) {
	m, ok := v.(map[string]any)
	return m, ok && m != nil
}

func decodeTOMLObject(data []byte) (map[string]any, bool) {
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, false
	}
	var doc map[string]any
	if err := toml.Unmarshal(data, &doc); err != nil || doc == nil {
		return nil, false
	}
	return doc, true
}

// decodeJSONObject parses a JSON object preserving exact number tokens via
// json.Number and rejecting duplicate object keys or trailing tokens.
func decodeJSONObject(data []byte) (map[string]any, bool) {
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, false
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	val, ok := decodeJSONValue(dec, 0)
	if !ok {
		return nil, false
	}
	obj, ok := val.(map[string]any)
	if !ok || obj == nil {
		return nil, false
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, false
	}
	return obj, true
}

const maxJSONDecodeDepth = 128

func decodeJSONValue(dec *json.Decoder, depth int) (any, bool) {
	if depth > maxJSONDecodeDepth {
		return nil, false
	}
	tok, err := dec.Token()
	if err != nil {
		return nil, false
	}
	delim, isDelim := tok.(json.Delim)
	if !isDelim {
		return tok, true
	}
	switch delim {
	case '{':
		obj := map[string]any{}
		for dec.More() {
			keyTok, err := dec.Token()
			if err != nil {
				return nil, false
			}
			key, ok := keyTok.(string)
			if !ok {
				return nil, false
			}
			if _, dup := obj[key]; dup {
				return nil, false
			}
			val, ok := decodeJSONValue(dec, depth+1)
			if !ok {
				return nil, false
			}
			obj[key] = val
		}
		endTok, err := dec.Token()
		if err != nil || endTok != json.Delim('}') {
			return nil, false
		}
		return obj, true
	case '[':
		arr := []any{}
		for dec.More() {
			val, ok := decodeJSONValue(dec, depth+1)
			if !ok {
				return nil, false
			}
			arr = append(arr, val)
		}
		endTok, err := dec.Token()
		if err != nil || endTok != json.Delim(']') {
			return nil, false
		}
		return arr, true
	default:
		return nil, false
	}
}
