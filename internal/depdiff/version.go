package depdiff

import (
	"encoding/json"
	"fmt"
	"math/big"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

var (
	npmExactVersionPattern    = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$`)
	cargoExactVersionPattern  = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$`)
	pep440ExactVersionPattern = regexp.MustCompile(`^(?:([0-9]+)!)?([0-9]+(?:\.[0-9]+)*)(?:(a|b|rc|alpha|beta)([0-9]+))?(?:\.post([0-9]+))?(?:\.dev([0-9]+))?$`)

	npmSegmentPattern  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)
	pipNamePattern     = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?$`)
	cargoNamePattern   = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_-]{0,63}$`)
	pep503SepPattern   = regexp.MustCompile(`[-_.]+`)
	zeroGitHashPattern = regexp.MustCompile(`^0+$`)
)

func validatePackageName(ecosystem string, name string) bool {
	name = strings.TrimSpace(name)
	if name == "" || len(name) > 214 {
		return false
	}
	switch ecosystem {
	case "npm":
		return isValidNPMPackageName(name)
	case "pip":
		return pipNamePattern.MatchString(name)
	case "cargo":
		return cargoNamePattern.MatchString(name)
	default:
		return false
	}
}

func isValidNPMPackageName(name string) bool {
	if name == "" || len(name) > 214 {
		return false
	}
	if strings.Contains(name, "..") || strings.ContainsAny(name, " \t\r\n\\") {
		return false
	}
	if strings.HasPrefix(name, "@") {
		rest := strings.TrimPrefix(name, "@")
		parts := strings.Split(rest, "/")
		if len(parts) != 2 {
			return false
		}
		return npmSegmentPattern.MatchString(parts[0]) && npmSegmentPattern.MatchString(parts[1])
	}
	if strings.Contains(name, "/") || strings.Contains(name, "@") {
		return false
	}
	return npmSegmentPattern.MatchString(name)
}

func normalizePEP503Name(name string) string {
	return strings.ToLower(pep503SepPattern.ReplaceAllString(strings.TrimSpace(name), "-"))
}

func normalizeExactNPMVersion(spec string) (string, bool) {
	s := strings.TrimSpace(spec)
	if !npmExactVersionPattern.MatchString(s) {
		return "", false
	}
	return s, true
}

func normalizeExactCargoVersion(spec string) (string, bool) {
	s := strings.TrimSpace(spec)
	if !cargoExactVersionPattern.MatchString(s) {
		return "", false
	}
	return s, true
}

func normalizeExactCargoManifestPin(spec string) (string, bool) {
	s := strings.TrimSpace(spec)
	if !strings.HasPrefix(s, "=") {
		return "", false
	}
	ver := strings.TrimSpace(strings.TrimPrefix(s, "="))
	if !cargoExactVersionPattern.MatchString(ver) {
		return "", false
	}
	return ver, true
}

func normalizeExactPIPVersion(ver string) (string, bool) {
	s := strings.TrimSpace(ver)
	if !pep440ExactVersionPattern.MatchString(s) {
		return "", false
	}
	return s, true
}

func normalizeExactPIPManifestPin(spec string) (string, bool) {
	s := strings.TrimSpace(spec)
	if s == "" || strings.Contains(s, ",") || strings.Contains(s, "*") {
		return "", false
	}
	for _, prefix := range []string{"===", "=="} {
		if strings.HasPrefix(s, prefix) {
			candidate := strings.TrimSpace(strings.TrimPrefix(s, prefix))
			if pep440ExactVersionPattern.MatchString(candidate) {
				return candidate, true
			}
			return "", false
		}
	}
	return "", false
}

// compareVersion compares version a against b for the given ecosystem.
// Returns -1 if a < b, 0 if a == b, +1 if a > b, and ok=false if either cannot be parsed.
func compareVersion(ecosystem string, a string, b string) (int, bool) {
	switch ecosystem {
	case "npm", "cargo":
		return compareSemver(a, b)
	case "pip":
		return comparePEP440(a, b)
	default:
		return 0, false
	}
}

type parsedSemver struct {
	major      *big.Int
	minor      *big.Int
	patch      *big.Int
	prerelease []string
}

func parseSemver(v string) (parsedSemver, bool) {
	v = strings.TrimSpace(v)
	if !npmExactVersionPattern.MatchString(v) {
		return parsedSemver{}, false
	}
	if plus := strings.IndexByte(v, '+'); plus >= 0 {
		v = v[:plus]
	}
	var pre []string
	if dash := strings.IndexByte(v, '-'); dash >= 0 {
		pre = strings.Split(v[dash+1:], ".")
		v = v[:dash]
	}
	parts := strings.Split(v, ".")
	if len(parts) != 3 {
		return parsedSemver{}, false
	}
	maj, ok1 := new(big.Int).SetString(parts[0], 10)
	min, ok2 := new(big.Int).SetString(parts[1], 10)
	pat, ok3 := new(big.Int).SetString(parts[2], 10)
	if !ok1 || !ok2 || !ok3 {
		return parsedSemver{}, false
	}
	return parsedSemver{major: maj, minor: min, patch: pat, prerelease: pre}, true
}

func compareSemver(a string, b string) (int, bool) {
	pa, okA := parseSemver(a)
	pb, okB := parseSemver(b)
	if !okA || !okB {
		return 0, false
	}
	if c := pa.major.Cmp(pb.major); c != 0 {
		return c, true
	}
	if c := pa.minor.Cmp(pb.minor); c != 0 {
		return c, true
	}
	if c := pa.patch.Cmp(pb.patch); c != 0 {
		return c, true
	}
	switch {
	case len(pa.prerelease) == 0 && len(pb.prerelease) == 0:
		return 0, true
	case len(pa.prerelease) == 0:
		return 1, true
	case len(pb.prerelease) == 0:
		return -1, true
	}
	minLen := len(pa.prerelease)
	if len(pb.prerelease) < minLen {
		minLen = len(pb.prerelease)
	}
	for i := 0; i < minLen; i++ {
		if pa.prerelease[i] == pb.prerelease[i] {
			continue
		}
		na, okA := parseAllDigits(pa.prerelease[i])
		nb, okB := parseAllDigits(pb.prerelease[i])
		switch {
		case okA && okB:
			if c := na.Cmp(nb); c != 0 {
				return c, true
			}
		case okA && !okB:
			return -1, true
		case !okA && okB:
			return 1, true
		default:
			if pa.prerelease[i] < pb.prerelease[i] {
				return -1, true
			}
			return 1, true
		}
	}
	if len(pa.prerelease) < len(pb.prerelease) {
		return -1, true
	}
	if len(pa.prerelease) > len(pb.prerelease) {
		return 1, true
	}
	return 0, true
}

func parseAllDigits(s string) (*big.Int, bool) {
	if s == "" {
		return nil, false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return nil, false
		}
	}
	n, ok := new(big.Int).SetString(s, 10)
	return n, ok
}

type parsedPEP440 struct {
	epoch   int
	release []int
	hasPre  bool
	preKind int // 0=a, 1=b, 2=rc
	preNum  int
	hasPost bool
	postNum int
	hasDev  bool
	devNum  int
}

func parsePEP440(v string) (parsedPEP440, bool) {
	m := pep440ExactVersionPattern.FindStringSubmatch(strings.TrimSpace(v))
	if len(m) == 0 {
		return parsedPEP440{}, false
	}
	var p parsedPEP440
	if m[1] != "" {
		n, err := strconv.Atoi(m[1])
		if err != nil {
			return parsedPEP440{}, false
		}
		p.epoch = n
	}
	for _, seg := range strings.Split(m[2], ".") {
		n, err := strconv.Atoi(seg)
		if err != nil {
			return parsedPEP440{}, false
		}
		p.release = append(p.release, n)
	}
	if m[3] != "" {
		p.hasPre = true
		switch m[3] {
		case "a", "alpha":
			p.preKind = 0
		case "b", "beta":
			p.preKind = 1
		case "rc":
			p.preKind = 2
		}
		n, err := strconv.Atoi(m[4])
		if err != nil {
			return parsedPEP440{}, false
		}
		p.preNum = n
	}
	if m[5] != "" {
		p.hasPost = true
		n, err := strconv.Atoi(m[5])
		if err != nil {
			return parsedPEP440{}, false
		}
		p.postNum = n
	}
	if m[6] != "" {
		p.hasDev = true
		n, err := strconv.Atoi(m[6])
		if err != nil {
			return parsedPEP440{}, false
		}
		p.devNum = n
	}
	return p, true
}

func comparePEP440(a string, b string) (int, bool) {
	pa, okA := parsePEP440(a)
	pb, okB := parsePEP440(b)
	if !okA || !okB {
		return 0, false
	}
	if c := cmpInt(pa.epoch, pb.epoch); c != 0 {
		return c, true
	}
	maxLen := len(pa.release)
	if len(pb.release) > maxLen {
		maxLen = len(pb.release)
	}
	for i := 0; i < maxLen; i++ {
		va, vb := 0, 0
		if i < len(pa.release) {
			va = pa.release[i]
		}
		if i < len(pb.release) {
			vb = pb.release[i]
		}
		if c := cmpInt(va, vb); c != 0 {
			return c, true
		}
	}
	// PEP 440 ordering after release:
	// final.devN < pre < final < final.postN
	preRank := func(p parsedPEP440) (int, int, int) {
		switch {
		case !p.hasPre && !p.hasPost && p.hasDev:
			return 0, 0, p.devNum
		case p.hasPre:
			return 1, p.preKind, p.preNum
		default:
			return 2, 0, 0
		}
	}
	ra1, ra2, ra3 := preRank(pa)
	rb1, rb2, rb3 := preRank(pb)
	if c := cmpInt(ra1, rb1); c != 0 {
		return c, true
	}
	if c := cmpInt(ra2, rb2); c != 0 {
		return c, true
	}
	if c := cmpInt(ra3, rb3); c != 0 {
		return c, true
	}

	postRank := func(p parsedPEP440) (int, int) {
		if p.hasPost {
			return 1, p.postNum
		}
		return 0, 0
	}
	pa1, pa2 := postRank(pa)
	pb1, pb2 := postRank(pb)
	if c := cmpInt(pa1, pb1); c != 0 {
		return c, true
	}
	if c := cmpInt(pa2, pb2); c != 0 {
		return c, true
	}

	devRank := func(p parsedPEP440) (int, int) {
		if p.hasDev && (p.hasPre || p.hasPost) {
			return 0, p.devNum
		}
		return 1, 0
	}
	da1, da2 := devRank(pa)
	db1, db2 := devRank(pb)
	if c := cmpInt(da1, db1); c != 0 {
		return c, true
	}
	return cmpInt(da2, db2), true
}

func cmpInt(a, b int) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	default:
		return 0
	}
}

// canonicalValuesEqual compares two parsed JSON/TOML/YAML values for structural equality.
func canonicalValuesEqual(a any, b any) bool {
	if a == nil && b == nil {
		return true
	}
	if a == nil || b == nil {
		return false
	}
	ba, errA := json.Marshal(a)
	bb, errB := json.Marshal(b)
	if errA != nil || errB != nil {
		return false
	}
	return string(ba) == string(bb)
}

// validateNPMTarballURL verifies that rawURL is an HTTPS default public registry tarball URL
// matching the expected package name and version, returning the normalized canonical URL
// (without fragment) and optional URL fragment (e.g. Yarn v1 #sha1).
func validateNPMTarballURL(rawURL string, pkgName string, version string, allowYarnRegistry bool) (canonicalURL string, fragment string, ok bool) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return "", "", false
	}
	if !strings.EqualFold(u.Scheme, "https") || u.User != nil || u.RawQuery != "" || u.Port() != "" {
		return "", "", false
	}
	host := strings.ToLower(u.Hostname())
	allowedHost := host == "registry.npmjs.org" || (allowYarnRegistry && host == "registry.yarnpkg.com")
	if !allowedHost {
		return "", "", false
	}
	escapedPath := u.EscapedPath()
	unescapedPath, err := url.PathUnescape(escapedPath)
	if err != nil || strings.Contains(unescapedPath, "..") || strings.Contains(unescapedPath, "//") {
		return "", "", false
	}

	unscoped := pkgName
	if strings.HasPrefix(pkgName, "@") {
		if slash := strings.IndexByte(pkgName, '/'); slash >= 0 {
			unscoped = pkgName[slash+1:]
		}
	}
	expectedPath := "/" + pkgName + "/-/" + unscoped + "-" + version + ".tgz"
	if unescapedPath != expectedPath {
		return "", "", false
	}

	canonicalURL = "https://" + host + expectedPath
	return canonicalURL, strings.TrimSpace(u.Fragment), true
}

// isDefaultPyPISimpleURL checks whether rawURL points to the default public PyPI simple index.
func isDefaultPyPISimpleURL(rawURL string) bool {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return false
	}
	if !strings.EqualFold(u.Scheme, "https") || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Port() != "" {
		return false
	}
	if strings.ToLower(u.Hostname()) != "pypi.org" {
		return false
	}
	cleaned := strings.TrimSuffix(u.Path, "/")
	return cleaned == "/simple"
}

// isDefaultPyPIFilesURL checks whether rawURL points to PyPI's canonical file host.
func isDefaultPyPIFilesURL(rawURL string) bool {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return false
	}
	if !strings.EqualFold(u.Scheme, "https") || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Port() != "" {
		return false
	}
	return strings.ToLower(u.Hostname()) == "files.pythonhosted.org" && strings.HasPrefix(u.Path, "/packages/") && !strings.Contains(u.Path, "..")
}

// isDefaultCratesIOSource checks whether source is the official crates.io git or sparse index.
func isDefaultCratesIOSource(source string) bool {
	s := strings.TrimSpace(source)
	return s == "registry+https://github.com/rust-lang/crates.io-index" ||
		s == "sparse+https://index.crates.io/" ||
		s == "sparse+https://index.crates.io"
}

// canonicalSourceSignature serializes only the source-identifying fields of a TOML/JSON
// dependency table so changes like path="../a" -> path="../b" or rev="1" -> rev="2" are
// reliably detected without exposing credential-bearing values in diagnostics.
func canonicalSourceSignature(table map[string]any, keys []string) string {
	subset := make(map[string]any, len(keys))
	for _, k := range keys {
		if v, ok := table[k]; ok {
			subset[k] = v
		}
	}
	b, err := json.Marshal(subset)
	if err != nil {
		return fmt.Sprintf("%v", subset)
	}
	return string(b)
}

// semverRangeCompatible checks single and compound npm/Cargo semver range expressions
// (^, ~, >=, <=, >, <, =, !=, bare, comma/space AND clauses, and || OR clauses)
// against a concrete candidate version.
// Returns false if the candidate definitely violates the constraint, or true if compatible or unparseable.
func semverRangeCompatible(spec string, candidate string, bareIsCaret bool) bool {
	s := strings.TrimSpace(spec)
	if s == "" {
		return true
	}
	cand, ok := parseSemver(candidate)
	if !ok {
		return false
	}

	orClauses := strings.Split(s, "||")
	for _, orClause := range orClauses {
		if semverAndClauseCompatible(orClause, cand, candidate, bareIsCaret) {
			return true
		}
	}
	return false
}

func semverAndClauseCompatible(clause string, cand parsedSemver, candidate string, bareIsCaret bool) bool {
	// Normalize comma separators and whitespace after operators (e.g. ">= 1.0.0, < 2.0.0").
	normalized := strings.ReplaceAll(strings.TrimSpace(clause), ",", " ")
	rawTokens := strings.Fields(normalized)
	if len(rawTokens) == 0 {
		return true
	}

	var comparators []string
	for i := 0; i < len(rawTokens); i++ {
		tok := rawTokens[i]
		// Hyphen range (e.g. "1.0.0 - 2.0.0") is left unparsed (compatible).
		if tok == "-" {
			return true
		}
		if (tok == ">=" || tok == "<=" || tok == ">" || tok == "<" || tok == "=" || tok == "!=" || tok == "^" || tok == "~") && i+1 < len(rawTokens) {
			comparators = append(comparators, tok+rawTokens[i+1])
			i++
			continue
		}
		comparators = append(comparators, tok)
	}

	for _, comp := range comparators {
		if !semverComparatorCompatible(comp, cand, candidate, bareIsCaret) {
			return false
		}
	}
	return true
}

func semverComparatorCompatible(comp string, cand parsedSemver, candidate string, bareIsCaret bool) bool {
	s := strings.TrimSpace(comp)
	if s == "" || s == "*" || strings.EqualFold(s, "x") {
		return true
	}

	kind := ""
	verStr := s
	switch {
	case strings.HasPrefix(s, ">="):
		kind = ">="
		verStr = strings.TrimSpace(strings.TrimPrefix(s, ">="))
	case strings.HasPrefix(s, "<="):
		kind = "<="
		verStr = strings.TrimSpace(strings.TrimPrefix(s, "<="))
	case strings.HasPrefix(s, "!="):
		kind = "!="
		verStr = strings.TrimSpace(strings.TrimPrefix(s, "!="))
	case strings.HasPrefix(s, ">"):
		kind = ">"
		verStr = strings.TrimSpace(strings.TrimPrefix(s, ">"))
	case strings.HasPrefix(s, "<"):
		kind = "<"
		verStr = strings.TrimSpace(strings.TrimPrefix(s, "<"))
	case strings.HasPrefix(s, "^"):
		kind = "^"
		verStr = strings.TrimSpace(strings.TrimPrefix(s, "^"))
	case strings.HasPrefix(s, "~"):
		kind = "~"
		verStr = strings.TrimSpace(strings.TrimPrefix(s, "~"))
	case strings.HasPrefix(s, "="):
		kind = "="
		verStr = strings.TrimSpace(strings.TrimPrefix(s, "="))
	case bareIsCaret:
		kind = "^"
	default:
		kind = "="
	}
	verStr = strings.TrimPrefix(verStr, "v")

	// Support partial major / major.minor bounds where .0 is exact (<2, >=1.1, ^1, ~1.2).
	if kind == "<" || kind == ">=" || kind == "^" || kind == "~" {
		parts := strings.Split(verStr, ".")
		if len(parts) == 1 && allDigits(parts[0]) {
			verStr = parts[0] + ".0.0"
		} else if len(parts) == 2 && allDigits(parts[0]) && allDigits(parts[1]) {
			verStr = parts[0] + "." + parts[1] + ".0"
		}
	}

	base, ok := parseSemver(verStr)
	if !ok {
		return true
	}
	cmp, ok := compareSemver(candidate, verStr)
	if !ok {
		return false
	}
	switch kind {
	case "=":
		return cmp == 0
	case "!=":
		return cmp != 0
	case ">=":
		return cmp >= 0
	case "<=":
		return cmp <= 0
	case ">":
		return cmp > 0
	case "<":
		return cmp < 0
	case "~":
		return cmp >= 0 && cand.major.Cmp(base.major) == 0 && cand.minor.Cmp(base.minor) == 0
	case "^":
		if cmp < 0 {
			return false
		}
		if base.major.Sign() > 0 {
			return cand.major.Cmp(base.major) == 0
		}
		if base.minor.Sign() > 0 {
			return cand.major.Sign() == 0 && cand.minor.Cmp(base.minor) == 0
		}
		return cand.major.Sign() == 0 && cand.minor.Sign() == 0 && cand.patch.Cmp(base.patch) == 0
	default:
		return true
	}
}

func allDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// pipRangeCompatible checks single and comma-separated PEP 440 specifier sets
// (===, ==, !=, <=, >=, ~=, <, >, ^) against a resolved candidate version.
// Returns false if the candidate violates any comparator in the specifier set.
func pipRangeCompatible(spec string, candidate string) bool {
	s := strings.TrimSpace(spec)
	if s == "" || strings.Contains(s, "|") {
		return true
	}
	for _, rawClause := range strings.Split(s, ",") {
		clause := strings.TrimSpace(rawClause)
		if clause == "" {
			continue
		}
		if !pipComparatorCompatible(clause, candidate) {
			return false
		}
	}
	return true
}

func pipComparatorCompatible(clause string, candidate string) bool {
	for _, op := range []string{"===", "==", "!=", "<=", ">=", "~=", "<", ">", "^"} {
		if strings.HasPrefix(clause, op) {
			verStr := strings.TrimSpace(strings.TrimPrefix(clause, op))
			if strings.Contains(verStr, "*") {
				return true
			}
			cmp, ok := comparePEP440(candidate, verStr)
			if !ok {
				return true
			}
			switch op {
			case "===", "==":
				return cmp == 0
			case "!=":
				return cmp != 0
			case ">=":
				return cmp >= 0
			case "<=":
				return cmp <= 0
			case ">":
				return cmp > 0
			case "<":
				return cmp < 0
			case "~=":
				if cmp < 0 {
					return false
				}
				return pep440CompatibleUpperBound(candidate, verStr)
			case "^":
				if cmp < 0 {
					return false
				}
				return pep440CaretUpperBound(candidate, verStr)
			}
		}
	}
	return true
}

func pep440CompatibleUpperBound(candidate string, base string) bool {
	pc, okC := parsePEP440(candidate)
	pb, okB := parsePEP440(base)
	if !okC || !okB || len(pb.release) < 2 {
		return true
	}
	if pc.epoch != pb.epoch {
		return false
	}
	prefixLen := len(pb.release) - 1
	for i := 0; i < prefixLen; i++ {
		cv := 0
		if i < len(pc.release) {
			cv = pc.release[i]
		}
		if cv != pb.release[i] {
			return false
		}
	}
	return true
}

func pep440CaretUpperBound(candidate string, base string) bool {
	pc, okC := parsePEP440(candidate)
	pb, okB := parsePEP440(base)
	if !okC || !okB || len(pb.release) == 0 {
		return true
	}
	if pc.epoch != pb.epoch {
		return false
	}
	firstNonZero := -1
	for i, seg := range pb.release {
		if seg > 0 {
			firstNonZero = i
			break
		}
	}
	if firstNonZero < 0 {
		return true
	}
	for i := 0; i <= firstNonZero; i++ {
		cv := 0
		if i < len(pc.release) {
			cv = pc.release[i]
		}
		if cv != pb.release[i] {
			return false
		}
	}
	return true
}
