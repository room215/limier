package depdiff

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

type Upgrade struct {
	Ecosystem        string   `json:"ecosystem"`
	Package          string   `json:"package"`
	CurrentVersion   string   `json:"current_version"`
	CandidateVersion string   `json:"candidate_version"`
	SourceFiles      []string `json:"source_files,omitempty"`
}

type Issue struct {
	Ecosystem string `json:"ecosystem,omitempty"`
	Package   string `json:"package,omitempty"`
	File      string `json:"file,omitempty"`
	Message   string `json:"message"`
}

type Removal struct {
	Ecosystem string `json:"ecosystem"`
	Package   string `json:"package"`
	Version   string `json:"version,omitempty"`
	File      string `json:"file,omitempty"`
}

type Result struct {
	Upgrades        []Upgrade
	Issues          []Issue
	Removals        []Removal
	DependencyFiles []string
	BenignFiles     []string
	Warnings        []string
	BaseSHA         string
	HeadSHA         string
}

type FileChange struct {
	Path        string
	Status      string
	OldMode     string
	NewMode     string
	BaseContent []byte
	HeadContent []byte
}

type fileRole int

const (
	roleNone fileRole = iota
	roleManifest
	roleLockfile
	roleUnsupported
)

type classifiedFile struct {
	ecosystem string
	role      fileRole
	kind      string
}

var (
	requirementsNamePattern = regexp.MustCompile(`(?i)^(requirements[^/]*|[^/]+-requirements)\.(txt|in)$`)
	constraintsNamePattern  = regexp.MustCompile(`(?i)^(constraints[^/]*|[^/]+-constraints)\.(txt|in)$`)
	workflowPolicyPattern   = regexp.MustCompile(`^\.github/workflows/(limier|dependency-review).*\.ya?ml$`)
)

type ExtractOptions struct {
	// PolicyPaths are additional repository-relative file or directory paths
	// (such as custom --rules, --scenario, or --fixture paths) whose modification
	// in the git diff must be flagged as a manual-review policy issue.
	// "." represents the repository root (for example when --fixture . is configured).
	PolicyPaths []string
	// ExactPolicyPaths are repository-relative paths matched only by exact path
	// equality (used to guard symlink ancestors of configured paths without flagging
	// unrelated sibling files inside normal directories).
	ExactPolicyPaths []string
}

// ResolveRepoRoot returns the Git worktree root containing repoDir.
func ResolveRepoRoot(ctx context.Context, repoDir string) (string, error) {
	if strings.TrimSpace(repoDir) == "" {
		repoDir = "."
	}
	absRepoDir, err := filepath.Abs(repoDir)
	if err != nil {
		return "", fmt.Errorf("resolve repository path %q: %w", repoDir, err)
	}

	args := []string{"-c", "safe.directory=" + absRepoDir}
	seenSafe := map[string]struct{}{absRepoDir: {}}
	addSafe := func(p string) {
		if p == "" {
			return
		}
		if _, ok := seenSafe[p]; ok {
			return
		}
		seenSafe[p] = struct{}{}
		args = append(args, "-c", "safe.directory="+p)
	}
	if evalAbs, evalErr := filepath.EvalSymlinks(absRepoDir); evalErr == nil {
		addSafe(evalAbs)
	}
	if dotGitDir := findNearestGitAncestor(absRepoDir); dotGitDir != "" {
		addSafe(dotGitDir)
		if evalDotGit, evalErr := filepath.EvalSymlinks(dotGitDir); evalErr == nil {
			addSafe(evalDotGit)
		}
	}
	args = append(args, "-C", absRepoDir, "rev-parse", "--show-toplevel")

	cmd := exec.CommandContext(ctx, "git", args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg != "" {
			return "", fmt.Errorf("resolve git repository root for %q: %w (stderr: %s)", absRepoDir, err, msg)
		}
		return "", fmt.Errorf("resolve git repository root for %q: %w", absRepoDir, err)
	}

	root := strings.TrimSpace(stdout.String())
	if root == "" {
		return "", fmt.Errorf("resolve git repository root for %q: empty output", absRepoDir)
	}
	return filepath.Clean(root), nil
}

func findNearestGitAncestor(dir string) string {
	current := filepath.Clean(dir)
	for {
		if _, err := os.Stat(filepath.Join(current, ".git")); err == nil {
			return current
		}
		parent := filepath.Dir(current)
		if parent == current {
			return ""
		}
		current = parent
	}
}

// ExtractGitWithOptions inspects the git diff between baseRef and headRef in repoDir
// with additional caller-configured policy paths guarded against PR modification.
func ExtractGitWithOptions(ctx context.Context, repoDir string, baseRef string, headRef string, opts ExtractOptions) (Result, error) {
	if strings.TrimSpace(repoDir) == "" {
		repoDir = "."
	}
	absRepoDir, err := filepath.Abs(repoDir)
	if err != nil {
		return Result{}, fmt.Errorf("resolve repository path %q: %w", repoDir, err)
	}
	if root, rootErr := ResolveRepoRoot(ctx, absRepoDir); rootErr == nil {
		absRepoDir = root
	}

	baseRef = strings.TrimSpace(baseRef)
	headRef = strings.TrimSpace(headRef)
	if err := validateGitRef("base", baseRef); err != nil {
		return Result{}, err
	}
	if err := validateGitRef("head", headRef); err != nil {
		return Result{}, err
	}

	baseSHA, err := gitRevParseCommit(ctx, absRepoDir, baseRef)
	if err != nil {
		return Result{}, fmt.Errorf("resolve base commit %q: %w", baseRef, err)
	}
	headSHA, err := gitRevParseCommit(ctx, absRepoDir, headRef)
	if err != nil {
		return Result{}, fmt.Errorf("resolve head commit %q: %w", headRef, err)
	}

	effectiveBase, warning, err := gitResolveMergeBase(ctx, absRepoDir, baseSHA, headSHA)
	if err != nil {
		return Result{}, err
	}

	entries, err := gitDiffRaw(ctx, absRepoDir, effectiveBase, headSHA)
	if err != nil {
		return Result{}, err
	}

	policyPaths := normalizePolicyPaths(opts.PolicyPaths, true)
	exactPolicyPaths := normalizePolicyPaths(opts.ExactPolicyPaths, false)
	changes := make([]FileChange, 0, len(entries))
	for _, entry := range entries {
		isSubmodule := entry.oldMode == "160000" || entry.newMode == "160000"
		classified := classifyFilePath(entry.path)
		policyMatched := matchesConfiguredPolicy(entry.path, policyPaths, exactPolicyPaths)
		if !isSubmodule && !policyMatched && classified.role == roleNone {
			continue
		}

		isSymlink := entry.oldMode == "120000" || entry.newMode == "120000"
		change := FileChange{
			Path:    entry.path,
			Status:  entry.status,
			OldMode: entry.oldMode,
			NewMode: entry.newMode,
		}
		// Never read symlink target text or submodule gitlinks as manifest/lockfile content.
		if !isSubmodule && !isSymlink && (classified.role == roleManifest || classified.role == roleLockfile) {
			if entry.hasBaseBlob() {
				content, err := gitCatFileBlob(ctx, absRepoDir, entry.oldHash)
				if err != nil {
					return Result{}, fmt.Errorf("read base blob %s for %q: %w", entry.oldHash, entry.path, err)
				}
				change.BaseContent = content
			}
			if entry.hasHeadBlob() {
				content, err := gitCatFileBlob(ctx, absRepoDir, entry.newHash)
				if err != nil {
					return Result{}, fmt.Errorf("read head blob %s for %q: %w", entry.newHash, entry.path, err)
				}
				change.HeadContent = content
			}
		}
		changes = append(changes, change)
	}

	repoNPMCtx := inspectGitNPMRepoContext(ctx, absRepoDir, effectiveBase, headSHA, changes)
	result := extractChangesWithContext(changes, ExtractOptions{
		PolicyPaths:      policyPaths,
		ExactPolicyPaths: exactPolicyPaths,
	}, repoNPMCtx)
	result.BaseSHA = baseSHA
	result.HeadSHA = headSHA
	if warning != "" {
		result.Warnings = append(result.Warnings, warning)
	}
	return result, nil
}

// ReadGitRegularFile reads a regular blob from commitRef at repoRelPath without
// following symlinks or reading from the untrusted working tree.
func ReadGitRegularFile(ctx context.Context, repoDir string, commitRef string, repoRelPath string) ([]byte, bool, error) {
	if strings.TrimSpace(repoDir) == "" {
		repoDir = "."
	}
	absRepoDir, err := filepath.Abs(repoDir)
	if err != nil {
		return nil, false, fmt.Errorf("resolve repository path %q: %w", repoDir, err)
	}
	if root, rootErr := ResolveRepoRoot(ctx, absRepoDir); rootErr == nil {
		absRepoDir = root
	}

	commitRef = strings.TrimSpace(commitRef)
	if err := validateGitRef("commit", commitRef); err != nil {
		return nil, false, err
	}

	cleanRel, ok := cleanRepoRelativePath(repoRelPath)
	if !ok {
		return nil, false, fmt.Errorf("invalid repository-relative path %q", repoRelPath)
	}

	cmd := gitCommand(ctx, absRepoDir, "ls-tree", "-z", commitRef, "--", cleanRel)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return nil, false, fmt.Errorf("git ls-tree %s %q: %w (stderr: %s)", commitRef, cleanRel, err, strings.TrimSpace(stderr.String()))
	}

	raw := bytes.TrimRight(stdout.Bytes(), "\x00")
	if len(raw) == 0 {
		return nil, false, nil
	}

	// Format: <mode> <type> <hash>\t<path>
	entry := string(bytes.Split(raw, []byte{0})[0])
	meta, entryPath, ok := strings.Cut(entry, "\t")
	if !ok || entryPath != cleanRel {
		return nil, false, nil
	}
	fields := strings.Fields(meta)
	if len(fields) < 3 {
		return nil, false, fmt.Errorf("malformed git ls-tree metadata %q for %q", meta, cleanRel)
	}
	mode, objType, blobHash := fields[0], fields[1], fields[2]
	if mode == "120000" {
		return nil, false, fmt.Errorf("git path %q at %s is a symlink, which is not allowed", cleanRel, commitRef)
	}
	if objType != "blob" {
		return nil, false, fmt.Errorf("git path %q at %s is %s, want regular file", cleanRel, commitRef, objType)
	}

	content, err := gitCatFileBlob(ctx, absRepoDir, blobHash)
	if err != nil {
		return nil, false, fmt.Errorf("read %q at %s: %w", cleanRel, commitRef, err)
	}
	return content, true, nil
}

// ExtractChangesWithOptions parses base/head changes while guarding additional
// repository-relative policy, scenario, or fixture paths.
func ExtractChangesWithOptions(changes []FileChange, opts ExtractOptions) Result {
	return extractChangesWithContext(changes, opts, npmRepoContext{})
}

func extractChangesWithContext(changes []FileChange, opts ExtractOptions, gitNPMCtx npmRepoContext) Result {
	var (
		npmChanges      []FileChange
		pipChanges      []FileChange
		cargoChanges    []FileChange
		depFilesSeen    = map[string]struct{}{}
		benignFilesSeen = map[string]bool{}
		npmCtx          = mergeNPMRepoContext(changes, gitNPMCtx)
		result          Result
	)
	policyPaths := normalizePolicyPaths(opts.PolicyPaths, true)
	exactPolicyPaths := normalizePolicyPaths(opts.ExactPolicyPaths, false)

	for _, change := range changes {
		if change.OldMode == "160000" || change.NewMode == "160000" {
			depFilesSeen[change.Path] = struct{}{}
			benignFilesSeen[change.Path] = false
			result.Issues = append(result.Issues, Issue{
				File:    change.Path,
				Message: fmt.Sprintf("git submodule changed: %s", change.Path),
			})
			continue
		}

		c := classifyFilePath(change.Path)
		policyMatched := matchesConfiguredPolicy(change.Path, policyPaths, exactPolicyPaths)
		if !policyMatched && c.role == roleNone {
			continue
		}
		depFilesSeen[change.Path] = struct{}{}

		if change.OldMode == "120000" || change.NewMode == "120000" {
			benignFilesSeen[change.Path] = false
			result.Issues = append(result.Issues, Issue{
				Ecosystem: c.ecosystem,
				File:      change.Path,
				Message:   fmt.Sprintf("symlink dependency or config file changed: %s", change.Path),
			})
			continue
		}

		if policyMatched {
			benignFilesSeen[change.Path] = false
			result.Issues = append(result.Issues, Issue{
				File:    change.Path,
				Message: fmt.Sprintf("configured Limier policy, scenario, or fixture path changed: %s", change.Path),
			})
		}

		switch c.role {
		case roleUnsupported:
			benignFilesSeen[change.Path] = false
			if !policyMatched {
				result.Issues = append(result.Issues, Issue{
					Ecosystem: c.ecosystem,
					File:      change.Path,
					Message:   fmt.Sprintf("unsupported dependency, vendored, or policy file changed: %s", change.Path),
				})
			}
		case roleManifest, roleLockfile:
			if !policyMatched && change.Status == "M" && benignOnly(c.kind, change.BaseContent, change.HeadContent, npmCtx.otherInstallHooks[change.Path], npmCtx.dependedVersions[change.Path]) {
				if prev, exists := benignFilesSeen[change.Path]; !exists || prev {
					benignFilesSeen[change.Path] = true
				}
			} else {
				benignFilesSeen[change.Path] = false
			}
			switch c.ecosystem {
			case "npm":
				npmChanges = append(npmChanges, change)
			case "pip":
				pipChanges = append(pipChanges, change)
			case "cargo":
				cargoChanges = append(cargoChanges, change)
			}
		}
	}

	mergeResult(&result, extractNPMChanges(npmChanges, npmCtx.otherInstallHooks))
	mergeResult(&result, extractPIPChanges(pipChanges))
	mergeResult(&result, extractCargoChanges(cargoChanges))

	// Defensively clear benign status for any file that produced an upgrade, issue, or removal.
	for _, u := range result.Upgrades {
		for _, sf := range u.SourceFiles {
			benignFilesSeen[sf] = false
		}
	}
	for _, issue := range result.Issues {
		if issue.File != "" {
			benignFilesSeen[issue.File] = false
		}
	}
	for _, rem := range result.Removals {
		if rem.File != "" {
			benignFilesSeen[rem.File] = false
		}
	}

	result.DependencyFiles = sortedKeys(depFilesSeen)
	for filePath, benign := range benignFilesSeen {
		if benign {
			result.BenignFiles = append(result.BenignFiles, filePath)
		}
	}
	sort.Strings(result.BenignFiles)
	result.Upgrades = deduplicateAndSortUpgrades(result.Upgrades)
	result.Issues = deduplicateAndSortIssues(result.Issues)
	result.Removals = deduplicateAndSortRemovals(result.Removals)
	return result
}

func normalizeRepoRel(filePath string) string {
	clean := path.Clean(strings.TrimSpace(strings.ReplaceAll(filePath, "\\", "/")))
	return strings.TrimPrefix(clean, "./")
}

type gitPackageJSONMeta struct {
	hasBlockingHook bool
	depNames        []string
	unreadable      bool
}

type parsedPkgJSONBlob struct {
	hasBlockingHook bool
	hasWorkspaces   bool
	depNames        []string
	valid           bool
}

func isTrackedRepoPackageJSON(cleanPath string) bool {
	if path.Base(cleanPath) != "package.json" {
		return false
	}
	return cleanPath != ".limier" && !strings.HasPrefix(cleanPath, ".limier/")
}

// inspectGitNPMRepoContext scans all tracked package.json files (including under
// vendored paths, excluding only .limier/) at baseSHA and headSHA whenever any
// package.json changed in the diff so cross-package install-time hooks and
// workspace version bumps (direct, unnamed, or transitive) fail closed.
func inspectGitNPMRepoContext(ctx context.Context, absRepoDir string, baseSHA string, headSHA string, changes []FileChange) npmRepoContext {
	var changedPkgJSONs []FileChange
	for _, ch := range changes {
		if classifyFilePath(ch.Path).kind == "package_json" {
			changedPkgJSONs = append(changedPkgJSONs, ch)
		}
	}
	if len(changedPkgJSONs) == 0 {
		return npmRepoContext{}
	}

	byPath := map[string]gitPackageJSONMeta{}
	blobCache := map[string]parsedPkgJSONBlob{}
	repoHasWorkspaces := false
	listFailed := false

	scanCommit := func(commitRef string) {
		cmd := gitCommand(ctx, absRepoDir, "ls-tree", "-r", "-z", commitRef)
		var stdout, stderr bytes.Buffer
		cmd.Stdout = &stdout
		cmd.Stderr = &stderr
		if err := cmd.Run(); err != nil {
			listFailed = true
			return
		}
		raw := bytes.TrimRight(stdout.Bytes(), "\x00")
		if len(raw) == 0 {
			return
		}
		for _, rec := range bytes.Split(raw, []byte{0}) {
			if len(rec) == 0 {
				continue
			}
			metaStr, entryPath, ok := strings.Cut(string(rec), "\t")
			if !ok {
				continue
			}
			cleanPath := normalizeRepoRel(entryPath)
			if path.Base(cleanPath) == "pnpm-workspace.yaml" && !strings.HasPrefix(cleanPath, ".limier/") {
				repoHasWorkspaces = true
				continue
			}
			if !isTrackedRepoPackageJSON(cleanPath) {
				continue
			}
			cur := byPath[cleanPath]

			fields := strings.Fields(metaStr)
			if len(fields) < 3 || fields[0] == "120000" || fields[1] != "blob" {
				cur.hasBlockingHook = true
				cur.unreadable = true
				byPath[cleanPath] = cur
				continue
			}
			blobHash := fields[2]
			parsed, cached := blobCache[blobHash]
			if !cached {
				content, err := gitCatFileBlob(ctx, absRepoDir, blobHash)
				if err != nil {
					parsed = parsedPkgJSONBlob{hasBlockingHook: true, valid: false}
				} else {
					hasHook, depNames, valid := inspectPackageJSONMeta(content)
					parsed = parsedPkgJSONBlob{
						hasBlockingHook: hasHook,
						hasWorkspaces:   packageJSONHasWorkspaces(content),
						depNames:        depNames,
						valid:           valid,
					}
				}
				blobCache[blobHash] = parsed
			}

			if !parsed.valid {
				cur.hasBlockingHook = true
				cur.unreadable = true
			}
			if parsed.hasBlockingHook {
				cur.hasBlockingHook = true
			}
			if parsed.hasWorkspaces {
				repoHasWorkspaces = true
			}
			cur.depNames = uniqueSortedStrings(append(cur.depNames, parsed.depNames...))
			byPath[cleanPath] = cur
		}
	}

	scanCommit(headSHA)
	scanCommit(baseSHA)

	dependedBy := map[string]map[string]struct{}{}
	for p, meta := range byPath {
		for _, dep := range meta.depNames {
			if dependedBy[dep] == nil {
				dependedBy[dep] = map[string]struct{}{}
			}
			dependedBy[dep][p] = struct{}{}
		}
	}

	out := npmRepoContext{
		otherInstallHooks: map[string]bool{},
		dependedVersions:  map[string]bool{},
	}
	for _, ch := range changedPkgJSONs {
		cleanSelf := normalizeRepoRel(ch.Path)
		if listFailed {
			out.otherInstallHooks[ch.Path] = true
			out.dependedVersions[ch.Path] = true
			continue
		}

		for otherPath, meta := range byPath {
			if otherPath == cleanSelf {
				continue
			}
			if meta.hasBlockingHook {
				out.otherInstallHooks[ch.Path] = true
			}
			if meta.unreadable {
				out.dependedVersions[ch.Path] = true
			}
		}

		// Block version bumps for non-root workspace members in workspace repos
		// (prevents transitive dependency-confusion fetches under `npm install`)
		// and for unnamed packages (npm falls back to the directory name).
		baseName := extractPackageJSONName(ch.BaseContent)
		headName := extractPackageJSONName(ch.HeadContent)
		if baseName == "" || headName == "" || (repoHasWorkspaces && path.Dir(cleanSelf) != ".") {
			out.dependedVersions[ch.Path] = true
			continue
		}

		if !out.dependedVersions[ch.Path] {
			for _, pkgName := range []string{baseName, headName} {
				for otherPath := range dependedBy[pkgName] {
					if otherPath != cleanSelf {
						out.dependedVersions[ch.Path] = true
						break
					}
				}
				if out.dependedVersions[ch.Path] {
					break
				}
			}
		}
	}
	return out
}

func mergeNPMRepoContext(changes []FileChange, gitCtx npmRepoContext) npmRepoContext {
	out := npmRepoContext{
		otherInstallHooks: map[string]bool{},
		dependedVersions:  map[string]bool{},
	}
	for k, v := range gitCtx.otherInstallHooks {
		if v {
			out.otherInstallHooks[k] = true
		}
	}
	for k, v := range gitCtx.dependedVersions {
		if v {
			out.dependedVersions[k] = true
		}
	}

	type changedMeta struct {
		cleanPath       string
		hasBlockingHook bool
		hasWorkspaces   bool
		unreadable      bool
		depNames        map[string]struct{}
	}
	var allChanged []changedMeta
	changedHasWorkspaces := false
	for _, ch := range changes {
		cleanPath := normalizeRepoRel(ch.Path)
		if path.Base(cleanPath) == "pnpm-workspace.yaml" && !strings.HasPrefix(cleanPath, ".limier/") {
			changedHasWorkspaces = true
			continue
		}
		if !isTrackedRepoPackageJSON(cleanPath) {
			continue
		}
		m := changedMeta{
			cleanPath: cleanPath,
			depNames:  map[string]struct{}{},
		}
		if ch.OldMode == "120000" || ch.NewMode == "120000" {
			m.hasBlockingHook = true
			m.unreadable = true
		} else {
			for _, blob := range [][]byte{ch.BaseContent, ch.HeadContent} {
				if len(bytes.TrimSpace(blob)) == 0 {
					continue
				}
				hasHook, deps, valid := inspectPackageJSONMeta(blob)
				if !valid {
					m.hasBlockingHook = true
					m.unreadable = true
				}
				if hasHook {
					m.hasBlockingHook = true
				}
				if packageJSONHasWorkspaces(blob) {
					m.hasWorkspaces = true
					changedHasWorkspaces = true
				}
				for _, d := range deps {
					m.depNames[d] = struct{}{}
				}
			}
		}
		allChanged = append(allChanged, m)
	}

	for _, ch := range changes {
		if classifyFilePath(ch.Path).kind != "package_json" {
			continue
		}
		cleanSelf := normalizeRepoRel(ch.Path)
		baseName := extractPackageJSONName(ch.BaseContent)
		headName := extractPackageJSONName(ch.HeadContent)
		if baseName == "" || headName == "" || (changedHasWorkspaces && path.Dir(cleanSelf) != ".") {
			out.dependedVersions[ch.Path] = true
		}
		for _, other := range allChanged {
			if other.cleanPath == cleanSelf {
				continue
			}
			if other.hasBlockingHook {
				out.otherInstallHooks[ch.Path] = true
			}
			if other.unreadable {
				out.dependedVersions[ch.Path] = true
			}
			for _, name := range []string{baseName, headName} {
				if name != "" {
					if _, dep := other.depNames[name]; dep {
						out.dependedVersions[ch.Path] = true
					}
				}
			}
		}
	}
	return out
}

func cleanRepoRelativePath(raw string) (string, bool) {
	return cleanPolicyPath(raw, false)
}

func cleanPolicyPath(raw string, allowRoot bool) (string, bool) {
	trimmed := strings.TrimSpace(strings.ReplaceAll(raw, "\\", "/"))
	if trimmed == "" || strings.HasPrefix(trimmed, "/") {
		return "", false
	}
	clean := path.Clean(trimmed)
	if clean == "." {
		if allowRoot {
			return ".", true
		}
		return "", false
	}
	clean = strings.TrimPrefix(clean, "./")
	if clean == "" || clean == ".." || strings.HasPrefix(clean, "../") {
		return "", false
	}
	return clean, true
}

func normalizePolicyPaths(rawPaths []string, allowRoot bool) []string {
	seen := map[string]struct{}{}
	var out []string
	for _, raw := range rawPaths {
		clean, ok := cleanPolicyPath(raw, allowRoot)
		if !ok {
			continue
		}
		if _, dup := seen[clean]; dup {
			continue
		}
		seen[clean] = struct{}{}
		out = append(out, clean)
	}
	sort.Strings(out)
	return out
}

func matchesConfiguredPolicy(filePath string, policyPaths []string, exactPolicyPaths []string) bool {
	clean := path.Clean(strings.TrimSpace(strings.ReplaceAll(filePath, "\\", "/")))
	clean = strings.TrimPrefix(clean, "./")
	if clean == "" || clean == "." {
		return false
	}
	for _, p := range policyPaths {
		if p == "." || clean == p || strings.HasPrefix(clean, p+"/") {
			return true
		}
	}
	for _, exact := range exactPolicyPaths {
		if clean == exact {
			return true
		}
	}
	return false
}

func classifyFilePath(filePath string) classifiedFile {
	clean := path.Clean(strings.TrimSpace(strings.ReplaceAll(filePath, "\\", "/")))
	clean = strings.TrimPrefix(clean, "./")
	if clean == "" || clean == "." {
		return classifiedFile{}
	}

	if strings.HasPrefix(clean, ".limier/") || clean == ".limier" || workflowPolicyPattern.MatchString(clean) {
		return classifiedFile{role: roleUnsupported, kind: "policy"}
	}

	segments := strings.Split(clean, "/")
	for i, seg := range segments {
		if seg == "node_modules" {
			return classifiedFile{ecosystem: "npm", role: roleUnsupported, kind: "vendored"}
		}
		if seg == "vendor" {
			return classifiedFile{role: roleUnsupported, kind: "vendored"}
		}
		if seg == ".yarn" && i+1 < len(segments) {
			switch segments[i+1] {
			case "cache", "unplugged", "patches", "plugins", "releases":
				return classifiedFile{ecosystem: "npm", role: roleUnsupported, kind: "yarn_vendored"}
			}
		}
	}

	base := path.Base(clean)
	lowerBase := strings.ToLower(base)

	if base == ".gitmodules" {
		return classifiedFile{role: roleUnsupported, kind: "submodule"}
	}
	if strings.HasSuffix(lowerBase, ".tgz") || strings.HasSuffix(lowerBase, ".whl") || strings.HasSuffix(lowerBase, ".crate") {
		return classifiedFile{role: roleUnsupported, kind: "package_archive"}
	}

	if clean == ".cargo/config" || clean == ".cargo/config.toml" || strings.HasSuffix(clean, "/.cargo/config") || strings.HasSuffix(clean, "/.cargo/config.toml") {
		return classifiedFile{ecosystem: "cargo", role: roleUnsupported, kind: "registry_config"}
	}
	switch base {
	case ".npmrc", ".yarnrc", ".yarnrc.yml", "pnpm-workspace.yaml", ".pnpmfile.cjs", "pnpmfile.js":
		return classifiedFile{ecosystem: "npm", role: roleUnsupported, kind: "registry_config"}
	case "pip.conf", "pip.ini", "setup.py", "setup.cfg", "uv.toml", "poetry.toml":
		return classifiedFile{ecosystem: "pip", role: roleUnsupported, kind: "registry_config"}
	}
	if strings.HasPrefix(base, ".pnp.") {
		return classifiedFile{ecosystem: "npm", role: roleUnsupported, kind: "pnp_vendored"}
	}

	if constraintsNamePattern.MatchString(base) || ((strings.HasSuffix(lowerBase, ".txt") || strings.HasSuffix(lowerBase, ".in")) && hasDirSegment(segments, "constraints")) {
		return classifiedFile{ecosystem: "pip", role: roleUnsupported, kind: "constraints"}
	}

	switch base {
	case "package.json":
		return classifiedFile{ecosystem: "npm", role: roleManifest, kind: "package_json"}
	case "package-lock.json", "npm-shrinkwrap.json":
		return classifiedFile{ecosystem: "npm", role: roleLockfile, kind: "package_lock"}
	case "pnpm-lock.yaml":
		return classifiedFile{ecosystem: "npm", role: roleLockfile, kind: "pnpm_lock"}
	case "yarn.lock":
		return classifiedFile{ecosystem: "npm", role: roleLockfile, kind: "yarn_lock"}
	case "pyproject.toml":
		return classifiedFile{ecosystem: "pip", role: roleManifest, kind: "pyproject_toml"}
	case "Pipfile":
		return classifiedFile{ecosystem: "pip", role: roleManifest, kind: "pipfile"}
	case "poetry.lock":
		return classifiedFile{ecosystem: "pip", role: roleLockfile, kind: "poetry_lock"}
	case "uv.lock":
		return classifiedFile{ecosystem: "pip", role: roleLockfile, kind: "uv_lock"}
	case "Pipfile.lock":
		return classifiedFile{ecosystem: "pip", role: roleLockfile, kind: "pipfile_lock"}
	case "Cargo.toml":
		return classifiedFile{ecosystem: "cargo", role: roleManifest, kind: "cargo_toml"}
	case "Cargo.lock":
		return classifiedFile{ecosystem: "cargo", role: roleLockfile, kind: "cargo_lock"}
	}

	if requirementsNamePattern.MatchString(base) || ((strings.HasSuffix(lowerBase, ".txt") || strings.HasSuffix(lowerBase, ".in")) && hasDirSegment(segments, "requirements")) {
		return classifiedFile{ecosystem: "pip", role: roleManifest, kind: "requirements_txt"}
	}

	switch base {
	case "go.mod", "go.sum",
		"Gemfile", "Gemfile.lock",
		"composer.json", "composer.lock",
		"pom.xml", "build.gradle", "build.gradle.kts", "gradle.lockfile",
		"Package.swift", "Package.resolved",
		"Podfile", "Podfile.lock",
		"pubspec.yaml", "pubspec.lock",
		"mix.exs", "mix.lock",
		"bun.lock", "bun.lockb",
		"deno.lock",
		"pdm.lock", "pylock.toml",
		"flake.lock":
		return classifiedFile{role: roleUnsupported, kind: base}
	}

	return classifiedFile{}
}

func hasDirSegment(segments []string, target string) bool {
	if len(segments) < 2 {
		return false
	}
	for _, seg := range segments[:len(segments)-1] {
		if strings.EqualFold(seg, target) {
			return true
		}
	}
	return false
}

type gitRawDiffEntry struct {
	oldMode string
	newMode string
	oldHash string
	newHash string
	status  string
	path    string
}

func (e gitRawDiffEntry) hasBaseBlob() bool {
	return e.oldHash != "" && !zeroGitHashPattern.MatchString(e.oldHash) && e.oldMode != "000000"
}

func (e gitRawDiffEntry) hasHeadBlob() bool {
	return e.newHash != "" && !zeroGitHashPattern.MatchString(e.newHash) && e.newMode != "000000"
}

func validateGitRef(label string, ref string) error {
	if ref == "" {
		return fmt.Errorf("%s git ref is required", label)
	}
	if strings.HasPrefix(ref, "-") {
		return fmt.Errorf("invalid %s git ref %q: must not start with '-'", label, ref)
	}
	for _, r := range ref {
		if r <= 0x20 || r == 0x7f || r == ':' {
			return fmt.Errorf("invalid %s git ref %q", label, ref)
		}
	}
	return nil
}

// gitCommand builds a git command scoped to absRepoDir.
// Passing safe.directory=<absRepoDir> is required when limier-action runs limier
// under sudo (root) against a workspace owned by the GitHub runner user.
func gitCommand(ctx context.Context, absRepoDir string, args ...string) *exec.Cmd {
	fullArgs := make([]string, 0, len(args)+4)
	fullArgs = append(fullArgs, "-c", "safe.directory="+absRepoDir, "-C", absRepoDir)
	fullArgs = append(fullArgs, args...)
	return exec.CommandContext(ctx, "git", fullArgs...)
}

func gitRevParseCommit(ctx context.Context, absRepoDir string, ref string) (string, error) {
	cmd := gitCommand(ctx, absRepoDir, "rev-parse", "--verify", "--quiet", ref+"^{commit}")
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg != "" {
			return "", fmt.Errorf("%w (stderr: %s)", err, msg)
		}
		return "", fmt.Errorf("commit %q not found in local repository history", ref)
	}
	sha := strings.TrimSpace(stdout.String())
	if sha == "" {
		return "", fmt.Errorf("commit %q resolved to empty SHA", ref)
	}
	return sha, nil
}

func gitResolveMergeBase(ctx context.Context, absRepoDir string, baseSHA string, headSHA string) (effectiveBase string, warning string, err error) {
	cmd := gitCommand(ctx, absRepoDir, "merge-base", baseSHA, headSHA)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	runErr := cmd.Run()
	if runErr == nil {
		mb := strings.TrimSpace(stdout.String())
		if mb != "" {
			return mb, "", nil
		}
	}

	var exitErr *exec.ExitError
	if errors.As(runErr, &exitErr) && exitErr.ExitCode() == 1 && strings.TrimSpace(stdout.String()) == "" && strings.TrimSpace(stderr.String()) == "" {
		return baseSHA, "Git history had no common merge-base between base and head commits (likely a shallow checkout); diffed directly against base SHA. Use fetch-depth: 0 to avoid noise when the base branch moves ahead.", nil
	}

	return "", "", fmt.Errorf("git merge-base %s %s: %w (stderr: %s)", baseSHA, headSHA, runErr, strings.TrimSpace(stderr.String()))
}

func gitDiffRaw(ctx context.Context, absRepoDir string, baseSHA string, headSHA string) ([]gitRawDiffEntry, error) {
	cmd := gitCommand(ctx, absRepoDir, "diff", "--raw", "-z", "--no-abbrev", "--no-color", "--no-renames", "--no-ext-diff", "--no-textconv", baseSHA, headSHA, "--")
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("git diff %s..%s: %w (stderr: %s)", baseSHA, headSHA, err, strings.TrimSpace(stderr.String()))
	}

	return parseGitDiffRawZ(stdout.Bytes())
}

func parseGitDiffRawZ(raw []byte) ([]gitRawDiffEntry, error) {
	if len(raw) == 0 {
		return nil, nil
	}

	tokens := bytes.Split(raw, []byte{0})
	var entries []gitRawDiffEntry
	for i := 0; i < len(tokens); {
		meta := string(tokens[i])
		if meta == "" {
			i++
			continue
		}
		if i+1 >= len(tokens) {
			return nil, fmt.Errorf("malformed git diff --raw -z record: missing path after %q", meta)
		}
		filePath := string(tokens[i+1])
		i += 2

		if !strings.HasPrefix(meta, ":") {
			return nil, fmt.Errorf("malformed git diff --raw -z metadata %q", meta)
		}
		fields := strings.Fields(strings.TrimPrefix(meta, ":"))
		if len(fields) < 5 {
			return nil, fmt.Errorf("malformed git diff --raw -z metadata %q", meta)
		}
		entries = append(entries, gitRawDiffEntry{
			oldMode: fields[0],
			newMode: fields[1],
			oldHash: fields[2],
			newHash: fields[3],
			status:  fields[4],
			path:    filePath,
		})
	}
	return entries, nil
}

func gitCatFileBlob(ctx context.Context, absRepoDir string, blobHash string) ([]byte, error) {
	cmd := gitCommand(ctx, absRepoDir, "cat-file", "blob", blobHash)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("git cat-file blob %s: %w (stderr: %s)", blobHash, err, strings.TrimSpace(stderr.String()))
	}
	return stdout.Bytes(), nil
}

func mergeResult(dst *Result, src Result) {
	dst.Upgrades = append(dst.Upgrades, src.Upgrades...)
	dst.Issues = append(dst.Issues, src.Issues...)
	dst.Removals = append(dst.Removals, src.Removals...)
}

func deduplicateAndSortUpgrades(upgrades []Upgrade) []Upgrade {
	type key struct {
		ecosystem string
		pkg       string
		current   string
		candidate string
	}
	byKey := make(map[key]*Upgrade, len(upgrades))
	for _, u := range upgrades {
		k := key{
			ecosystem: u.Ecosystem,
			pkg:       canonicalPackageKey(u.Ecosystem, u.Package),
			current:   u.CurrentVersion,
			candidate: u.CandidateVersion,
		}
		existing, ok := byKey[k]
		if !ok {
			copied := u
			copied.SourceFiles = uniqueSortedStrings(u.SourceFiles)
			byKey[k] = &copied
			continue
		}
		existing.SourceFiles = uniqueSortedStrings(append(existing.SourceFiles, u.SourceFiles...))
	}

	out := make([]Upgrade, 0, len(byKey))
	for _, u := range byKey {
		out = append(out, *u)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Ecosystem != out[j].Ecosystem {
			return out[i].Ecosystem < out[j].Ecosystem
		}
		if out[i].Package != out[j].Package {
			return out[i].Package < out[j].Package
		}
		if out[i].CurrentVersion != out[j].CurrentVersion {
			return out[i].CurrentVersion < out[j].CurrentVersion
		}
		return out[i].CandidateVersion < out[j].CandidateVersion
	})
	return out
}

func deduplicateAndSortIssues(issues []Issue) []Issue {
	seen := make(map[Issue]struct{}, len(issues))
	out := make([]Issue, 0, len(issues))
	for _, issue := range issues {
		if _, ok := seen[issue]; ok {
			continue
		}
		seen[issue] = struct{}{}
		out = append(out, issue)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Ecosystem != out[j].Ecosystem {
			return out[i].Ecosystem < out[j].Ecosystem
		}
		if out[i].File != out[j].File {
			return out[i].File < out[j].File
		}
		if out[i].Package != out[j].Package {
			return out[i].Package < out[j].Package
		}
		return out[i].Message < out[j].Message
	})
	return out
}

func deduplicateAndSortRemovals(removals []Removal) []Removal {
	seen := make(map[Removal]struct{}, len(removals))
	out := make([]Removal, 0, len(removals))
	for _, r := range removals {
		if _, ok := seen[r]; ok {
			continue
		}
		seen[r] = struct{}{}
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Ecosystem != out[j].Ecosystem {
			return out[i].Ecosystem < out[j].Ecosystem
		}
		if out[i].Package != out[j].Package {
			return out[i].Package < out[j].Package
		}
		return out[i].File < out[j].File
	})
	return out
}

func canonicalPackageKey(ecosystem string, name string) string {
	if ecosystem == "pip" {
		return normalizePEP503Name(name)
	}
	return strings.TrimSpace(name)
}

func sortedKeys(values map[string]struct{}) []string {
	out := make([]string, 0, len(values))
	for v := range values {
		out = append(out, v)
	}
	sort.Strings(out)
	return out
}

func uniqueSortedStrings(values []string) []string {
	seen := make(map[string]struct{}, len(values))
	for _, v := range values {
		if strings.TrimSpace(v) == "" {
			continue
		}
		seen[v] = struct{}{}
	}
	return sortedKeys(seen)
}

func nearestDirMatchSlice[T any](dir string, byDir map[string][]T) []T {
	current := path.Clean(dir)
	var matches []T
	for {
		if v, ok := byDir[current]; ok {
			matches = append(matches, v...)
		}
		if current == "." || current == "/" {
			break
		}
		next := path.Dir(current)
		if next == current {
			break
		}
		current = next
	}
	return matches
}

// uniqueMatchingLockUpgrade returns the single agreed-upon upgrade when all
// matching lockfile upgrades resolve the exact same version transition.
func uniqueMatchingLockUpgrade(upgrades []Upgrade) (Upgrade, bool) {
	if len(upgrades) == 0 {
		return Upgrade{}, false
	}
	first := upgrades[0]
	for _, u := range upgrades[1:] {
		if u.CurrentVersion != first.CurrentVersion || u.CandidateVersion != first.CandidateVersion {
			return Upgrade{}, false
		}
	}
	return first, true
}
