package depdiff

import (
	"bytes"
	"context"
	"fmt"
	"os/exec"
	"path"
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
}

type FileChange struct {
	Path        string
	OldPath     string
	Status      string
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
	requirementsNamePattern = regexp.MustCompile(`(?i)^(requirements[^/]*|[^/]+-requirements)\.txt$`)
	workflowPolicyPattern   = regexp.MustCompile(`^\.github/workflows/(limier|dependency-review).*\.ya?ml$`)
)

// ExtractGit inspects the git diff between baseRef and headRef in repoDir and
// extracts comparable dependency upgrades, manual-review issues, and removals.
func ExtractGit(ctx context.Context, repoDir string, baseRef string, headRef string) (Result, error) {
	if strings.TrimSpace(repoDir) == "" {
		repoDir = "."
	}
	baseRef = strings.TrimSpace(baseRef)
	headRef = strings.TrimSpace(headRef)
	if headRef == "" {
		headRef = "HEAD"
	}
	if err := validateGitRef("base", baseRef); err != nil {
		return Result{}, err
	}
	if err := validateGitRef("head", headRef); err != nil {
		return Result{}, err
	}

	entries, err := gitDiffNameStatus(ctx, repoDir, baseRef, headRef)
	if err != nil {
		return Result{}, err
	}

	changes := make([]FileChange, 0, len(entries))
	for _, entry := range entries {
		// Only fetch file blobs for dependency-relevant paths.
		classified := classifyFilePath(entry.path)
		if classified.role == roleNone && entry.oldPath != "" {
			classified = classifyFilePath(entry.oldPath)
		}
		if classified.role == roleNone {
			continue
		}

		change := FileChange{
			Path:    entry.path,
			OldPath: entry.oldPath,
			Status:  entry.status,
		}
		if classified.role == roleManifest || classified.role == roleLockfile {
			if entry.hasBase() {
				basePath := entry.path
				readBase := true
				if entry.oldPath != "" {
					basePath = entry.oldPath
					oldClass := classifyFilePath(entry.oldPath)
					if oldClass.role != roleManifest && oldClass.role != roleLockfile {
						readBase = false
					}
				}
				if readBase {
					content, err := gitShowFile(ctx, repoDir, baseRef, basePath)
					if err != nil {
						return Result{}, fmt.Errorf("read base file %q at %s: %w", basePath, baseRef, err)
					}
					change.BaseContent = content
				}
			}
			if entry.hasHead() && classifyFilePath(entry.path).role != roleNone {
				content, err := gitShowFile(ctx, repoDir, headRef, entry.path)
				if err != nil {
					return Result{}, fmt.Errorf("read head file %q at %s: %w", entry.path, headRef, err)
				}
				change.HeadContent = content
			}
		}
		changes = append(changes, change)
	}

	return ExtractChanges(changes), nil
}

// ExtractChanges parses a set of base/head dependency file changes without
// invoking git, making parser behavior directly unit-testable.
func ExtractChanges(changes []FileChange) Result {
	var (
		npmChanges     []FileChange
		pipChanges     []FileChange
		cargoChanges   []FileChange
		pipfileLockDir = map[string]struct{}{}
		depFilesSeen   = map[string]struct{}{}
		result         Result
	)

	for _, change := range changes {
		c := classifyFilePath(change.Path)
		if c.role == roleNone && change.OldPath != "" {
			oldC := classifyFilePath(change.OldPath)
			if oldC.role != roleNone {
				depFilesSeen[change.OldPath] = struct{}{}
			}
			continue
		}
		if c.role == roleNone {
			continue
		}
		depFilesSeen[change.Path] = struct{}{}
		if c.ecosystem == "pip" && c.kind == "pipfile_lock" {
			pipfileLockDir[path.Dir(change.Path)] = struct{}{}
		}
	}

	for _, change := range changes {
		c := classifyFilePath(change.Path)
		if c.role == roleNone && change.OldPath != "" {
			oldC := classifyFilePath(change.OldPath)
			switch oldC.role {
			case roleUnsupported:
				result.Issues = append(result.Issues, Issue{
					Ecosystem: oldC.ecosystem,
					File:      change.OldPath,
					Message:   fmt.Sprintf("unsupported dependency or policy file renamed: %s -> %s", change.OldPath, change.Path),
				})
			case roleManifest, roleLockfile:
				deleted := FileChange{
					Path:        change.OldPath,
					Status:      "D",
					BaseContent: change.BaseContent,
				}
				switch oldC.ecosystem {
				case "npm":
					npmChanges = append(npmChanges, deleted)
				case "pip":
					pipChanges = append(pipChanges, deleted)
				case "cargo":
					cargoChanges = append(cargoChanges, deleted)
				}
			}
			continue
		}
		switch c.role {
		case roleNone:
			continue
		case roleUnsupported:
			// If Pipfile changed alongside Pipfile.lock in the same directory, Pipfile.lock covers it.
			if c.kind == "pipfile" {
				if _, ok := pipfileLockDir[path.Dir(change.Path)]; ok {
					continue
				}
			}
			result.Issues = append(result.Issues, Issue{
				Ecosystem: c.ecosystem,
				File:      change.Path,
				Message:   fmt.Sprintf("unsupported dependency or policy file changed: %s", change.Path),
			})
		case roleManifest, roleLockfile:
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

	mergeResult(&result, extractNPMChanges(npmChanges))
	mergeResult(&result, extractPIPChanges(pipChanges))
	mergeResult(&result, extractCargoChanges(cargoChanges))

	result.DependencyFiles = sortedKeys(depFilesSeen)
	result.Upgrades = deduplicateAndSortUpgrades(result.Upgrades)
	result.Issues = deduplicateAndSortIssues(result.Issues)
	result.Removals = deduplicateAndSortRemovals(result.Removals)
	return result
}

func classifyFilePath(filePath string) classifiedFile {
	clean := path.Clean(strings.TrimSpace(strings.ReplaceAll(filePath, "\\", "/")))
	if clean == "" || clean == "." {
		return classifiedFile{}
	}

	if strings.HasPrefix(clean, ".limier/") || clean == ".limier" || workflowPolicyPattern.MatchString(clean) {
		return classifiedFile{role: roleUnsupported, kind: "policy"}
	}

	base := path.Base(clean)
	dir := path.Dir(clean)

	if clean == ".cargo/config" || clean == ".cargo/config.toml" || strings.HasSuffix(clean, "/.cargo/config") || strings.HasSuffix(clean, "/.cargo/config.toml") {
		return classifiedFile{ecosystem: "cargo", role: roleUnsupported, kind: "registry_config"}
	}
	switch base {
	case ".npmrc", ".yarnrc", ".yarnrc.yml":
		return classifiedFile{ecosystem: "npm", role: roleUnsupported, kind: "registry_config"}
	case "pip.conf", "pip.ini":
		return classifiedFile{ecosystem: "pip", role: roleUnsupported, kind: "registry_config"}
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
	case "poetry.lock":
		return classifiedFile{ecosystem: "pip", role: roleLockfile, kind: "poetry_lock"}
	case "uv.lock":
		return classifiedFile{ecosystem: "pip", role: roleLockfile, kind: "uv_lock"}
	case "Pipfile.lock":
		return classifiedFile{ecosystem: "pip", role: roleLockfile, kind: "pipfile_lock"}
	case "Pipfile":
		return classifiedFile{ecosystem: "pip", role: roleUnsupported, kind: "pipfile"}
	case "Cargo.toml":
		return classifiedFile{ecosystem: "cargo", role: roleManifest, kind: "cargo_toml"}
	case "Cargo.lock":
		return classifiedFile{ecosystem: "cargo", role: roleLockfile, kind: "cargo_lock"}
	}

	if requirementsNamePattern.MatchString(base) || (strings.HasSuffix(strings.ToLower(base), ".txt") && (dir == "requirements" || strings.HasSuffix(dir, "/requirements"))) {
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
		"flake.lock":
		return classifiedFile{role: roleUnsupported, kind: base}
	}

	return classifiedFile{}
}

type gitDiffEntry struct {
	status  string
	path    string
	oldPath string
}

func (e gitDiffEntry) hasBase() bool {
	return len(e.status) > 0 && e.status[0] != 'A' && e.status[0] != 'C'
}

func (e gitDiffEntry) hasHead() bool {
	return len(e.status) > 0 && e.status[0] != 'D'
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

func gitDiffNameStatus(ctx context.Context, repoDir string, baseRef string, headRef string) ([]gitDiffEntry, error) {
	cmd := exec.CommandContext(ctx, "git", "-c", "safe.directory=*", "-C", repoDir, "diff", "--name-status", "-z", baseRef, headRef, "--")
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("git diff %s..%s: %w (stderr: %s)", baseRef, headRef, err, strings.TrimSpace(stderr.String()))
	}

	raw := stdout.Bytes()
	if len(raw) == 0 {
		return nil, nil
	}

	tokens := bytes.Split(raw, []byte{0})
	var entries []gitDiffEntry
	for i := 0; i < len(tokens); {
		status := string(tokens[i])
		if status == "" {
			i++
			continue
		}
		if (strings.HasPrefix(status, "R") || strings.HasPrefix(status, "C")) && i+2 < len(tokens) {
			entries = append(entries, gitDiffEntry{
				status:  status,
				oldPath: string(tokens[i+1]),
				path:    string(tokens[i+2]),
			})
			i += 3
			continue
		}
		if i+1 < len(tokens) {
			entries = append(entries, gitDiffEntry{
				status: status,
				path:   string(tokens[i+1]),
			})
			i += 2
			continue
		}
		break
	}
	return entries, nil
}

func gitShowFile(ctx context.Context, repoDir string, ref string, filePath string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, "git", "-c", "safe.directory=*", "-C", repoDir, "show", ref+":"+filePath)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("git show %s:%s: %w (stderr: %s)", ref, filePath, err, strings.TrimSpace(stderr.String()))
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

func nearestDirMatch[T any](dir string, byDir map[string]T) (T, bool) {
	current := path.Clean(dir)
	for {
		if v, ok := byDir[current]; ok {
			return v, true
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
	var zero T
	return zero, false
}
