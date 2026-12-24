package npm

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/room215/limier/internal/adapter"
	"github.com/room215/limier/internal/scenario"
)

const (
	manifestName = "package.json"
	installCmd   = "npm install --silent --no-audit --no-fund --no-progress --update-notifier=false --foreground-scripts"
)

type npmAdapter struct{}

type installedPackage struct {
	Version string `json:"version"`
}

func New() adapter.Adapter {
	return npmAdapter{}
}

func (npmAdapter) Ecosystem() string {
	return "npm"
}

func (npmAdapter) DefaultImage() string {
	return "node:26"
}

func (npmAdapter) PrepareWorkspace(_ context.Context, workspace string, spec adapter.DependencySpec) (adapter.PreparedWorkspace, error) {
	if strings.TrimSpace(spec.Package) == "" {
		return adapter.PreparedWorkspace{}, fmt.Errorf("package is required")
	}

	if strings.TrimSpace(spec.Version) == "" {
		return adapter.PreparedWorkspace{}, fmt.Errorf("version is required")
	}

	if _, err := resolveInstalledManifestPath(workspace, spec.Package); err != nil {
		return adapter.PreparedWorkspace{}, err
	}

	manifestPath := filepath.Join(workspace, manifestName)
	if err := updateDependencyVersion(manifestPath, spec.Package, spec.Version); err != nil {
		return adapter.PreparedWorkspace{}, err
	}

	return adapter.PreparedWorkspace{
		InstallCommand: installCmd,
		Metadata: adapter.Metadata{
			ManifestPath:         manifestName,
			InstalledVersionPath: filepath.Join("node_modules", filepath.FromSlash(spec.Package), manifestName),
			InstalledVersionKind: "package_manifest",
		},
	}, nil
}

func (npmAdapter) ResolveStep(step scenario.Step, prepared adapter.PreparedWorkspace) (adapter.StepPlan, error) {
	command := step.Command
	if step.Run == "install" {
		command = prepared.InstallCommand
		if strings.TrimSpace(command) == "" {
			command = installCmd
		}
	}

	return adapter.StepPlan{
		Name:    step.Name,
		Intent:  step.Run,
		Command: command,
	}, nil
}

func (npmAdapter) ReadInstalledVersion(workspace string, spec adapter.DependencySpec, _ adapter.PreparedWorkspace) (string, error) {
	packagePath, err := resolveInstalledManifestPath(workspace, spec.Package)
	if err != nil {
		return "", err
	}
	data, err := os.ReadFile(packagePath)
	if err != nil {
		return "", fmt.Errorf("read installed dependency manifest %q: %w", packagePath, err)
	}

	var pkg installedPackage
	if err := json.Unmarshal(data, &pkg); err != nil {
		return "", fmt.Errorf("parse installed dependency manifest %q: %w", packagePath, err)
	}

	if strings.TrimSpace(pkg.Version) == "" {
		return "", fmt.Errorf("installed dependency manifest %q is missing version", packagePath)
	}

	return pkg.Version, nil
}

func readManifest(path string) (map[string]any, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, fmt.Errorf("fixture must contain %q", manifestName)
		}

		return nil, fmt.Errorf("read manifest %q: %w", path, err)
	}

	var manifest map[string]any
	if err := json.Unmarshal(data, &manifest); err != nil {
		return nil, fmt.Errorf("parse manifest %q: %w", path, err)
	}
	if manifest == nil {
		return nil, fmt.Errorf("parse manifest %q: expected JSON object", path)
	}

	return manifest, nil
}

func resolveInstalledManifestPath(workspace string, pkg string) (string, error) {
	nodeModulesRoot := filepath.Join(workspace, "node_modules")
	packageDir := filepath.Join(nodeModulesRoot, filepath.FromSlash(pkg))
	rel, err := filepath.Rel(nodeModulesRoot, packageDir)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return "", fmt.Errorf("package name %q resolves outside node_modules", pkg)
	}
	return filepath.Join(packageDir, manifestName), nil
}

func dependencySections(manifest map[string]any, dependency string) []string {
	var sections []string
	for _, section := range []string{"dependencies", "devDependencies", "optionalDependencies"} {
		rawDeps, ok := manifest[section]
		if !ok {
			continue
		}

		deps, ok := rawDeps.(map[string]any)
		if !ok {
			continue
		}

		if _, ok := deps[dependency]; ok {
			sections = append(sections, section)
		}
	}

	return sections
}

func updateDependencyVersion(manifestPath string, dependency string, version string) error {
	manifest, err := readManifest(manifestPath)
	if err != nil {
		return err
	}

	sections := dependencySections(manifest, dependency)
	if len(sections) == 0 {
		deps, err := ensureStringMap(manifest, "dependencies")
		if err != nil {
			return err
		}
		deps[dependency] = version
		return writeManifest(manifestPath, manifest)
	}

	for _, section := range sections {
		deps := manifest[section].(map[string]any)
		if current, ok := deps[dependency]; ok {
			if err := validateSupportedDependencySpec(current, dependency); err != nil {
				return err
			}
		}
		deps[dependency] = version
	}

	return writeManifest(manifestPath, manifest)
}

func writeManifest(manifestPath string, manifest map[string]any) error {
	data, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return fmt.Errorf("encode manifest %q: %w", manifestPath, err)
	}

	data = append(data, '\n')
	if err := os.WriteFile(manifestPath, data, 0o644); err != nil {
		return fmt.Errorf("write manifest %q: %w", manifestPath, err)
	}

	return nil
}

func ensureStringMap(manifest map[string]any, section string) (map[string]any, error) {
	raw, ok := manifest[section]
	if !ok {
		deps := map[string]any{}
		manifest[section] = deps
		return deps, nil
	}

	deps, ok := raw.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("%q in %q uses unsupported npm dependency shape", section, manifestName)
	}

	return deps, nil
}

func validateSupportedDependencySpec(rawValue any, dependency string) error {
	spec, ok := rawValue.(string)
	if !ok {
		return fmt.Errorf("dependency %q in %q uses unsupported npm dependency syntax", dependency, manifestName)
	}

	trimmed := strings.TrimSpace(spec)
	if trimmed == "" {
		return fmt.Errorf("dependency %q in %q uses unsupported npm dependency syntax", dependency, manifestName)
	}

	if usesUnsupportedSourceSpec(trimmed) {
		return fmt.Errorf("dependency %q in %q uses unsupported source-backed npm spec %q", dependency, manifestName, trimmed)
	}

	return nil
}

func usesUnsupportedSourceSpec(spec string) bool {
	lower := strings.ToLower(strings.TrimSpace(spec))
	for _, prefix := range []string{
		"workspace:",
		"file:",
		"link:",
		"git:",
		"git+",
		"github:",
		"http:",
		"https:",
		"npm:",
	} {
		if strings.HasPrefix(lower, prefix) {
			return true
		}
	}

	return false
}
