package scenario

import (
	"bytes"
	"fmt"
	"os"
	"strings"

	"go.yaml.in/yaml/v4"
)

const (
	defaultRepeats                      = 2
	defaultWorkdir                      = "/workspace"
	TelemetryModeRequired TelemetryMode = "required"
	TelemetryModeOff      TelemetryMode = "off"
)

type Manifest struct {
	Version   int               `yaml:"version"`
	Name      string            `yaml:"name"`
	Repeats   int               `yaml:"repeats"`
	Image     string            `yaml:"image,omitempty"`
	Workdir   string            `yaml:"workdir,omitempty"`
	Env       map[string]string `yaml:"env,omitempty"`
	Steps     []Step            `yaml:"steps"`
	Success   Success           `yaml:"success,omitempty"`
	Network   Network           `yaml:"network,omitempty"`
	Mounts    []Mount           `yaml:"mounts,omitempty"`
	Telemetry Telemetry         `yaml:"telemetry,omitempty"`
}

type Step struct {
	Name    string `yaml:"name"`
	Run     string `yaml:"run"`
	Command string `yaml:"command,omitempty"`
}

type Success struct {
	ExitCode int `yaml:"exit_code"`
}

type Network struct {
	Mode string `yaml:"mode,omitempty"`
}

type Mount struct {
	Source   string `yaml:"source"`
	Target   string `yaml:"target"`
	ReadOnly bool   `yaml:"read_only,omitempty"`
}

type TelemetryMode string

type Telemetry struct {
	Mode TelemetryMode `yaml:"mode,omitempty"`
}

func Load(path string) (Manifest, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Manifest{}, fmt.Errorf("read scenario %q: %w", path, err)
	}

	var manifest Manifest
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	decoder.KnownFields(true)
	if err := decoder.Decode(&manifest); err != nil {
		return Manifest{}, fmt.Errorf("parse scenario %q: %w", path, err)
	}

	manifest.applyDefaults()
	if err := manifest.Validate(); err != nil {
		return Manifest{}, err
	}

	return manifest, nil
}

func (m *Manifest) applyDefaults() {
	m.Name = strings.TrimSpace(m.Name)
	m.Image = strings.TrimSpace(m.Image)

	if m.Repeats == 0 {
		m.Repeats = defaultRepeats
	}

	m.Workdir = strings.TrimSpace(m.Workdir)
	if m.Workdir == "" {
		m.Workdir = defaultWorkdir
	}

	if m.Env == nil {
		m.Env = map[string]string{}
	}

	m.Network.Mode = strings.ToLower(strings.TrimSpace(m.Network.Mode))
	if m.Network.Mode == "" {
		m.Network.Mode = "default"
	}

	if strings.TrimSpace(string(m.Telemetry.Mode)) == "" {
		m.Telemetry.Mode = TelemetryModeRequired
	} else {
		m.Telemetry.Mode = TelemetryMode(strings.ToLower(strings.TrimSpace(string(m.Telemetry.Mode))))
	}

	for index := range m.Steps {
		m.Steps[index].Name = strings.TrimSpace(m.Steps[index].Name)
		m.Steps[index].Run = strings.ToLower(strings.TrimSpace(m.Steps[index].Run))
	}
}

func (m Manifest) Validate() error {
	var problems []string

	if m.Version == 0 {
		problems = append(problems, "version is required")
	} else if m.Version != 1 {
		problems = append(problems, "version must be 1")
	}

	if strings.TrimSpace(m.Name) == "" {
		problems = append(problems, "name is required")
	}

	if m.Repeats <= 0 {
		problems = append(problems, "repeats must be greater than 0")
	}

	if strings.TrimSpace(m.Workdir) == "" {
		problems = append(problems, "workdir is required")
	}

	// The image is passed to docker run as an argument, so it must not look like a flag.
	if strings.HasPrefix(strings.TrimSpace(m.Image), "-") {
		problems = append(problems, "image must not start with '-'")
	}

	if len(m.Steps) == 0 {
		problems = append(problems, "at least one step is required")
	}

	installStepCount := 0
	seenSteps := make(map[string]int, len(m.Steps))
	for index, step := range m.Steps {
		prefix := fmt.Sprintf("steps[%d]", index)
		trimmedName := strings.TrimSpace(step.Name)
		if trimmedName == "" {
			problems = append(problems, prefix+".name is required")
		} else if previous, ok := seenSteps[trimmedName]; ok {
			problems = append(problems, fmt.Sprintf("%s.name duplicates steps[%d]", prefix, previous))
		} else {
			seenSteps[trimmedName] = index
		}

		if strings.TrimSpace(step.Run) == "" {
			problems = append(problems, prefix+".run is required")
			continue
		}

		if step.Run == "install" {
			installStepCount++
			if strings.TrimSpace(step.Command) != "" {
				problems = append(problems, prefix+".command must be empty for install steps")
			}
			continue
		}

		if strings.TrimSpace(step.Command) == "" {
			problems = append(problems, prefix+".command is required for non-install steps")
		}
	}

	if installStepCount == 0 {
		problems = append(problems, "at least one install step is required")
	}

	switch m.Network.Mode {
	case "default", "none":
	default:
		problems = append(problems, "network.mode must be default or none")
	}

	switch m.Telemetry.Mode {
	case TelemetryModeRequired, TelemetryModeOff:
	default:
		problems = append(problems, "telemetry.mode must be required or off")
	}

	for index, mount := range m.Mounts {
		prefix := fmt.Sprintf("mounts[%d]", index)
		if strings.TrimSpace(mount.Source) == "" {
			problems = append(problems, prefix+".source is required")
		}
		if strings.TrimSpace(mount.Target) == "" {
			problems = append(problems, prefix+".target is required")
		}
	}

	if len(problems) > 0 {
		return fmt.Errorf("invalid scenario: %s", strings.Join(problems, "; "))
	}

	return nil
}

func (m Manifest) StepNames() []string {
	names := make([]string, 0, len(m.Steps))
	for _, step := range m.Steps {
		names = append(names, step.Name)
	}

	return names
}

func ParseTelemetryMode(value string) (TelemetryMode, error) {
	mode := TelemetryMode(strings.ToLower(strings.TrimSpace(value)))
	switch mode {
	case TelemetryModeRequired, TelemetryModeOff:
		return mode, nil
	default:
		return "", fmt.Errorf("telemetry mode must be required or off")
	}
}
