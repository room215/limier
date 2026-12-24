package rules

import (
	"bytes"
	"fmt"
	"os"
	"regexp"
	"strings"

	"go.yaml.in/yaml/v4"
)

type File struct {
	Version   int    `yaml:"version"`
	HardBlock []Rule `yaml:"hard_block,omitempty"`
	Review    []Rule `yaml:"review,omitempty"`
	Suppress  []Rule `yaml:"suppress,omitempty"`
}

type Rule struct {
	ID              string `yaml:"id"`
	Finding         string `yaml:"finding"`
	Step            string `yaml:"step,omitempty"`
	MessageContains string `yaml:"message_contains,omitempty"`
	MessageRegex    string `yaml:"message_regex,omitempty"`
	Reason          string `yaml:"reason,omitempty"`

	compiledRegex *regexp.Regexp
}

func Load(path string) (File, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return File{}, fmt.Errorf("read rules %q: %w", path, err)
	}

	var file File
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	decoder.KnownFields(true)
	if err := decoder.Decode(&file); err != nil {
		return File{}, fmt.Errorf("parse rules %q: %w", path, err)
	}

	if err := file.Validate(); err != nil {
		return File{}, err
	}

	return file, nil
}

func (f *File) Validate() error {
	var problems []string

	if f.Version == 0 {
		problems = append(problems, "version is required")
	} else if f.Version != 1 {
		problems = append(problems, "version must be 1")
	}

	seen := map[string]string{}
	for _, ruleset := range []struct {
		category string
		rules    []Rule
	}{
		{category: "hard_block", rules: f.HardBlock},
		{category: "review", rules: f.Review},
		{category: "suppress", rules: f.Suppress},
	} {
		for index := range ruleset.rules {
			rule := &ruleset.rules[index]
			prefix := fmt.Sprintf("%s[%d]", ruleset.category, index)
			rule.ID = strings.TrimSpace(rule.ID)
			rule.Finding = strings.TrimSpace(rule.Finding)
			rule.Step = strings.TrimSpace(rule.Step)
			if rule.ID == "" {
				problems = append(problems, prefix+".id is required")
			}

			if rule.Finding == "" {
				problems = append(problems, prefix+".finding is required")
			}

			if previous, ok := seen[rule.ID]; ok && rule.ID != "" {
				problems = append(problems, fmt.Sprintf("%s.id duplicates %s", prefix, previous))
			} else if rule.ID != "" {
				seen[rule.ID] = prefix
			}

			if strings.TrimSpace(rule.MessageRegex) != "" {
				compiled, err := regexp.Compile(rule.MessageRegex)
				if err != nil {
					problems = append(problems, fmt.Sprintf("%s.message_regex is invalid: %v", prefix, err))
				} else {
					rule.compiledRegex = compiled
				}
			}
		}
	}

	if len(problems) > 0 {
		return fmt.Errorf("invalid rules: %s", strings.Join(problems, "; "))
	}

	return nil
}

func (r Rule) MatchMessage(message string) bool {
	if strings.TrimSpace(r.MessageContains) != "" && !strings.Contains(message, r.MessageContains) {
		return false
	}

	if strings.TrimSpace(r.MessageRegex) != "" {
		re := r.compiledRegex
		if re == nil {
			var err error
			re, err = regexp.Compile(r.MessageRegex)
			if err != nil {
				return false
			}
		}
		if !re.MatchString(message) {
			return false
		}
	}

	return true
}
