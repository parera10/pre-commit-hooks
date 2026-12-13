package sopskeeper

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/getsops/sops/v3/config"
	"go.yaml.in/yaml/v3"
)

// Rule is one creation rule of .sops.yaml. Only what the hook needs is kept:
// the keys (age, kms, key_groups...) are ignored.
type Rule struct {
	Index     int // 1-based position in creation_rules
	PathRegex string
	Options
}

// HasPathRegex reports whether the rule is limited to some paths.
func (r Rule) HasPathRegex() bool {
	return r.PathRegex != ""
}

// Config is a parsed .sops.yaml.
type Config struct {
	Path  string
	Dir   string // absolute directory of the file; path_regex is relative to it
	Rules []Rule
}

type ruleFile struct {
	PathRegex string `yaml:"path_regex"`
	Options   `yaml:",inline"`
}

type configFile struct {
	CreationRules []ruleFile `yaml:"creation_rules"`
}

// LoadConfig parses the .sops.yaml at path. It returns nil, nil when the file
// has no creation_rules, as sops does.
func LoadConfig(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading %q: %w", path, err)
	}
	var file configFile
	if err := yaml.Unmarshal(data, &file); err != nil {
		return nil, fmt.Errorf("parsing %q: %w", path, err)
	}
	if file.CreationRules == nil {
		return nil, nil
	}
	dir, err := filepath.Abs(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	rules := make([]Rule, len(file.CreationRules))
	for i, r := range file.CreationRules {
		rules[i] = Rule{Index: i + 1, PathRegex: r.PathRegex, Options: r.Options}
	}
	return &Config{Path: path, Dir: dir, Rules: rules}, nil
}

// FindConfigPath returns the config path by priority: the --config flag, the
// SOPS_CONFIG variable and the .sops.yaml found from the working directory
// upwards. The bool is false when there is none.
func FindConfigPath(flagValue string, getenv func(string) string) (string, bool, error) {
	if flagValue != "" {
		return flagValue, true, nil
	}
	if env := getenv("SOPS_CONFIG"); env != "" {
		return env, true, nil
	}
	result, err := config.LookupConfigFile(".")
	if err != nil || result.Path == "" {
		// LookupConfigFile only fails when no .sops.yaml exists.
		return "", false, nil
	}
	return result.Path, true, nil
}

// RuleFor returns the first rule that matches file, or nil when none does.
// It mirrors parseCreationRuleForFile of sops v3.13.3 (config/config.go): the
// path is made relative to the config directory, a rule without path_regex
// matches everything and a path_regex is compiled only when the search reaches it.
func (c *Config) RuleFor(file string) (*Rule, error) {
	abs, err := filepath.Abs(file)
	if err != nil {
		return nil, err
	}
	rel := strings.TrimPrefix(abs, c.Dir+string(filepath.Separator))

	for i := range c.Rules {
		rule := &c.Rules[i]
		if !rule.HasPathRegex() {
			return rule, nil
		}
		re, err := regexp.Compile(rule.PathRegex)
		if err != nil {
			return nil, fmt.Errorf("can not compile regexp: %w", err)
		}
		if re.MatchString(rel) {
			return rule, nil
		}
	}
	return nil, nil
}
