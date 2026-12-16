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

// creationRule is one creation rule of .sops.yaml. Only what the hook needs is kept:
// the keys (age, kms, key_groups...) are ignored.
type creationRule struct {
	Index     int // 1-based position in creation_rules
	PathRegex string
	Options   encryptionOptions
}

// HasPathRegex reports whether the rule is limited to some paths.
func (r creationRule) HasPathRegex() bool {
	return r.PathRegex != ""
}

// sopsConfig is a parsed .sops.yaml.
type sopsConfig struct {
	Path  string
	Dir   string // absolute directory of the file; path_regex is relative to it
	Rules []creationRule
}

type ruleFile struct {
	PathRegex string            `yaml:"path_regex"`
	Options   encryptionOptions `yaml:",inline"`
}

type configFile struct {
	CreationRules []ruleFile `yaml:"creation_rules"`
}

// loadConfig parses the .sops.yaml at path. It returns nil, nil when the file
// has no creation_rules, as sops does.
func loadConfig(path string) (*sopsConfig, error) {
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
	dir, err := canonicalDir(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	rules := make([]creationRule, len(file.CreationRules))
	for i, r := range file.CreationRules {
		rules[i] = creationRule{Index: i + 1, PathRegex: r.PathRegex, Options: r.Options}
	}
	return &sopsConfig{Path: path, Dir: dir, Rules: rules}, nil
}

// findConfigPath returns the config path by priority: the --config flag, the
// SOPS_CONFIG variable and the .sops.yaml found from the working directory
// upwards. The bool is false when there is none.
func findConfigPath(flagValue string, getenv func(string) string) (string, bool) {
	if flagValue != "" {
		return flagValue, true
	}
	if env := getenv("SOPS_CONFIG"); env != "" {
		return env, true
	}
	result, err := config.LookupConfigFile(".")
	if err != nil || result.Path == "" {
		// LookupConfigFile only fails when no .sops.yaml exists.
		return "", false
	}
	return result.Path, true
}

// RuleFor returns the first rule that matches file, or nil when none does.
// It mirrors parseCreationRuleForFile of sops v3.13.3 (config/config.go): the
// path is made relative to the config directory, a rule without path_regex
// matches everything and a path_regex is compiled only when the search reaches it.
func (c *sopsConfig) RuleFor(file string) (*creationRule, error) {
	abs, err := canonicalPath(file)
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

// canonicalDir returns the absolute path of dir with its symbolic links
// resolved, so that a directory reached through a link (a linked ~/Workspaces)
// and its physical path compare equal. For a directory that does not exist,
// the nearest existing parent is resolved and the rest is kept. sops compares
// the absolute paths as they come, which gives the same result when no link
// is involved.
func canonicalDir(dir string) (string, error) {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return "", err
	}
	rest := ""
	for d := abs; ; d = filepath.Dir(d) {
		if resolved, err := filepath.EvalSymlinks(d); err == nil {
			return filepath.Join(resolved, rest), nil
		}
		if d == filepath.Dir(d) {
			return abs, nil
		}
		rest = filepath.Join(filepath.Base(d), rest)
	}
}

// canonicalPath returns file in the canonical directory that holds it (see
// canonicalDir). The file itself keeps its name: a symbolic link is matched by
// its own path, as sops matches it, not by its target's.
func canonicalPath(file string) (string, error) {
	abs, err := filepath.Abs(file)
	if err != nil {
		return "", err
	}
	dir, err := canonicalDir(filepath.Dir(abs))
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, filepath.Base(abs)), nil
}
