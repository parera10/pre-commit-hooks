package sopskeeper

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"filippo.io/age"
	"github.com/getsops/sops/v3/config"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o755))
	require.NoError(t, os.WriteFile(path, []byte(content), 0o644))
}

func TestRuleFor(t *testing.T) {
	tests := []struct {
		name      string
		config    string
		file      string
		wantIndex int // 0 = no rule
		wantPath  bool
		wantErr   bool
	}{
		{
			name:      "first_match_wins",
			config:    "creation_rules:\n  - path_regex: '\\.yaml$'\n  - path_regex: 'secret'\n",
			file:      "secret.yaml",
			wantIndex: 1,
			wantPath:  true,
		},
		{
			name:      "catch_all_stops_search",
			config:    "creation_rules:\n  - path_regex: '^a'\n  - age: x\n  - path_regex: 'b'\n",
			file:      "b.yaml",
			wantIndex: 2,
		},
		{
			name:   "no_match",
			config: "creation_rules:\n  - path_regex: '^secrets/'\n",
			file:   "app.yaml",
		},
		{
			name:    "invalid_path_regex_reached",
			config:  "creation_rules:\n  - path_regex: '('\n",
			file:    "app.yaml",
			wantErr: true,
		},
		{
			name:      "invalid_path_regex_not_reached",
			config:    "creation_rules:\n  - path_regex: 'x'\n  - path_regex: '('\n",
			file:      "x.yaml",
			wantIndex: 1,
			wantPath:  true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			writeFile(t, filepath.Join(dir, ".sops.yaml"), tt.config)
			cfg, err := LoadConfig(filepath.Join(dir, ".sops.yaml"))
			require.NoError(t, err)
			require.NotNil(t, cfg)

			rule, err := cfg.RuleFor(filepath.Join(dir, tt.file))

			if tt.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			if tt.wantIndex == 0 {
				assert.Nil(t, rule)
				return
			}
			require.NotNil(t, rule)
			assert.Equal(t, tt.wantIndex, rule.Index)
			assert.Equal(t, tt.wantPath, rule.HasPathRegex())
		})
	}

	t.Run("config_in_subdirectory", func(t *testing.T) {
		dir := t.TempDir()
		writeFile(t, filepath.Join(dir, "infra", ".sops.yaml"), "creation_rules:\n  - path_regex: '^secrets/'\n")
		t.Chdir(dir)
		cfg, err := LoadConfig(filepath.Join("infra", ".sops.yaml"))
		require.NoError(t, err)
		require.NotNil(t, cfg)

		rule, err := cfg.RuleFor(filepath.Join("infra", "secrets", "db.yaml"))

		require.NoError(t, err)
		require.NotNil(t, rule)
		assert.Equal(t, 1, rule.Index)
	})

	t.Run("options_are_loaded", func(t *testing.T) {
		dir := t.TempDir()
		writeFile(t, filepath.Join(dir, ".sops.yaml"), "creation_rules:\n  - encrypted_regex: '^p$'\n")
		cfg, err := LoadConfig(filepath.Join(dir, ".sops.yaml"))
		require.NoError(t, err)

		rule, err := cfg.RuleFor(filepath.Join(dir, "a.yaml"))

		require.NoError(t, err)
		assert.Equal(t, "^p$", rule.EncryptedRegex)
	})
}

// TestRuleFor_matchesSops compares RuleFor with sops' own
// config.LoadCreationRuleForFile on the same .sops.yaml and paths. Each rule
// has its own encrypted_regex (^rule<N>$), so the rule sops picks is known.
func TestRuleFor_matchesSops(t *testing.T) {
	identity, err := age.GenerateHybridIdentity()
	require.NoError(t, err)
	recipient := identity.Recipient().String()

	configs := []struct {
		name      string
		configDir string   // relative to the working directory
		paths     []string // path_regex of each rule; "" for none
	}{
		{name: "anchored_then_catch_all", configDir: ".", paths: []string{"^secrets/", `\.env$`, ""}},
		{name: "unanchored_without_catch_all", configDir: ".", paths: []string{"secrets/", `^app\.yaml$`}},
		{name: "catch_all_first", configDir: ".", paths: []string{"", "^secrets/"}},
		{name: "config_in_subdirectory", configDir: "conf", paths: []string{"^secrets/", "^app"}},
		{name: "invalid_regex_after_match", configDir: ".", paths: []string{"^secrets/", "("}},
		{name: "path_outside_config_dir", configDir: "conf", paths: []string{`outside\.yaml$`, "^/"}},
	}
	files := []string{
		"secrets/db.yaml",
		"app.yaml",
		"prod.env",
		"conf/secrets/db.yaml",
		"conf/app.yaml",
		"other/../secrets/a.json",
		"../outside.yaml",
	}
	ruleIndex := regexp.MustCompile(`^\^rule(\d+)\$$`)

	for _, cc := range configs {
		for _, file := range files {
			t.Run(cc.name+"/"+file, func(t *testing.T) {
				// repo sits inside the temporary directory, so ../outside.yaml
				// stays in it.
				dir := filepath.Join(t.TempDir(), "repo")
				require.NoError(t, os.Mkdir(dir, 0o755))
				t.Chdir(dir)
				configPath := filepath.Join(cc.configDir, ".sops.yaml")
				writeFile(t, configPath, sopsRulesYAML(cc.paths, recipient))

				cfg, err := LoadConfig(configPath)
				require.NoError(t, err)
				ours, ourErr := cfg.RuleFor(file)

				abs, err := filepath.Abs(file)
				require.NoError(t, err)
				theirs, sopsErr := config.LoadCreationRuleForFile(configPath, abs, nil)

				switch {
				case sopsErr != nil && strings.Contains(sopsErr.Error(), "no matching creation rules found"):
					require.NoError(t, ourErr)
					assert.Nil(t, ours, "sops finds no rule")
				case sopsErr != nil:
					assert.Error(t, ourErr, "sops fails: %v", sopsErr)
				default:
					require.NoError(t, ourErr)
					require.NotNil(t, ours, "sops picks the rule with %q", theirs.EncryptedRegex)
					match := ruleIndex.FindStringSubmatch(theirs.EncryptedRegex)
					require.NotNil(t, match)
					want, err := strconv.Atoi(match[1])
					require.NoError(t, err)
					assert.Equal(t, want, ours.Index)
				}
			})
		}
	}
}

// sopsRulesYAML builds a .sops.yaml with one rule per path_regex, each with
// the age recipient and the encrypted_regex ^rule<N>$ (N 1-based).
func sopsRulesYAML(paths []string, recipient string) string {
	var b strings.Builder
	b.WriteString("creation_rules:\n")
	for i, path := range paths {
		b.WriteString("  - age: " + recipient + "\n")
		fmt.Fprintf(&b, "    encrypted_regex: '^rule%d$'\n", i+1)
		if path != "" {
			fmt.Fprintf(&b, "    path_regex: '%s'\n", path)
		}
	}
	return b.String()
}

func TestLoadConfig(t *testing.T) {
	t.Run("without_creation_rules", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), ".sops.yaml")
		writeFile(t, path, "stores:\n  json:\n    indent: 2\n")

		cfg, err := LoadConfig(path)

		require.NoError(t, err)
		assert.Nil(t, cfg)
	})

	t.Run("invalid_yaml", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), ".sops.yaml")
		writeFile(t, path, "creation_rules: [\n")

		_, err := LoadConfig(path)

		require.Error(t, err)
	})

	t.Run("missing_file", func(t *testing.T) {
		_, err := LoadConfig(filepath.Join(t.TempDir(), ".sops.yaml"))

		require.Error(t, err)
	})

	t.Run("key_fields_ignored", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), ".sops.yaml")
		writeFile(t, path, "creation_rules:\n  - age: x\n    kms: y\n    key_groups:\n      - age: [z]\n")

		cfg, err := LoadConfig(path)

		require.NoError(t, err)
		require.NotNil(t, cfg)
		assert.Len(t, cfg.Rules, 1)
		assert.True(t, filepath.IsAbs(cfg.Dir))
	})
}

func TestFindConfigPath(t *testing.T) {
	env := func(vals map[string]string) func(string) string {
		return func(k string) string { return vals[k] }
	}

	t.Run("flag_wins_over_env", func(t *testing.T) {
		got, found, err := FindConfigPath("flag.yaml", env(map[string]string{"SOPS_CONFIG": "env.yaml"}))

		require.NoError(t, err)
		assert.True(t, found)
		assert.Equal(t, "flag.yaml", got)
	})

	t.Run("env_wins_over_lookup", func(t *testing.T) {
		dir := t.TempDir()
		writeFile(t, filepath.Join(dir, ".sops.yaml"), "creation_rules: []\n")
		t.Chdir(dir)

		got, found, err := FindConfigPath("", env(map[string]string{"SOPS_CONFIG": "env.yaml"}))

		require.NoError(t, err)
		assert.True(t, found)
		assert.Equal(t, "env.yaml", got)
	})

	t.Run("lookup_in_parent", func(t *testing.T) {
		dir := t.TempDir()
		writeFile(t, filepath.Join(dir, ".sops.yaml"), "creation_rules: []\n")
		require.NoError(t, os.MkdirAll(filepath.Join(dir, "sub"), 0o755))
		t.Chdir(filepath.Join(dir, "sub"))

		got, found, err := FindConfigPath("", env(nil))

		require.NoError(t, err)
		assert.True(t, found)
		assert.Equal(t, ".."+string(filepath.Separator)+".sops.yaml", filepath.FromSlash(got))
	})

	t.Run("nothing_found", func(t *testing.T) {
		t.Chdir(t.TempDir())

		_, found, err := FindConfigPath("", env(nil))

		require.NoError(t, err)
		assert.False(t, found)
	})
}
