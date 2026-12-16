package sopskeeper

import (
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/getsops/sops/v3/cmd/sops/formats"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	// onlySecrets is a .sops.yaml whose single rule covers secrets/.
	onlySecrets = "creation_rules:\n  - path_regex: '^secrets/'\n"
	// secretsThenAll adds a catch-all rule that selects nothing to encrypt.
	secretsThenAll = onlySecrets + "  - {}\n"
	// plainSecrets is the content of the plaintext versions.
	plainSecrets = "token: s3cret\nuser: app\n"
)

// commitPlain commits content at path and returns the short commit.
func commitPlain(t *testing.T, git func(...string), path, content string) string {
	t.Helper()
	writeFile(t, path, content)
	git("add", "--", path)
	git("commit", "-q", "-m", "add "+path)
	return gitOutput(t, "rev-parse", "--short=7", "HEAD")
}

// stageEncrypted encrypts plain with a new key, stages it at path and makes
// that key the only one sops finds.
func stageEncrypted(t *testing.T, git func(...string), path, plain string, format formats.Format, opts encryptionOptions) {
	t.Helper()
	data, identity := encryptFixtureKey(t, format, []byte(plain), opts)
	useSopsKey(t, identity)
	writeFile(t, path, string(data))
	git("add", "--", path)
}

// checkHistory runs the history check on file with the .sops.yaml and
// .sops-keeper.yaml of the working directory. The repository is opened here,
// after every t.Setenv of the test.
func checkHistory(t *testing.T, file string) ([]violation, []warning, error) {
	t.Helper()
	cfg, err := loadConfig(".sops.yaml")
	require.NoError(t, err)
	ex, err := loadExceptions(exceptionsFile)
	require.NoError(t, err)
	repo, err := openGitRepo()
	require.NoError(t, err)
	return newHistoryChecker(repo, cfg, historyOptions{exceptions: ex, decryptionOrder: sopsDecryptionOrder}).Check(file)
}

// historyStep is one check: the file and what it must report.
type historyStep struct {
	file       string
	violations []violation
	warnings   []warning
	err        error
}

func TestHistoryChecker(t *testing.T) {
	const file = "secrets/app.yaml"
	partial := encryptionOptions{EncryptedRegex: "^token$"}

	tests := []struct {
		name       string
		sopsConfig string
		exceptions string
		// setup builds the repository and returns the first check.
		setup func(t *testing.T, git func(...string)) historyStep
		// then, when set, changes the repository after the first check and
		// returns a second one, run with a new checker.
		then func(t *testing.T, git func(...string)) historyStep
	}{
		{
			name: "no_plaintext_version_needs_no_key",
			setup: func(t *testing.T, git func(...string)) historyStep {
				stageEncrypted(t, git, file, plainSecrets, formats.Yaml, encryptionOptions{})
				git("commit", "-q", "-m", "encrypted")
				stageEncrypted(t, git, file, "token: n3w\n", formats.Yaml, encryptionOptions{})
				useSopsKey(t, "")
				return historyStep{file: file}
			},
		},
		{
			name: "first_commit",
			setup: func(t *testing.T, git func(...string)) historyStep {
				stageEncrypted(t, git, file, plainSecrets, formats.Yaml, encryptionOptions{})
				useSopsKey(t, "")
				return historyStep{file: file}
			},
		},
		{
			name: "whole_identical",
			setup: func(t *testing.T, git func(...string)) historyStep {
				commit := commitPlain(t, git, file, plainSecrets)
				stageEncrypted(t, git, file, plainSecrets, formats.Yaml, encryptionOptions{})
				return historyStep{file: file, violations: []violation{
					{File: file, Kind: kindLeakedContent, Rule: 1, Commit: commit},
				}}
			},
		},
		{
			name: "root_commit_whatever_show_root_says",
			setup: func(t *testing.T, git func(...string)) historyStep {
				git("config", "log.showRoot", "false")
				commit := commitPlain(t, git, file, plainSecrets)
				stageEncrypted(t, git, file, plainSecrets, formats.Yaml, encryptionOptions{})
				return historyStep{file: file, violations: []violation{
					{File: file, Kind: kindLeakedContent, Rule: 1, Commit: commit},
				}}
			},
		},
		{
			name: "whole_changed_warns_on_transition",
			setup: func(t *testing.T, git func(...string)) historyStep {
				commit := commitPlain(t, git, file, plainSecrets)
				stageEncrypted(t, git, file, "token: n3w\nuser: app\n", formats.Yaml, encryptionOptions{})
				return historyStep{file: file, warnings: []warning{{File: file, Commit: commit}}}
			},
			then: func(t *testing.T, git func(...string)) historyStep {
				git("commit", "-q", "-m", "encrypted")
				stageEncrypted(t, git, file, "token: n3wer\nuser: app\n", formats.Yaml, encryptionOptions{})
				return historyStep{file: file}
			},
		},
		{
			// Issue #6: encrypted with --input-type binary under a JSON name,
			// read by the JSON store as a single data item.
			name: "binary_encrypted_under_structured_name",
			setup: func(t *testing.T, git func(...string)) historyStep {
				const key = "{\"private_key\": \"-----BEGIN KEY-----x\"}\n"
				commit := commitPlain(t, git, "secrets/sa.json", key)
				stageEncrypted(t, git, "secrets/sa.json", key, formats.Binary, encryptionOptions{})
				return historyStep{file: "secrets/sa.json", violations: []violation{
					{File: "secrets/sa.json", Kind: kindLeakedContent, Rule: 1, Commit: commit},
				}}
			},
		},
		{
			name: "partial_value_leaked",
			setup: func(t *testing.T, git func(...string)) historyStep {
				commit := commitPlain(t, git, file, plainSecrets)
				stageEncrypted(t, git, file, plainSecrets, formats.Yaml, partial)
				return historyStep{file: file, violations: []violation{
					{File: file, Kind: kindLeakedValue, Rule: 1, Finding: finding{Path: "token"}, Commit: commit},
				}}
			},
		},
		{
			name: "partial_value_rotated",
			setup: func(t *testing.T, git func(...string)) historyStep {
				commitPlain(t, git, file, plainSecrets)
				stageEncrypted(t, git, file, "token: n3w\nuser: app\n", formats.Yaml, partial)
				return historyStep{file: file}
			},
		},
		{
			name: "partial_key_renamed",
			setup: func(t *testing.T, git func(...string)) historyStep {
				commit := commitPlain(t, git, file, "old_token: s3cret\n")
				stageEncrypted(t, git, file, "token: s3cret\n", formats.Yaml, partial)
				return historyStep{file: file, violations: []violation{
					{File: file, Kind: kindLeakedValue, Rule: 1, Finding: finding{Path: "token"}, Commit: commit},
				}}
			},
		},
		{
			name: "same_value_two_keys",
			setup: func(t *testing.T, git func(...string)) historyStep {
				commit := commitPlain(t, git, file, "token: s3cret\n")
				stageEncrypted(t, git, file, "token: s3cret\napi_token: s3cret\n", formats.Yaml,
					encryptionOptions{EncryptedRegex: "token$"})
				return historyStep{file: file, violations: []violation{
					{File: file, Kind: kindLeakedValue, Rule: 1, Finding: finding{Path: "token"}, Commit: commit},
					{File: file, Kind: kindLeakedValue, Rule: 1, Finding: finding{Path: "api_token"}, Commit: commit},
				}}
			},
		},
		{
			name: "list_items",
			setup: func(t *testing.T, git func(...string)) historyStep {
				const list = "tokens:\n  - s3cret\n  - 0th3r\n"
				commit := commitPlain(t, git, file, list)
				stageEncrypted(t, git, file, list, formats.Yaml, encryptionOptions{EncryptedRegex: "^tokens$"})
				return historyStep{file: file, violations: []violation{
					{File: file, Kind: kindLeakedValue, Rule: 1, Finding: finding{Path: "tokens"}, Commit: commit},
				}}
			},
		},
		{
			name: "plaintext_only_on_other_branch",
			setup: func(t *testing.T, git func(...string)) historyStep {
				commitPlain(t, git, "README.md", "readme\n")
				git("checkout", "-q", "-b", "other")
				commit := commitPlain(t, git, file, plainSecrets)
				git("checkout", "-q", "main")
				stageEncrypted(t, git, file, plainSecrets, formats.Yaml, encryptionOptions{})
				return historyStep{file: file, violations: []violation{
					{File: file, Kind: kindLeakedContent, Rule: 1, Commit: commit},
				}}
			},
		},
		{
			name: "deleted_in_same_commit",
			setup: func(t *testing.T, git func(...string)) historyStep {
				commit := commitPlain(t, git, "secrets/app.yaml", plainSecrets)
				git("rm", "-q", "--", "secrets/app.yaml")
				stageEncrypted(t, git, "secrets/app.enc.yaml", plainSecrets, formats.Yaml, encryptionOptions{})
				return historyStep{file: "secrets/app.enc.yaml", violations: []violation{
					{File: "secrets/app.enc.yaml", Kind: kindLeakedContent, Rule: 1, Commit: commit, Source: "secrets/app.yaml"},
				}}
			},
		},
		{
			name: "deleted_path_with_space",
			setup: func(t *testing.T, git func(...string)) historyStep {
				commit := commitPlain(t, git, "secrets/old app.yaml", plainSecrets)
				git("rm", "-q", "--", "secrets/old app.yaml")
				stageEncrypted(t, git, "secrets/app.enc.yaml", plainSecrets, formats.Yaml, encryptionOptions{})
				return historyStep{file: "secrets/app.enc.yaml", violations: []violation{
					{File: "secrets/app.enc.yaml", Kind: kindLeakedContent, Rule: 1, Commit: commit, Source: "secrets/old app.yaml"},
				}}
			},
		},
		{
			// A removed submodule is no file: it names a commit of another
			// repository, so it is neither read nor an error, with or without
			// a rule for its path.
			name: "deleted_submodules_skipped",
			setup: func(t *testing.T, git func(...string)) historyStep {
				addGitlink(git, "vendor/lib")
				addGitlink(git, "secrets/lib")
				commit := commitPlain(t, git, file, plainSecrets)
				git("rm", "-q", "--cached", "vendor/lib", "secrets/lib")
				stageEncrypted(t, git, file, plainSecrets, formats.Yaml, encryptionOptions{})
				return historyStep{file: file, violations: []violation{
					{File: file, Kind: kindLeakedContent, Rule: 1, Commit: commit},
				}}
			},
		},
		{
			// README.md is binary to sops, as the encrypted file, and holds its
			// content; the catch-all rule does not require encrypting it.
			name:       "deleted_unrelated_readme",
			sopsConfig: secretsThenAll,
			setup: func(t *testing.T, git func(...string)) historyStep {
				commitPlain(t, git, "README.md", "s3cret")
				git("rm", "-q", "--", "README.md")
				stageEncrypted(t, git, "secrets/app.bin", "s3cret", formats.Binary, encryptionOptions{})
				return historyStep{file: "secrets/app.bin"}
			},
		},
		{
			// A single suffix rule never covers the plaintext name, but the
			// two names are the same once the sops markers are dropped.
			name:       "renamed_into_suffix_rule",
			sopsConfig: "creation_rules:\n  - path_regex: '\\.enc\\.yaml$'\n",
			setup: func(t *testing.T, git func(...string)) historyStep {
				commit := commitPlain(t, git, "k8s/db.yaml", plainSecrets)
				git("rm", "-q", "--", "k8s/db.yaml")
				stageEncrypted(t, git, "k8s/db.enc.yaml", plainSecrets, formats.Yaml, partial)
				return historyStep{file: "k8s/db.enc.yaml", violations: []violation{
					{File: "k8s/db.enc.yaml", Kind: kindLeakedValue, Rule: 1, Finding: finding{Path: "token"}, Commit: commit, Source: "k8s/db.yaml"},
				}}
			},
		},
		{
			// The deleted file is binary by its name, the encrypted one is
			// YAML: a rename is compared whatever the kinds.
			name: "renamed_from_binary_name_to_structured",
			setup: func(t *testing.T, git func(...string)) historyStep {
				commit := commitPlain(t, git, "secrets/kubeconfig", plainSecrets)
				git("rm", "-q", "--", "secrets/kubeconfig")
				stageEncrypted(t, git, "secrets/kubeconfig.yaml", plainSecrets, formats.Yaml, encryptionOptions{})
				return historyStep{file: "secrets/kubeconfig.yaml", violations: []violation{
					{File: "secrets/kubeconfig.yaml", Kind: kindLeakedContent, Rule: 1, Commit: commit, Source: "secrets/kubeconfig"},
				}}
			},
		},
		{
			// .env.prod has no rule and is binary to sops; prod.env is dotenv.
			name:       "renamed_dotenv_variant",
			sopsConfig: "creation_rules:\n  - path_regex: '\\.env$'\n",
			setup: func(t *testing.T, git func(...string)) historyStep {
				commit := commitPlain(t, git, ".env.prod", "TOKEN=s3cret\n")
				git("rm", "-q", "--", ".env.prod")
				stageEncrypted(t, git, "prod.env", "TOKEN=s3cret\n", formats.Dotenv, encryptionOptions{})
				return historyStep{file: "prod.env", violations: []violation{
					{File: "prod.env", Kind: kindLeakedContent, Rule: 1, Commit: commit, Source: ".env.prod"},
				}}
			},
		},
		{
			// The values of the deleted plaintext file move into an encrypted
			// file of the same name that already existed.
			name:       "renamed_into_existing_encrypted_file",
			sopsConfig: "creation_rules:\n  - path_regex: '\\.enc\\.yaml$'\n",
			setup: func(t *testing.T, git func(...string)) historyStep {
				commit := commitPlain(t, git, "db.yaml", plainSecrets)
				stageEncrypted(t, git, "db.enc.yaml", "token: 0ld\n", formats.Yaml, partial)
				git("commit", "-q", "-m", "encrypted")
				git("rm", "-q", "--", "db.yaml")
				stageEncrypted(t, git, "db.enc.yaml", plainSecrets, formats.Yaml, partial)
				return historyStep{file: "db.enc.yaml", violations: []violation{
					{File: "db.enc.yaml", Kind: kindLeakedValue, Rule: 1, Finding: finding{Path: "token"}, Commit: commit, Source: "db.yaml"},
				}}
			},
		},
		{
			// Files deleted in the same commit under other names are no rename
			// of the new encrypted file: their text, which holds the values as
			// substrings, is not compared, and the file is not decrypted.
			name:       "unrelated_deletions_not_paired",
			sopsConfig: "creation_rules:\n  - path_regex: '\\.enc\\.yaml$'\n    encrypted_regex: '^(db_port|ssl)$'\n",
			setup: func(t *testing.T, git func(...string)) historyStep {
				writeFile(t, "docs/notes.md", "The database listens on 5432 by default.\n")
				git("add", "--", "docs/notes.md")
				commitPlain(t, git, "cmd/old.go", "package main\n\nvar ssl = true\n")
				git("rm", "-q", "-r", "--", "docs", "cmd")
				stageEncrypted(t, git, "app.enc.yaml", "db_port: 5432\nssl: true\n", formats.Yaml,
					encryptionOptions{EncryptedRegex: "^(db_port|ssl)$"})
				useSopsKey(t, "")
				return historyStep{file: "app.enc.yaml"}
			},
		},
		{
			// A file of the same name in another directory is no rename: a
			// monorepo holds many config.yaml, values.yaml and .env files.
			name:       "same_name_other_directory_not_paired",
			sopsConfig: "creation_rules:\n  - path_regex: '\\.enc\\.yaml$'\n    encrypted_regex: '^db_'\n",
			setup: func(t *testing.T, git func(...string)) historyStep {
				commitPlain(t, git, "billing/config.yaml", "db_user: app\ndb_port: 5432\n")
				git("rm", "-q", "-r", "--", "billing")
				stageEncrypted(t, git, "auth/config.enc.yaml", "db_user: app\ndb_port: 5432\n", formats.Yaml,
					encryptionOptions{EncryptedRegex: "^db_"})
				useSopsKey(t, "")
				return historyStep{file: "auth/config.enc.yaml"}
			},
		},
		{
			// git mv of a directory deletes values.yaml next to the moved
			// values.enc.yaml: the plaintext is moved, not renamed into it.
			name:       "directory_moved_not_paired",
			sopsConfig: "creation_rules:\n  - path_regex: '\\.enc\\.yaml$'\n",
			setup: func(t *testing.T, git func(...string)) historyStep {
				writeFile(t, "apps/a/values.yaml", "enabled: true\n")
				writeFile(t, "apps/a/values.enc.yaml", string(encryptFixture(t, formats.Yaml, []byte("enabled: true\n"), encryptionOptions{})))
				git("add", "--", "apps")
				git("commit", "-q", "-m", "apps")
				git("mv", "apps", "deploy")
				useSopsKey(t, "")
				return historyStep{file: "deploy/a/values.enc.yaml"}
			},
		},
		{
			// The plaintext file is moved aside, unchanged, while the
			// encrypted file next to it is rotated: it has not left the tree.
			name:       "plaintext_moved_aside_not_paired",
			sopsConfig: "creation_rules:\n  - path_regex: '\\.enc\\.yaml$'\n    encrypted_regex: '^(enabled|pw)$'\n",
			setup: func(t *testing.T, git func(...string)) historyStep {
				opts := encryptionOptions{EncryptedRegex: "^(enabled|pw)$"}
				writeFile(t, "apps/a/values.yaml", "replicas: 2\nenabled: true\n")
				writeFile(t, "apps/a/values.enc.yaml", string(encryptFixture(t, formats.Yaml, []byte("enabled: true\npw: 0ld\n"), opts)))
				git("add", "--", "apps")
				git("commit", "-q", "-m", "apps")
				git("mv", "apps/a/values.yaml", "apps/a/base.yaml")
				stageEncrypted(t, git, "apps/a/values.enc.yaml", "enabled: true\npw: n3w\n", formats.Yaml, opts)
				useSopsKey(t, "")
				return historyStep{file: "apps/a/values.enc.yaml"}
			},
		},
		{
			// A symbolic link holds the path of its target, not a file.
			name:       "deleted_symlink_not_paired",
			sopsConfig: "creation_rules:\n  - path_regex: '\\.enc\\.yaml$'\n    encrypted_regex: '^env$'\n",
			setup: func(t *testing.T, git func(...string)) historyStep {
				require.NoError(t, os.Symlink("prod/settings.yaml", "config.yaml"))
				git("add", "--", "config.yaml")
				git("commit", "-q", "-m", "link")
				git("rm", "-q", "--", "config.yaml")
				stageEncrypted(t, git, "config.enc.yaml", "env: prod\n", formats.Yaml, encryptionOptions{EncryptedRegex: "^env$"})
				useSopsKey(t, "")
				return historyStep{file: "config.enc.yaml"}
			},
		},
		{
			// The deleted file is binary by its name, but its content is the
			// YAML of the encrypted file: the kind comes from the content.
			name: "required_deletion_structured_content_other_name",
			setup: func(t *testing.T, git func(...string)) historyStep {
				commit := commitPlain(t, git, "secrets/kubeconfig", plainSecrets)
				git("rm", "-q", "--", "secrets/kubeconfig")
				stageEncrypted(t, git, "secrets/admin.yaml", plainSecrets, formats.Yaml, encryptionOptions{})
				return historyStep{file: "secrets/admin.yaml", violations: []violation{
					{File: "secrets/admin.yaml", Kind: kindLeakedContent, Rule: 1, Commit: commit, Source: "secrets/kubeconfig"},
				}}
			},
		},
		{
			// The content of a required file without an extension may load as
			// YAML or INI by accident: its kind comes from its content only
			// for an encrypted file in the same directory.
			name:       "required_deletion_content_kind_other_directory",
			sopsConfig: "creation_rules:\n  - path_regex: '^config/'\n    encrypted_regex: '^(db_port|password)$'\n",
			setup: func(t *testing.T, git func(...string)) historyStep {
				commitPlain(t, git, "config/docs/README", "Port: 5432\n")
				git("rm", "-q", "--", "config/docs/README")
				stageEncrypted(t, git, "config/app/settings.yaml", "db_port: 5432\n", formats.Yaml,
					encryptionOptions{EncryptedRegex: "^(db_port|password)$"})
				useSopsKey(t, "")
				return historyStep{file: "config/app/settings.yaml"}
			},
		},
		{
			// A binary file its rule requires encrypting is deleted under
			// another name: it is not compared with a structured file, whose
			// short values it may hold as substrings.
			name: "required_binary_deletion_not_paired_with_structured",
			setup: func(t *testing.T, git func(...string)) historyStep {
				commitPlain(t, git, "secrets/id_rsa", "-----BEGIN KEY-----\n3\n-----END KEY-----\n")
				stageEncrypted(t, git, file, "replicas: 2\n", formats.Yaml, encryptionOptions{EncryptedRegex: "^replicas$"})
				git("commit", "-q", "-m", "encrypted")
				git("rm", "-q", "--", "secrets/id_rsa")
				stageEncrypted(t, git, file, "replicas: 3\n", formats.Yaml, encryptionOptions{EncryptedRegex: "^replicas$"})
				useSopsKey(t, "")
				return historyStep{file: file}
			},
		},
		{
			// The deleted YAML file holds the bytes of the binary one, but a
			// structured file is not compared with a binary one.
			name: "deleted_other_kind",
			setup: func(t *testing.T, git func(...string)) historyStep {
				commitPlain(t, git, "secrets/app.yaml", plainSecrets)
				git("rm", "-q", "--", "secrets/app.yaml")
				stageEncrypted(t, git, "secrets/app.bin", plainSecrets, formats.Binary, encryptionOptions{})
				return historyStep{file: "secrets/app.bin"}
			},
		},
		{
			// Accepted gap: renamed once encrypted, the file has no plaintext
			// history under its new path, and the deleted old path is
			// encrypted at HEAD, so the identical content is not reported
			// although its key is available.
			name: "encrypted_then_renamed_not_seen",
			setup: func(t *testing.T, git func(...string)) historyStep {
				commitPlain(t, git, file, plainSecrets)
				stageEncrypted(t, git, file, plainSecrets, formats.Yaml, encryptionOptions{})
				git("commit", "-q", "-m", "encrypted")
				git("mv", "--", file, "secrets/app.enc.yaml")
				return historyStep{file: "secrets/app.enc.yaml"}
			},
		},
		{
			name: "hand_edited_still_compared",
			setup: func(t *testing.T, git func(...string)) historyStep {
				commit := commitPlain(t, git, file, plainSecrets)
				data, identity := encryptFixtureKey(t, formats.Yaml, []byte(plainSecrets), encryptionOptions{})
				useSopsKey(t, identity)
				writeFile(t, file, string(replaceNthEncrypted(t, data, 1, "app")))
				git("add", "--", file)
				return historyStep{file: file, violations: []violation{
					{File: file, Kind: kindLeakedContent, Rule: 1, Commit: commit},
				}}
			},
		},
		{
			name:       "exception_by_key",
			exceptions: "history:\n  allow:\n    - file: secrets/app.yaml\n      key: token\n      reason: not a credential\n",
			setup: func(t *testing.T, git func(...string)) historyStep {
				commitPlain(t, git, file, plainSecrets)
				stageEncrypted(t, git, file, plainSecrets, formats.Yaml, partial)
				return historyStep{file: file}
			},
		},
		{
			name:       "exception_by_file",
			exceptions: "history:\n  allow:\n    - file: secrets/app.yaml\n      reason: rotated at the source\n",
			setup: func(t *testing.T, git func(...string)) historyStep {
				commitPlain(t, git, file, plainSecrets)
				stageEncrypted(t, git, file, plainSecrets, formats.Yaml, encryptionOptions{})
				return historyStep{file: file}
			},
			then: func(t *testing.T, git func(...string)) historyStep {
				stageEncrypted(t, git, file, "token: n3w\nuser: app\n", formats.Yaml, encryptionOptions{})
				// Nothing to report: the file is not even decrypted.
				useSopsKey(t, "")
				return historyStep{file: file}
			},
		},
		{
			name:       "exception_other_key",
			exceptions: "history:\n  allow:\n    - file: secrets/app.yaml\n      key: user\n      reason: not a credential\n",
			setup: func(t *testing.T, git func(...string)) historyStep {
				commit := commitPlain(t, git, file, plainSecrets)
				stageEncrypted(t, git, file, plainSecrets, formats.Yaml, partial)
				return historyStep{file: file, violations: []violation{
					{File: file, Kind: kindLeakedValue, Rule: 1, Finding: finding{Path: "token"}, Commit: commit},
				}}
			},
		},
		{
			name: "missing_key",
			setup: func(t *testing.T, git func(...string)) historyStep {
				commitPlain(t, git, file, plainSecrets)
				stageEncrypted(t, git, file, plainSecrets, formats.Yaml, encryptionOptions{})
				useSopsKey(t, "")
				return historyStep{file: file, err: errCannotDecrypt}
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			git := gitRepoIn(t)
			sopsConfig := tt.sopsConfig
			if sopsConfig == "" {
				sopsConfig = onlySecrets
			}
			writeFile(t, ".sops.yaml", sopsConfig)
			if tt.exceptions != "" {
				writeFile(t, exceptionsFile, tt.exceptions)
			}

			steps := []func(*testing.T, func(...string)) historyStep{tt.setup}
			if tt.then != nil {
				steps = append(steps, tt.then)
			}
			for i, step := range steps {
				want := step(t, git)
				violations, warnings, err := checkHistory(t, want.file)
				if want.err != nil {
					require.ErrorIs(t, err, want.err, "check %d", i+1)
					continue
				}
				require.NoError(t, err, "check %d", i+1)
				assert.Equal(t, want.violations, violations, "check %d", i+1)
				assert.Equal(t, want.warnings, warnings, "check %d", i+1)
			}
		})
	}
}

// TestDeletedCandidatesBatchRead checks that staged deletions cost a fixed
// number of git commands, however many there are: those without a rule are
// ruled out by their path alone, and the HEAD versions of the rest are read
// with a single cat-file.
func TestDeletedCandidatesBatchRead(t *testing.T) {
	git := gitRepoIn(t)
	writeFile(t, ".sops.yaml", onlySecrets)
	var ruled []string
	for i := range 5 {
		writeFile(t, fmt.Sprintf("docs/%d.md", i), "notes\n")
		path := fmt.Sprintf("secrets/%d.yaml", i)
		writeFile(t, path, string(encryptFixture(t, formats.Yaml, []byte("token: x\n"), encryptionOptions{})))
		ruled = append(ruled, path)
	}
	git("add", ".")
	git("commit", "-q", "-m", "files")
	heads := make([]string, len(ruled))
	for i, path := range ruled {
		heads[i] = gitOutput(t, "rev-parse", "HEAD:"+path)
	}
	git("rm", "-q", "-r", "docs", "secrets")

	cfg, err := loadConfig(".sops.yaml")
	require.NoError(t, err)
	repo, err := openGitRepo()
	require.NoError(t, err)
	var commands []string
	var catFileInput string
	repo.trace = func(stdin []byte, args []string) {
		commands = append(commands, args[0])
		if args[0] == "cat-file" {
			catFileInput = string(stdin)
		}
	}

	candidates, err := newHistoryChecker(repo, cfg, historyOptions{decryptionOrder: sopsDecryptionOrder}).findDeletedCandidates()

	require.NoError(t, err)
	require.Len(t, candidates, 10)
	for _, c := range candidates {
		assert.False(t, c.required, c.Path) // every HEAD version is encrypted
	}
	assert.Equal(t, []string{"diff", "cat-file"}, commands)
	assert.ElementsMatch(t, heads, strings.Fields(catFileInput))
}

// TestHistoryCheckerReadsOnlyRenames checks that a deletion that is no rename
// of the checked file costs no git command: neither its HEAD version nor its
// history is read.
func TestHistoryCheckerReadsOnlyRenames(t *testing.T) {
	git := gitRepoIn(t)
	writeFile(t, ".sops.yaml", "creation_rules:\n  - path_regex: '\\.enc\\.yaml$'\n")
	unrelated := []string{"other/db.yaml"}
	for i := range 5 {
		unrelated = append(unrelated, fmt.Sprintf("docs/%d.md", i))
	}
	for i, path := range unrelated {
		writeFile(t, path, fmt.Sprintf("notes %d\n", i))
	}
	writeFile(t, "db.yaml", plainSecrets)
	git("add", ".")
	git("commit", "-q", "-m", "files")
	unrelatedBlobs := make([]string, len(unrelated))
	for i, path := range unrelated {
		unrelatedBlobs[i] = gitOutput(t, "rev-parse", "HEAD:"+path)
	}
	git("rm", "-q", "-r", "docs", "other", "db.yaml")
	stageEncrypted(t, git, "db.enc.yaml", plainSecrets, formats.Yaml, encryptionOptions{})

	cfg, err := loadConfig(".sops.yaml")
	require.NoError(t, err)
	repo, err := openGitRepo()
	require.NoError(t, err)
	var logged []string
	var catFileInput strings.Builder
	repo.trace = func(stdin []byte, args []string) {
		switch args[0] {
		case "log":
			logged = append(logged, args[slices.Index(args, "--")+1:]...)
		case "cat-file":
			catFileInput.Write(stdin)
		}
	}

	violations, _, err := newHistoryChecker(repo, cfg, historyOptions{decryptionOrder: sopsDecryptionOrder}).Check("db.enc.yaml")

	require.NoError(t, err)
	require.Len(t, violations, 1)
	assert.Equal(t, "db.yaml", violations[0].Source)
	assert.Equal(t, []string{"db.enc.yaml", "db.yaml"}, logged)
	for _, blob := range unrelatedBlobs {
		assert.NotContains(t, catFileInput.String(), blob)
	}
}

func TestIsRename(t *testing.T) {
	tests := []struct {
		name     string
		from, to string
		same     bool
	}{
		{name: "suffix_rule", from: "k8s/db.yaml", to: "k8s/db.enc.yaml", same: true},
		{name: "other_directory", from: "k8s/db.yaml", to: "secrets/db.enc.yaml", same: false},
		{name: "root_directory", from: "db.yaml", to: "./db.enc.yaml", same: true},
		{name: "extension_added", from: "clusters/kubeconfig", to: "clusters/kubeconfig.yaml", same: true},
		{name: "dotenv_variant", from: ".env.prod", to: "prod.env", same: true},
		{name: "sops_marker", from: "secrets.yaml", to: "secrets.sops.yaml", same: true},
		{name: "json_enc_suffix", from: "sa.json", to: "sa.json.enc", same: true},
		{name: "case", from: "DB.yaml", to: "db.enc.yaml", same: true},
		{name: "only_markers", from: ".env", to: ".env.enc", same: true},
		{name: "other_extension", from: "db.md", to: "db.enc.yaml", same: false},
		{name: "other_name", from: "docs/notes.md", to: "app.enc.yaml", same: false},
		{name: "binary_extension_kept", from: "tls.key", to: "tls.yaml", same: false},
		{name: "marker_against_name", from: ".env", to: "app.env", same: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			same := isRename(tt.from, tt.to)

			assert.Equal(t, tt.same, same, "%q -> %q, %q -> %q", tt.from, renameKey(tt.from), tt.to, renameKey(tt.to))
		})
	}
}

// TestCheckFilesWalksHistoryOnce checks that the history of every checked
// file and of the deletions that count for them is read with one git log,
// however many files there are, and that each file still gets its own result.
func TestCheckFilesWalksHistoryOnce(t *testing.T) {
	git := gitRepoIn(t)
	writeFile(t, ".sops.yaml", onlySecrets)
	files := []string{"secrets/a.yaml", "secrets/b.yaml", "secrets/c.yaml"}
	for _, file := range files {
		commitPlain(t, git, file, "token: "+file+"\n")
	}
	// A migration commit: d.yaml is renamed to d.enc.yaml and encrypted.
	commitPlain(t, git, "secrets/d.yaml", "token: d\n")
	git("rm", "-q", "--", "secrets/d.yaml")
	files = append(files, "secrets/d.enc.yaml")
	data, identity := encryptFixtureKey(t, formats.Yaml, []byte("token: x\n"), encryptionOptions{})
	useSopsKey(t, identity)
	for _, file := range files {
		writeFile(t, file, string(data))
		git("add", "--", file)
	}
	cfg, err := loadConfig(".sops.yaml")
	require.NoError(t, err)
	repo, err := openGitRepo()
	require.NoError(t, err)
	commands := map[string]int{}
	repo.trace = func(_ []byte, args []string) { commands[args[0]]++ }
	history := newHistoryChecker(repo, cfg, historyOptions{decryptionOrder: sopsDecryptionOrder})
	var stderr strings.Builder

	checkFiles(cfg, cliArgs{checkHistory: true, files: files}, history, &stderr)

	assert.Equal(t, 1, commands["log"])
	// One cat-file reads the history of every path; the others read the HEAD
	// versions of the staged deletions and, for the warning, of each file
	// encrypted whole whose content changed.
	assert.LessOrEqual(t, commands["cat-file"], 1+len(files))
	for _, file := range files {
		assert.Contains(t, stderr.String(), "warning: "+file+" was in plaintext")
	}
}

// TestCheckFilesReadsNoHistoryForPlaintext checks that a staged file in
// plaintext, which Check never compares, costs no history read: in a partial
// clone a missing old blob of it must not stop the run.
func TestCheckFilesReadsNoHistoryForPlaintext(t *testing.T) {
	git := gitRepoIn(t)
	writeFile(t, ".sops.yaml", secretsThenAll)
	commitPlain(t, git, "README.md", "old\n")
	commitPlain(t, git, "secrets/x.yaml", "token: old\n")
	writeFile(t, "README.md", "new\n")
	writeFile(t, "secrets/x.yaml", "token: new\n")
	git("add", "README.md", "secrets/x.yaml")
	cfg, err := loadConfig(".sops.yaml")
	require.NoError(t, err)
	repo, err := openGitRepo()
	require.NoError(t, err)
	commands := map[string]int{}
	repo.trace = func(_ []byte, args []string) { commands[args[0]]++ }
	history := newHistoryChecker(repo, cfg, historyOptions{decryptionOrder: sopsDecryptionOrder})
	var stderr strings.Builder

	code := checkFiles(cfg, cliArgs{checkHistory: true, files: []string{"README.md", "secrets/x.yaml"}}, history, &stderr)

	assert.Equal(t, exitViolations, code)
	assert.Equal(t, "secrets/x.yaml: file is not encrypted (rule 1 of .sops.yaml)\n", stderr.String())
	assert.Zero(t, commands["log"])
	assert.Zero(t, commands["cat-file"])
}
