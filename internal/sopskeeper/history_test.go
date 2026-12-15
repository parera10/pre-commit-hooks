package sopskeeper

import (
	"fmt"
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
func stageEncrypted(t *testing.T, git func(...string), path, plain string, format formats.Format, opts Options) {
	t.Helper()
	data, identity := encryptFixtureKey(t, format, []byte(plain), opts)
	useSopsKey(t, identity)
	writeFile(t, path, string(data))
	git("add", "--", path)
}

// checkHistory runs the history check on file with the .sops.yaml and
// .sops-keeper.yaml of the working directory. The repository is opened here,
// after every t.Setenv of the test.
func checkHistory(t *testing.T, file string) ([]Violation, []Warning, error) {
	t.Helper()
	cfg, err := LoadConfig(".sops.yaml")
	require.NoError(t, err)
	ex, err := LoadExceptions(exceptionsFile)
	require.NoError(t, err)
	repo, err := openGitRepo()
	require.NoError(t, err)
	return newHistoryChecker(repo, cfg, false, ex).Check(file)
}

// historyStep is one check: the file and what it must report.
type historyStep struct {
	file       string
	violations []Violation
	warnings   []Warning
	err        error
}

func TestHistoryChecker(t *testing.T) {
	const file = "secrets/app.yaml"
	partial := Options{EncryptedRegex: "^token$"}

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
				stageEncrypted(t, git, file, plainSecrets, formats.Yaml, Options{})
				git("commit", "-q", "-m", "encrypted")
				stageEncrypted(t, git, file, "token: n3w\n", formats.Yaml, Options{})
				useSopsKey(t, "")
				return historyStep{file: file}
			},
		},
		{
			name: "first_commit",
			setup: func(t *testing.T, git func(...string)) historyStep {
				stageEncrypted(t, git, file, plainSecrets, formats.Yaml, Options{})
				useSopsKey(t, "")
				return historyStep{file: file}
			},
		},
		{
			name: "whole_identical",
			setup: func(t *testing.T, git func(...string)) historyStep {
				commit := commitPlain(t, git, file, plainSecrets)
				stageEncrypted(t, git, file, plainSecrets, formats.Yaml, Options{})
				return historyStep{file: file, violations: []Violation{
					{File: file, Kind: LeakedContent, Rule: 1, Commit: commit},
				}}
			},
		},
		{
			name: "root_commit_whatever_show_root_says",
			setup: func(t *testing.T, git func(...string)) historyStep {
				git("config", "log.showRoot", "false")
				commit := commitPlain(t, git, file, plainSecrets)
				stageEncrypted(t, git, file, plainSecrets, formats.Yaml, Options{})
				return historyStep{file: file, violations: []Violation{
					{File: file, Kind: LeakedContent, Rule: 1, Commit: commit},
				}}
			},
		},
		{
			name: "whole_changed_warns_on_transition",
			setup: func(t *testing.T, git func(...string)) historyStep {
				commit := commitPlain(t, git, file, plainSecrets)
				stageEncrypted(t, git, file, "token: n3w\nuser: app\n", formats.Yaml, Options{})
				return historyStep{file: file, warnings: []Warning{{File: file, Commit: commit}}}
			},
			then: func(t *testing.T, git func(...string)) historyStep {
				git("commit", "-q", "-m", "encrypted")
				stageEncrypted(t, git, file, "token: n3wer\nuser: app\n", formats.Yaml, Options{})
				return historyStep{file: file}
			},
		},
		{
			name: "partial_value_leaked",
			setup: func(t *testing.T, git func(...string)) historyStep {
				commit := commitPlain(t, git, file, plainSecrets)
				stageEncrypted(t, git, file, plainSecrets, formats.Yaml, partial)
				return historyStep{file: file, violations: []Violation{
					{File: file, Kind: LeakedValue, Rule: 1, Finding: Finding{Path: "token"}, Commit: commit},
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
				return historyStep{file: file, violations: []Violation{
					{File: file, Kind: LeakedValue, Rule: 1, Finding: Finding{Path: "token"}, Commit: commit},
				}}
			},
		},
		{
			name: "same_value_two_keys",
			setup: func(t *testing.T, git func(...string)) historyStep {
				commit := commitPlain(t, git, file, "token: s3cret\n")
				stageEncrypted(t, git, file, "token: s3cret\napi_token: s3cret\n", formats.Yaml,
					Options{EncryptedRegex: "token$"})
				return historyStep{file: file, violations: []Violation{
					{File: file, Kind: LeakedValue, Rule: 1, Finding: Finding{Path: "token"}, Commit: commit},
					{File: file, Kind: LeakedValue, Rule: 1, Finding: Finding{Path: "api_token"}, Commit: commit},
				}}
			},
		},
		{
			name: "list_items",
			setup: func(t *testing.T, git func(...string)) historyStep {
				const list = "tokens:\n  - s3cret\n  - 0th3r\n"
				commit := commitPlain(t, git, file, list)
				stageEncrypted(t, git, file, list, formats.Yaml, Options{EncryptedRegex: "^tokens$"})
				return historyStep{file: file, violations: []Violation{
					{File: file, Kind: LeakedValue, Rule: 1, Finding: Finding{Path: "tokens"}, Commit: commit},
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
				stageEncrypted(t, git, file, plainSecrets, formats.Yaml, Options{})
				return historyStep{file: file, violations: []Violation{
					{File: file, Kind: LeakedContent, Rule: 1, Commit: commit},
				}}
			},
		},
		{
			name: "deleted_in_same_commit",
			setup: func(t *testing.T, git func(...string)) historyStep {
				commit := commitPlain(t, git, "secrets/app.yaml", plainSecrets)
				git("rm", "-q", "--", "secrets/app.yaml")
				stageEncrypted(t, git, "secrets/app.enc.yaml", plainSecrets, formats.Yaml, Options{})
				return historyStep{file: "secrets/app.enc.yaml", violations: []Violation{
					{File: "secrets/app.enc.yaml", Kind: LeakedContent, Rule: 1, Commit: commit, Source: "secrets/app.yaml"},
				}}
			},
		},
		{
			name: "deleted_path_with_space",
			setup: func(t *testing.T, git func(...string)) historyStep {
				commit := commitPlain(t, git, "secrets/old app.yaml", plainSecrets)
				git("rm", "-q", "--", "secrets/old app.yaml")
				stageEncrypted(t, git, "secrets/app.enc.yaml", plainSecrets, formats.Yaml, Options{})
				return historyStep{file: "secrets/app.enc.yaml", violations: []Violation{
					{File: "secrets/app.enc.yaml", Kind: LeakedContent, Rule: 1, Commit: commit, Source: "secrets/old app.yaml"},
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
				stageEncrypted(t, git, file, plainSecrets, formats.Yaml, Options{})
				return historyStep{file: file, violations: []Violation{
					{File: file, Kind: LeakedContent, Rule: 1, Commit: commit},
				}}
			},
		},
		{
			// The catch-all rule does not require encrypting README.md, but its
			// content, at the path of the new encrypted file, would have to be
			// encrypted: it is the plaintext side of a rename.
			name:       "deleted_without_rule_into_new_file",
			sopsConfig: secretsThenAll,
			setup: func(t *testing.T, git func(...string)) historyStep {
				commit := commitPlain(t, git, "README.md", "s3cret")
				git("rm", "-q", "--", "README.md")
				stageEncrypted(t, git, "secrets/app.bin", "s3cret", formats.Binary, Options{})
				return historyStep{file: "secrets/app.bin", violations: []Violation{
					{File: "secrets/app.bin", Kind: LeakedContent, Rule: 1, Commit: commit, Source: "README.md"},
				}}
			},
		},
		{
			// A file encrypted before this commit is no rename target: a
			// deletion its own rule does not require encrypting is not used.
			name:       "deleted_without_rule_into_existing_file",
			sopsConfig: secretsThenAll,
			setup: func(t *testing.T, git func(...string)) historyStep {
				commitPlain(t, git, "README.md", "s3cret")
				stageEncrypted(t, git, "secrets/app.bin", "0ld", formats.Binary, Options{})
				git("commit", "-q", "-m", "encrypted")
				git("rm", "-q", "--", "README.md")
				stageEncrypted(t, git, "secrets/app.bin", "s3cret", formats.Binary, Options{})
				useSopsKey(t, "")
				return historyStep{file: "secrets/app.bin"}
			},
		},
		{
			// Issue #3: a single suffix rule never covers the plaintext name.
			name:       "renamed_into_suffix_rule",
			sopsConfig: "creation_rules:\n  - path_regex: '\\.enc\\.yaml$'\n",
			setup: func(t *testing.T, git func(...string)) historyStep {
				commit := commitPlain(t, git, "k8s/db.yaml", plainSecrets)
				git("rm", "-q", "--", "k8s/db.yaml")
				stageEncrypted(t, git, "k8s/db.enc.yaml", plainSecrets, formats.Yaml, partial)
				return historyStep{file: "k8s/db.enc.yaml", violations: []Violation{
					{File: "k8s/db.enc.yaml", Kind: LeakedValue, Rule: 1, Finding: Finding{Path: "token"}, Commit: commit, Source: "k8s/db.yaml"},
				}}
			},
		},
		{
			// The rule of the new file selects what to encrypt and the deleted
			// file holds nothing it selects: it would not have to be encrypted
			// there, so it is not compared.
			name:       "deleted_without_rule_not_required_by_new_file_rule",
			sopsConfig: "creation_rules:\n  - encrypted_regex: '^token$'\n",
			setup: func(t *testing.T, git func(...string)) historyStep {
				commitPlain(t, git, "notes.yaml", "user: s3cret\n")
				git("rm", "-q", "--", "notes.yaml")
				stageEncrypted(t, git, "app.yaml", "token: s3cret\n", formats.Yaml, partial)
				useSopsKey(t, "")
				return historyStep{file: "app.yaml"}
			},
		},
		{
			// Issue #4: the kind of the deleted file comes from its name, the
			// kind of the encrypted file from its content; neither filters.
			name: "renamed_from_binary_name_to_structured",
			setup: func(t *testing.T, git func(...string)) historyStep {
				commit := commitPlain(t, git, "secrets/kubeconfig", plainSecrets)
				git("rm", "-q", "--", "secrets/kubeconfig")
				stageEncrypted(t, git, "secrets/kubeconfig.yaml", plainSecrets, formats.Yaml, Options{})
				return historyStep{file: "secrets/kubeconfig.yaml", violations: []Violation{
					{File: "secrets/kubeconfig.yaml", Kind: LeakedContent, Rule: 1, Commit: commit, Source: "secrets/kubeconfig"},
				}}
			},
		},
		{
			// The deleted YAML file holds the bytes of the binary one.
			name: "deleted_other_kind",
			setup: func(t *testing.T, git func(...string)) historyStep {
				commit := commitPlain(t, git, "secrets/app.yaml", plainSecrets)
				git("rm", "-q", "--", "secrets/app.yaml")
				stageEncrypted(t, git, "secrets/app.bin", plainSecrets, formats.Binary, Options{})
				return historyStep{file: "secrets/app.bin", violations: []Violation{
					{File: "secrets/app.bin", Kind: LeakedContent, Rule: 1, Commit: commit, Source: "secrets/app.yaml"},
				}}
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
				stageEncrypted(t, git, file, plainSecrets, formats.Yaml, Options{})
				git("commit", "-q", "-m", "encrypted")
				git("mv", "--", file, "secrets/app.enc.yaml")
				return historyStep{file: "secrets/app.enc.yaml"}
			},
		},
		{
			name: "hand_edited_still_compared",
			setup: func(t *testing.T, git func(...string)) historyStep {
				commit := commitPlain(t, git, file, plainSecrets)
				data, identity := encryptFixtureKey(t, formats.Yaml, []byte(plainSecrets), Options{})
				useSopsKey(t, identity)
				writeFile(t, file, string(replaceNthEncrypted(t, data, 1, "app")))
				git("add", "--", file)
				return historyStep{file: file, violations: []Violation{
					{File: file, Kind: LeakedContent, Rule: 1, Commit: commit},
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
				stageEncrypted(t, git, file, plainSecrets, formats.Yaml, Options{})
				return historyStep{file: file}
			},
			then: func(t *testing.T, git func(...string)) historyStep {
				stageEncrypted(t, git, file, "token: n3w\nuser: app\n", formats.Yaml, Options{})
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
				return historyStep{file: file, violations: []Violation{
					{File: file, Kind: LeakedValue, Rule: 1, Finding: Finding{Path: "token"}, Commit: commit},
				}}
			},
		},
		{
			name: "missing_key",
			setup: func(t *testing.T, git func(...string)) historyStep {
				commitPlain(t, git, file, plainSecrets)
				stageEncrypted(t, git, file, plainSecrets, formats.Yaml, Options{})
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
		writeFile(t, path, string(encryptFixture(t, formats.Yaml, []byte("token: x\n"), Options{})))
		ruled = append(ruled, path)
	}
	git("add", ".")
	git("commit", "-q", "-m", "files")
	heads := make([]string, len(ruled))
	for i, path := range ruled {
		heads[i] = gitOutput(t, "rev-parse", "HEAD:"+path)
	}
	git("rm", "-q", "-r", "docs", "secrets")

	cfg, err := LoadConfig(".sops.yaml")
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

	deletions, err := newHistoryChecker(repo, cfg, false, Exceptions{}).findDeletedCandidates()

	require.NoError(t, err)
	assert.Empty(t, deletions.required) // every HEAD version is encrypted
	assert.Equal(t, []string{"diff", "cat-file"}, commands)
	assert.ElementsMatch(t, heads, strings.Fields(catFileInput))
}
