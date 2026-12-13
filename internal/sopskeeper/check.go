package sopskeeper

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/getsops/sops/v3"
	"github.com/getsops/sops/v3/cmd/sops/formats"
)

// Kind is the way a file breaks what .sops.yaml demands.
type Kind int

const (
	// NotEncrypted is a plaintext file that sops would encrypt.
	NotEncrypted Kind = iota
	// HandEdited is a value or comment in clear inside an encrypted file,
	// according to the options stored in the file itself.
	HandEdited
	// NeedsReencrypt is a value or comment the current rule encrypts but the
	// file does not (the policy changed after the file was encrypted).
	NeedsReencrypt
	// ContainsSecret is a plaintext file with a value the rule says to encrypt.
	ContainsSecret
	// Unreadable is a file with sops' marks that no sops store can load.
	Unreadable
	// LeakedValue is an encrypted value or comment that a plaintext version
	// in git history already held.
	LeakedValue
	// LeakedContent is a file encrypted as a whole that is identical to a
	// plaintext version in git history.
	LeakedContent
)

// errUnwalkable replaces the errors of sops' stores and tree walk, which can
// quote a key or a value of the file (a non-string key is printed with %s).
var errUnwalkable = errors.New("sops cannot walk the file")

// Violation is a problem found in a file. It never carries the content.
type Violation struct {
	File    string
	Kind    Kind
	Rule    int     // 1-based index of the creation rule
	Finding Finding // zero for NotEncrypted and LeakedContent
	// Commit is the short commit of the plaintext version, for the Leaked kinds.
	Commit string
	// Source is the path of the plaintext version, empty when it is File.
	Source string
}

// ConfigError is a problem with .sops.yaml, not with the checked file.
type ConfigError struct {
	Err error
}

func (e *ConfigError) Error() string {
	return e.Err.Error()
}

func (e *ConfigError) Unwrap() error {
	return e.Err
}

// CheckFile checks file against the creation rule sops would use for it.
// Configuration problems are returned as *ConfigError; I/O errors are not
// wrapped; a file sops cannot walk wraps errUnwalkable, without sops' error.
func CheckFile(cfg *Config, file string, requireAll bool) ([]Violation, error) {
	skip, err := neverChecked(cfg, file)
	if err != nil {
		return nil, err
	}
	if skip {
		return nil, nil
	}

	rule, err := cfg.RuleFor(file)
	if err != nil {
		return nil, &ConfigError{Err: err}
	}
	if rule == nil {
		return nil, nil
	}
	if err := rule.Options.Validate(); err != nil {
		return nil, &ConfigError{Err: fmt.Errorf("creation rule %d: %w", rule.Index, err)}
	}

	data, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}

	var violations []Violation
	loaded, ok := LoadEncrypted(file, data)
	switch {
	case ok:
		violations, err = checkEncrypted(file, data, loaded, rule)
	case HasSopsMarks(data) && mayBeSopsFile(file):
		// sops filestatus and sops decrypt fail on it too; read as plaintext,
		// a value added by hand would pass under the catch-all rule.
		violations = []Violation{{File: file, Kind: Unreadable, Rule: rule.Index}}
	default:
		violations, err = checkPlaintext(file, data, rule, requireAll)
	}
	if err != nil {
		return nil, err
	}
	return uniqueViolations(violations), nil
}

// uniqueViolations drops repeated violations and keeps the first of each, in
// order: the items of a list share their key path, so two plaintext items
// would print the same line twice.
func uniqueViolations(violations []Violation) []Violation {
	seen := make(map[Violation]bool, len(violations))
	unique := violations[:0]
	for _, v := range violations {
		if !seen[v] {
			seen[v] = true
			unique = append(unique, v)
		}
	}
	return unique
}

// rootOnlyNeverChecked are configuration files of git, pre-commit and this hook
// that are only meaningful at the repository root, where pre-commit runs.
var rootOnlyNeverChecked = []string{
	".sops-keeper.yaml",
	".pre-commit-config.yaml",
	".gitmodules",
	".mailmap",
	".git-blame-ignore-revs",
}

// neverCheckedAnywhere are configuration files of git that exist in any
// directory.
var neverCheckedAnywhere = []string{".gitignore", ".gitattributes"}

// neverChecked reports whether file is one the hook skips: the .sops.yaml in
// use, the root-level configuration files of git and pre-commit, and the
// .gitignore and .gitattributes of any directory. It is path-based: it reads
// nothing.
func neverChecked(cfg *Config, file string) (bool, error) {
	if slices.Contains(neverCheckedAnywhere, filepath.Base(file)) {
		return true, nil
	}
	for _, name := range append([]string{cfg.Path}, rootOnlyNeverChecked...) {
		same, err := sameFile(name, file)
		if err != nil || same {
			return same, err
		}
	}
	return false, nil
}

// sameFile compares absolute, cleaned paths: pre-commit passes relative ones.
func sameFile(a, b string) (bool, error) {
	absA, err := filepath.Abs(a)
	if err != nil {
		return false, err
	}
	absB, err := filepath.Abs(b)
	if err != nil {
		return false, err
	}
	return filepath.Clean(absA) == filepath.Clean(absB), nil
}

// checkEncrypted looks for values in clear inside a sops-encrypted file:
// first by the options stored in the file (a), then by the current rule (b).
func checkEncrypted(file string, data []byte, loaded Loaded, rule *Rule) ([]Violation, error) {
	if !IsStructured(loaded.Format) {
		return nil, nil
	}

	// Tree.Encrypt consumes the tree: (a) uses the tree already loaded and
	// (b) loads the file again.
	unwalkable := fmt.Errorf("%s: %w", file, errUnwalkable)
	tree := loaded.Tree
	handEdited, err := PlaintextFindings(tree.Branches, OptionsFromMetadata(tree.Metadata), OnlyPlaintext, loaded.Format)
	if err != nil {
		return nil, unwalkable
	}

	tree, err = storeFor(loaded.Format).LoadEncryptedFile(data)
	if err != nil {
		return nil, unwalkable
	}
	stale, err := PlaintextFindings(tree.Branches, rule.Options.WithDefault(), OnlyPlaintext, loaded.Format)
	if err != nil {
		return nil, unwalkable
	}

	reported := make(map[Finding]bool, len(handEdited))
	violations := make([]Violation, 0, len(handEdited)+len(stale))
	for _, f := range handEdited {
		reported[f] = true
		violations = append(violations, Violation{File: file, Kind: HandEdited, Rule: rule.Index, Finding: f})
	}
	for _, f := range stale {
		if !reported[f] {
			violations = append(violations, Violation{File: file, Kind: NeedsReencrypt, Rule: rule.Index, Finding: f})
		}
	}
	return violations, nil
}

// checkPlaintext applies the rule to a file that is not encrypted.
func checkPlaintext(file string, data []byte, rule *Rule, requireAll bool) ([]Violation, error) {
	if rule.HasPathRegex() || requireAll {
		return []Violation{{File: file, Kind: NotEncrypted, Rule: rule.Index}}, nil
	}

	format := formats.FormatForPath(file)
	if !rule.Options.SelectsWhatToEncrypt() || !IsStructured(format) {
		return nil, nil
	}

	branches, err := storeFor(format).LoadPlainFile(data)
	if err != nil {
		// Not valid in its format (a Helm template, for one): nothing to scan.
		return nil, nil
	}
	for _, branch := range branches {
		stringifyKeys(branch)
	}
	findings, err := PlaintextFindings(branches, rule.Options, Everything, format)
	if err != nil {
		// The rule options are already validated and the keys are strings, so
		// this is about the content (a number beyond int64): sops cannot walk
		// the file either. Skipping it could hide a secret, so it fails.
		return nil, fmt.Errorf("%s: %w", file, errUnwalkable)
	}

	violations := make([]Violation, len(findings))
	for i, f := range findings {
		violations[i] = Violation{File: file, Kind: ContainsSecret, Rule: rule.Index, Finding: f}
	}
	return violations, nil
}

// stringifyKeys turns the scalar keys that are not strings (404, true) into
// their text, in place and recursively, so sops' rules are judged on the
// string path instead of failing the walk. sops' walk rejects such keys, but a
// plaintext file is never walked by sops until it is encrypted, so one
// integer key must not hide a secret elsewhere in the file. Composite keys are
// left as they are: their text would put a value in the printed path.
func stringifyKeys(branch sops.TreeBranch) {
	for i, item := range branch {
		switch key := item.Key.(type) {
		case int, uint64, float64, bool, time.Time, nil:
			branch[i].Key = fmt.Sprint(key)
		}
		stringifyValueKeys(item.Value)
	}
}

// stringifyValueKeys applies stringifyKeys to the branches inside value.
func stringifyValueKeys(value any) {
	switch v := value.(type) {
	case sops.TreeBranch:
		stringifyKeys(v)
	case []any:
		for _, item := range v {
			stringifyValueKeys(item)
		}
	}
}
