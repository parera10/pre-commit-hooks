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

// violationKind is the way a file breaks what .sops.yaml demands.
type violationKind int

const (
	// kindNotEncrypted is a plaintext file that sops would encrypt.
	kindNotEncrypted violationKind = iota
	// kindHandEdited is a value or comment in clear inside an encrypted file,
	// according to the options stored in the file itself.
	kindHandEdited
	// kindNeedsReencrypt is a value or comment the current rule encrypts but the
	// file does not (the policy changed after the file was encrypted).
	kindNeedsReencrypt
	// kindContainsSecret is a plaintext file with a value the rule says to encrypt.
	kindContainsSecret
	// kindUnreadable is a file with sops' marks that no sops store can load.
	kindUnreadable
	// kindLeakedValue is an encrypted value or comment that a plaintext version
	// in git history already held.
	kindLeakedValue
	// kindLeakedContent is a file encrypted as a whole that is identical to a
	// plaintext version in git history.
	kindLeakedContent
)

// errUnwalkable replaces the errors of sops' stores and tree walk, which can
// quote a key or a value of the file (a non-string key is printed with %s).
var errUnwalkable = errors.New("sops cannot walk the file")

// violation is a problem found in a file. It never carries the content.
type violation struct {
	File    string
	Kind    violationKind
	Rule    int     // 1-based index of the creation rule
	Finding finding // zero for kindNotEncrypted and kindLeakedContent
	// Commit is the short commit of the plaintext version, for kindLeakedValue and kindLeakedContent.
	Commit string
	// Source is the path of the plaintext version, empty when it is File.
	Source string
}

// configError is a problem with .sops.yaml, not with the checked file.
type configError struct {
	Err error
}

func (e *configError) Error() string {
	return e.Err.Error()
}

func (e *configError) Unwrap() error {
	return e.Err
}

// checkFile checks file against the creation rule sops would use for it.
// Configuration problems are returned as *configError; I/O errors are not
// wrapped; a file sops cannot walk wraps errUnwalkable, without sops' error.
func checkFile(cfg *sopsConfig, file string, requireAll bool) ([]violation, error) {
	skip, err := neverChecked(cfg, file)
	if err != nil {
		return nil, err
	}
	if skip {
		return nil, nil
	}

	rule, err := cfg.RuleFor(file)
	if err != nil {
		return nil, &configError{Err: err}
	}
	if rule == nil {
		return nil, nil
	}
	if err := rule.Options.Validate(); err != nil {
		return nil, &configError{Err: fmt.Errorf("creation rule %d: %w", rule.Index, err)}
	}

	data, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}

	var violations []violation
	loaded, ok := loadEncrypted(file, data)
	switch {
	case ok:
		violations, err = checkEncrypted(file, data, loaded, rule)
	case hasSopsMarks(data) && mayBeSopsFile(file):
		// sops filestatus and sops decrypt fail on it too; read as plaintext,
		// a value added by hand would pass under the catch-all rule.
		violations = []violation{{File: file, Kind: kindUnreadable, Rule: rule.Index}}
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
func uniqueViolations(violations []violation) []violation {
	seen := make(map[violation]bool, len(violations))
	var unique []violation
	for _, v := range violations {
		if !seen[v] {
			seen[v] = true
			unique = append(unique, v)
		}
	}
	return unique
}

// neverChecked reports whether file is one the hook skips: the .sops.yaml in
// use, the root-level configuration files of git and pre-commit, and the
// .gitignore and .gitattributes of any directory. It is path-based: it reads
// nothing.
func neverChecked(cfg *sopsConfig, file string) (bool, error) {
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

// sameFile compares canonical paths: pre-commit passes relative ones, and a
// path may come through a linked directory.
func sameFile(a, b string) (bool, error) {
	canonicalA, err := canonicalPath(a)
	if err != nil {
		return false, err
	}
	canonicalB, err := canonicalPath(b)
	if err != nil {
		return false, err
	}
	return canonicalA == canonicalB, nil
}

// checkEncrypted looks for values in clear inside a sops-encrypted file:
// first by the options stored in the file (a), then by the current rule (b).
func checkEncrypted(file string, data []byte, loaded encryptedFile, rule *creationRule) ([]violation, error) {
	if !isStructured(loaded.Format) {
		return nil, nil
	}

	// Tree.Encrypt consumes the tree: (a) uses the tree already loaded and
	// (b) loads the file again.
	unwalkable := fmt.Errorf("%s: %w", file, errUnwalkable)
	tree := loaded.Tree
	handEdited, err := plaintextFindings(tree.Branches, optionsFromMetadata(tree.Metadata), spyOnlyPlaintext, loaded.Format)
	if err != nil {
		return nil, unwalkable
	}

	tree, err = storeFor(loaded.Format).LoadEncryptedFile(data)
	if err != nil {
		return nil, unwalkable
	}
	stale, err := plaintextFindings(tree.Branches, rule.Options.WithDefault(), spyOnlyPlaintext, loaded.Format)
	if err != nil {
		return nil, unwalkable
	}

	reported := make(map[finding]bool, len(handEdited))
	violations := make([]violation, 0, len(handEdited)+len(stale))
	for _, f := range handEdited {
		reported[f] = true
		violations = append(violations, violation{File: file, Kind: kindHandEdited, Rule: rule.Index, Finding: f})
	}
	for _, f := range stale {
		if !reported[f] {
			violations = append(violations, violation{File: file, Kind: kindNeedsReencrypt, Rule: rule.Index, Finding: f})
		}
	}
	return violations, nil
}

// checkPlaintext applies the rule to a file that is not encrypted.
func checkPlaintext(file string, data []byte, rule *creationRule, requireAll bool) ([]violation, error) {
	if rule.HasPathRegex() || requireAll {
		return []violation{{File: file, Kind: kindNotEncrypted, Rule: rule.Index}}, nil
	}

	format := formats.FormatForPath(file)
	if !rule.Options.SelectsWhatToEncrypt() || !isStructured(format) {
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
	findings, err := plaintextFindings(branches, rule.Options, spyEverything, format)
	if err != nil {
		// The rule options are already validated and the keys are strings, so
		// this is about the content (a number beyond int64): sops cannot walk
		// the file either. Skipping it could hide a secret, so it fails.
		return nil, fmt.Errorf("%s: %w", file, errUnwalkable)
	}

	violations := make([]violation, len(findings))
	for i, f := range findings {
		violations[i] = violation{File: file, Kind: kindContainsSecret, Rule: rule.Index, Finding: f}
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
