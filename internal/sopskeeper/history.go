package sopskeeper

import (
	"fmt"
	"os"

	"github.com/getsops/sops/v3/cmd/sops/formats"
)

// Warning is a file encrypted as a whole that differs from every plaintext
// version, in the commit where it stops being plaintext: a credential it held
// may be unchanged. Commit and Source name the newest plaintext version;
// Source is empty when it is File.
type Warning struct{ File, Commit, Source string }

// historyChecker compares staged encrypted files with their plaintext
// versions in git history.
type historyChecker struct {
	repo       *gitRepo
	cfg        *Config
	requireAll bool
	ex         Exceptions

	// deleted holds the staged deletions that count as plaintext versions of
	// other files, computed by the first Check.
	deleted     []deletedCandidate
	deletedErr  error
	deletedDone bool
}

// deletedCandidate is a file the index deletes, whose HEAD version is
// plaintext and would have to be encrypted.
type deletedCandidate struct {
	structured bool
	// versions have no Format: they are parsed in the format of the file they
	// are compared with.
	versions []plainVersion
}

func newHistoryChecker(repo *gitRepo, cfg *Config, requireAll bool, ex Exceptions) *historyChecker {
	return &historyChecker{repo: repo, cfg: cfg, requireAll: requireAll, ex: ex}
}

// Check compares file with its plaintext versions: those of its own path in
// every ref and those of the staged deletions of the same kind (structured or
// binary). The file is decrypted only when there is at least one and the
// exceptions do not cover the whole file. Matches they cover are dropped.
func (h *historyChecker) Check(file string) ([]Violation, []Warning, error) {
	rule, err := ruleOf(h.cfg, file)
	if err != nil {
		return nil, nil, err
	}
	// An entry without key covers every match and the warning: nothing could
	// be reported, so the file is not decrypted.
	if rule == nil || h.ex.AllowsFile(file) {
		return nil, nil, nil
	}
	data, err := os.ReadFile(file)
	if err != nil {
		return nil, nil, err
	}
	loaded, ok := LoadEncrypted(file, data)
	if !ok {
		return nil, nil, nil
	}

	versions, err := h.plainVersions(file)
	if err != nil {
		return nil, nil, err
	}
	deleted, err := h.deletedCandidates()
	if err != nil {
		return nil, nil, err
	}
	usesDeleted := false
	for _, c := range deleted {
		if c.structured == IsStructured(loaded.Format) {
			usesDeleted = true
			versions = append(versions, c.versions...)
		}
	}
	if len(versions) == 0 {
		return nil, nil, nil
	}
	// Every version is parsed as the checked file is: a version in another
	// format could never match it.
	for i := range versions {
		versions[i].Format = loaded.Format
	}

	decrypted, err := decryptFile(file, loaded)
	if err != nil {
		return nil, nil, err
	}

	if decrypted.Whole {
		return h.checkWhole(file, rule, decrypted, versions, usesDeleted)
	}
	var violations []Violation
	for _, l := range partialLeaks(decrypted, versions) {
		if h.ex.Allows(file, l.Secret.Path) {
			continue
		}
		violations = append(violations, Violation{
			File:    file,
			Kind:    LeakedValue,
			Rule:    rule.Index,
			Finding: Finding{Path: l.Secret.Path, Comment: l.Secret.Comment},
			Commit:  l.Version.Commit,
			Source:  sourceOf(file, l.Version),
		})
	}
	return uniqueViolations(violations), nil, nil
}

// checkWhole compares a file encrypted as a whole. A difference warns only in
// the commit where the file stops being plaintext, or else every later edit
// would warn forever.
func (h *historyChecker) checkWhole(file string, rule *Rule, d decryptedFile, versions []plainVersion, usesDeleted bool) ([]Violation, []Warning, error) {
	if v, ok := wholeMatch(d, versions); ok {
		return []Violation{{
			File: file, Kind: LeakedContent, Rule: rule.Index,
			Commit: v.Commit, Source: sourceOf(file, v),
		}}, nil, nil
	}
	transition := usesDeleted
	if !transition {
		var err error
		transition, err = h.plaintextAtHead(file)
		if err != nil {
			return nil, nil, err
		}
	}
	if !transition {
		return nil, nil, nil
	}
	first := versions[0]
	return nil, []Warning{{File: file, Commit: first.Commit, Source: sourceOf(file, first)}}, nil
}

// plaintextAtHead reports whether the HEAD version of file is missing or
// plaintext.
func (h *historyChecker) plaintextAtHead(file string) (bool, error) {
	blob, ok, err := h.repo.headBlob(file)
	if err != nil || !ok {
		return !ok, err
	}
	contents, err := h.repo.readBlobs([]string{blob})
	if err != nil {
		return false, err
	}
	return isPlaintext(file, contents[blob]), nil
}

// plainVersions returns the plaintext versions of path in every ref, newest
// first, without a Format.
func (h *historyChecker) plainVersions(path string) ([]plainVersion, error) {
	blobs, err := h.repo.pathVersions(path)
	if err != nil {
		return nil, err
	}
	hashes := make([]string, len(blobs))
	for i, b := range blobs {
		hashes[i] = b.Blob
	}
	contents, err := h.repo.readBlobs(hashes)
	if err != nil {
		return nil, err
	}
	var versions []plainVersion
	for _, b := range blobs {
		if data := contents[b.Blob]; isPlaintext(path, data) {
			versions = append(versions, plainVersion{Path: path, Commit: shortCommit(b.Commit), Data: data})
		}
	}
	return versions, nil
}

// deletedCandidates returns, once per checker, the staged deletions whose
// HEAD version is plaintext and would have to be encrypted, with their
// plaintext versions: encrypting and renaming in one commit is no rename to
// git, because the contents share nothing.
func (h *historyChecker) deletedCandidates() ([]deletedCandidate, error) {
	if h.deletedDone {
		return h.deleted, h.deletedErr
	}
	h.deletedDone = true
	h.deleted, h.deletedErr = h.findDeletedCandidates()
	return h.deleted, h.deletedErr
}

func (h *historyChecker) findDeletedCandidates() ([]deletedCandidate, error) {
	deletions, err := h.repo.stagedDeletions()
	if err != nil {
		return nil, err
	}
	// The path rules most deletions out; the HEAD versions of the others are
	// read together, so the cost does not grow with the number of deletions.
	var ruled []stagedDeletion
	var rules []*Rule
	for _, d := range deletions {
		rule, err := ruleOf(h.cfg, d.Path)
		if err != nil {
			return nil, err
		}
		if rule != nil {
			ruled = append(ruled, d)
			rules = append(rules, rule)
		}
	}
	blobs := make([]string, len(ruled))
	for i, d := range ruled {
		blobs[i] = d.Blob
	}
	contents, err := h.repo.readBlobs(blobs)
	if err != nil {
		return nil, err
	}
	var candidates []deletedCandidate
	for i, d := range ruled {
		required, err := requiresEncryption(d.Path, contents[d.Blob], rules[i], h.requireAll)
		if err != nil {
			return nil, err
		}
		if !required {
			continue
		}
		versions, err := h.plainVersions(d.Path)
		if err != nil {
			return nil, err
		}
		candidates = append(candidates, deletedCandidate{
			structured: IsStructured(formats.FormatForPath(d.Path)),
			versions:   versions,
		})
	}
	return candidates, nil
}

// ruleOf returns the rule of path, or nil when it has none or is a file the
// hook never checks. It only looks at the path.
func ruleOf(cfg *Config, path string) (*Rule, error) {
	skip, err := neverChecked(cfg, path)
	if err != nil || skip {
		return nil, err
	}
	rule, err := cfg.RuleFor(path)
	if err != nil {
		return nil, &ConfigError{Err: err}
	}
	return rule, nil
}

// requiresEncryption reports whether the existing checks would report data,
// as the content of path under rule, as NotEncrypted or ContainsSecret: data
// is plaintext and rule requires encrypting it.
func requiresEncryption(path string, data []byte, rule *Rule, requireAll bool) (bool, error) {
	if !isPlaintext(path, data) {
		return false, nil
	}
	if err := rule.Options.Validate(); err != nil {
		return false, &ConfigError{Err: fmt.Errorf("creation rule %d: %w", rule.Index, err)}
	}
	violations, err := checkPlaintext(path, data, rule, requireAll)
	if err != nil {
		return false, err
	}
	for _, v := range violations {
		if v.Kind == NotEncrypted || v.Kind == ContainsSecret {
			return true, nil
		}
	}
	return false, nil
}

// isPlaintext reports whether data, as the content of path, is neither
// encrypted nor a broken encrypted file.
func isPlaintext(path string, data []byte) bool {
	_, encrypted := LoadEncrypted(path, data)
	return !encrypted && !HasSopsMarks(data)
}

// sourceOf returns the path of v when it is not file.
func sourceOf(file string, v plainVersion) string {
	if v.Path == file {
		return ""
	}
	return v.Path
}

// shortCommit returns the first 7 characters of a commit hash.
func shortCommit(commit string) string {
	return commit[:min(len(commit), 7)]
}
