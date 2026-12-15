package sopskeeper

import (
	"fmt"
	"os"
	"sync"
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

	// deletions sorts the staged deletions, once, on the first Check.
	deletions func() (sortedDeletions, error)
	// otherCandidates reads the deletions of sortedDeletions.others, once,
	// on the first Check of a file that is new in this commit.
	otherCandidates func() ([]*deletedCandidate, error)
}

// sortedDeletions are the files the index deletes, sorted by their own rule.
type sortedDeletions struct {
	// required are the candidates whose HEAD version is plaintext and that
	// their own rule requires encrypting: they count for every checked file.
	required []*deletedCandidate
	// others are the rest, except the files the hook never checks. Their HEAD
	// version is not read until a file new in this commit needs them.
	others []stagedDeletion
}

// deletedCandidate is a file the index deletes, whose HEAD version is
// plaintext.
type deletedCandidate struct {
	// head is the HEAD version.
	head []byte
	// versions returns, once, its plaintext versions in every ref. They have
	// no Format: they are parsed in the format of the file they are compared
	// with.
	versions func() ([]plainVersion, error)
}

func newHistoryChecker(repo *gitRepo, cfg *Config, requireAll bool, ex Exceptions) *historyChecker {
	h := &historyChecker{repo: repo, cfg: cfg, requireAll: requireAll, ex: ex}
	h.deletions = sync.OnceValues(h.findDeletedCandidates)
	h.otherCandidates = sync.OnceValues(h.readOtherCandidates)
	return h
}

// newCandidate returns the candidate of d, whose HEAD version is head.
func (h *historyChecker) newCandidate(d stagedDeletion, head []byte) *deletedCandidate {
	return &deletedCandidate{
		head:     head,
		versions: sync.OnceValues(func() ([]plainVersion, error) { return h.plainVersions(d.Path) }),
	}
}

// Check compares file with its plaintext versions: those of its own path in
// every ref and those of the staged deletions that count for it (see
// deletedVersions). The file is decrypted only when there is at least one and
// the exceptions do not cover the whole file. Matches they cover are dropped.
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
	deleted, err := h.deletedVersions(file, rule)
	if err != nil {
		return nil, nil, err
	}
	usesDeleted := len(deleted) > 0
	versions = append(versions, deleted...)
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

// deletedVersions returns the plaintext versions of the staged deletions that
// count for file, whose rule is rule: encrypting and renaming in one commit is
// no rename to git, because the contents share nothing. A deletion counts when
// its own rule requires encrypting its HEAD version, or, if file is new in
// this commit (the other side of a rename), when its HEAD version would have
// to be encrypted at the path of file. The kind of either file (structured or
// binary) does not matter: every version is parsed as file is.
func (h *historyChecker) deletedVersions(file string, rule *Rule) ([]plainVersion, error) {
	deletions, err := h.deletions()
	if err != nil {
		return nil, err
	}
	var versions []plainVersion
	add := func(c *deletedCandidate) error {
		v, err := c.versions()
		versions = append(versions, v...)
		return err
	}
	for _, c := range deletions.required {
		if err := add(c); err != nil {
			return nil, err
		}
	}
	if len(deletions.others) == 0 {
		return versions, nil
	}
	_, atHead, err := h.repo.headBlob(file)
	if err != nil {
		return nil, err
	}
	if atHead {
		return versions, nil
	}
	others, err := h.otherCandidates()
	if err != nil {
		return nil, err
	}
	for _, c := range others {
		required, err := requiresEncryption(file, c.head, rule, h.requireAll)
		if err != nil {
			return nil, err
		}
		if !required {
			continue
		}
		if err := add(c); err != nil {
			return nil, err
		}
	}
	return versions, nil
}

// findDeletedCandidates sorts the staged deletions by their own rule. The path
// rules most deletions out of required; the HEAD versions of the rest of them
// are read together, so the cost does not grow with the number of deletions.
func (h *historyChecker) findDeletedCandidates() (sortedDeletions, error) {
	deletions, err := h.repo.stagedDeletions()
	if err != nil {
		return sortedDeletions{}, err
	}
	var sorted sortedDeletions
	var ruled []stagedDeletion
	var rules []*Rule
	for _, d := range deletions {
		skip, err := neverChecked(h.cfg, d.Path)
		if err != nil {
			return sortedDeletions{}, err
		}
		if skip {
			continue
		}
		rule, err := ruleOf(h.cfg, d.Path)
		if err != nil {
			return sortedDeletions{}, err
		}
		if rule == nil {
			sorted.others = append(sorted.others, d)
			continue
		}
		ruled = append(ruled, d)
		rules = append(rules, rule)
	}
	contents, err := h.repo.readBlobs(blobsOfDeletions(ruled))
	if err != nil {
		return sortedDeletions{}, err
	}
	for i, d := range ruled {
		required, err := requiresEncryption(d.Path, contents[d.Blob], rules[i], h.requireAll)
		if err != nil {
			return sortedDeletions{}, err
		}
		if required {
			sorted.required = append(sorted.required, h.newCandidate(d, contents[d.Blob]))
		} else {
			sorted.others = append(sorted.others, d)
		}
	}
	return sorted, nil
}

// readOtherCandidates reads the HEAD versions of the deletions not required
// by their own rule, together, and keeps the plaintext ones.
func (h *historyChecker) readOtherCandidates() ([]*deletedCandidate, error) {
	deletions, err := h.deletions()
	if err != nil {
		return nil, err
	}
	contents, err := h.repo.readBlobs(blobsOfDeletions(deletions.others))
	if err != nil {
		return nil, err
	}
	var candidates []*deletedCandidate
	for _, d := range deletions.others {
		if head := contents[d.Blob]; isPlaintext(d.Path, head) {
			candidates = append(candidates, h.newCandidate(d, head))
		}
	}
	return candidates, nil
}

// blobsOfDeletions returns the HEAD blob of every deletion, in order.
func blobsOfDeletions(deletions []stagedDeletion) []string {
	blobs := make([]string, len(deletions))
	for i, d := range deletions {
		blobs[i] = d.Blob
	}
	return blobs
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
