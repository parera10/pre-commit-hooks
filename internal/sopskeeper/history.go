package sopskeeper

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/getsops/sops/v3"
	"github.com/getsops/sops/v3/cmd/sops/formats"
)

// sopsNameParts are the parts of a file name that only say how sops reads or
// marks it: they do not name the file.
var sopsNameParts = []string{"yaml", "yml", "json", "env", "ini", "enc", "sops"}

// shortCommitLength is the length of the commit hashes the hook prints, as
// git log --oneline prints them.
const shortCommitLength = 7

// warning is a file encrypted as a whole that differs from every plaintext
// version, in the commit where it stops being plaintext: a credential it held
// may be unchanged. Commit and Source name the newest plaintext version;
// Source is empty when it is File.
type warning struct{ File, Commit, Source string }

// historyChecker compares staged encrypted files with their plaintext
// versions in git history.
type historyChecker struct {
	repo *gitRepo
	cfg  *sopsConfig
	historyOptions
	// versions holds the plaintext versions of each path read so far.
	versions map[string][]plainVersion

	// deleted holds the staged deletions, read by the first Check.
	deleted     []*deletedCandidate
	deletedErr  error
	deletedDone bool
}

// historyOptions are the settings of a historyChecker.
type historyOptions struct {
	// requireAll is --require-all.
	requireAll bool
	// exceptions are the accepted matches of .sops-keeper.yaml.
	exceptions historyExceptions
	// decryptionOrder is the order of key types to decrypt with.
	decryptionOrder []string
}

func newHistoryChecker(repo *gitRepo, cfg *sopsConfig, opts historyOptions) *historyChecker {
	return &historyChecker{repo: repo, cfg: cfg, historyOptions: opts}
}

// Check compares file with its plaintext versions: those of its own path in
// every ref and those of the staged deletions that count for it (see
// deletedVersions). The file is decrypted only when there is at least one and
// the exceptions do not cover the whole file. Matches they cover are dropped.
func (h *historyChecker) Check(file string) ([]violation, []warning, error) {
	rule, err := ruleOf(h.cfg, file)
	if err != nil {
		return nil, nil, err
	}
	// An entry without key covers every match and the warning: nothing could
	// be reported, so the file is not decrypted.
	if rule == nil || h.exceptions.AllowsFile(file) {
		return nil, nil, nil
	}
	data, err := os.ReadFile(file)
	if err != nil {
		return nil, nil, err
	}
	loaded, ok := loadEncrypted(file, data)
	if !ok {
		return nil, nil, nil
	}

	versions, err := h.plainVersions(file)
	if err != nil {
		return nil, nil, err
	}
	deletedVers, err := h.deletedVersions(file, loaded.Format)
	if err != nil {
		return nil, nil, err
	}
	usesDeleted := len(deletedVers) > 0
	versions = append(versions, deletedVers...)
	if len(versions) == 0 {
		return nil, nil, nil
	}
	// Every version is parsed as the checked file is: a version in another
	// format could never match it.
	for i := range versions {
		versions[i].Format = loaded.Format
	}

	decrypted, err := decryptFile(file, loaded, h.decryptionOrder)
	if err != nil {
		return nil, nil, err
	}

	if decrypted.Whole {
		return h.checkWhole(file, rule, decrypted, versions, usesDeleted)
	}
	var violations []violation
	for _, l := range partialLeaks(decrypted, versions) {
		if h.exceptions.Allows(file, l.Secret.Path) {
			continue
		}
		violations = append(violations, violation{
			File:    file,
			Kind:    kindLeakedValue,
			Rule:    rule.Index,
			Finding: finding{Path: l.Secret.Path, Comment: l.Secret.Comment},
			Commit:  l.Version.Commit,
			Source:  sourceOf(file, l.Version),
		})
	}
	return uniqueViolations(violations), nil, nil
}

// checkWhole compares a file encrypted as a whole. A difference warns only in
// the commit where the file stops being plaintext, or else every later edit
// would warn forever.
func (h *historyChecker) checkWhole(
	file string,
	rule *creationRule,
	d decryptedFile,
	versions []plainVersion,
	usesDeleted bool,
) ([]violation, []warning, error) {
	if v, ok := wholeMatch(d, versions); ok {
		return []violation{{
			File: file, Kind: kindLeakedContent, Rule: rule.Index,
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
	return nil, []warning{{File: file, Commit: first.Commit, Source: sourceOf(file, first)}}, nil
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
// first, without a Format: they are parsed in the format of the file they are
// compared with. Each path is read once per checker; the caller gets its own
// copy of the list, which it may change.
func (h *historyChecker) plainVersions(path string) ([]plainVersion, error) {
	if _, ok := h.versions[path]; !ok {
		if err := h.readVersions([]string{path}); err != nil {
			return nil, err
		}
	}
	return slices.Clone(h.versions[path]), nil
}

// prefetch reads, with one git log and one cat-file, the plaintext versions of
// the files Check will compare (sops-encrypted files with a rule that the
// exceptions do not cover whole) and of the staged deletions that may count
// for them (see deletedVersions). pre-commit runs the hook in one process
// (require_serial), so the history is walked once per run, not once per file.
// A file in plaintext or that cannot be read is left to Check, which reads no
// history for it.
func (h *historyChecker) prefetch(files []string) error {
	var checked []string
	for _, file := range files {
		rule, err := ruleOf(h.cfg, file)
		if err != nil {
			return err
		}
		if rule == nil || h.exceptions.AllowsFile(file) {
			continue
		}
		data, err := os.ReadFile(file)
		if err != nil {
			continue
		}
		if _, encrypted := loadEncrypted(file, data); encrypted {
			checked = append(checked, file)
		}
	}
	if len(checked) == 0 {
		return nil
	}
	deleted, err := h.deletedCandidates()
	if err != nil {
		return err
	}
	paths := slices.Clone(checked)
	for _, c := range deleted {
		renamed := slices.ContainsFunc(checked, func(file string) bool { return isRename(c.Path, file) })
		if c.required || renamed {
			paths = append(paths, c.Path)
		}
	}
	paths = slices.DeleteFunc(paths, func(path string) bool {
		_, read := h.versions[path]
		return read
	})
	if len(paths) == 0 {
		return nil
	}
	return h.readVersions(paths)
}

// readVersions reads the plaintext versions of paths together into versions.
func (h *historyChecker) readVersions(paths []string) error {
	blobs, err := h.repo.pathsVersions(paths)
	if err != nil {
		return err
	}
	var hashes []string
	for _, path := range paths {
		for _, b := range blobs[path] {
			hashes = append(hashes, b.Blob)
		}
	}
	contents, err := h.repo.readBlobs(hashes)
	if err != nil {
		return err
	}
	if h.versions == nil {
		h.versions = make(map[string][]plainVersion, len(paths))
	}
	for _, path := range paths {
		versions := []plainVersion{}
		for _, b := range blobs[path] {
			if data := contents[b.Blob]; isPlaintext(path, data) {
				versions = append(versions, plainVersion{Path: path, Commit: shortCommit(b.Commit), Data: data})
			}
		}
		h.versions[path] = versions
	}
	return nil
}

// deletedCandidate is a file the index deletes. Its HEAD version and its
// plaintext versions are read when a checked file first needs them.
type deletedCandidate struct {
	stagedDeletion
	// structured is the kind of the path by its name.
	structured bool
	// required is set when the HEAD version is plaintext and the file's own
	// rule requires encrypting it.
	required bool

	// head is the HEAD version, once headRead is set.
	head     []byte
	headRead bool
}

// deletedVersions returns the plaintext versions of the staged deletions that
// count for file, whose format is format: encrypting and renaming in one
// commit is no rename to git, because the contents share nothing. A deletion
// counts when its HEAD version is plaintext and either it is a rename of file
// (see isRename), whatever its rule and kind, or its own rule requires
// encrypting it and it is of the same kind (see sameKind). Only those
// deletions are read: an unrelated one costs no git command.
func (h *historyChecker) deletedVersions(file string, format formats.Format) ([]plainVersion, error) {
	deleted, err := h.deletedCandidates()
	if err != nil {
		return nil, err
	}
	var unread []*deletedCandidate
	for _, c := range deleted {
		if !c.headRead && isRename(c.Path, file) {
			unread = append(unread, c)
		}
	}
	if err := h.readHeads(unread); err != nil {
		return nil, err
	}

	var versions []plainVersion
	for _, c := range deleted {
		counts := c.required && sameKind(c, file, format)
		if isRename(c.Path, file) {
			counts = isPlaintext(c.Path, c.head)
		}
		if !counts {
			continue
		}
		v, err := h.plainVersions(c.Path)
		if err != nil {
			return nil, err
		}
		versions = append(versions, v...)
	}
	return versions, nil
}

// sameKind reports whether c, whose HEAD version has been read, is of the kind
// of file, whose format is format: both structured or both binary by their
// names, or, in the same directory, c binary by its name and its content
// valid in format (a kubeconfig of YAML compared with a .yaml file). A PEM
// key or a token is valid in no structured format, but a README or a shell
// script may load as YAML, dotenv or INI by accident, hence the directory.
func sameKind(c *deletedCandidate, file string, format formats.Format) bool {
	if c.structured == isStructured(format) {
		return true
	}
	if !isStructured(format) || !sameDir(c.Path, file) {
		return false
	}
	branches, err := storeFor(format).LoadPlainFile(c.head)
	return err == nil && slices.ContainsFunc(branches, func(b sops.TreeBranch) bool { return len(b) > 0 })
}

// deletedCandidates returns, once per checker, the staged deletions except
// the files the hook never checks. The HEAD versions of those with a rule are
// read together, to know which ones the rule requires encrypting; the path
// rules most deletions out, so the cost does not grow with their number.
func (h *historyChecker) deletedCandidates() ([]*deletedCandidate, error) {
	if h.deletedDone {
		return h.deleted, h.deletedErr
	}
	h.deletedDone = true
	h.deleted, h.deletedErr = h.findDeletedCandidates()
	return h.deleted, h.deletedErr
}

func (h *historyChecker) findDeletedCandidates() ([]*deletedCandidate, error) {
	deletions, err := h.repo.stagedDeletions()
	if err != nil {
		return nil, err
	}
	var candidates, ruled []*deletedCandidate
	var rules []*creationRule
	for _, d := range deletions {
		// ruleOf also returns nil for these: asked first, so that a skipped
		// file is told apart from a file without a rule.
		skip, err := neverChecked(h.cfg, d.Path)
		if err != nil {
			return nil, err
		}
		if skip {
			continue
		}
		c := &deletedCandidate{
			stagedDeletion: d,
			structured:     isStructured(formats.FormatForPath(d.Path)),
		}
		candidates = append(candidates, c)
		rule, err := ruleOf(h.cfg, d.Path)
		if err != nil {
			return nil, err
		}
		if rule != nil {
			ruled = append(ruled, c)
			rules = append(rules, rule)
		}
	}
	if err := h.readHeads(ruled); err != nil {
		return nil, err
	}
	for i, c := range ruled {
		c.required, err = requiresEncryption(c.Path, c.head, rules[i], h.requireAll)
		if err != nil {
			return nil, err
		}
	}
	return candidates, nil
}

// readHeads reads the HEAD versions of candidates with one cat-file.
func (h *historyChecker) readHeads(candidates []*deletedCandidate) error {
	if len(candidates) == 0 {
		return nil
	}
	blobs := make([]string, len(candidates))
	for i, c := range candidates {
		blobs[i] = c.Blob
	}
	contents, err := h.repo.readBlobs(blobs)
	if err != nil {
		return err
	}
	for _, c := range candidates {
		c.head, c.headRead = contents[c.Blob], true
	}
	return nil
}

// isRename reports whether to is from renamed: both in the same directory,
// with the same renameKey. A file of the same name in another directory is
// no rename: a repository holds many config.yaml and .env files, and moving
// a directory deletes each plaintext file next to a moved encrypted one.
func isRename(from, to string) bool {
	return sameDir(from, to) && renameKey(from) == renameKey(to)
}

// sameDir reports whether the two paths are in the same directory.
func sameDir(a, b string) bool {
	return filepath.Dir(filepath.Clean(a)) == filepath.Dir(filepath.Clean(b))
}

// renameKey returns what names path for a rename: the parts of its base name
// between dots, lower-cased and sorted, without sopsNameParts. Renaming
// db.yaml to db.enc.yaml, kubeconfig to kubeconfig.yaml or .env.prod to
// prod.env keeps the key; db.md and db.enc.yaml differ.
func renameKey(path string) string {
	var parts []string
	for part := range strings.SplitSeq(strings.ToLower(filepath.Base(path)), ".") {
		if part != "" && !slices.Contains(sopsNameParts, part) {
			parts = append(parts, part)
		}
	}
	slices.Sort(parts)
	return strings.Join(parts, ".")
}

// ruleOf returns the rule of path, or nil when it has none or is a file the
// hook never checks. It only looks at the path.
func ruleOf(cfg *sopsConfig, path string) (*creationRule, error) {
	skip, err := neverChecked(cfg, path)
	if err != nil || skip {
		return nil, err
	}
	rule, err := cfg.RuleFor(path)
	if err != nil {
		return nil, &configError{Err: err}
	}
	return rule, nil
}

// requiresEncryption reports whether the existing checks would report data,
// as the content of path under rule, as kindNotEncrypted or kindContainsSecret: data
// is plaintext and rule requires encrypting it.
func requiresEncryption(path string, data []byte, rule *creationRule, requireAll bool) (bool, error) {
	if !isPlaintext(path, data) {
		return false, nil
	}
	if err := rule.Options.Validate(); err != nil {
		return false, &configError{Err: fmt.Errorf("creation rule %d: %w", rule.Index, err)}
	}
	violations, err := checkPlaintext(path, data, rule, requireAll)
	if err != nil {
		return false, err
	}
	for _, v := range violations {
		if v.Kind == kindNotEncrypted || v.Kind == kindContainsSecret {
			return true, nil
		}
	}
	return false, nil
}

// isPlaintext reports whether data, as the content of path, is neither
// encrypted nor a broken encrypted file.
func isPlaintext(path string, data []byte) bool {
	_, encrypted := loadEncrypted(path, data)
	return !encrypted && !hasSopsMarks(data)
}

// sourceOf returns the path of v when it is not file.
func sourceOf(file string, v plainVersion) string {
	if v.Path == file {
		return ""
	}
	return v.Path
}

// shortCommit returns the first shortCommitLength characters of a commit hash.
func shortCommit(commit string) string {
	return commit[:min(len(commit), shortCommitLength)]
}
