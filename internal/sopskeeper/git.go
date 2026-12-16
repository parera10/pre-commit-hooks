package sopskeeper

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"maps"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

var (
	// errNotGitRepo is returned outside a git work tree.
	errNotGitRepo = errors.New("sopskeeper: not inside a git work tree")
	// errDubiousOwnership is returned for a work tree git refuses because
	// another user owns it and safe.directory does not list it.
	errDubiousOwnership = errors.New("sopskeeper: git refuses the repository because of its ownership")
	// errShallowClone is returned if the history is truncated.
	errShallowClone = errors.New("sopskeeper: the repository is a shallow clone")
	// errMissingObjects is returned if git history lacks an object it lists.
	errMissingObjects = errors.New("sopskeeper: objects missing from the repository")
	// errGit is returned for any other git failure. The stderr of git is
	// dropped on purpose: it can quote content.
	errGit = errors.New("sopskeeper: git command failed")
)

// gitlinkMode is the mode of a submodule entry. Its object is a commit of
// another repository, never a file of this one.
const gitlinkMode = "160000"

// symlinkMode is the mode of a symbolic link. Its object holds the path of the
// target, not the content of a file.
const symlinkMode = "120000"

// gitError is a failed git command. It reads as errGit and keeps only the
// exit status: the stderr of git is dropped on purpose.
type gitError struct {
	// status is the exit status, or -1 if git did not run or exit.
	status int
}

func (e *gitError) Error() string { return errGit.Error() }
func (e *gitError) Unwrap() error { return errGit }

// isNullID reports whether id is the all-zero id git prints for the absent
// side of a change. Its length depends on the hash of the repository (40 for
// SHA-1, 64 for SHA-256).
func isNullID(id string) bool {
	return strings.Trim(id, "0") == ""
}

// gitRepo runs git in the working directory.
type gitRepo struct {
	env []string
	// trace, when set, sees the stdin and arguments of every command before
	// it runs. Only tests set it.
	trace func(stdin []byte, args []string)
}

// blobVersion is one version of a file: the blob and the newest commit that
// holds it. Both are full hashes.
type blobVersion struct {
	Blob, Commit string
}

// stagedDeletion is a file the index deletes and its blob at HEAD.
type stagedDeletion struct {
	Path, Blob string
}

// pathspecEnv are the variables that change how git reads pathspecs. Each one
// is incompatible with the --literal-pathspecs run passes.
var pathspecEnv = []string{"GIT_GLOB_PATHSPECS", "GIT_ICASE_PATHSPECS", "GIT_NOGLOB_PATHSPECS"}

// openGitRepo checks the working directory is a work tree with full history.
// A work tree git refuses for its ownership is told apart from no work tree
// by asking again with every directory trusted, only to name the problem: the
// hook's own commands never use it.
func openGitRepo() (*gitRepo, error) {
	env := slices.DeleteFunc(os.Environ(), func(kv string) bool {
		name, _, _ := strings.Cut(kv, "=")
		return slices.Contains(pathspecEnv, name)
	})
	g := &gitRepo{env: append(env, "GIT_NO_LAZY_FETCH=1")}
	if _, err := g.run(nil, "rev-parse", "--is-inside-work-tree"); err != nil {
		if _, trustedErr := g.run(nil, "-c", "safe.directory=*", "rev-parse", "--is-inside-work-tree"); trustedErr == nil {
			return nil, errDubiousOwnership
		}
		return nil, errNotGitRepo
	}
	out, err := g.run(nil, "rev-parse", "--is-shallow-repository")
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(string(out)) == "true" {
		return nil, errShallowClone
	}
	return g, nil
}

// run is the only place git is executed. The options make the parsing
// independent of the configuration of the user: log.showRoot=false hides the
// diff of root commits, so a leak that only lives there would go unseen, and
// log.follow=true makes git log follow renames when one path is given,
// whatever --no-renames says, printing rename entries with two paths, and
// i18n.logOutputEncoding could re-encode the commit lines. The environment is
// kept as it is, except for pathspecEnv (see openGitRepo): pre-commit and
// `git commit <paths>` select the index with GIT_INDEX_FILE.
func (g *gitRepo) run(stdin []byte, args ...string) ([]byte, error) {
	full := append([]string{
		"--no-pager",
		"--literal-pathspecs",
		"-c", "log.showSignature=false",
		"-c", "color.ui=false",
		"-c", "core.quotePath=false",
		"-c", "log.showRoot=true",
		"-c", "log.follow=false",
		"-c", "i18n.logOutputEncoding=UTF-8",
	}, args...)
	if g.trace != nil {
		g.trace(stdin, args)
	}
	cmd := exec.Command("git", full...)
	cmd.Env = g.env
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	var stdout bytes.Buffer
	cmd.Stdout = &stdout
	if err := cmd.Run(); err != nil {
		status := -1
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			status = exitErr.ExitCode()
		}
		return nil, &gitError{status: status}
	}
	return stdout.Bytes(), nil
}

// pathsVersions lists, with one git log, the versions of each path in every
// ref, newest first, one per blob (with its newest commit), keyed by the path
// as given. A commit shows a path only when the path differs from one of its
// parents, which is when a walk of that path alone would show it too, so each
// list is the one a walk per path would give. Only the file at the path
// counts: when the path was a directory in some commit, the files under it are
// not versions of it. Merge commits count, diffed
// against each parent: a conflict resolved by hand yields a blob no other
// commit holds. --full-history keeps the commits of a merged branch that a
// merge TREESAME to one parent would hide, and --diff-merges=separate
// overrides log.diffMerges, which would change what -m means. Deletions and
// submodule entries are skipped. A repository without commits has none.
func (g *gitRepo) pathsVersions(paths []string) (map[string][]blobVersion, error) {
	asGiven := make(map[string][]string, len(paths))
	for _, p := range paths {
		clean := path.Clean(filepath.ToSlash(p))
		if !slices.Contains(asGiven[clean], p) {
			asGiven[clean] = append(asGiven[clean], p)
		}
	}
	// -O with an empty order file overrides diff.orderFile, which makes git
	// fail when it names a missing file (stagedDeletions does the same).
	args := []string{"log", "--all", "--full-history", "--diff-merges=separate",
		"--no-renames", "--no-abbrev", "--format=commit %H", "--raw", "-z", "-O" + os.DevNull, "--"}
	out, err := g.run(nil, append(args, slices.Sorted(maps.Keys(asGiven))...)...)
	if err != nil {
		return nil, err
	}
	// "commit <hash>" and each ":<old mode> <new mode> <old blob> <new blob>
	// <status>" are followed by a NUL, the latter then by its path and a NUL;
	// the first raw entry of a commit starts with a newline.
	versions := make(map[string][]blobVersion, len(paths))
	type fileBlob struct{ file, blob string }
	seen := map[fileBlob]bool{}
	commit := ""
	tokens := strings.Split(string(out), "\x00")
	for i := 0; i < len(tokens); i++ {
		token := strings.TrimLeft(tokens[i], "\n")
		if rest, ok := strings.CutPrefix(token, "commit "); ok {
			commit = rest
			continue
		}
		if token == "" {
			continue
		}
		meta, isRaw := strings.CutPrefix(token, ":")
		fields := strings.Fields(meta)
		hasPath := i+1 < len(tokens)
		if !isRaw || len(fields) != 5 || commit == "" || !hasPath {
			return nil, errGit
		}
		i++ // the path is the next token
		file := tokens[i]
		mode, blob := fields[1], fields[3]
		key := fileBlob{file: file, blob: blob}
		if mode == gitlinkMode || isNullID(blob) || seen[key] {
			continue
		}
		seen[key] = true
		for _, given := range asGiven[file] {
			versions[given] = append(versions[given], blobVersion{Blob: blob, Commit: commit})
		}
	}
	return versions, nil
}

// readBlobs returns the content of every blob with one cat-file process.
func (g *gitRepo) readBlobs(blobs []string) (map[string][]byte, error) {
	contents := make(map[string][]byte, len(blobs))
	if len(blobs) == 0 {
		return contents, nil
	}
	out, err := g.run([]byte(strings.Join(blobs, "\n")+"\n"), "cat-file", "--batch")
	if err != nil {
		return nil, err
	}
	r := bufio.NewReader(bytes.NewReader(out))
	for range blobs {
		header, err := r.ReadString('\n')
		if err != nil {
			return nil, errGit
		}
		fields := strings.Fields(header)
		if len(fields) == 2 && fields[1] == "missing" {
			return nil, errMissingObjects
		}
		if len(fields) != 3 {
			return nil, errGit
		}
		size, err := strconv.Atoi(fields[2])
		if err != nil || size < 0 {
			return nil, errGit
		}
		data := make([]byte, size)
		if _, err := io.ReadFull(r, data); err != nil {
			return nil, errGit
		}
		if _, err := r.ReadByte(); err != nil { // the newline after the content
			return nil, errGit
		}
		contents[fields[0]] = data
	}
	return contents, nil
}

// location returns where the working directory is in the work tree: its path
// from the top (empty at the top, ending in a slash otherwise) and the
// relative path back to the top.
func (g *gitRepo) location() (prefix, toTop string, err error) {
	out, err := g.run(nil, "rev-parse", "--show-prefix", "--show-cdup")
	if err != nil {
		return "", "", err
	}
	lines := strings.Split(string(out), "\n")
	if len(lines) < 2 {
		return "", "", errGit
	}
	return lines[0], lines[1], nil
}

// headBlob returns the blob of path at HEAD. Without HEAD or without the path
// it is not ok, and not an error: rev-parse --verify --quiet exits with 1 only
// for those. Any other failure is an error.
func (g *gitRepo) headBlob(path string) (string, bool, error) {
	out, err := g.run(nil, "rev-parse", "--verify", "--quiet", "HEAD:./"+path)
	var gitErr *gitError
	if errors.As(err, &gitErr) && gitErr.status == 1 {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	blob := strings.TrimSpace(string(out))
	if blob == "" {
		return "", false, errGit
	}
	return blob, true, nil
}

// stagedDeletions lists the files the index deletes relative to HEAD, with
// their blob at HEAD, in one command. A removed submodule is skipped, its
// object is a commit of another repository, and so is a symbolic link, whose
// object is the path of its target. A file whose blob the index adds at
// another path is skipped too: it was moved unchanged (git mv), so its
// content has not left the tree.
func (g *gitRepo) stagedDeletions() ([]stagedDeletion, error) {
	out, err := g.run(nil, "diff", "--cached", "--raw", "-z", "--no-renames", "--no-abbrev", "--diff-filter=AD", "-O"+os.DevNull)
	if err != nil {
		return nil, err
	}
	// Each entry is ":<old mode> <new mode> <old id> <new id> <status>", then
	// the path, each ended by a NUL.
	parts := strings.Split(string(out), "\x00")
	var deletions []stagedDeletion
	added := map[string]bool{}
	for len(parts) >= 2 {
		meta, path := parts[0], parts[1]
		parts = parts[2:]
		fields := strings.Fields(strings.TrimPrefix(meta, ":"))
		if !strings.HasPrefix(meta, ":") || len(fields) != 5 || path == "" {
			return nil, errGit
		}
		if fields[4] == "A" {
			added[fields[3]] = true
			continue
		}
		mode, blob := fields[0], fields[2]
		if mode == gitlinkMode || mode == symlinkMode || isNullID(blob) {
			continue
		}
		deletions = append(deletions, stagedDeletion{Path: path, Blob: blob})
	}
	if len(parts) != 1 || parts[0] != "" {
		return nil, errGit
	}
	return slices.DeleteFunc(deletions, func(d stagedDeletion) bool { return added[d.Blob] }), nil
}
