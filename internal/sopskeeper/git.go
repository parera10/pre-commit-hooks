package sopskeeper

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"
)

var (
	// errNotGitRepo is returned outside a git work tree.
	errNotGitRepo = errors.New("sopskeeper: not inside a git work tree")
	// errShallowClone is returned if the history is truncated.
	errShallowClone = errors.New("sopskeeper: the repository is a shallow clone")
	// errMissingObjects is returned if git history lacks an object it lists.
	errMissingObjects = errors.New("sopskeeper: objects missing from the repository")
	// errGit is returned for any other git failure. The stderr of git is
	// dropped on purpose: it can quote content.
	errGit = errors.New("sopskeeper: git command failed")
)

// zeroBlob is the hash git prints for the absent side of a deletion.
const zeroBlob = "0000000000000000000000000000000000000000"

// gitRepo runs git in the working directory.
type gitRepo struct {
	env []string
}

// blobVersion is one version of a file: the blob and the newest commit that
// holds it. Both are full hashes.
type blobVersion struct {
	Blob, Commit string
}

// openGitRepo checks the working directory is a work tree with full history.
func openGitRepo() (*gitRepo, error) {
	g := &gitRepo{env: append(os.Environ(), "GIT_NO_LAZY_FETCH=1")}
	if _, err := g.run(nil, "rev-parse", "--is-inside-work-tree"); err != nil {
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
// independent of the configuration of the user. The environment is kept as it
// is: pre-commit and `git commit <paths>` select the index with GIT_INDEX_FILE.
func (g *gitRepo) run(stdin []byte, args ...string) ([]byte, error) {
	full := append([]string{
		"--no-pager",
		"--literal-pathspecs",
		"-c", "log.showSignature=false",
		"-c", "color.ui=false",
		"-c", "core.quotePath=false",
	}, args...)
	cmd := exec.Command("git", full...)
	cmd.Env = g.env
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	var stdout bytes.Buffer
	cmd.Stdout = &stdout
	if err := cmd.Run(); err != nil {
		return nil, errGit
	}
	return stdout.Bytes(), nil
}

// pathVersions lists the versions of path in every ref, newest first, one per
// blob (with its newest commit). Merge commits count (-m): a conflict
// resolved by hand yields a blob no other commit holds. Deletions are skipped. A repository without
// commits has none.
func (g *gitRepo) pathVersions(path string) ([]blobVersion, error) {
	out, err := g.run(nil, "log", "--all", "-m", "--no-renames", "--no-abbrev",
		"--format=commit %H", "--raw", "--", path)
	if err != nil {
		return nil, err
	}
	var versions []blobVersion
	seen := map[string]bool{}
	commit := ""
	for line := range strings.SplitSeq(string(out), "\n") {
		if rest, ok := strings.CutPrefix(line, "commit "); ok {
			commit = rest
			continue
		}
		if !strings.HasPrefix(line, ":") {
			continue
		}
		// ":<old mode> <new mode> <old blob> <new blob> <status>\t<path>"
		meta, _, _ := strings.Cut(line, "\t")
		fields := strings.Fields(meta)
		if len(fields) < 5 || commit == "" {
			return nil, errGit
		}
		blob := fields[3]
		if blob == zeroBlob || seen[blob] {
			continue
		}
		seen[blob] = true
		versions = append(versions, blobVersion{Blob: blob, Commit: commit})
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

// headBlob returns the blob of path at HEAD. Without HEAD or without the path
// it is not ok, and not an error.
func (g *gitRepo) headBlob(path string) (string, bool, error) {
	out, err := g.run(nil, "rev-parse", "--verify", "--quiet", "HEAD:./"+path)
	if err != nil {
		return "", false, nil //nolint:nilerr // rev-parse --quiet fails for "not there"
	}
	blob := strings.TrimSpace(string(out))
	if blob == "" {
		return "", false, errGit
	}
	return blob, true, nil
}

// stagedDeletions lists the paths the index deletes relative to HEAD.
func (g *gitRepo) stagedDeletions() ([]string, error) {
	out, err := g.run(nil, "diff", "--cached", "--no-renames", "--name-only", "-z", "--diff-filter=D")
	if err != nil {
		return nil, err
	}
	var names []string
	for name := range strings.SplitSeq(string(out), "\x00") {
		if name != "" {
			names = append(names, name)
		}
	}
	return names, nil
}
