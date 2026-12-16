package sopskeeper

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// gitRepoIn makes a temporary repository the working directory, isolated from
// the git configuration of the machine, and returns a runner of git commands
// that fails the test on error. Commits are never signed. initArgs are added
// to git init.
func gitRepoIn(t *testing.T, initArgs ...string) func(args ...string) {
	t.Helper()
	dir := t.TempDir()
	t.Chdir(dir)
	t.Setenv("GIT_CONFIG_GLOBAL", os.DevNull)
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	t.Setenv("GIT_AUTHOR_NAME", "Test")
	t.Setenv("GIT_AUTHOR_EMAIL", "test@example.com")
	t.Setenv("GIT_COMMITTER_NAME", "Test")
	t.Setenv("GIT_COMMITTER_EMAIL", "test@example.com")
	run := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-c", "commit.gpgsign=false"}, args...)...)
		out, err := cmd.CombinedOutput()
		require.NoError(t, err, "git %v: %s", args, out)
	}
	run(append([]string{"init", "-q", "-b", "main"}, initArgs...)...)
	return run
}

// addGitlink stages a submodule entry at path that points to a commit of
// another repository, as a submodule does, without cloning one.
func addGitlink(git func(...string), path string) {
	git("update-index", "--add", "--cacheinfo", "160000,"+strings.Repeat("1", 40)+","+path)
}

func gitOutput(t *testing.T, args ...string) string {
	t.Helper()
	out, err := exec.Command("git", args...).Output()
	require.NoError(t, err)
	return strings.TrimSpace(string(out))
}

// pathVersions lists the versions of one path, as pathsVersions does.
func (g *gitRepo) pathVersions(file string) ([]blobVersion, error) {
	versions, err := g.pathsVersions([]string{file})
	if err != nil {
		return nil, err
	}
	return versions[file], nil
}

// walkOnePath is the walk the hook made before pathsVersions, one git log per
// path and without -z, kept as the oracle pathsVersions is compared with. The
// paths of the tests hold no tab or newline, so the raw lines can be cut at
// the tab.
func walkOnePath(t *testing.T, repo *gitRepo, file string) []blobVersion {
	t.Helper()
	out, err := repo.run(nil, "log", "--all", "--full-history", "--diff-merges=separate", "--no-renames",
		"--no-abbrev", "--format=commit %H", "--raw", "--", file)
	require.NoError(t, err)
	var versions []blobVersion
	seen := map[string]bool{}
	commit := ""
	for line := range strings.SplitSeq(string(out), "\n") {
		if rest, ok := strings.CutPrefix(line, "commit "); ok {
			commit = rest
			continue
		}
		meta, _, isRaw := strings.Cut(strings.TrimPrefix(line, ":"), "\t")
		if !strings.HasPrefix(line, ":") || !isRaw {
			continue
		}
		fields := strings.Fields(meta)
		require.Len(t, fields, 5, line)
		mode, blob := fields[1], fields[3]
		if mode == gitlinkMode || isNullID(blob) || seen[blob] {
			continue
		}
		seen[blob] = true
		versions = append(versions, blobVersion{Blob: blob, Commit: commit})
	}
	return versions
}

// blobsOf returns the blob of every version, in order.
func blobsOf(versions []blobVersion) []string {
	blobs := make([]string, len(versions))
	for i, v := range versions {
		blobs[i] = v.Blob
	}
	return blobs
}

func TestGitRepo(t *testing.T) {
	t.Run("not_a_repository", func(t *testing.T) {
		t.Chdir(t.TempDir())
		t.Setenv("GIT_CONFIG_GLOBAL", os.DevNull)
		t.Setenv("GIT_CEILING_DIRECTORIES", filepath.Dir(t.TempDir()))
		_, err := openGitRepo()
		require.ErrorIs(t, err, errNotGitRepo)
	})

	t.Run("shallow_clone", func(t *testing.T) {
		git := gitRepoIn(t)
		writeFile(t, "a.yaml", "v1")
		git("add", "a.yaml")
		git("commit", "-q", "-m", "one")
		writeFile(t, "a.yaml", "v2")
		git("commit", "-q", "-am", "two")
		src, err := os.Getwd()
		require.NoError(t, err)
		clone := filepath.Join(t.TempDir(), "clone")
		git("clone", "-q", "--depth", "1", "file://"+src, clone)
		t.Chdir(clone)
		_, err = openGitRepo()
		require.ErrorIs(t, err, errShallowClone)
	})

	t.Run("versions_newest_first_across_branches", func(t *testing.T) {
		git := gitRepoIn(t)
		writeFile(t, "a.yaml", "v1")
		git("add", "a.yaml")
		git("commit", "-q", "-m", "v1")
		v1Commit := gitOutput(t, "rev-parse", "HEAD")
		v1Blob := gitOutput(t, "rev-parse", "HEAD:a.yaml")
		git("checkout", "-q", "-b", "other")
		writeFile(t, "a.yaml", "v2")
		git("commit", "-q", "-am", "v2")
		v2Commit := gitOutput(t, "rev-parse", "HEAD")
		v2Blob := gitOutput(t, "rev-parse", "HEAD:a.yaml")
		git("checkout", "-q", "main")
		git("rm", "-q", "a.yaml")
		git("commit", "-q", "-m", "delete")

		repo, err := openGitRepo()
		require.NoError(t, err)
		versions, err := repo.pathVersions("a.yaml")
		require.NoError(t, err)
		require.Len(t, versions, 2)
		assert.ElementsMatch(t, []blobVersion{
			{Blob: v1Blob, Commit: v1Commit},
			{Blob: v2Blob, Commit: v2Commit},
		}, versions)

		blobs, err := repo.readBlobs([]string{v1Blob, v2Blob})
		require.NoError(t, err)
		assert.Equal(t, []byte("v1"), blobs[v1Blob])
		assert.Equal(t, []byte("v2"), blobs[v2Blob])
	})

	t.Run("one_entry_per_blob_newest_commit", func(t *testing.T) {
		git := gitRepoIn(t)
		writeFile(t, "a.yaml", "same")
		git("add", "a.yaml")
		git("commit", "-q", "-m", "first")
		writeFile(t, "a.yaml", "other")
		git("commit", "-q", "-am", "change")
		writeFile(t, "a.yaml", "same")
		git("commit", "-q", "-am", "back")
		newest := gitOutput(t, "rev-parse", "HEAD")

		repo, err := openGitRepo()
		require.NoError(t, err)
		versions, err := repo.pathVersions("a.yaml")
		require.NoError(t, err)
		require.Len(t, versions, 2)
		assert.Equal(t, newest, versions[0].Commit)
		assert.Equal(t, gitOutput(t, "rev-parse", "HEAD:a.yaml"), versions[0].Blob)
	})

	t.Run("merge_resolved_blob", func(t *testing.T) {
		git := gitRepoIn(t)
		writeFile(t, "a.yaml", "base")
		git("add", "a.yaml")
		git("commit", "-q", "-m", "base")
		git("checkout", "-q", "-b", "o")
		writeFile(t, "a.yaml", "from o")
		git("commit", "-q", "-am", "o")
		git("checkout", "-q", "main")
		writeFile(t, "a.yaml", "from main")
		git("commit", "-q", "-am", "main")
		cmd := exec.Command("git", "merge", "-q", "--no-commit", "o")
		_ = cmd.Run() // conflicts on purpose
		writeFile(t, "a.yaml", "resolved by hand")
		git("add", "a.yaml")
		git("commit", "-q", "-m", "merge")
		mergeCommit := gitOutput(t, "rev-parse", "HEAD")
		resolved := gitOutput(t, "rev-parse", "HEAD:a.yaml")

		repo, err := openGitRepo()
		require.NoError(t, err)
		versions, err := repo.pathVersions("a.yaml")
		require.NoError(t, err)
		assert.Contains(t, versions, blobVersion{Blob: resolved, Commit: mergeCommit})
		assert.Len(t, versions, 4)
	})

	t.Run("literal_path", func(t *testing.T) {
		git := gitRepoIn(t)
		writeFile(t, "*.yaml", "star")
		writeFile(t, "a.yaml", "plain")
		git("add", "--", "*.yaml", "a.yaml")
		git("commit", "-q", "-m", "files")
		star := gitOutput(t, "rev-parse", "HEAD:./*.yaml")

		repo, err := openGitRepo()
		require.NoError(t, err)
		versions, err := repo.pathVersions("*.yaml")
		require.NoError(t, err)
		require.Len(t, versions, 1)
		assert.Equal(t, star, versions[0].Blob)
		blob, ok, err := repo.headBlob("*.yaml")
		require.NoError(t, err)
		assert.True(t, ok)
		assert.Equal(t, star, blob)
	})

	t.Run("no_commits", func(t *testing.T) {
		gitRepoIn(t)
		repo, err := openGitRepo()
		require.NoError(t, err)
		versions, err := repo.pathVersions("a.yaml")
		require.NoError(t, err)
		assert.Empty(t, versions)
		_, ok, err := repo.headBlob("a.yaml")
		require.NoError(t, err)
		assert.False(t, ok)
	})

	t.Run("head_blob", func(t *testing.T) {
		git := gitRepoIn(t)
		writeFile(t, "a.yaml", "v1")
		git("add", "a.yaml")
		git("commit", "-q", "-m", "v1")
		repo, err := openGitRepo()
		require.NoError(t, err)
		blob, ok, err := repo.headBlob("a.yaml")
		require.NoError(t, err)
		assert.True(t, ok)
		assert.Equal(t, gitOutput(t, "rev-parse", "HEAD:a.yaml"), blob)
		_, ok, err = repo.headBlob("missing.yaml")
		require.NoError(t, err)
		assert.False(t, ok)
	})

	t.Run("head_blob_git_failure", func(t *testing.T) {
		git := gitRepoIn(t)
		writeFile(t, "a.yaml", "v1")
		git("add", "a.yaml")
		git("commit", "-q", "-m", "v1")
		repo, err := openGitRepo()
		require.NoError(t, err)
		repo.env = append(repo.env, "GIT_DIR=/nonexistent/secret-path")
		_, ok, err := repo.headBlob("a.yaml")
		require.ErrorIs(t, err, errGit)
		assert.False(t, ok)
	})

	t.Run("path_once_a_submodule", func(t *testing.T) {
		git := gitRepoIn(t)
		addGitlink(git, "lib")
		git("commit", "-q", "-m", "submodule")
		git("rm", "-q", "--cached", "lib")
		git("commit", "-q", "-m", "no submodule")
		writeFile(t, "lib", "a file now")
		git("add", "lib")
		git("commit", "-q", "-m", "file")

		repo, err := openGitRepo()
		require.NoError(t, err)
		versions, err := repo.pathVersions("lib")
		require.NoError(t, err)
		require.Len(t, versions, 1)
		assert.Equal(t, gitOutput(t, "rev-parse", "HEAD:lib"), versions[0].Blob)
	})

	t.Run("sha256_repository", func(t *testing.T) {
		if err := exec.Command("git", "init", "-q", "--object-format=sha256", t.TempDir()).Run(); err != nil {
			t.Skip("this git does not support SHA-256 repositories")
		}
		git := gitRepoIn(t, "--object-format=sha256")
		writeFile(t, "a.yaml", "v1")
		git("add", "a.yaml")
		git("commit", "-q", "-m", "v1")
		blob := gitOutput(t, "rev-parse", "HEAD:a.yaml")
		require.Len(t, blob, 64)
		git("rm", "-q", "a.yaml")
		git("commit", "-q", "-m", "delete")
		writeFile(t, "b.yaml", "b")
		git("add", "b.yaml")
		git("commit", "-q", "-m", "b")
		bBlob := gitOutput(t, "rev-parse", "HEAD:b.yaml")
		git("rm", "-q", "b.yaml")

		repo, err := openGitRepo()
		require.NoError(t, err)
		versions, err := repo.pathVersions("a.yaml")
		require.NoError(t, err)
		require.Len(t, versions, 1)
		assert.Equal(t, blob, versions[0].Blob)
		contents, err := repo.readBlobs([]string{blob})
		require.NoError(t, err)
		assert.Equal(t, []byte("v1"), contents[blob])
		deletions, err := repo.stagedDeletions()
		require.NoError(t, err)
		assert.Equal(t, []stagedDeletion{{Path: "b.yaml", Blob: bBlob}}, deletions)
	})

	t.Run("missing_object", func(t *testing.T) {
		gitRepoIn(t)
		repo, err := openGitRepo()
		require.NoError(t, err)
		_, err = repo.readBlobs([]string{strings.Repeat("1", 40)})
		require.ErrorIs(t, err, errMissingObjects)
	})

	t.Run("staged_deletions", func(t *testing.T) {
		git := gitRepoIn(t)
		writeFile(t, "old secrets.yaml", "a")
		writeFile(t, "é.yaml", "b")
		writeFile(t, "keep.yaml", "c")
		git("add", ".")
		addGitlink(git, "lib")
		git("commit", "-q", "-m", "files")
		want := []stagedDeletion{
			{Path: "old secrets.yaml", Blob: gitOutput(t, "rev-parse", "HEAD:old secrets.yaml")},
			{Path: "é.yaml", Blob: gitOutput(t, "rev-parse", "HEAD:é.yaml")},
		}
		git("rm", "-q", "old secrets.yaml", "é.yaml")
		git("rm", "-q", "--cached", "lib")
		repo, err := openGitRepo()
		require.NoError(t, err)
		deletions, err := repo.stagedDeletions()
		require.NoError(t, err)
		assert.ElementsMatch(t, want, deletions) // the submodule is skipped
	})

	t.Run("alternate_index", func(t *testing.T) {
		git := gitRepoIn(t)
		writeFile(t, "a.yaml", "a")
		git("add", ".")
		git("commit", "-q", "-m", "files")
		index, err := os.ReadFile(filepath.Join(".git", "index"))
		require.NoError(t, err)
		alt := filepath.Join(t.TempDir(), "index")
		require.NoError(t, os.WriteFile(alt, index, 0o600))
		t.Setenv("GIT_INDEX_FILE", alt)
		git("rm", "-q", "--cached", "a.yaml")
		t.Setenv("GIT_INDEX_FILE", filepath.Join(".git", "index"))
		repo, err := openGitRepo()
		require.NoError(t, err)
		deletions, err := repo.stagedDeletions()
		require.NoError(t, err)
		assert.Empty(t, deletions)
		t.Setenv("GIT_INDEX_FILE", alt)
		repo, err = openGitRepo()
		require.NoError(t, err)
		deletions, err = repo.stagedDeletions()
		require.NoError(t, err)
		assert.Equal(t, []stagedDeletion{{Path: "a.yaml", Blob: gitOutput(t, "rev-parse", "HEAD:a.yaml")}}, deletions)
	})

	t.Run("paths_versions_match_the_walk_per_path", func(t *testing.T) {
		git := gitRepoIn(t)
		commitPlain(t, git, "a.yaml", "a: 1\n")
		commitPlain(t, git, "b c.yaml", "b: 1\n")
		git("checkout", "-q", "-b", "feat")
		commitPlain(t, git, "a.yaml", "a: feat\n")
		commitPlain(t, git, "b c.yaml", "b: feat\n")
		git("checkout", "-q", "main")
		commitPlain(t, git, "a.yaml", "a: main\n")
		cmd := exec.Command("git", "merge", "-q", "feat", "-m", "merge")
		require.Error(t, cmd.Run(), "the merge must conflict")
		writeFile(t, "a.yaml", "a: resolved\n")
		git("add", "a.yaml", "b c.yaml")
		git("commit", "-q", "--no-edit")
		commitPlain(t, git, "other.yaml", "o: 1\n")
		paths := []string{"a.yaml", "./b c.yaml", "other.yaml", "missing.yaml", "a.yaml"}
		repo, err := openGitRepo()
		require.NoError(t, err)
		var logs int
		repo.trace = func(_ []byte, args []string) {
			if args[0] == "log" {
				logs++
			}
		}

		batched, err := repo.pathsVersions(paths)

		require.NoError(t, err)
		assert.Equal(t, 1, logs)
		for _, path := range paths {
			assert.Equal(t, walkOnePath(t, repo, path), batched[path], path)
		}
		assert.Len(t, batched["a.yaml"], 4)
	})

	t.Run("staged_deletions_skip_moved_files", func(t *testing.T) {
		git := gitRepoIn(t)
		writeFile(t, "a.yaml", "v1")
		writeFile(t, "b.yaml", "v2")
		git("add", "a.yaml", "b.yaml")
		git("commit", "-q", "-m", "files")
		git("mv", "a.yaml", "moved.yaml")
		git("rm", "-q", "b.yaml")
		repo, err := openGitRepo()
		require.NoError(t, err)

		deletions, err := repo.stagedDeletions()

		require.NoError(t, err)
		assert.Equal(t, []stagedDeletion{{Path: "b.yaml", Blob: gitOutput(t, "rev-parse", "HEAD:b.yaml")}}, deletions)
	})

	t.Run("staged_deletions_skip_symlinks", func(t *testing.T) {
		git := gitRepoIn(t)
		writeFile(t, "a.yaml", "v1")
		require.NoError(t, os.Symlink("a.yaml", "link.yaml"))
		git("add", "a.yaml", "link.yaml")
		git("commit", "-q", "-m", "files")
		git("rm", "-q", "a.yaml", "link.yaml")
		repo, err := openGitRepo()
		require.NoError(t, err)

		deletions, err := repo.stagedDeletions()

		require.NoError(t, err)
		assert.Equal(t, []stagedDeletion{{Path: "a.yaml", Blob: gitOutput(t, "rev-parse", "HEAD:a.yaml")}}, deletions)
	})

	t.Run("signature_config", func(t *testing.T) {
		git := gitRepoIn(t)
		writeFile(t, "a.yaml", "v1")
		git("add", "a.yaml")
		git("commit", "-q", "-m", "v1")
		git("config", "log.showSignature", "true")
		git("config", "color.ui", "always")
		repo, err := openGitRepo()
		require.NoError(t, err)
		versions, err := repo.pathVersions("a.yaml")
		require.NoError(t, err)
		require.Len(t, versions, 1)
		assert.Equal(t, gitOutput(t, "rev-parse", "HEAD:a.yaml"), versions[0].Blob)
	})

	// log.follow=true makes git log follow renames when one path is given,
	// whatever --no-renames says, and list the versions of the old name too.
	t.Run("follow_config", func(t *testing.T) {
		git := gitRepoIn(t)
		git("config", "log.follow", "true")
		commitPlain(t, git, "a.yaml", "token: old\n")
		git("mv", "a.yaml", "b.yaml")
		git("commit", "-q", "-m", "rename")
		renamed := gitOutput(t, "rev-parse", "HEAD:b.yaml")
		commitPlain(t, git, "b.yaml", "token: new\n")
		edited := gitOutput(t, "rev-parse", "HEAD:b.yaml")
		repo, err := openGitRepo()
		require.NoError(t, err)

		versions, err := repo.pathVersions("b.yaml")

		require.NoError(t, err)
		assert.Equal(t, []string{edited, renamed}, blobsOf(versions))
	})

	t.Run("pathspec_environment", func(t *testing.T) {
		git := gitRepoIn(t)
		commitPlain(t, git, "a.yaml", "v1\n")
		t.Setenv("GIT_GLOB_PATHSPECS", "1")
		t.Setenv("GIT_ICASE_PATHSPECS", "1")
		repo, err := openGitRepo()
		require.NoError(t, err)

		versions, err := repo.pathVersions("a.yaml")

		require.NoError(t, err)
		assert.Equal(t, []string{gitOutput(t, "rev-parse", "HEAD:a.yaml")}, blobsOf(versions))
	})

	configs := []struct {
		name, key, value string
	}{
		{name: "missing_order_file", key: "diff.orderFile", value: ".gitorder"},
		{name: "utf16_log_output", key: "i18n.logOutputEncoding", value: "UTF-16"},
	}
	for _, tt := range configs {
		t.Run("config_"+tt.name, func(t *testing.T) {
			git := gitRepoIn(t)
			commitPlain(t, git, "a.yaml", "v1\n")
			commitPlain(t, git, "b.yaml", "v2\n")
			git("rm", "-q", "b.yaml")
			git("config", tt.key, tt.value)
			repo, err := openGitRepo()
			require.NoError(t, err)

			versions, err := repo.pathVersions("a.yaml")
			require.NoError(t, err)
			deletions, err := repo.stagedDeletions()
			require.NoError(t, err)

			assert.Equal(t, []string{gitOutput(t, "rev-parse", "HEAD:a.yaml")}, blobsOf(versions))
			assert.Equal(t, []stagedDeletion{{Path: "b.yaml", Blob: gitOutput(t, "rev-parse", "HEAD:b.yaml")}}, deletions)
		})
	}

	t.Run("show_root_config", func(t *testing.T) {
		git := gitRepoIn(t)
		git("config", "log.showRoot", "false")
		writeFile(t, "a.yaml", "v1")
		git("add", "a.yaml")
		git("commit", "-q", "-m", "root")
		repo, err := openGitRepo()
		require.NoError(t, err)
		versions, err := repo.pathVersions("a.yaml")
		require.NoError(t, err)
		require.Len(t, versions, 1)
		assert.Equal(t, gitOutput(t, "rev-parse", "HEAD:a.yaml"), versions[0].Blob)
	})

	// log.diffMerges changes what -m means: with combined, dense-combined or
	// off, history simplification follows a TREESAME merge through one parent
	// only, and combined raw lines carry the fields in other places.
	for _, mode := range []string{"combined", "dense-combined", "off"} {
		t.Run("merged_branch_with_diff_merges_"+mode, func(t *testing.T) {
			git := gitRepoIn(t)
			commitPlain(t, git, "a.yaml", "a: 1\n")
			git("checkout", "-q", "-b", "feat")
			commitPlain(t, git, "a.yaml", "token: LEAK\n")
			leak := gitOutput(t, "rev-parse", "HEAD:a.yaml")
			commitPlain(t, git, "a.yaml", "a: 1\n")
			git("checkout", "-q", "main")
			commitPlain(t, git, "other", "x\n")
			git("merge", "-q", "--no-ff", "feat", "-m", "merge")
			git("branch", "-q", "-D", "feat")
			git("config", "log.diffMerges", mode)
			repo, err := openGitRepo()
			require.NoError(t, err)

			versions, err := repo.pathVersions("a.yaml")

			require.NoError(t, err)
			assert.Contains(t, blobsOf(versions), leak)
		})

		t.Run("hand_resolved_merge_with_diff_merges_"+mode, func(t *testing.T) {
			git := gitRepoIn(t)
			commitPlain(t, git, "a.yaml", "a: 1\n")
			git("checkout", "-q", "-b", "feat")
			commitPlain(t, git, "a.yaml", "a: feat\n")
			git("checkout", "-q", "main")
			commitPlain(t, git, "a.yaml", "a: main\n")
			cmd := exec.Command("git", "merge", "-q", "feat", "-m", "merge")
			require.Error(t, cmd.Run(), "the merge must conflict")
			writeFile(t, "a.yaml", "token: RESOLVED\n")
			git("add", "a.yaml")
			git("commit", "-q", "--no-edit")
			resolved := gitOutput(t, "rev-parse", "HEAD:a.yaml")
			git("config", "log.diffMerges", mode)
			repo, err := openGitRepo()
			require.NoError(t, err)

			versions, err := repo.pathVersions("a.yaml")

			require.NoError(t, err)
			assert.Contains(t, blobsOf(versions), resolved)
		})
	}

	t.Run("errors_never_carry_git_output", func(t *testing.T) {
		gitRepoIn(t)
		repo, err := openGitRepo()
		require.NoError(t, err)
		repo.env = append(repo.env, "GIT_DIR=/nonexistent/secret-path")
		_, err = repo.stagedDeletions()
		require.ErrorIs(t, err, errGit)
		assert.False(t, bytes.Contains([]byte(err.Error()), []byte("secret-path")))
	})
}
