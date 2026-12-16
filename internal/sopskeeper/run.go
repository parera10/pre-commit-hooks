package sopskeeper

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// errHistoryGit is the text printed for a git failure while reading history.
var errHistoryGit = errors.New("git failed while reading history")

// Exit codes of the command.
const (
	exitOK         = 0
	exitViolations = 1
	exitError      = 2
)

// errConfigWithoutPath is a --config flag with no path after it.
var errConfigWithoutPath = errors.New("--config needs a path")

// errUnknownFlag is an argument that looks like a mistyped flag.
var errUnknownFlag = errors.New("unknown flag")

// flagPrefix starts every flag of the hook.
const flagPrefix = "--"

// auditConfigPath is the file whose presence turns the sops audit on; tests
// point it elsewhere.
var auditConfigPath = "/etc/sops/audit.yaml"

// Run is the hook: args are the command line without the program name. It
// writes what it finds to stderr and returns the exit code.
// With --check-history it changes the working directory of the process to the
// top of the work tree (see newHistory).
func Run(args []string, stderr io.Writer, getenv func(string) string) int {
	cli, err := parseArgs(args, fileExists)
	if err != nil {
		fmt.Fprintf(stderr, "sops-keeper: %v\n", err)
		return exitError
	}

	if _, err := os.Stat(auditConfigPath); err == nil {
		fmt.Fprintln(
			stderr,
			"sops-keeper: sops auditing is enabled (/etc/sops/audit.yaml); "+
				"the hook does not run so as not to record fake encryption events. "+
				"Skip it with SKIP=sops-keeper.",
		)
		return exitError
	}

	path, found := findConfigPath(cli.config, getenv)
	if !found {
		return exitOK
	}
	cfg, err := loadConfig(path)
	if err != nil {
		fmt.Fprintf(stderr, "sops-keeper: %v\n", err)
		return exitError
	}
	if cfg == nil {
		return exitOK
	}
	if cli.checkHistory {
		// The history check moves to the top of the work tree (see newHistory).
		if cfg.Path, err = filepath.Abs(cfg.Path); err != nil {
			fmt.Fprintf(stderr, "sops-keeper: %v\n", err)
			return exitError
		}
	}

	var history *historyChecker
	if cli.checkHistory {
		history, cli.files, err = newHistory(cfg, cli, getenv)
		if err != nil {
			fmt.Fprintf(stderr, "sops-keeper: %v\n", err)
			return exitError
		}
	}

	return checkFiles(cfg, cli, history, stderr)
}

// newHistory reads the decryption order from the environment, opens the
// repository, moves to the top of its work tree and loads the exceptions
// there. git prints paths from the top, so the files of cli, given from the
// working directory, are returned from the top too: pre-commit runs at the
// top, a person running the hook by hand may not. The errors are the texts
// printed: those of git and sops are never passed on.
func newHistory(cfg *sopsConfig, cli cliArgs, getenv func(string) string) (*historyChecker, []string, error) {
	order, err := parseDecryptionOrder(getenv(decryptionOrderEnv))
	if err != nil {
		return nil, nil, err
	}
	repo, err := openGitRepo()
	switch {
	case errors.Is(err, errNotGitRepo):
		return nil, nil, errors.New("--check-history needs a git repository")
	case errors.Is(err, errDubiousOwnership):
		return nil, nil, errors.New("--check-history: git refuses this repository because another user owns it; " +
			"if you trust it, add it with git config --global --add safe.directory <path>")
	case errors.Is(err, errShallowClone):
		return nil, nil, errors.New("--check-history needs the full git history (this clone is shallow): " +
			"run git fetch --unshallow, or drop the flag")
	case err != nil:
		return nil, nil, errHistoryGit
	}
	files, err := moveToTop(repo, cli.files)
	if err != nil {
		return nil, nil, fmt.Errorf("--check-history cannot move to the top of the work tree: %w", err)
	}
	ex, err := loadExceptions(exceptionsFile)
	if err != nil {
		return nil, nil, err
	}
	opts := historyOptions{requireAll: cli.requireAll, exceptions: ex, decryptionOrder: order}
	return newHistoryChecker(repo, cfg, opts), files, nil
}

// gitPathEnv are the variables of git that hold a path.
var gitPathEnv = []string{"GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_OBJECT_DIRECTORY", "GIT_COMMON_DIR"}

// moveToTop changes the working directory to the top of the work tree and
// returns files from there: git names files from the top. An absolute file is
// made relative through canonical paths, as git sees them; at the top, a
// relative file is returned as given.
func moveToTop(repo *gitRepo, files []string) ([]string, error) {
	prefix, toTop, err := repo.location()
	if err != nil {
		return nil, errHistoryGit
	}
	wd, err := os.Getwd()
	if err != nil {
		return nil, err
	}
	canonicalWd, err := canonicalPath(wd)
	if err != nil {
		return nil, err
	}
	fromTop := make([]string, len(files))
	for i, file := range files {
		switch {
		case filepath.IsAbs(file):
			canonical, err := canonicalPath(file)
			if err != nil {
				return nil, err
			}
			if file, err = filepath.Rel(canonicalWd, canonical); err != nil {
				return nil, err
			}
			fromTop[i] = filepath.Join(filepath.FromSlash(prefix), file)
		case prefix == "":
			fromTop[i] = file
		default:
			fromTop[i] = filepath.Join(filepath.FromSlash(prefix), file)
		}
	}
	if prefix == "" {
		return fromTop, nil
	}
	// A relative path in git's environment would point elsewhere after the
	// move.
	for i, kv := range repo.env {
		name, value, _ := strings.Cut(kv, "=")
		if slices.Contains(gitPathEnv, name) && value != "" && !filepath.IsAbs(value) {
			repo.env[i] = name + "=" + filepath.Join(wd, value)
		}
	}
	if err := os.Chdir(toTop); err != nil {
		return nil, err
	}
	return fromTop, nil
}

// cliArgs is the parsed command line.
type cliArgs struct {
	requireAll   bool
	checkHistory bool
	config       string
	files        []string
}

// parseArgs reads --require-all, --check-history, --config <path>,
// --config=<path> and -- up to the first other argument, which starts the
// files. Only those flags are known, so a staged file whose name starts with
// "-" is never taken for one. An argument before the files that starts with
// "--" and does not exist is a mistyped flag, not a file: pre-commit only
// passes files that exist, and taking it for one would silently drop the
// flag. exists reports whether a file exists.
func parseArgs(args []string, exists func(string) bool) (cliArgs, error) {
	var cli cliArgs
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case arg == "--":
			cli.files = args[i+1:]
			return cli, nil
		case arg == "--require-all":
			cli.requireAll = true
		case arg == "--check-history":
			cli.checkHistory = true
		case arg == "--config" || strings.HasPrefix(arg, "--config="):
			value, inline := strings.CutPrefix(arg, "--config=")
			if !inline {
				value = ""
				if i+1 < len(args) {
					i++
					value = args[i]
				}
			}
			if value == "" {
				return cliArgs{}, errConfigWithoutPath
			}
			cli.config = value
		case strings.HasPrefix(arg, flagPrefix) && !exists(arg):
			return cliArgs{}, fmt.Errorf("%w: %s (put -- before a file whose name starts with --)", errUnknownFlag, arg)
		default:
			cli.files = args[i:]
			return cli, nil
		}
	}
	return cli, nil
}

// fileExists reports whether name exists, without following a symbolic link:
// a staged link counts even when its target is missing.
func fileExists(name string) bool {
	_, err := os.Lstat(name)
	return err == nil
}

// checkFiles checks every file in order and prints its violations together.
// With history set, each file is also compared with its plaintext versions in
// git history; its warnings come after its violations and do not fail the run.
func checkFiles(cfg *sopsConfig, cli cliArgs, history *historyChecker, stderr io.Writer) int {
	configName := filepath.Base(cfg.Path)
	code := exitOK

	if history != nil {
		if err := history.prefetch(cli.files); err != nil {
			printError(stderr, configName, "--check-history", err)
			return exitError
		}
	}
	for _, file := range cli.files {
		violations, err := checkFile(cfg, file, cli.requireAll)
		var warnings []warning
		if err == nil && history != nil {
			var leaked []violation
			leaked, warnings, err = history.Check(file)
			violations = append(violations, leaked...)
		}
		if err != nil {
			printError(stderr, configName, file, err)
			return exitError
		}

		for _, v := range violations {
			fmt.Fprintln(stderr, formatViolation(v, configName))
			code = exitViolations
		}
		for _, w := range warnings {
			fmt.Fprintln(stderr, formatWarning(w))
		}
	}
	return code
}

// printError prints the error that stops the run. subject is the file being
// checked, or what was being done when no file was.
func printError(stderr io.Writer, configName, subject string, err error) {
	var configErr *configError
	switch {
	case errors.As(err, &configErr):
		fmt.Fprintf(stderr, "sops-keeper: %s: %v\n", configName, err)
	case errors.Is(err, errCannotDecrypt):
		fmt.Fprintf(stderr, "sops-keeper: %s: cannot decrypt it to compare with its plaintext history "+
			"(are its sops keys available?)\n", subject)
	case errors.Is(err, errMissingObjects):
		fmt.Fprintln(stderr, "sops-keeper: --check-history needs the full git history "+
			"(objects are missing, a partial clone?): fetch them, or drop the flag")
	case errors.Is(err, errGit):
		fmt.Fprintf(stderr, "sops-keeper: %v\n", errHistoryGit)
	default:
		fmt.Fprintf(stderr, "sops-keeper: %s\n", describeError(subject, err))
	}
}

// describeError returns the text printed for an error of file. Only errors
// known not to quote the file's content are printed verbatim; anything else
// could carry a value, so only the file is named.
func describeError(file string, err error) string {
	var pathErr *fs.PathError
	if errors.As(err, &pathErr) || errors.Is(err, errUnwalkable) {
		return err.Error()
	}
	return file + ": unexpected error"
}
