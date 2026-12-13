package sopskeeper

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// Exit codes of the command.
const (
	exitOK         = 0
	exitViolations = 1
	exitError      = 2
)

// errConfigWithoutPath is a --config flag with no path after it.
var errConfigWithoutPath = errors.New("--config needs a path")

// auditConfigPath is the file whose presence turns the sops audit on; tests
// point it elsewhere.
var auditConfigPath = "/etc/sops/audit.yaml"

// Run is the hook: args are the command line without the program name. It
// writes what it finds to stderr and returns the exit code.
func Run(args []string, stderr io.Writer, getenv func(string) string) int {
	cli, err := parseArgs(args)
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

	path, found, err := FindConfigPath(cli.config, getenv)
	if err != nil {
		fmt.Fprintf(stderr, "sops-keeper: %v\n", err)
		return exitError
	}
	if !found {
		return exitOK
	}
	cfg, err := LoadConfig(path)
	if err != nil {
		fmt.Fprintf(stderr, "sops-keeper: %v\n", err)
		return exitError
	}
	if cfg == nil {
		return exitOK
	}

	return checkFiles(cfg, cli.files, cli.requireAll, stderr)
}

// cliArgs is the parsed command line.
type cliArgs struct {
	requireAll bool
	config     string
	files      []string
}

// parseArgs reads --require-all, --config <path>, --config=<path> and -- up
// to the first other argument, which starts the files. Only those flags are
// known, so a staged file whose name starts with "-" is never taken for one.
func parseArgs(args []string) (cliArgs, error) {
	var cli cliArgs
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case arg == "--":
			cli.files = args[i+1:]
			return cli, nil
		case arg == "--require-all":
			cli.requireAll = true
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
		default:
			cli.files = args[i:]
			return cli, nil
		}
	}
	return cli, nil
}

// checkFiles checks every file in order and prints its violations together.
func checkFiles(cfg *Config, files []string, requireAll bool, stderr io.Writer) int {
	configName := filepath.Base(cfg.Path)
	code := exitOK

	for _, file := range files {
		violations, err := CheckFile(cfg, file, requireAll)
		var configErr *ConfigError
		switch {
		case errors.As(err, &configErr):
			fmt.Fprintf(stderr, "sops-keeper: %s: %v\n", configName, err)
			return exitError
		case err != nil:
			fmt.Fprintf(stderr, "sops-keeper: %s\n", describeError(file, err))
			return exitError
		}

		for _, v := range violations {
			fmt.Fprintln(stderr, FormatViolation(v, configName))
			code = exitViolations
		}
	}
	return code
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
