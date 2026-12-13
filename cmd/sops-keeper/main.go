// Command sops-keeper is a pre-commit hook that rejects files .sops.yaml says
// must be encrypted with sops.
package main

import (
	"os"

	"github.com/parera10/pre-commit-hooks/internal/sopskeeper"
)

func main() {
	os.Exit(sopskeeper.Run(os.Args[1:], os.Stderr, os.Getenv))
}
