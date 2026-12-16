# Contributing

Thanks for helping. This guide covers how the repository is laid out, how to
check a change before you open a pull request, and the rules each hook must
keep.

## Layout

- Each hook is one entry in `.pre-commit-hooks.yaml`.
- Go hooks share the module at the root. A hook's binary lives in
  `cmd/<hook>/` and its logic in `internal/<hook>/`. pre-commit runs
  `go install ./...`, so every binary under `cmd/` is installed together and
  each entry calls its own by `entry`.

## Language

Everything in the repository is written in English: code, identifiers and
comments, the messages a hook prints, the README and this guide, the hook
descriptions in `.pre-commit-hooks.yaml`, scripts, commit messages and pull
requests.

## Setup

You need:

- Go, at the version in `go.mod`.
- [golangci-lint](https://golangci-lint.run) v2 (the config is
  `.golangci.yaml`).
- [pre-commit](https://pre-commit.com) 4.4.0 or later, for the end-to-end
  test (its local hook uses `language: unsupported`).

## Checking a change

Run what CI runs (`.github/workflows/ci.yaml`), in the same order:

```sh
go vet ./...
golangci-lint run
go test ./...
bash scripts/e2e-try-repo.sh   # pre-commit try-repo against a throwaway repository
```

Lint is strict: staticcheck runs with `all`, so a deprecated API (SA1019) fails
CI. A dependency bump that deprecates something we call needs the call site
fixed in the same pull request.

## Rules for sops-keeper

These are tested; a change that breaks one will not be merged.

- **Never print a value or a comment** of a checked file: only the file, the
  key path and the reason. Errors from sops can quote the file, so they are
  never printed as they come. A key segment that may hold a secret is printed
  as `(unprintable key)`.
- **No key material in the repository.** Encrypted fixtures are built in the
  test with a throwaway age identity (`encryptFixture` in
  `internal/sopskeeper/sopstest_test.go`).
- **Match sops.** The file stores and what gets encrypted come from sops
  itself, used as a library. Rule selection is a copy of sops' unexported
  `parseCreationRuleForFile` at the version in `go.mod`, and format detection
  also probes the formats sops would not try: a sops bump must be checked
  against both. When the hook and sops can disagree, add a test that compares
  them (as `TestSopsConfig_RuleFor_matchesSops` does).
- **Messages are documented where they are quoted.** A change to a message
  updates the README's output section and `scripts/e2e-try-repo.sh` in the same commit.
- **Behaviour changes are documented.** A new case, flag or exit code goes in
  the README along with its tests.

## Tests

- Use the standard `testing` package with
  [testify](https://github.com/stretchr/testify): `require` for steps that
  must succeed, `assert` for the checks.
- Group related cases in one table-driven test with `t.Run` and a name that
  says the case.
- A bug fix comes with a test that fails without it.

## Adding a hook

1. Add its entry to `.pre-commit-hooks.yaml`.
2. Put the binary in `cmd/<hook>/` and the logic in `internal/<hook>/`.
3. Add a row to the hook table in the README and a section that explains
   usage, arguments, output and exit codes.
4. Cover it end to end with `pre-commit try-repo`, as
   `scripts/e2e-try-repo.sh` does for sops-keeper.

## Commits

Use [Conventional Commits](https://www.conventionalcommits.org):

```
fix(sops-keeper): never print a key that may hold a secret
```

- Types: `feat`, `fix`, `perf`, `test`, `docs`, `ci`, `build`, `refactor`.
- The scope is the hook name; leave it out for changes that are not about
  one hook (`ci: bump actions to their current majors`).
- The first line is imperative, lower case, without a final period, and at
  most 72 characters.
- The body explains why: what was wrong and what the change does
  about it.
- One logical change per commit.

## Pull requests

- Branch off `main` (`feature/<topic>`, `fix/<topic>`) and open the pull
  request against `main`.
- CI must be green before merge.
- Dependabot opens weekly pull requests for Go modules and GitHub Actions.
  Each one must pass the same checks; fix whatever the bump breaks on its own
  branch.

## Releases

Maintainers release from `main`:

1. Update `rev:` in the README's usage example to the new version and commit
   it to `main`.
2. Tag that commit with a signed, annotated semver tag:

   ```sh
   git tag -s v0.1.2 -m "sops-keeper v0.1.2: <summary>"
   git push origin v0.1.2
   ```

Clients pin the tag in `rev:`, so a pushed tag is not moved once anyone may
have fetched it.

## License

By contributing you agree that your work is released under the
[MIT License](LICENSE).
