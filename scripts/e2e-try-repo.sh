#!/usr/bin/env bash
# End-to-end test: runs the sops-keeper hook through `pre-commit try-repo`
# against a throwaway client repository. Version: v20261216
set -euo pipefail

#######################################
# Run the hook on one file and assert the outcome
#
# Notes:
#   - exits from shell when the outcome is not the expected one.
#
# Globals:
#   CLEAN_ENV_UNSET
#   REPO_ROOT
# Arguments:
#   1: file to check (required, path)
#   2: expected exit status, 'fail' or 'pass' (required, string)
#   3: line that must appear in the output (optional, string)
# Outputs:
#   Progress to stdout.
# Returns:
#   None
#######################################
this::assert_hook() {
  local file
  file="${1:?}"
  local expectation
  expectation="${2:?}"
  local expected_line
  expected_line="${3:-}"
  local output
  output=''
  local status
  status=0
  printf '%s\n' "running sops-keeper on '${file}' (expecting ${expectation})..."
  output="$(env "${CLEAN_ENV_UNSET[@]}" pre-commit try-repo "${REPO_ROOT}" sops-keeper --files "${file}" 2>&1)" || status=$?
  case "${expectation}" in
    fail)
      if [ "${status}" -eq 0 ]; then
        printf '%s\n' "'${file}' passed but was expected to fail, exiting." >&2
        printf '%s\n' "${output}" >&2
        exit 1
      fi
      ;;
    pass)
      if [ "${status}" -ne 0 ]; then
        printf '%s\n' "'${file}' failed but was expected to pass, exiting." >&2
        printf '%s\n' "${output}" >&2
        exit 1
      fi
      ;;
    *)
      printf '%s\n' "'${expectation}' expectation is NOT supported, exiting." >&2
      exit 1
      ;;
  esac
  if [ -n "${expected_line}" ]; then
    if printf '%s\n' "${output}" | grep -qF -- "${expected_line}"; then
      :
    else
      printf '%s\n' "line '${expected_line}' NOT found in the output, exiting." >&2
      printf '%s\n' "${output}" >&2
      exit 1
    fi
  fi
}

#######################################
# Run a command isolated from the developer's git config, sops settings and keys
#
# Globals:
#   CLEAN_ENV_UNSET
#   ISOLATED_HOME
#   ISOLATED_KEY_FILE
# Arguments:
#   @: command and its arguments (required)
# Outputs:
#   Whatever the command prints.
# Returns:
#   The command's exit status.
#######################################
this::isolated() {
  env \
    "${CLEAN_ENV_UNSET[@]}" \
    HOME="${ISOLATED_HOME}" XDG_CONFIG_HOME="${ISOLATED_HOME}" \
    GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1 \
    GIT_AUTHOR_NAME=e2e GIT_AUTHOR_EMAIL=e2e@example.com \
    GIT_COMMITTER_NAME=e2e GIT_COMMITTER_EMAIL=e2e@example.com \
    SOPS_AGE_KEY_FILE="${ISOLATED_KEY_FILE}" \
    "${@}"
}

#######################################
# Run the --check-history hook on one file of the client repository and assert the outcome
#
# Notes:
#   - runs from the current directory, which must be the client repository.
#   - exits from shell when the outcome is not the expected one.
#
# Globals:
#   None
# Arguments:
#   1: file to check (required, path)
#   2: expected exit status, 'fail' or 'pass' (required, string)
#   3: line that must appear in the output (required, string)
# Outputs:
#   Progress to stdout.
# Returns:
#   None
#######################################
this::assert_history_hook() {
  local file
  file="${1:?}"
  local expectation
  expectation="${2:?}"
  local expected_line
  expected_line="${3:?}"
  local output
  output=''
  local status
  status=0
  printf '%s\n' "running sops-keeper --check-history on '${file}' (expecting ${expectation})..."
  output="$(this::isolated pre-commit run --files "${file}" 2>&1)" || status=$?
  if [ "${expectation}" = 'fail' ] && [ "${status}" -eq 0 ]; then
    printf '%s\n' "'${file}' passed but was expected to fail, exiting." >&2
    printf '%s\n' "${output}" >&2
    exit 1
  fi
  if [ "${expectation}" = 'pass' ] && [ "${status}" -ne 0 ]; then
    printf '%s\n' "'${file}' failed but was expected to pass, exiting." >&2
    printf '%s\n' "${output}" >&2
    exit 1
  fi
  if ! printf '%s\n' "${output}" | grep -qF -- "${expected_line}"; then
    printf '%s\n' "line '${expected_line}' NOT found in the output, exiting." >&2
    printf '%s\n' "${output}" >&2
    exit 1
  fi
}

#######################################
# Check --check-history: a file encrypted after it was committed in plaintext
#
# Notes:
#   - needs go, to build sops, age-keygen and the hook from REPO_ROOT.
#   - uses a throwaway client repository and age key, isolated from the developer's.
#
# Globals:
#   REPO_ROOT
#   ISOLATED_HOME
#   ISOLATED_KEY_FILE
# Arguments:
#   1: directory to work in (required, path)
# Outputs:
#   Progress to stdout.
# Returns:
#   None
#######################################
this::check_history() {
  local work_dir
  work_dir="${1:?}"
  local bin_dir
  bin_dir="${work_dir}/bin"
  local client_dir
  client_dir="${work_dir}/history-client"
  local recipient
  recipient=''
  command -v go 1> /dev/null || {
    printf '%s\n' "'go' is NOT installed, exiting." >&2
    exit 1
  }
  (
    cd -- "${REPO_ROOT}"
    go build -o "${bin_dir}/sops" github.com/getsops/sops/v3/cmd/sops
    go build -o "${bin_dir}/age-keygen" filippo.io/age/cmd/age-keygen
    go build -o "${bin_dir}/sops-keeper" ./cmd/sops-keeper
  )
  mkdir -p "${ISOLATED_HOME}" "${client_dir}/secrets"
  "${bin_dir}/age-keygen" -o "${ISOLATED_KEY_FILE}" 2> /dev/null
  recipient="$("${bin_dir}/age-keygen" -y "${ISOLATED_KEY_FILE}")"
  cd -- "${client_dir}"
  this::isolated git init --quiet .
  printf '%s\n' \
    'creation_rules:' \
    "  - path_regex: '^secrets/'" \
    "    age: ${recipient}" > .sops.yaml
  printf '%s\n' \
    'repos:' \
    '  - repo: local' \
    '    hooks:' \
    '      - id: sops-keeper' \
    '        name: sops-keeper' \
    '        language: unsupported' \
    "        entry: ${bin_dir}/sops-keeper --check-history" \
    '        verbose: true' > .pre-commit-config.yaml
  printf '%s\n' 'token: hunter2' 'host: db.example.com' > secrets/api.yaml
  this::isolated git add .
  this::isolated git commit --quiet --no-verify -m 'add the api secrets in plaintext'
  this::isolated "${bin_dir}/sops" encrypt --in-place secrets/api.yaml
  this::isolated git add secrets/api.yaml
  this::assert_history_hook secrets/api.yaml fail \
    'secrets/api.yaml: content is the same as a plaintext version in git history'
  this::isolated "${bin_dir}/sops" set secrets/api.yaml '["token"]' '"rotated"'
  this::isolated git add secrets/api.yaml
  this::assert_history_hook secrets/api.yaml pass \
    'sops-keeper: warning: secrets/api.yaml was in plaintext in git history'
}

#######################################
# Check the hook end to end: part 1 through pre-commit try-repo, part 2 with --check-history
#
# Notes:
#   - exits from shell when pre-commit is missing or older than 4.4.0, or a check fails.
#
# Globals:
#   AGE_RECIPIENT
#   CLEAN_ENV_UNSET
#   ISOLATED_HOME
#   ISOLATED_KEY_FILE
#   PRE_COMMIT_MIN_MAJOR
#   PRE_COMMIT_MIN_MINOR
#   REPO_ROOT
# Arguments:
#   None
# Outputs:
#   Progress to stdout.
# Returns:
#   None
#######################################
main() {
  # global variables
  #
  # INFO a public key is not a secret; nobody holds its private half, and the hook ignores key fields
  readonly AGE_RECIPIENT='age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p'
  readonly PRE_COMMIT_MIN_MAJOR=4
  readonly PRE_COMMIT_MIN_MINOR=4
  REPO_ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
  readonly REPO_ROOT
  CLEAN_ENV_UNSET=()
  ISOLATED_HOME=''
  ISOLATED_KEY_FILE=''
  # local variables
  #
  local env_name
  env_name=''
  local env_names
  env_names=''
  local pre_commit_major
  pre_commit_major=''
  local pre_commit_minor
  pre_commit_minor=''
  local pre_commit_version
  pre_commit_version=''
  local work_dir
  work_dir=''
  # main
  #
  command -v pre-commit 1> /dev/null || {
    printf '%s\n' "'pre-commit' is NOT installed, exiting." >&2
    exit 1
  }
  #
  # Notes:
  #   - the hook runs with 'language: unsupported', added in pre-commit 4.4.0.
  #
  pre_commit_version="$(pre-commit --version)" || {
    printf '%s\n' "'pre-commit --version' failed, exiting." >&2
    exit 1
  }
  pre_commit_version="${pre_commit_version%%$'\n'*}"
  pre_commit_version="${pre_commit_version##* }"
  pre_commit_major="${pre_commit_version%%.*}"
  pre_commit_minor="${pre_commit_version#*.}"
  pre_commit_minor="${pre_commit_minor%%.*}"
  if [[ ${pre_commit_version} == *.* && ${pre_commit_major} =~ ^[0-9]+$ && ${pre_commit_minor} =~ ^[0-9]+$ ]]; then
    :
  else
    printf '%s\n' "'${pre_commit_version}' pre-commit version could NOT be read, exiting." >&2
    exit 1
  fi
  if [ "${pre_commit_major}" -lt "${PRE_COMMIT_MIN_MAJOR}" ] \
    || { [ "${pre_commit_major}" -eq "${PRE_COMMIT_MIN_MAJOR}" ] && [ "${pre_commit_minor}" -lt "${PRE_COMMIT_MIN_MINOR}" ]; }; then
    printf '%s\n' "'${pre_commit_version}' pre-commit is older than ${PRE_COMMIT_MIN_MAJOR}.${PRE_COMMIT_MIN_MINOR}.0, exiting." >&2
    exit 1
  fi
  #
  # Notes:
  #   - every SOPS_ variable (config, recipients, keys), every GIT_ variable (GIT_CONFIG_COUNT,
  #     GIT_CONFIG_PARAMETERS, GIT_DIR...) and SKIP would change what the hook, sops or git
  #     does, so both parts run without them; HOME is kept for part 1, whose pre-commit
  #     try-repo builds the hook with the developer's Go caches.
  #
  CLEAN_ENV_UNSET=(-u SKIP)
  env_names="$(compgen -e)"
  for env_name in ${env_names}; do
    case "${env_name}" in
      GIT_* | SOPS_*) CLEAN_ENV_UNSET+=(-u "${env_name}") ;;
      *) ;;
    esac
  done
  readonly CLEAN_ENV_UNSET
  work_dir="$(mktemp -d)"
  # shellcheck disable=SC2064 # expand now: the path is fixed
  trap "rm -rf -- '${work_dir}'" EXIT
  cd -- "${work_dir}"
  git init --quiet .
  mkdir secrets
  printf '%s\n' \
    'creation_rules:' \
    "  - path_regex: '^secrets/'" \
    "    age: ${AGE_RECIPIENT}" > .sops.yaml
  printf '%s\n' 'password: hunter2' > secrets/db.yaml
  printf '%s\n' 'name: demo' > app.yaml
  git add .
  this::assert_hook secrets/db.yaml fail 'secrets/db.yaml: file is not encrypted (rule 1 of .sops.yaml)'
  this::assert_hook app.yaml pass
  ISOLATED_HOME="${work_dir}/home"
  ISOLATED_KEY_FILE="${work_dir}/age-key.txt"
  readonly ISOLATED_HOME ISOLATED_KEY_FILE
  this::check_history "${work_dir}"
  printf '%s\n' 'e2e OK'
}

# main (bats)
#
if [[ ${BASH_SOURCE[0]} == "${0}" ]]; then
  main "${@}"
fi
