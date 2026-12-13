#!/usr/bin/env bash
# End-to-end test: runs the sops-keeper hook through `pre-commit try-repo`
# against a throwaway client repository. Version: v20261211
set -euo pipefail

#######################################
# Print an age recipient: a throwaway one when age-keygen exists, a fixed public one otherwise
#
# Globals:
#   None
# Arguments:
#   None
# Outputs:
#   age public key to stdout.
# Returns:
#   None
#######################################
this::print_age_recipient() {
  local key_file
  key_file=''
  local recipient
  recipient=''
  if command -v age-keygen 1> /dev/null; then
    key_file="${TMPDIR:-/tmp}/$$.age-key"
    age-keygen -o "${key_file}" 2> /dev/null
    recipient="$(age-keygen -y "${key_file}")"
    rm -f "${key_file}"
  else
    # a public key is not a secret; nobody holds its private half
    recipient='age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p'
  fi
  printf '%s\n' "${recipient}"
}

#######################################
# Run the hook on one file and assert the outcome
#
# Notes:
#   - exits from shell when the outcome is not the expected one.
#
# Globals:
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
  output="$(pre-commit try-repo "${REPO_ROOT}" sops-keeper --files "${file}" 2>&1)" || status=$?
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

main() {
  # global variables
  #
  REPO_ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
  readonly REPO_ROOT
  # local variables
  #
  local recipient
  recipient=''
  local work_dir
  work_dir=''
  # main
  #
  command -v pre-commit 1> /dev/null || {
    printf '%s\n' "'pre-commit' is NOT installed, exiting." >&2
    exit 1
  }
  recipient="$(this::print_age_recipient)"
  work_dir="$(mktemp -d)"
  # shellcheck disable=SC2064 # expand now: the path is fixed
  trap "rm -rf -- '${work_dir}'" EXIT
  cd -- "${work_dir}"
  git init --quiet .
  mkdir secrets
  printf '%s\n' \
    'creation_rules:' \
    "  - path_regex: '^secrets/'" \
    "    age: ${recipient}" > .sops.yaml
  printf '%s\n' 'password: hunter2' > secrets/db.yaml
  printf '%s\n' 'name: demo' > app.yaml
  git add .
  this::assert_hook secrets/db.yaml fail 'secrets/db.yaml: file is not encrypted (rule 1 of .sops.yaml)'
  this::assert_hook app.yaml pass
  printf '%s\n' 'e2e OK'
}

# main (bats)
#
if [[ ${BASH_SOURCE[0]} == "${0}" ]]; then
  main "${@}"
fi
