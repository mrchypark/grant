#!/bin/sh
# Executable-level stdout and cgo-free build checks (including package init).
set -eu
root=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
command -v go >/dev/null
task_dir=$(mktemp -d "${TMPDIR:-/tmp}/grant-cli-contract.XXXXXX")
trap 'rm -rf "$task_dir"' EXIT HUP INT TERM
(cd "$root" && CGO_ENABLED=0 go build -o "$task_dir/" ./cmd/...)
if "$task_dir/grant" invalid-command >"$task_dir/server.out" 2>"$task_dir/server.err"; then
 echo 'server accepted unknown command' >&2; exit 1
fi
[ ! -s "$task_dir/server.out" ]
[ -s "$task_dir/server.err" ]
printf '%s\n' 'cgo-free builds and grant invalid-command output contract passed'

# Exercise the supported restore command and actual Grant authority after
# Local DataDir loss. A missing or skipped test must not satisfy this gate.
(cd "$root" && CGO_ENABLED=0 go test -mod=readonly -count=1 -v \
  -run '^TestRestoreLocalStorage' ./cmd/grant ./internal/grant) >"$task_dir/recovery.log" 2>&1 || {
  cat "$task_dir/recovery.log" >&2
  exit 1
}
for contract in Entrypoint AuthorityContinuity RejectsBeforeOpen PreservesEvidence NoGrantSQL Cancelled; do
  grep "^--- PASS: TestRestoreLocalStorage$contract " "$task_dir/recovery.log"
done
