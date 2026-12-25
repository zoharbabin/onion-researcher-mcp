#!/bin/sh
# Runs the command given as arguments and, when asked, also saves its audit trail.
# Usage: sh save-audit.sh docker compose run --rm -T mcp
#
# ONION_AUDIT_LOG_DIR (an absolute path) turns it on. Read it from the shell only: this script
# runs before Compose reads .env. Unset or empty: the command runs as given.
# Set: each run gets a new file (mode 0600) that holds the audit lines and the chain head line
# of stderr, and nothing else. stdin, stdout and all of stderr pass through. The command takes
# the place of this shell, so its exit code and its signals are its own.
# If the file cannot be made, one warning goes to stderr and the command still runs.

# The names are long so that they do not clash with a variable of the command.
save_audit_dir=${ONION_AUDIT_LOG_DIR:-}
[ -n "$save_audit_dir" ] || exec "$@"

warn() { echo "save-audit: the audit trail is not saved: $1" >&2; }

case $save_audit_dir in
/*) ;;
*)
  warn "ONION_AUDIT_LOG_DIR is not an absolute path"
  exec "$@"
  ;;
esac
# With `/` or `/.` at the end, -L would follow the link.
while :; do
  case $save_audit_dir in
  ?*/) save_audit_dir=${save_audit_dir%/} ;;
  */.) save_audit_dir=${save_audit_dir%.} ;;
  *) break ;;
  esac
done
if [ -L "$save_audit_dir" ]; then
  warn "the folder is a symlink"
  exec "$@"
fi

save_audit_file=$save_audit_dir/mcp-audit-$(date -u +%Y%m%dT%H%M%SZ)-$$.log
# A subshell, so that a failed redirect cannot end this shell and the umask of the command
# stays as it was. Nothing that already has the name is opened: opening a named pipe would
# block the start. `set -C` also refuses a file or a link that appears after the test.
if ! (umask 077 && mkdir -p "$save_audit_dir" &&
  [ ! -e "$save_audit_file" ] && [ ! -L "$save_audit_file" ] &&
  set -C && : >"$save_audit_file") 2>/dev/null; then
  warn "cannot make a new file in the folder"
  exec "$@"
fi
if ! { save_audit_tmp=$(mktemp -d) && mkfifo "$save_audit_tmp/stderr"; } 2>/dev/null; then
  rm -f "$save_audit_file"
  [ -z "$save_audit_tmp" ] || rm -rf "$save_audit_tmp"
  warn "cannot make a pipe"
  exec "$@"
fi

# The copier. It ignores signals sent to the process group, and a client that stops reading
# stderr does not end it, so it can take the last lines. It ends when the command closes
# stderr. Its stdout is not the stdout of the session.
(
  trap '' INT TERM HUP PIPE
  # This runs after both ends of the pipe are open, so the name is not needed any more.
  rm -rf "$save_audit_tmp"
  { tee /dev/fd/3 >&2; } 3>&1 | while IFS= read -r line; do
    case $line in
    '{"seq":'* | 'onion-researcher-mcp: audit chain head '*) printf '%s\n' "$line" ;;
    esac
  done >>"$save_audit_file"
) <"$save_audit_tmp/stderr" >/dev/null &

exec "$@" 2>"$save_audit_tmp/stderr"
