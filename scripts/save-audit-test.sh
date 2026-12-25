#!/usr/bin/env bash
# Shows that scripts/save-audit.sh saves only the audit lines, changes nothing else about the
# command it runs, and never writes over a file. No Docker: the command is a stand-in.
# The same cases then run against broken copies of the script, and each copy must fail.
set -u -m
cd "$(dirname "$0")/.." || exit 1
root=$PWD
tmp=$(mktemp -d)
trap 'chmod -R u+w "$tmp" 2>/dev/null; rm -rf "$tmp"' EXIT

head_line="onion-researcher-mcp: audit chain head $(printf '%064d' 0)"
# What the stand-in writes to stderr: two audit lines, the head line, and lines that must not
# be saved (Compose progress, a diagnostic, an audit prefix that is not at the start of the
# line, and a last line with no newline).
cat >"$tmp/cmd.sh" <<CMD
printf '%s\n' ' Container demo-net-1  Running' >&2
printf '%s\n' '{"seq":0,"kind":"config_bound","x":"a\\\\b"}' >&2
printf '%s\n' 'onion-researcher-mcp: starting' 'note {"seq":9}' ' {"seq":9}' >&2
read -r request
printf '%s\n' "answer to \$request, umask \$(umask)"
printf '%s\n' '{"seq":1,"kind":"session_end"}' '$head_line' >&2
printf 'cut {"se' >&2
exit 7
CMD
printf '%s\n' '{"seq":0,"kind":"config_bound","x":"a\\b"}' '{"seq":1,"kind":"session_end"}' "$head_line" >"$tmp/want"

mode_of() { ls -ld "$1" | cut -c1-10; }
bad() { echo "FAIL: $1"; failed=1; }

# run <script> <folder or -> : runs the stand-in. Sets rc, and leaves $tmp/out and $tmp/err.
# The pipe on stderr ends only when the copier has ended, so the file is complete after it.
run() {
  local script=$1 dir=$2
  if [ "$dir" = - ]; then
    echo ping | env -u ONION_AUDIT_LOG_DIR sh "$script" sh "$tmp/cmd.sh" 2>&1 >"$tmp/out" | cat >"$tmp/err"
  else
    echo ping | ONION_AUDIT_LOG_DIR=$dir sh "$script" sh "$tmp/cmd.sh" 2>&1 >"$tmp/out" | cat >"$tmp/err"
  fi
  rc=${PIPESTATUS[1]}
}

# Waits up to 5 s for a condition.
wait_for() {
  for _ in $(seq 50); do "$@" && return 0; sleep 0.1; done
  return 1
}

# suite <script>: every case. Returns 1 when one fails.
suite() {
  local script=$1 failed=0 d=$tmp/s f before pid
  rm -rf "$d"; mkdir -p "$d"

  run "$script" -; cp "$tmp/err" "$d/plain.err"; cp "$tmp/out" "$d/plain.out"
  [ "$rc" = 7 ] || bad "off: exit code $rc"
  [ "$(cat "$d/plain.out")" = "answer to ping, umask $(umask)" ] || bad "off: stdout"
  run "$script" ""
  [ "$rc" = 7 ] && cmp -s "$tmp/err" "$d/plain.err" || bad "empty value: not as off"

  run "$script" "$d/new dir/log/"
  [ "$rc" = 7 ] || bad "on: exit code $rc"
  cmp -s "$tmp/out" "$d/plain.out" || bad "on: stdout changed"
  cmp -s "$tmp/err" "$d/plain.err" || bad "on: stderr changed"
  set -- "$d/new dir"/log/mcp-audit-*.log
  [ $# = 1 ] && [ -f "$1" ] || bad "on: not one file"
  f=$1
  cmp -s "$f" "$tmp/want" || bad "on: the file is not exactly the audit lines and the head line"
  [ "$(mode_of "$f")" = -rw------- ] || bad "on: file mode $(mode_of "$f")"
  [ "$(mode_of "$d/new dir/log")" = drwx------ ] || bad "on: folder mode $(mode_of "$d/new dir/log")"
  before=$(cat "$f")
  run "$script" "$d/new dir/log"
  set -- "$d/new dir"/log/mcp-audit-*.log
  [ $# = 2 ] && [ "$(cat "$f")" = "$before" ] || bad "second session: not a second file"

  # A file, a link and a named pipe that already hold the name. The clock is fixed, and `$$`
  # stays the same through `exec`, so the name is known.
  mkdir -p "$d/bin" "$d/name-file" "$d/name-link" "$d/name-fifo"
  printf '#!/bin/sh\necho STAMP\n' >"$d/bin/date"; chmod +x "$d/bin/date"
  for kind in file link fifo; do
    echo old >"$d/victim"
    { PATH="$d/bin:$PATH" ONION_AUDIT_LOG_DIR=$d/name-$kind sh -c '
      n=$ONION_AUDIT_LOG_DIR/mcp-audit-STAMP-$$.log
      case $1 in
      file) echo old >"$n" ;;
      link) ln -s "$2/victim" "$n" ;;
      fifo) mkfifo "$n" ;;
      esac
      exec sh "$3" sh "$4"' sh "$kind" "$d" "$script" "$tmp/cmd.sh" </dev/null >/dev/null 2>"$d/taken.err"
      echo $? >"$d/name-$kind.rc"; } &
    pid=$!
    # A start that hangs is ended here, with its process group.
    wait_for test -s "$d/name-$kind.rc" || kill -KILL -- "-$pid" 2>/dev/null
    wait "$pid" 2>/dev/null
    [ "$(cat "$d/name-$kind.rc" 2>/dev/null)" = 7 ] || bad "name taken by a $kind: the command did not run"
    grep -q '^save-audit: the audit trail is not saved: ' "$d/taken.err" || bad "name taken by a $kind: no warning"
  done
  [ "$(cat "$d"/name-file/mcp-audit-STAMP-*.log)" = old ] || bad "a file that was there was written"
  [ "$(cat "$d/victim")" = old ] || bad "a link that was there was followed"

  # Variables that the caller exports reach the command unchanged.
  for f in "" "$d/env"; do
    [ "$(dir=a file=b tmp=c line=d ONION_AUDIT_LOG_DIR=$f sh "$script" sh -c 'echo "$dir$file$tmp$line"' 2>/dev/null)" = abcd ] ||
      bad "a variable of the caller was changed (ONION_AUDIT_LOG_DIR=${f:+set})"
  done

  # The temporary folder of the pipe. `mktemp` is a stand-in, so the folder is known.
  mkdir -p "$d/mk"
  printf '#!/bin/sh\nmkdir "%s" && echo "%s"\n' "$d/mt" "$d/mt" >"$d/mk/mktemp"
  chmod +x "$d/mk/mktemp"
  PATH="$d/mk:$PATH" run "$script" "$d/mtlog"
  [ "$rc" = 7 ] && cmp -s "$d"/mtlog/mcp-audit-*.log "$tmp/want" || bad "known temporary folder: not saved"
  [ ! -e "$d/mt" ] || bad "the temporary folder is left"
  # No pipe can be made: the new file and the temporary folder go, and the command runs.
  rm -rf "$d/mt"
  printf '#!/bin/sh\nexit 1\n' >"$d/mk/mkfifo"
  chmod +x "$d/mk/mkfifo"
  PATH="$d/mk:$PATH" run "$script" "$d/nofifo"
  [ "$rc" = 7 ] && cmp -s "$tmp/out" "$d/plain.out" || bad "no pipe: not as off"
  grep -q '^save-audit: the audit trail is not saved: cannot make a pipe$' "$tmp/err" || bad "no pipe: no warning"
  [ -d "$d/nofifo" ] && [ -z "$(ls -A "$d/nofifo")" ] || bad "no pipe: the new file is left"
  [ ! -e "$d/mt" ] || bad "no pipe: the temporary folder is left"

  # Folders that are refused or cannot be used. The command runs as if the option were off.
  mkdir -p "$d/real" "$d/readonly"; ln -s "$d/real" "$d/link"; echo x >"$d/afile"
  chmod 500 "$d/readonly"
  for f in "$d/link" "$d/link/" "$d/link//" "$d/link/." "$d/link/./" "$d/readonly" "$d/readonly/sub" "$d/afile" relative/dir; do
    (cd "$d" && run "$script" "$f"; echo "$rc" >rc)
    [ "$(cat "$d/rc")" = 7 ] || bad "$f: exit code"
    cmp -s "$tmp/out" "$d/plain.out" || bad "$f: stdout changed"
    grep -q '^save-audit: the audit trail is not saved: ' "$tmp/err" || bad "$f: no warning"
    [ "$(grep -v '^save-audit: ' "$tmp/err")" = "$(cat "$d/plain.err")" ] || bad "$f: stderr changed"
    grep -qF "$d" "$tmp/err" && bad "$f: the warning holds the path"
  done
  [ -z "$(ls -A "$d/real")" ] || bad "a linked folder was written"
  [ ! -e "$d/relative" ] || bad "a relative folder was made"

  # The client stops reading stderr. The command ends the same way and the file is whole.
  echo ping | ONION_AUDIT_LOG_DIR=$d/closed sh "$script" sh -c '
    echo "{\"seq\":0}" >&2; sleep 0.5
    echo "{\"seq\":1}" >&2; echo "{\"seq\":2}" >&2; echo done' 2>&1 >"$d/closed.out" | head -n 1 >/dev/null
  rc=${PIPESTATUS[1]}
  [ "$rc" = 0 ] && [ "$(cat "$d/closed.out")" = "done" ] || bad "closed stderr: the command ended with $rc"
  wait_for grep -q '"seq":2' "$d"/closed/mcp-audit-*.log 2>/dev/null || bad "closed stderr: lines lost"

  # Signals, to the process and to its process group (job control gives the job its own).
  # A shell cannot trap a signal that was ignored when it started, so python resets them first.
  local sig
  for sig in TERM HUP INT; do
    for target in process group; do
      rm -rf "$d/sig"; rm -f "$d/ready"
      ONION_AUDIT_LOG_DIR=$d/sig python3 -I -c '
import os, signal, sys
for s in (signal.SIGTERM, signal.SIGHUP, signal.SIGINT):
    signal.signal(s, signal.SIG_DFL)
os.execvp("sh", ["sh"] + sys.argv[1:])' "$script" sh -c '
        trap "echo {\\\"seq\\\":1} >&2; exit 42" TERM HUP INT
        echo "{\"seq\":0}" >&2; : >"$1"
        i=0; while [ $i -lt 40 ]; do sleep 0.1; i=$((i + 1)); done' sh "$d/ready" 2>"$d/sig.err" &
      pid=$!
      wait_for test -e "$d/ready" || bad "$sig to the $target: the command did not start"
      if [ "$target" = group ]; then kill -"$sig" -- "-$pid"; else kill -"$sig" "$pid"; fi
      wait "$pid" 2>/dev/null; rc=$?
      [ "$rc" = 42 ] || bad "$sig to the $target: exit code $rc"
      wait_for grep -q '"seq":1' "$d"/sig/mcp-audit-*.log 2>/dev/null || bad "$sig to the $target: the last line was lost"
    done
  done

  # The command of the plugin, with a stand-in for docker.
  mkdir -p "$d/fake"
  cat >"$d/fake/docker" <<'DOCKER'
#!/bin/sh
echo "$*"
echo '{"seq":0}' >&2
DOCKER
  chmod +x "$d/fake/docker"
  python3 -I -c 'import json; print(json.load(open(".claude-plugin/plugin.json"))["mcpServers"]["onion-researcher"]["args"][1])' >"$d/plugin.cmd"
  mkdir -p "$d/plugin/scripts"; cp "$script" "$d/plugin/scripts/save-audit.sh"
  PATH="$d/fake:$PATH" CLAUDE_PLUGIN_ROOT=$d/plugin ONION_AUDIT_LOG_DIR=$d/plog \
    sh -c "$(cat "$d/plugin.cmd")" 2>&1 >"$d/plugin.out" | cat >/dev/null
  [ "$(cat "$d/plugin.out")" = "compose --project-directory $d/plugin -f $d/plugin/compose.yaml run --rm -T mcp" ] ||
    bad "plugin command: docker was called as: $(cat "$d/plugin.out")"
  [ "$(cat "$d"/plog/mcp-audit-*.log 2>/dev/null)" = '{"seq":0}' ] || bad "plugin command: no file"

  chmod -R u+w "$d"
  return "$failed"
}

fail=0
suite "$root/scripts/save-audit.sh" || fail=1

# Known-false: each broken copy must fail at least one case.
mutant() { # name, sed expression
  sed "$2" scripts/save-audit.sh >"$tmp/mutant.sh"
  if cmp -s "$tmp/mutant.sh" scripts/save-audit.sh; then echo "FAIL: mutant $1 changed nothing"; fail=1
  elif suite "$tmp/mutant.sh" >/dev/null 2>&1; then echo "FAIL: mutant $1 passed"; fail=1
  fi
}
mutant saves-everything  's/case $line in/case x in x) printf "%s\\n" "$line" ;; esac; case $line in/'
mutant follows-link      's/\[ -L "$save_audit_dir" \]/false/'
mutant keeps-slash       's/^  ?\*\/) save_audit_dir=.*$/  ?*\/) break ;;/'
mutant overwrites        's/set -C/:/; s/\[ ! -e "$save_audit_file" \] && \[ ! -L "$save_audit_file" \]/:/'
mutant opens-what-is-there 's/\[ ! -e "$save_audit_file" \] && \[ ! -L "$save_audit_file" \]/:/'
mutant wide-mode         's/umask 077/umask 022/'
mutant takes-relative    's/^\*)$/never-matches)/'
mutant no-signal-guard   's/trap .. INT TERM HUP PIPE/:/'
mutant takes-hup         's/trap .. INT TERM HUP PIPE/trap "" INT TERM PIPE/'
mutant takes-term        's/trap .. INT TERM HUP PIPE/trap "" INT HUP PIPE/'
mutant no-exec           's/^exec "$@" 2>"$save_audit_tmp\/stderr"$/"$@" 2>"$save_audit_tmp\/stderr"; exit 0/'
mutant stdout-noise      's/^save_audit_dir=${ONION_AUDIT_LOG_DIR:-}$/echo hello; &/'
mutant path-in-warning   's/is not saved: $1/is not saved: $1 ($save_audit_dir)/'
mutant stops-on-failure  's/warn "cannot make a new file in the folder"/exit 1/'
mutant keeps-file        's/^  rm -f "$save_audit_file"$/  :/'
mutant keeps-tmp         's/^  rm -rf "$save_audit_tmp"$/  :/'
mutant keeps-tmp-no-pipe 's/|| rm -rf "$save_audit_tmp"$/|| :/'
mutant clobbers-dir      's/save_audit_dir/dir/g'
mutant clobbers-file     's/save_audit_file/file/g'
mutant clobbers-tmp      's/save_audit_tmp/tmp/g'

[ "$fail" = 0 ] && echo "save-audit-check: ok"
exit "$fail"
