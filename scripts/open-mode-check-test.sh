#!/usr/bin/env bash
# Shows check-open-mode.py accepts the repo and rejects each way a shipped file could turn on
# open mode. Each case plants one file in an empty folder and runs the check on that folder.
set -u
cd "$(dirname "$0")/.."
python3 -I scripts/check-open-mode.py >/dev/null || { echo "FAIL: real repo rejected"; exit 1; }
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
fail=0
plant() { # name, file (relative), content. The check must fail and name the file.
  rm -rf "$tmp/t"; mkdir -p "$tmp/t/$(dirname "$2")"
  printf '%s\n' "$3" > "$tmp/t/$2"
  out=$(python3 -I scripts/check-open-mode.py --root "$tmp/t" 2>&1 >/dev/null)
  rc=$?
  if [ "$rc" = 0 ]; then echo "FAIL: accepted: $1"; fail=1
  elif ! printf '%s' "$out" | grep -qF -- "$2"; then echo "FAIL: $1 rejected without naming the file: $out"; fail=1; fi
}
clean() { # name, file, content that must pass
  rm -rf "$tmp/t"; mkdir -p "$tmp/t/$(dirname "$2")"
  printf '%s\n' "$3" > "$tmp/t/$2"
  python3 -I scripts/check-open-mode.py --root "$tmp/t" >/dev/null 2>&1 || { echo "FAIL: rejected: $1"; fail=1; }
}

# Plain forms, in the places a template could live.
plant example-mode examples/policy.example.toml 'mode = "open"'
plant example-mode-spaces examples/other.toml '  mode   =   "open"  '
plant example-flag examples/policy.example.toml 'allow_open_mode = true'
plant example-single-quotes examples/policy.example.toml "mode='open'"
plant example-after-a-comment examples/policy.example.toml 'x = 1 # fine
mode = "open"'
plant plugin-json .claude-plugin/plugin.json '{"mode": "open"}'
plant plugin-flag .claude-plugin/plugin.json '{"allow_open_mode": true}'
plant plugin-nested .claude-plugin/plugin.json '{"a": [{"b": {"mode": "open"}}]}'
plant compose-yaml compose.yaml '    mode: open'
plant compose-override compose.override.yaml '    mode: open'
plant docker-config docker/mcp/policy.toml 'mode = "open"'
plant test-fixture tests/container/policy.toml "mode = 'open'"
plant test-script tests/container/run.sh 'printf "mode = \"open\"\n" > policy.toml'
plant workflow .github/workflows/ci.yml '        run: echo "allow_open_mode = true" >> policy.toml'

# TOML spelled so that a plain text match would miss it. The parser reads what the server reads.
plant toml-unicode-escapes examples/policy.example.toml '"mo\u0064e" = "\u006fpen"'
plant toml-escaped-flag-key examples/policy.example.toml '"allow\u005fopen\u005fmode" = true'
plant toml-long-escapes examples/policy.example.toml '"\U0000006dode" = "\U0000006fpen"'
plant toml-quoted-key examples/policy.example.toml '"mode" = "open"'
plant readme-fenced-escapes README.md '```toml
"allow\u005fopen\u005fmode" = true
```'
plant yaml-flag-escapes compose.yaml '    "allow\u005fopen\u005fmode": true'
plant toml-quoted-dotted-key examples/policy.example.toml '"policy"."mode" = "open"'
plant toml-dotted-key examples/policy.example.toml 'policy.mode = "open"'
plant toml-literal-key examples/policy.example.toml "'mode' = 'open'"
plant toml-inline-table examples/policy.example.toml 'policy = { mode = "open" }'
plant toml-table-header examples/policy.example.toml '[policy]
mode = "open"'
plant toml-array-of-tables examples/policy.example.toml '[[x]]
allow_open_mode = true'
plant toml-multiline-string-value examples/policy.example.toml 'mode = """open"""'
plant toml-not-valid examples/policy.example.toml 'mode = "open'

# Fenced blocks in Markdown, in README.md and in docs/.
plant readme-fenced-toml README.md 'Text.

```toml
mode = "open"
allow_open_mode = true
```'
plant docs-fenced-toml docs/reference/policy.md '```toml
mode = "open"
```'
plant docs-fenced-untagged docs/limits.md '```
allow_open_mode = true
```'
plant docs-fenced-escapes docs/explanation/threat-model.md '```toml
"mo\u0064e" = "\u006fpen"
```'
plant docs-fenced-json docs/reference/policy.md '```json
{"mode": "open"}
```'
plant docs-fenced-shell docs/reference/policy.md '```bash
echo "mode = \"open\"" > config/policy.toml
```'
plant docs-fenced-tilde docs/reference/policy.md '~~~toml
mode = "open"
~~~'
plant docs-fenced-after-a-clean-block docs/reference/policy.md '```toml
mode = "strict"
```

Text.

```toml
mode = "open"
```'

# JSON and YAML spelled with escapes.
plant json-escapes .claude-plugin/plugin.json '{"mo\u0064e": "\u006fpen"}'
plant yaml-escapes compose.yaml '    "mo\u0064e": "\u006fpen"'
plant yaml-quoted compose.yaml "    'mode': 'open'"
plant yaml-flag compose.yaml '    allow_open_mode: true'

# Things that must pass.
clean strict examples/policy.example.toml 'mode = "strict"
allow_open_mode = false'
clean discover examples/policy.example.toml 'mode = "discover"'
clean toml-comment-only examples/policy.example.toml '# mode = "open" needs allow_open_mode = true
mode = "strict"'
clean longer-word examples/policy.example.toml 'mode = "opened"'
clean flag-false-escaped examples/policy.example.toml '"allow_open_mode" = false'
clean prose-in-readme README.md 'In `open` mode (`mode = "open"`), set `allow_open_mode = true`.'
clean prose-in-docs docs/reference/policy.md 'Set mode = "open" and allow_open_mode = true only for a watched session.'
clean fenced-strict-block docs/reference/policy.md '```toml
mode = "strict"
```'
clean yaml-comment compose.yaml '    # mode: open'
clean rust-test-out-of-scope crates/server/tests/x.rs 'let p = "mode = \"open\"";'

# The allowlist: a listed path passes, the same file unlisted fails, another path still fails.
rm -rf "$tmp/t"; mkdir -p "$tmp/t/tests/fixtures"
printf '%s\n' 'mode = "open"' > "$tmp/t/tests/fixtures/open.toml"
printf '%s\n' 'mode = "open"' > "$tmp/t/tests/fixtures/other.toml"
res=$(python3 -I - "$tmp/t" <<'PY'
import importlib.util, pathlib, sys
spec = importlib.util.spec_from_file_location("gate", "scripts/check-open-mode.py")
gate = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gate)
root = pathlib.Path(sys.argv[1])
allow = {"tests/fixtures/open.toml": "a test of the refusal, never started"}
print(len(gate.problems(root, {})), len(gate.problems(root, allow)), gate.ALLOW == {} or "listed")
PY
)
[ "$res" = "2 1 True" ] || { echo "FAIL: allowlist behaves wrongly: $res"; fail=1; }

if [ "$fail" = 0 ]; then echo "open-mode-check-test: ok"; fi
exit "$fail"
