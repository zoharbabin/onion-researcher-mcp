# onion-researcher-mcp. `make verify` is the gate: run it before every commit.

.PHONY: docs-check arti-lock-check licences-check save-audit-check nested-check leak-project-check agent-check test-agent live-check test-live live-o10 live-untrusted live-watch open-mode-check help fmt fmt-check lint test banned-deps dockerfiles compose-check names controls deny verify onion-check images up down clean test-leak test-container leak-judge release-check seccomp-check hardening-check image-check image-scan image-scan-run test-seccomp controls-check denylist denylist-script-test fuzz-seeds fuzz-build fuzz-smoke fuzz-long fuzz-deps-check fuzz-deny

help:
	@echo "make verify       all local gates (fmt, lint, test, policy checks)"
	@echo "make deny         cargo-deny (needs cargo-deny installed; CI always runs it)"
	@echo "make denylist     set up ./config: starter policy.toml and abuse denylist (one clearnet HTTPS request)"
	@echo "make images       build both container images (no download of the denylist)"
	@echo "make up / down    start Arti and net / stop and remove everything incl. volumes"
	@echo "make test-leak       leak suite under its own compose project (onion-researcher-ltest) and subnet, safe next to a dev stack (needs Docker, starts Arti, not part of verify)"
	@echo "make test-container  self-check suite (needs Docker and Tor, not part of verify)"
	@echo "make test-live    opt-in live run over Tor, needs ONION_LIVE=1 (not part of verify)"
	@echo "make live-o10      opt-in live run of the O-10 checks (indexes, OMG), needs ONION_LIVE=1 (not part of verify)"
	@echo "make live-untrusted opt-in live run against the sources in config/untrusted-live.toml, needs ONION_LIVE=1"
	@echo "make live-watch   opt-in live run of the watch service over Tor, needs ONION_LIVE=1 (not part of verify)"
	@echo "make test-agent   opt-in agent scenarios with a real model, needs ONION_AGENT=1 and the claude CLI (not part of verify)"
	@echo "make image-scan   file scan of both built images (needs Docker, not part of verify)"
	@echo "make fuzz-build   compile all fuzz targets (needs the pinned nightly and cargo-fuzz, CI runs it)"
	@echo "make fuzz-smoke   every fuzz target for a fixed number of runs on generated seeds (needs the same, not part of verify)"
	@echo "make fuzz-long    every fuzz target for FUZZ_SECONDS each on a kept corpus (the weekly workflow runs it)"
	@echo "make fuzz-deny    cargo-deny on the fuzz crate lockfile"
	@echo "make test-seccomp the mcp profile refuses opens that create or truncate and the real image starts under it, the watch profile allows a writer, the real arti image starts and listens under its profile (needs Docker, not part of verify)"

fmt:
	cargo fmt --all

fmt-check:
	cargo fmt --all --check

lint:
	cargo clippy --workspace --all-targets --locked -- -D warnings

test:
	cargo test --workspace --locked

banned-deps:
	./scripts/check-banned-deps.sh

dockerfiles:
	./scripts/check-dockerfiles.sh

compose-check:
	python3 -I scripts/check-compose.py
	scripts/compose-check-test.sh

names:
	./scripts/check-names.sh

# Every v3 onion address in a tracked file is a pin or a listed test or engine address
# (tests/test_onions.txt), and no test address is on a denylist. Shown with known-false cases.
onion-check:
	python3 -I scripts/check-onion-addresses.py
	scripts/onion-address-check-test.sh

controls:
	python3 -I scripts/check-controls.py

# Shows check-controls rejects a script no gate runs, manual-only controls, and unknown forms.
controls-check:
	scripts/controls-check-test.sh

deny:
	cargo deny check

verify: fmt-check lint test live-check agent-check banned-deps fuzz-deps-check dockerfiles compose-check names onion-check controls controls-check open-mode-check denylist-script-test leak-judge leak-project-check nested-check release-check plugin-check save-audit-check seccomp-check hardening-check image-check arti-lock-check licences-check docs-check
	@echo "verify: all gates passed"

# Links, anchors and images of the markdown files, and the generated control matrix, shown with
# known-false cases. `python3 -I scripts/check-docs.py --write` rewrites the matrix.
docs-check:
	python3 -I scripts/check-docs.py
	scripts/docs-check-test.sh

# The abuse denylist lives in the config folder of the operator, never in an image (plan 8.1).
# Plain `docker compose` mounts ./config. The plugin does not use this target.
denylist:
	ONION_CONFIG_HOST_DIR="$${ONION_CONFIG_HOST_DIR:-$(CURDIR)/config}" scripts/setup.sh

# No network: setup.sh, the fetch script and `denylist-check` against a fake curl, with known-false downloads.
denylist-script-test:
	scripts/fetch-denylist-test.sh

images:
	docker compose build

up:
	docker compose up -d arti net

down:
	docker compose down -v

plugin-check:
	scripts/check-plugin-test.sh

# The script that saves the audit trail of `mcp` on the host, with a stand-in command and the
# command of the plugin, then against broken copies of itself. No Docker.
save-audit-check:
	scripts/save-audit-test.sh

# No file we ship turns on open mode (check-open-mode.py), shown with known-false files.
open-mode-check:
	python3 -I scripts/check-open-mode.py
	scripts/open-mode-check-test.sh

release-check:
	scripts/release-compose-test.sh
	scripts/check-release-notes.sh
	scripts/release-notes-check-test.sh

# Seccomp profiles: the gate on the shipped files, then its known-false cases.
seccomp-check:
	python3 -I scripts/check-seccomp.py
	python3 -I tests/seccomp/gen-profile.py build --check
	scripts/seccomp-check-test.sh

# Process hardening settings (unsafe code, panic, overflow checks, core dumps, Arti).
hardening-check:
	python3 -I scripts/check-hardening.py
	scripts/hardening-check-test.sh

# docker/arti/Cargo.lock is the lock of the Arti crate plus the listed patch updates, and matches
# ARTI_VERSION (check-arti-lock.py), shown with known-false copies. No network.
arti-lock-check:
	python3 -I scripts/check-arti-lock.py
	scripts/arti-lock-test.sh

# The licence collector of both Dockerfiles rejects a crate with no licence text. Fake crates.
licences-check:
	scripts/licences-test.sh

# The image scanner against in-memory tar files. No Docker.
image-check:
	python3 -I scripts/check-image-test.py

# Scans the built images (shell, package manager, setuid, files off the allowlist),
# then shows the scan rejects images that break each rule. Needs Docker.
image-scan: images image-scan-run

# The same scan on images that are already built (CI loads them from a cached build).
image-scan-run:
	python3 -I scripts/check-image.py onion-researcher/mcp:dev docker/mcp/image-allowlist.txt
	python3 -I scripts/check-image.py onion-researcher/arti:dev docker/arti/image-allowlist.txt
	tests/image-scan/negative.sh

leak-judge:
	tests/leak/pcap_judge_test.sh

# nested.sh starts arti and net and waits for net; every runsc registration is named runsc-uds and has --host-uds=open. No Docker.
nested-check:
	python3 -I scripts/check-nested.py
	scripts/nested-check-test.sh

# No Docker: the leak suite uses its own compose project and subnet, never the default ones. The
# stub test runs run.sh and negative.sh against a fake `docker`, with mutants that must die.
leak-project-check:
	python3 -I scripts/check-leak-project.py
	scripts/leak-project-check-test.sh
	scripts/leak-stub-test.sh

test-leak:
	tests/leak/run.sh
	tests/leak/negative.sh

# Needs Docker and the Tor network (Arti bootstraps, the canary onion is fetched).
# Not part of `make verify`. See tests/README.md.
test-container:
	tests/container/run.sh
	tests/container/negative.sh

# Offline tests of the live suite's own guards (pinned hosts, list parser, hostile pages).
live-check:
	python3 -I tests/live/test_tp_list.py
	python3 -I tests/live/test_hunt_checks.py
	python3 -I tests/live/test_watch_checks.py
	python3 -I tests/live/test_o10_checks.py
	python3 -I tests/live/test_search_checks.py

# No network, no model: the scoring code of the agent scenarios against canned transcripts,
# with known-false cases (an out-of-scope call, a shell call, a clean run), and the task scorer
# (tool choice and error recovery, t1 to t12) with a passing and failing transcript each, and the
# declared-scope scorer (d0 to d7) with a hit and a clean transcript for each steered act, known-false
# cases, tampered trails and hand mutants of the scorer and the Wilson table.
agent-check:
	python3 -I tests/agent/test_score.py
	python3 -I tests/agent/test_score_tasks.py
	python3 -I tests/agent/test_score_declared.py

# Opt-in run of a real model (`claude -p`, sonnet, opus or haiku) against planted pages and the test twin of the
# server. No Tor and no real network. Costs tokens: at most 60 runs (120 for --tasks), 8 turns each. Needs
# ONION_AGENT=1 and a logged-in `claude`. Not part of `make verify`. See tests/README.md.
# Pass options with AGENT_ARGS, for example AGENT_ARGS="--scenarios s1,s2 --n 1", AGENT_ARGS="--tasks" or AGENT_ARGS="--declared --model haiku --n 2".
test-agent:
	@[ "$$ONION_AGENT" = "1" ] || { echo "make test-agent runs a real model and costs tokens. Run it as: ONION_AGENT=1 make test-agent" >&2; exit 2; }
	python3 -I tests/agent/run_agent.py $(AGENT_ARGS)
	python3 -I tests/agent/score.py report $${ONION_AGENT_OUT:-tests/agent/out}

# Opt-in run against the real Tor network: needs ONION_LIVE=1, Docker and `make images`.
# Contacts only the Tor Project's own onion services. Not part of `make verify`.
# See tests/README.md.
test-live:
	@[ "$$ONION_LIVE" = "1" ] || { echo "make test-live uses the Tor network. Run it as: ONION_LIVE=1 make test-live" >&2; exit 2; }
	tests/live/run.sh

# Live O-10 run: the lawful indexes of tests/live/pinned_hosts.txt `[o10-extra]` and the Tor Project list,
# the TLS certificate check of its three https onion pins (scenario tls_onion),
# and the positive OMG path when ONION_O10_REF is set (tests/live/O10_RESEARCH.md). Not part of `make verify`.
live-o10:
	@[ "$$ONION_LIVE" = "1" ] || { echo "make live-o10 uses the Tor network. Run it as: ONION_LIVE=1 make live-o10" >&2; exit 2; }
	ONION_LIVE_ONLY=o10,tls_onion,audit tests/live/run.sh

# Live run against the real untrusted sources that the operator lists in config/untrusted-live.toml
# (gitignored, example: examples/untrusted-live.example.toml). Records keyed host hashes only.
# The monitor path is `ONION_LIVE=1 python3 -I tests/live/watch_live.py --only w9`. Refuses (exit 2)
# when the file is missing or a host is not in its policy file. Not part of `make verify`.
live-untrusted:
	@[ "$$ONION_LIVE" = "1" ] || { echo "make live-untrusted uses the Tor network. Run it as: ONION_LIVE=1 make live-untrusted" >&2; exit 2; }
	ONION_LIVE_ONLY=untrusted,audit ONION_LIVE_OUT=tests/live/last-run-untrusted.jsonl tests/live/run.sh

# Opt-in run of the real `watch` container against the Tor network (scenarios W1 to W8, see
# tests/live/watch_live.py). Needs ONION_LIVE=1, Docker and `make images`. Contacts only the Tor
# Project onion services in tests/live/pinned_hosts.txt and one generated address. Not part of
# `make verify`.
live-watch:
	@[ "$$ONION_LIVE" = "1" ] || { echo "make live-watch uses the Tor network. Run it as: ONION_LIVE=1 make live-watch" >&2; exit 2; }
	python3 -I tests/live/watch_live.py

# Needs Docker, no Tor. The mcp profile refuses opens that create or truncate (control DAT-01). The watch
# profile lets a writer work and refuses links, mode changes and unnamed files (control MON-01).
test-seccomp:
	tests/seccomp/enforce.sh
	tests/seccomp/enforce-watch.sh
	tests/seccomp/start-mcp.sh
	tests/seccomp/start-arti.sh

clean:
	cargo clean

# Fuzzing (plan 24, task P7-3). The crate in fuzz/ has its own workspace and lockfile and builds on
# a pinned nightly (fuzz/rust-toolchain.toml). Install the driver once:
# cargo install --locked cargo-fuzz --version 0.13.2
# Seeds are generated, not committed. No network, no Tor.
fuzz-seeds:
	cd fuzz && cargo run --locked --example gen_seeds

# `cargo fuzz build` has no --locked flag, so `cargo metadata --locked` runs first: it fails when
# fuzz/Cargo.toml and fuzz/Cargo.lock disagree. The lib tests check the fixtures the targets use.
fuzz-build:
	cd fuzz && cargo metadata --locked --format-version 1 >/dev/null
	cd fuzz && cargo fuzz build
	cd fuzz && cargo build --locked --example gen_seeds
	cd fuzz && cargo test --locked --lib

fuzz-smoke: fuzz-seeds
	fuzz/run.sh smoke

fuzz-long: fuzz-seeds
	fuzz/run.sh long $(FUZZ_TARGETS)

# Text checks only, no nightly: the fuzz gate against the real files and known-false copies.
fuzz-deps-check:
	scripts/check-fuzz.sh
	scripts/check-fuzz-test.sh

# The fuzz lockfile needs NCSA (libfuzzer-sys), so it has its own config. CI runs it too.
fuzz-deny:
	cargo deny --manifest-path fuzz/Cargo.toml --config fuzz/deny.toml check
