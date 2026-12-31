#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Curtis Galloway
# SPDX-License-Identifier: Apache-2.0
#
# Run the integration tests against the daemon as a Worker, in wrangler's
# local runtime. It needs no Cloudflare account or login and contacts none.
#
#   scripts/test-worker.sh                    one object per test
#   SHOEPHONE_TEST_RESTART=1 scripts/test-worker.sh
#                                             emptied after every request
#
# This is the only thing that builds the Worker with test-hooks. It needs
# npm, and takes worker-build from WORKER_BUILD, the PATH, or builds it.
#
# It removes crates/worker/build on every exit, so that a later deploy can
# only find a build that was made for it, never one of these.

set -euo pipefail

for arg in "$@"; do
    case "$arg" in
    --remote*)
        echo "test-worker.sh: it runs only in the local runtime" >&2
        exit 2
        ;;
    *)
        echo "test-worker.sh: it takes no arguments" >&2
        exit 2
        ;;
    esac
done

root=$(cd "$(dirname "$0")/.." && pwd)
crate="$root/crates/worker"
version=0.10.0
export WRANGLER_SEND_METRICS=false
export CI=1
unset CLOUDFLARE_API_TOKEN CLOUDFLARE_API_KEY CLOUDFLARE_ACCOUNT_ID

work=$(mktemp -d)
runtime=
stop_runtime() {
    if [ -n "$runtime" ]; then
        # Its own process group: wrangler and the runtime it started.
        kill -TERM -- "-$runtime" 2>/dev/null || true
        wait "$runtime" 2>/dev/null || true
        runtime=
    fi
}
cleanup() {
    stop_runtime
    rm -rf -- "$work" "$crate/build"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

builder=${WORKER_BUILD:-$(command -v worker-build || true)}
if [ -z "$builder" ] || [ "$("$builder" --version)" != "$version" ]; then
    cargo install worker-build --version "$version" --locked --root "$root/target/worker-tools"
    builder="$root/target/worker-tools/bin/worker-build"
fi
[ -x "$crate/node_modules/.bin/wrangler" ] || (cd "$crate" && npm ci --no-audit --no-fund)

build() {
    (cd "$crate" && "$builder" --release . "$@")
}

# Start the runtime on a port of its own, with its state under $work, and set
# $url once it answers. Arguments are passed to wrangler.
start_runtime() {
    stop_runtime
    local log="$work/wrangler.log"
    : >"$log"
    set -m
    (cd "$crate" && exec ./node_modules/.bin/wrangler dev --local --ip 127.0.0.1 \
        --port 0 --inspector-port 0 --persist-to "$work/state" \
        --show-interactive-dev-session=false "$@") >"$log" 2>&1 </dev/null &
    runtime=$!
    set +m
    url=
    for _ in $(seq 1 120); do
        url=$(sed -n 's/.*Ready on \(http:\/\/127\.0\.0\.1:[0-9]*\).*/\1/p' "$log" | head -n 1)
        [ -z "$url" ] || return 0
        kill -0 "$runtime" 2>/dev/null || break
        sleep 1
    done
    cat "$log" >&2
    echo "test-worker.sh: the local runtime did not start" >&2
    return 1
}

cd "$root"

# The build for use, with a configuration and keys made here.
ssh-keygen -q -t ed25519 -N '' -C 'test CA' -f "$work/ca"
ssh-keygen -q -t ed25519 -N '' -C 'test caller' -f "$work/caller"
cat >"$work/config.toml" <<CONFIG
rp_id = "approve.example.internal"
rp_origin = "https://approve.example.internal"

[principals]
web01 = "agent-admin:web01"

[callers.laptop]
public_key = "$(cat "$work/caller.pub")"
CONFIG
lint() {
    cargo clippy -p shoephone-worker --target wasm32-unknown-unknown "$@" -- -D warnings
}
SHOEPHONE_CONFIG="$work/config.toml" lint
lint --features test-hooks
SHOEPHONE_CONFIG="$work/config.toml" build
# What an upload would weigh, for Cloudflare's limit on a Worker, measured from
# the built files: nothing here talks to Cloudflare.
built=$(find "$crate/build" -name '*.wasm' -o -name '*.js' -o -name '*.mjs' | sort)
plain=$(echo "$built" | tr '\n' '\0' | xargs -0 cat | wc -c)
packed=$(echo "$built" | tr '\n' '\0' | xargs -0 cat | gzip -9 | wc -c)
echo "SIZE release Worker: $((plain)) bytes, $((packed)) gzipped"
export SHOEPHONE_TEST_TARGET=worker-release
start_runtime
SHOEPHONE_TEST_WORKER="$url" cargo test --test worker_release -- --ignored \
    --exact the_release_worker_without_its_secret_answers_nothing
admin_token=$(od -An -N24 -tx1 /dev/urandom | tr -d ' \n')
export SHOEPHONE_TEST_ADMIN_TOKEN="$admin_token"
printf 'CA_KEY="%s"\n' "$(cat "$work/ca")" >"$work/secrets.env"
start_runtime --env-file "$work/secrets.env"
SHOEPHONE_TEST_WORKER="$url" SHOEPHONE_TEST_CALLER_KEY="$work/caller" \
    cargo test --test worker_release -- --ignored the_release_worker_ --skip without_its_secret
# The administration routes are there only with a token, and only a long one.
printf 'CA_KEY="%s"\nADMIN_TOKEN="%s"\n' "$(cat "$work/ca")" "$admin_token" >"$work/admin.env"
start_runtime --env-file "$work/admin.env"
SHOEPHONE_TEST_WORKER="$url" cargo test --test worker_release -- --ignored \
    --exact an_admin_token_opens_the_admin_routes_and_nothing_else_does
printf 'CA_KEY="%s"\nADMIN_TOKEN="too-short"\n' "$(cat "$work/ca")" >"$work/short.env"
start_runtime --env-file "$work/short.env"
SHOEPHONE_TEST_WORKER="$url" cargo test --test worker_release -- --ignored \
    --exact a_short_admin_token_configures_nothing
stop_runtime

# The test build, and the suite on it.
build --features test-hooks
export SHOEPHONE_TEST_TARGET=worker
start_runtime
SHOEPHONE_TEST_WORKER="$url" cargo test --test worker_release -- --ignored \
    --exact a_test_worker_without_its_allowance_answers_nothing
start_runtime --var SHOEPHONE_ALLOW_TEST_HOOKS:1 --var "ADMIN_TOKEN:$admin_token"
log="$work/tests.log"
status=0
# It holds that a call writes nothing, which a daemon that starts for each
# call does not, on either target.
filter=()
if [ "${SHOEPHONE_TEST_RESTART:-}" = 1 ]; then
    filter=(-- --skip an_unsigned_call_writes_nothing)
fi
SHOEPHONE_TEST_WORKER="$url" cargo test --no-fail-fast \
    --test webauthn --test loop --test jobs --test recipe_jobs --test restart \
    --test access --test signin --test caller \
    --test runner_loop --test runner_recipes \
    ${filter[@]+"${filter[@]}"} 2>&1 | tee "$log" || status=$?
if [ "$status" -ne 0 ]; then
    tail -n 60 "$work/wrangler.log" >&2
    exit "$status"
fi

# The runner's own check of a Terraform approval, honest end to end. The rest
# of that file puts lies between the two, which is about the runner alone.
SHOEPHONE_TEST_WORKER="$url" cargo test --test hostile_daemon \
    an_approved_trust_and_apply_go_through -- --exact

# One at a time: one of these crashes the runtime on purpose.
SHOEPHONE_TEST_WORKER="$url" cargo test --test worker_object -- --ignored --test-threads=1
SHOEPHONE_TEST_WORKER="$url" cargo test --test worker_admin -- --ignored
# The rows written, for the record.
SHOEPHONE_TEST_WORKER="$url" cargo test --test webauthn the_rows_ -- --ignored --nocapture \
    2>&1 | grep -E '^(ROWS|test result)'

expected=$(grep -v "^#" "$crate/skips.txt")
skipped=$(grep -c '^SKIP ' "$log" || true)
if [ "$skipped" != "$expected" ]; then
    echo "test-worker.sh: $skipped tests skipped on the Worker, $expected expected (crates/worker/skips.txt)" >&2
    exit 1
fi
echo "test-worker.sh: passed, with $skipped tests skipped on the Worker"
