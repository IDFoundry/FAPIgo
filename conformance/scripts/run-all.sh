#!/usr/bin/env bash
# Runs all twenty-eight FAPI2/FAPI-CIBA/OpenID-Federation test
# configurations this repo has driver support for — one underlying OIDF
# conformance suite, exercised under twenty-eight different plan/variant
# combinations: AS baseline, AS rar, AS plain-oauth, AS client-auth-pki, AS pairwise, AS production, AS message-signing, AS
# ciba-mtls, AS ciba-ping, AS mtls, AS message-signing-mtls, AS
# client-auth-mtls, AS client-auth-mtls-and-mtls, AS
# ciba-client-auth-mtls, AS ciba-ping-client-auth-mtls, AS
# baseline-client-credentials, AS
# mtls-client-credentials, AS client-auth-mtls-client-credentials, AS
# client-auth-mtls-and-mtls-client-credentials, RP baseline, RP
# message-signing, RP ciba-mtls, RP client-auth-mtls, RP mtls, RP
# client-auth-mtls-and-mtls, RP federation-rp, Federation
# federation-deployed-entity, Federation federation-trust-anchor —
# against a locally running OIDF
# conformance suite, prints one combined summary at the end, and (via
# generate-report.py) writes a fuller report.md alongside the raw
# per-configuration logs — every non-PASSED module, with the "why this
# is expected, not a defect" reasoning pulled straight from
# expected-{warnings,skips}-*.json (AS-side legs) or
# expected-failures-*.json (RP federation-rp, ../client's own
# module-level counterpart — see run_federation_rp_plan's own comment
# for why the grain differs) where one exists.
#
# AS/RP client-auth-mtls cover RFC 8705 §2 client authentication
# (client_auth_type=mtls) — orthogonal to AS/RP ciba-mtls's §3
# sender-constraining coverage below: both keep sender_constrain=dpop,
# so AS client-auth-mtls is the first plan to exercise a DPoP proof
# presented at an mTLS-alias URL at all (see ARCHITECTURE.md's
# conformance strategy section for the real server/token.go and
# server/par.go gap this surfaced and fixed). RP client-auth-mtls is
# cmd/conformance-client -profile=baseline -client-auth-mtls, not a
# separate container.
#
# AS ciba-mtls and RP ciba-mtls both need RFC 8705 mTLS sender-
# constraining (see ARCHITECTURE.md's Conformance strategy section for
# why FAPI-CIBA-ID1 requires it unconditionally on both sides) —
# AS ciba-mtls runs against a third conformance-as container
# (conformance-as-ciba-mtls, ../server/docker-compose.yml) on its own
# ports; RP ciba-mtls is cmd/conformance-client -profile=ciba -mtls,
# not a separate container at all.
#
# AS ciba-ping covers CIBA §10.2 ping delivery mode — the exact same
# conformance-as-ciba-mtls container and config file as AS ciba-mtls
# above (two extra clients registered
# storage.BackchannelTokenDeliveryModePing, see
# ../server/scripts/setup-config/main.go's setupCIBAPing), just a
# different suite plan alias/variant against it. No RP-side counterpart:
# cmd/conformance-client only ever plays a poll-mode CIBA client (see
# ../client/scripts/README.md).
#
# AS mtls/AS message-signing-mtls close the remaining §3 sender
# -constraining gap: unlike AS ciba-mtls (no PAR/authorize hop at all)
# and AS client-auth-mtls (mTLS is client *authentication* there, not
# token binding — sender_constrain stays dpop), these run the ordinary
# fapi2-security-profile-final/fapi2-message-signing-final plans with
# sender_constrain=mtls, so a plain client authenticating with
# private_key_jwt as usual receives and uses mTLS-bound access tokens
# through the real PAR/authorize/callback/token flow — the same
# server/token.go binding logic AS ciba-mtls exercises, but never
# through this code path before. Two more conformance-as containers
# (conformance-as-mtls, conformance-as-message-signing-mtls,
# ../server/docker-compose.yml), generated via
# ../server/scripts/setup-config/main.go's senderConstrainMTLS profile
# flag. RP-side counterpart: cmd/conformance-client's own -mtls flag
# now also works with -profile=baseline (previously hardcoded to
# -profile=ciba only), closing the two RP register profiles that
# combination unlocks — RP mtls (private key + MTLS) and RP
# client-auth-mtls-and-mtls (MTLS + MTLS) below, alongside the
# already-covered RP baseline (private key + DPoP) and RP
# client-auth-mtls (MTLS + DPoP).
#
# Runs cmd/conformance-as under its default -access-token-format=jwt
# only. An earlier version of this script looped the AS legs over
# both jwt and opaque (see conformance/server/docker-compose.yml's
# ACCESS_TOKEN_FORMAT, still there for a manual one-off run) — that was
# dropped once resource.AccessTokenResolver's contract was tightened so
# DPoP binding/expiry/revocation are enforced once, uniformly, in
# Verify() itself rather than by each implementation: the two
# access-token formats can no longer disagree on those checks by
# construction, so a full live-suite duplicate run stopped pulling its
# weight against the doubled runtime. OpaqueAccessTokens' own
# format-specific behavior (issuance, storage lookup) is still covered
# by unit/integration tests (server/token_test.go,
# resource/verify_test.go) and cmd/conformance-as's own smoke test
# under both formats — see ARCHITECTURE.md's conformance strategy
# section.
#
# Federation federation-deployed-entity runs the OIDF suite's own
# "Deployed federation entity" plan (openid-federation-deployed-entity-
# test-plan) against conformance-as-federation/
# conformance-federation-trust-anchor (../server/docker-compose.yml) —
# every module in it is a pure server-to-server Entity Statement/Trust
# Chain check with no browser step, so it's driven by
# scripts/run-federation-plan.py directly rather than run-test-plan.py
# (see that script's own doc comment).
#
# The OIDF suite's other two federation plans ("Entity joined to test
# federation OP/RP test") exercise automatic registration live, playing
# the opposite role from each other. Both were investigated in depth
# (PRs #319-321) — the "Illegal test state change: CREATED -> RUNNING"
# failure earlier revisions of this comment attributed to a suite-side
# alpha bug never actually reproduced once driven with a *complete*
# config (race condition + missing FAPIgo-side connectivity, both real
# bugs, both fixed). Current, confirmed state for each:
#   - OP plan (suite plays RP, tests cmd/conformance-as): genuinely
#     suite-blocked — AddOpenIDRelyingPartyMetadataToEntityConfiguration.java
#     never sets token_endpoint_auth_method on its own self-hosted RP,
#     so this AS correctly refuses to auto-register it (no implicit
#     client_secret_basic default, FAPI 2.0's own prohibition). Not
#     wired in here at all: every module in it would fail the same way.
#   - RP plan (suite plays OP, tests cmd/conformance-client): "RP
#     federation-rp" below — 6 of 10 modules pass; the other 4 reach
#     the suite's own token endpoint and hit two suite-side bugs there
#     (see ../client/expected-failures-federation.json).
#
# run-federation-plan.py also treats a SKIPPED module as unexpected
# (not just FAILURE/WARNING) unless listed in
# expected-skips-federation.json — a module reaching FINISHED without
# ever running its real assertion is not the same as it passing. That
# file currently accepts two, both permanent: conformance-as-federation
# is a leaf entity with no federation_fetch_endpoint of its own
# (openid-federation-ensure-fetch-with-invalid-sub-fails/-iss-as-sub-fails
# both test the entity under test's own fetch endpoint, which only a
# Trust Anchor/Intermediate serves) — see that file's own "note" field
# on each entry. Those modules run for real in "Federation
# federation-trust-anchor", the same plan against
# conformance-federation-trust-anchor itself, which has its own
# (empty) expected-warnings/-skips-federation-trust-anchor.json.
#
# conformance-federation-trust-anchor also answers its own /resolve
# endpoint (§8.3, cmd/conformance-federation-trust-anchor/main.go), so
# openid-federation-compare-trust-chain-to-resolve — previously a silent
# skip here too, since this Trust Anchor didn't serve one — now actually
# exercises federation.Resolver/federation.ResolveIssuer. Getting that
# endpoint working across the docker-compose network needed two changes
# beyond just adding the route: fapihttp.Fetcher.Fetch's own SSRF
# hardening unconditionally blocks this network's private IP range
# (fapihttp.FetcherConfig.AllowedPrivateHosts, a new, narrow, explicit hostname
# allow-list — see its own doc comment for why not a CIDR-based one),
# and the shared self-signed cert (generate-server-cert.sh) needed these
# two hostnames added to its own SAN list plus this binary's own
# outbound client pinning it as a trusted root (not InsecureSkipVerify)
# for ordinary TLS verification to succeed cross-container at all.
#
# Always runs every test configuration, even if an earlier one comes
# back unclean — never stops early — so a bad result in one never hides
# results from the others.
#
# Prerequisites (see conformance/server/scripts/README.md and
# conformance/client/scripts/README.md for the one-time setup each of
# these implies):
#   - The OIDF conformance suite itself running locally
#     (https://localhost.emobix.co.uk:8443 by default).
#   - CONFORMANCE_SUITE_CHECKOUT set to that suite's own git checkout
#     (this script runs its scripts/run-test-plan.py from there),
#     ideally of the release CI pins in suite-version.env; the script
#     warns when it isn't.
#   - conformance/server/oidf-config/{baseline,pairwise,message-signing,ciba-mtls,client-auth-mtls}-plan.json
#     already filled in (gitignored — carries private keys; run
#     `go run ./conformance/server/scripts/setup-config` to generate
#     all four, or see that directory's README to do it by hand).
#   - Docker, for the conformance-as-baseline/-message-signing/-ciba-mtls/-client-auth-mtls
#     containers (brought up automatically by this script).
#
# Usage:
#   export CONFORMANCE_SUITE_CHECKOUT=/path/to/conformance-suite
#   export SUITE_NETWORK=<network from `docker network ls`>   # only if not the default
#   ./conformance/scripts/run-all.sh
#
# A clean "UNEXPECTED RESULTS" on an AS suite doesn't necessarily mean
# an AS regression — check the module names in the linked log first,
# and check for a "(N module auto-retried — known suite-browser flake"
# note next to that suite's result. One category of failure is already
# known, understood, and auto-retried rather than added to
# expected-warnings-*.json: an abandoned module's page can be left
# loaded in the suite's own HtmlUnit browser driver, whose JS keeps
# running in the background and eventually fires a stale implicit-
# submit callback that lands on whichever module currently owns the
# shared alias — see retry-flaky-modules.py's own doc comment for the
# full forensic detail (confirmed via direct MongoDB analysis, not
# guessed) on why this is entirely a suite-internal race, never traced
# to a real protocol violation by cmd/conformance-as. Every occurrence
# gets exactly one automatic, narrowly-targeted retry (see run_as_plan
# below); a genuine, unrelated failure sitting alongside a flaky one
# always leaves the run reported as UNEXPECTED RESULTS on purpose.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
SERVER_DIR="$REPO_ROOT/conformance/server"
POLLER="$SERVER_DIR/scripts/unblock-implicit-callback.py"
RETRY_FLAKY="$SERVER_DIR/scripts/retry-flaky-modules.py"
CONFORMANCE_SERVER="${CONFORMANCE_SERVER:-https://localhost.emobix.co.uk:8443/}"

: "${CONFORMANCE_SUITE_CHECKOUT:?Set CONFORMANCE_SUITE_CHECKOUT to your local OIDF conformance-suite checkout — see conformance/server/scripts/README.md step 1}"
if [[ ! -f "$CONFORMANCE_SUITE_CHECKOUT/scripts/run-test-plan.py" ]]; then
	echo "error: $CONFORMANCE_SUITE_CHECKOUT/scripts/run-test-plan.py not found — is CONFORMANCE_SUITE_CHECKOUT correct?" >&2
	exit 1
fi

# The suite release CI runs (see suite-version.env). A checkout at any
# other commit still runs, with a warning: its results can differ from
# CI's for reasons that have nothing to do with this repo.
# shellcheck source=suite-version.env
. "$SCRIPT_DIR/suite-version.env"
suite_head="$(git -C "$CONFORMANCE_SUITE_CHECKOUT" rev-parse HEAD 2>/dev/null || echo unknown)"
if [[ "$suite_head" != "$SUITE_COMMIT" ]]; then
	echo "warning: $CONFORMANCE_SUITE_CHECKOUT is at $suite_head, not the pinned suite release $SUITE_TAG ($SUITE_COMMIT) — see conformance/scripts/suite-version.env" >&2
fi

WORKDIR="${WORKDIR:-$(mktemp -d)}"
mkdir -p "$WORKDIR"
declare -a POLLER_PIDS=()
# Populated by run_as_plan/run_rp_plan themselves, in call order — the
# single source of truth the final "combined summary" loop below reads
# from, so that loop can never drift out of sync with which legs this
# script actually invokes (see its own comment for the bug this fixes).
declare -a ALL_SUITES=()
RESULTS_FILE="$WORKDIR/results.txt"
touch "$RESULTS_FILE"
OVERALL_CLEAN=true

# record_result NAME LINE — appends "NAME|LINE" to $RESULTS_FILE. Not an
# associative array (declare -A needs bash 4+; the stock /bin/bash on
# macOS is 3.2), so results are looked up by grepping this file instead.
record_result() {
	local name="$1" line="$2"
	printf '%s|%s\n' "$name" "$line" >>"$RESULTS_FILE"
}

lookup_result() {
	local name="$1"
	grep -F "$name|" "$RESULTS_FILE" 2>/dev/null | tail -1 | cut -d'|' -f2- || true
}

cleanup() {
	for pid in "${POLLER_PIDS[@]:-}"; do
		kill "$pid" >/dev/null 2>&1 || true
	done
	# Deliberately not removing $WORKDIR: it holds every suite's full
	# run-test-plan.py/driver log, which is exactly what's needed to
	# diagnose an "UNEXPECTED RESULTS" line in the summary below. Left
	# under mktemp's own directory (normally /tmp), so it doesn't
	# accumulate in the repo and the OS reclaims it eventually.
}
trap cleanup EXIT

log() { echo "[run-all] $*"; }

# check_suite_reachable — polls rather than checking once: a suite
# that was *just* started (`docker compose up -d` returns long before
# Mongo + the Spring Boot app are actually healthy — 30-90s startup is
# normal) shouldn't be treated the same as one that was never started
# at all. ~2 minutes of budget, matching wait_as_ready's own pattern
# below. This matters for CI (where the suite is brought up
# immediately before this script runs) as much as it helps locally
# (no more guessing how long to wait after starting the suite by
# hand).
check_suite_reachable() {
	for _ in $(seq 1 120); do
		if curl -sk --max-time 5 -f -o /dev/null "${CONFORMANCE_SERVER}api/runner/available"; then
			return 0
		fi
		sleep 1
	done
	echo "error: conformance suite not reachable at $CONFORMANCE_SERVER after 2 minutes — start it first (see conformance/server/scripts/README.md step 1)" >&2
	exit 1
}

# wait_as_ready HOST_PORT — the AS containers take a couple seconds to
# start locally after `docker compose up`, but `--build` above can add
# a cold Go module/image build on top of that (observed on a fresh
# GitHub Actions runner: no cached layers, so the build alone eats
# past a 30s budget before the container has even started) —
# run-test-plan.py has no reason to retry a connection-refused module
# 1 request, so wait here instead, with the same ~2 minute budget as
# check_suite_reachable. A container that's genuinely never coming up
# is a hard failure, not a warning: proceeding anyway just produces
# three straight INTERRUPTED modules and an aborted run downstream,
# which is a much more confusing failure to debug than this exiting
# with a clear message.
wait_as_ready() {
	local port="$1"
	for _ in $(seq 1 120); do
		if curl -sk --max-time 2 -o /dev/null "https://127.0.0.1:$port/"; then
			return 0
		fi
		sleep 1
	done
	echo "error: conformance-as on port $port did not respond within 2 minutes" >&2
	# Dump container state/logs here rather than leaving this a bare
	# timeout: distinguishing "still building/starting" from "crashed
	# on startup" from "up but unreachable" needs exactly this, and by
	# the time anyone's looking at a failed CI run the containers are
	# long gone (torn down by the workflow's own cleanup step).
	(cd "$SERVER_DIR" && docker compose ps) >&2 || true
	(cd "$SERVER_DIR" && docker compose logs --tail=100 conformance-as-production production-as-1 production-as-2 production-db conformance-as-baseline conformance-as-pairwise conformance-as-message-signing conformance-as-ciba-mtls conformance-as-mtls conformance-as-message-signing-mtls conformance-as-client-auth-mtls) >&2 || true
	exit 1
}

# wait_for_plan_id LOG_FILE RUNNER_PID — prints the id of the plan
# run-test-plan.py (RUNNER_PID, writing LOG_FILE) creates, or nothing if
# it ends without creating one.
#
# It waits as long as run-test-plan.py is running, with no limit of its
# own. run-test-plan.py itself waits minutes for the suite, and creates
# the plan only once it has reached it. Giving up sooner than it does
# (this gave up after 30 seconds) leaves the plan to run with no poller:
# every module that needs one then sits until it times out, and after
# three the run is aborted as "server appears to be unhealthy". That is
# how a three-minute failure to resolve the suite's host name cost a
# whole configuration on 2027-01-01.
wait_for_plan_id() {
	local log_file="$1" runner_pid="$2" plan_id=""
	while :; do
		# `|| true` matters here under `set -eo pipefail`: grep finding
		# nothing (true on every iteration until run-test-plan.py has
		# logged its plan id) makes the whole pipeline "fail" even
		# though head/awk succeed, and a bare failing assignment like
		# this one kills the script outright, silently, with no error
		# message — this exact bug was found live, not theorized.
		plan_id="$(grep -oE 'Created test plan, new id: [A-Za-z0-9]+' "$log_file" 2>/dev/null | head -1 | awk '{print $NF}')" || true
		if [[ -n "$plan_id" ]]; then
			break
		fi
		# Checked after the log, so a plan created just before
		# run-test-plan.py ended is still found.
		if ! kill -0 "$runner_pid" 2>/dev/null; then
			break
		fi
		sleep 0.1
	done
	printf '%s' "$plan_id"
}

# run_as_plan NAME PLAN_VARIANT CONFIG_JSON EXPECTED_WARNINGS EXPECTED_SKIPS
run_as_plan() {
	local name="$1" variant="$2" config="$3" warnings="$4" skips="$5"
	local log_file="$WORKDIR/as-$name.log"
	ALL_SUITES+=("AS $name")

	if [[ ! -f "$config" ]]; then
		log "AS $name: SKIPPED — $config not found (see conformance/server/oidf-config/README.md)"
		record_result "AS $name" "SKIPPED (no plan config)"
		return
	fi

	log "AS $name: starting run-test-plan.py"
	(
		cd "$CONFORMANCE_SUITE_CHECKOUT"
		./scripts/run-test-plan.py \
			--expected-failures-file "$warnings" \
			--expected-skips-file "$skips" \
			"$variant" \
			"$config"
	) >"$log_file" 2>&1 &
	local runner_pid=$!

	local plan_id
	plan_id="$(wait_for_plan_id "$log_file" "$runner_pid")"

	if [[ -n "$plan_id" ]]; then
		log "AS $name: plan $plan_id — starting unblock poller"
		CONFORMANCE_SERVER="$CONFORMANCE_SERVER" python3 "$POLLER" "$plan_id" >"$WORKDIR/as-$name-poller.log" 2>&1 &
		POLLER_PIDS+=("$!")
	else
		log "AS $name: WARNING — run-test-plan.py ended without creating a plan, poller not started"
	fi

	wait "$runner_pid" && exit_code=0 || exit_code=$?

	# On a non-clean run, dump every INTERRUPTED module's full condition
	# log from the suite's own API — run-test-plan.py's own log only
	# ever records a bare "moved to INTERRUPTED" (see the traceback a
	# few lines above this loop's own output), never which specific
	# condition actually failed, and the suite container is gone by the
	# time anyone looks at a failed CI run (torn down by the workflow's
	# own cleanup step). Best-effort: the suite is still up at this
	# point in the script (this plan's own containers aren't touched
	# until every plan has run), so this is the only place that can
	# still reach it.
	if [[ "$exit_code" -ne 0 ]]; then
		local module_id
		for module_id in $(grep -oE 'Created test module, new id: [A-Za-z0-9]+' "$log_file" | awk '{print $NF}'); do
			if grep -q "module id $module_id status changed to INTERRUPTED" "$log_file"; then
				curl -sk --max-time 10 "${CONFORMANCE_SERVER}api/log/$module_id" -o "$WORKDIR/as-$name-$module_id-log.json" || true
			fi
		done
	fi

	local totals retry_note=""
	totals="$(grep 'Overall totals' "$log_file" | tail -1)" || true

	# On a non-clean run, check whether every module run-test-plan.py
	# flagged is exactly the known suite-internal browser-JS flake (see
	# retry-flaky-modules.py's own doc comment) before ever touching the
	# reported verdict — a genuine, unrelated failure sitting alongside
	# a flaky one always leaves it alone. The poller started above is
	# still running at this point (it isn't killed until this whole
	# script exits, not per-suite), which is what lets a freshly
	# created retry instance get its own browser interaction driven
	# automatically, the same as every other module in the plan.
	if [[ "$exit_code" -ne 0 && -n "$plan_id" ]]; then
		local retry_log="$WORKDIR/as-$name-retry.log"
		python3 "$RETRY_FLAKY" "$plan_id" "$log_file" >"$retry_log" 2>&1 || true
		if grep -q 'RETRY_VERDICT: all_resolved' "$retry_log"; then
			exit_code=0
			local retried_count
			retried_count="$(grep -oE '[0-9]+ resolved' "$retry_log" | tail -1 | awk '{print $1}')" || true
			retry_note=" (${retried_count:-1} module auto-retried — known suite-browser flake, see $retry_log)"
		else
			retry_note=" (auto-retry did not fully resolve this — see $retry_log)"
		fi
	fi

	if [[ "$exit_code" -eq 0 && -n "$totals" ]]; then
		record_result "AS $name" "OK — ${totals#*Overall totals: }${retry_note}"
	else
		OVERALL_CLEAN=false
		if [[ -n "$totals" ]]; then
			record_result "AS $name" "UNEXPECTED RESULTS — ${totals#*Overall totals: }${retry_note} (see $log_file)"
		else
			record_result "AS $name" "DID NOT COMPLETE (see $log_file)"
		fi
	fi
}

# run_rp_plan NAME PROFILE_FLAG [EXTRA_ARGS...] — EXTRA_ARGS is for
# -mtls (RP ciba-mtls) or -client-auth-mtls (RP client-auth-mtls); the
# two baseline/message-signing callers pass none.
run_rp_plan() {
	local name="$1" profile="$2"
	shift 2
	local log_file="$WORKDIR/rp-$name.log"
	ALL_SUITES+=("RP $name")

	log "RP $name: starting cmd/conformance-client"
	(cd "$REPO_ROOT" && go run ./cmd/conformance-client -suite="$CONFORMANCE_SERVER" -profile="$profile" "$@") >"$log_file" 2>&1 || true

	local total passed
	# Count only the summary block's own per-module lines — stop at the
	# "=== deviations" block the driver appends after it when results
	# drift from an expected-failures file, or those lines would be
	# counted as extra modules.
	total="$(awk '/=== summary ===/{f=1;next} /=== deviations/{f=0} f && NF{c++} END{print c+0}' "$log_file")"
	passed="$(awk '/=== summary ===/{f=1;next} /=== deviations/{f=0} f && $3=="PASSED"{c++} END{print c+0}' "$log_file")"

	if [[ -n "$total" && "$total" != "0" && "$passed" = "$total" ]]; then
		record_result "RP $name" "OK — $passed/$total PASSED"
	else
		OVERALL_CLEAN=false
		record_result "RP $name" "UNEXPECTED RESULTS — $passed/$total PASSED (see $log_file)"
	fi
}

# run_federation_rp_plan — cmd/conformance-client -profile=federation
# against the OIDF suite's own "Entity joined to test federation RP
# test" plan. Unlike every run_rp_plan caller above, "clean" here isn't
# 100% PASSED: 4 of 10 modules are blocked by confirmed suite-side
# bugs (this file's own header comment, and
# ../client/scripts/README.md's "Federation" section, have the full
# story). So this driver's own -expected-failures flag does that
# module-by-module comparison itself and reports the *result* via exit
# code — this function trusts that exit code rather than re-deriving
# pass/fail from parsing "=== summary ===" the way run_rp_plan does for
# every plan that's expected fully clean; the awk one-liners below are
# only for this leg's own display line, not its OK/UNEXPECTED verdict.
# No docker-compose bring-up needed at all, unlike run_federation_plan
# below: the suite plays the OP and self-hosts its own Trust Anchor
# entirely on its own side for this plan (../client/federation.go's own
# doc comment) — no go-fapi AS/Trust Anchor container is ever involved.
run_federation_rp_plan() {
	local name="federation-rp"
	local log_file="$WORKDIR/rp-$name.log"
	ALL_SUITES+=("RP $name")

	log "RP $name: starting cmd/conformance-client -profile=federation"
	local exit_code=0
	(cd "$REPO_ROOT" && go run ./cmd/conformance-client -suite="$CONFORMANCE_SERVER" -profile=federation \
		-expected-failures="$REPO_ROOT/conformance/client/expected-failures-federation.json") \
		>"$log_file" 2>&1 || exit_code=$?

	local total passed
	# Count only the summary block's own per-module lines — stop at the
	# "=== deviations" block the driver appends after it when results
	# drift from an expected-failures file, or those lines would be
	# counted as extra modules.
	total="$(awk '/=== summary ===/{f=1;next} /=== deviations/{f=0} f && NF{c++} END{print c+0}' "$log_file")"
	passed="$(awk '/=== summary ===/{f=1;next} /=== deviations/{f=0} f && $3=="PASSED"{c++} END{print c+0}' "$log_file")"

	if [[ "$exit_code" -eq 0 ]]; then
		record_result "RP $name" "OK — $passed/$total PASSED, matches expected-failures-federation.json"
	else
		OVERALL_CLEAN=false
		record_result "RP $name" "UNEXPECTED RESULTS — $passed/$total PASSED, deviated from expected-failures-federation.json (see $log_file)"
	fi
}

# run_production_plan — AS baseline's plan against production-as, under
# server.AssuranceProduction on PostgreSQL (../server/docker-compose.yml).
#
# Two things run_as_plan can't see are checked as well. Before anyone has
# signed in, a production server ends a request it can't begin on a page of
# its own, never a redirect (RFC 9700 §4.11.2), and the suite asks for a
# person to look at that page: those modules end in REVIEW, and no others
# may (check-reviews.py). And both instances behind the load balancer must
# have done some of the work, or the run said nothing about sharing state.
run_production_plan() {
	local name="production" problem="" n
	run_as_plan "$name" \
		'fapi2-security-profile-final-test-plan[client_auth_type=private_key_jwt][sender_constrain=dpop][fapi_profile=plain_fapi][openid=openid_connect]' \
		"$SERVER_DIR/oidf-config/production-plan.json" \
		"$SERVER_DIR/expected-warnings-production.json" \
		"$SERVER_DIR/expected-skips-production.json"
	if ! python3 "$SCRIPT_DIR/check-reviews.py" "$name" <"$WORKDIR/as-$name.log" >"$WORKDIR/as-$name-reviews.log" 2>&1; then
		problem="the modules that ended in REVIEW aren't the ones expected (see $WORKDIR/as-$name-reviews.log)"
	fi
	for n in 1 2; do
		(cd "$SERVER_DIR" && docker compose logs --no-color --no-log-prefix "production-as-$n") >"$WORKDIR/production-as-$n.log" 2>&1 || true
		if ! grep -q '"msg":"audit"' "$WORKDIR/production-as-$n.log"; then
			problem="${problem:+$problem; }production-as-$n handled nothing (see $WORKDIR/production-as-$n.log)"
		fi
	done
	if [[ -n "$problem" ]]; then
		OVERALL_CLEAN=false
		record_result "AS $name" "UNEXPECTED RESULTS — $problem; the plan itself: $(lookup_result "AS $name")"
	fi
}

FEDERATION_TA_SUBORDINATES_CONFIG="$SERVER_DIR/oidf-config/federation-trust-anchor-subordinates.json"

# wait_federation_ready PORT CONTAINER — wait_as_ready's own logic,
# scoped to one federation container so a timeout's diagnostic dump
# shows that container's own logs instead of the six unrelated AS
# containers wait_as_ready would dump.
wait_federation_ready() {
	local port="$1" container="$2"
	for _ in $(seq 1 120); do
		if curl -sk --max-time 2 -o /dev/null "https://127.0.0.1:$port/"; then
			return 0
		fi
		sleep 1
	done
	echo "error: $container on port $port did not respond within 2 minutes" >&2
	(cd "$SERVER_DIR" && docker compose ps) >&2 || true
	(cd "$SERVER_DIR" && docker compose logs --tail=100 "$container") >&2 || true
	exit 1
}

# entity_jwks ENTITY_URL — fetches ENTITY_URL/.well-known/openid-federation
# (a self-signed Entity Configuration JWT) and prints its own "jwks"
# claim as JSON on stdout. Used both to read the AS's own ephemeral
# Federation Entity Key (regenerated fresh on every
# conformance-as-federation container start — cmd/conformance-as's
# federation self-issuance never persists a key across restarts — so it
# has to be re-synced into the Trust Anchor's subordinates config on
# every run rather than committed) and to read the Trust Anchor's own jwks
# for run-federation-plan.py's --trust-anchor-jwks bootstrap value. Same
# curl-to-file / explicit base64-padding-correction approach confirmed
# working by hand before being scripted here — a raw
# curl-to-cut-to-base64-decode one-liner truncates the payload under
# `set -e` in ways that are hard to diagnose blind.
#
# Callers below invoke this as `if ! x="$(entity_jwks ...)"` — note that
# `set -e` is (surprisingly) disabled for a command's *entire* execution,
# including every command a function it calls goes on to run, whenever
# that command sits in a context -e already ignores (an if condition,
# here). So curl failing here would NOT, on its own, stop this function
# short — the explicit `|| return 1` below is load-bearing, not
# defensive boilerplate; without it a failed fetch would fall through to
# handing the caller garbage instead of a clean failure.
entity_jwks() {
	local url="$1" jwt_file
	jwt_file="$(mktemp)"
	curl -sk --max-time 10 -f "${url}/.well-known/openid-federation" -o "$jwt_file" || {
		rm -f "$jwt_file"
		return 1
	}
	python3 -c '
import base64, json, sys
with open(sys.argv[1]) as f:
    jwt = f.read().strip()
payload = jwt.split(".")[1]
payload += "=" * (-len(payload) % 4)
claims = json.loads(base64.urlsafe_b64decode(payload))
json.dump(claims["jwks"], sys.stdout)
' "$jwt_file"
	local status=$?
	rm -f "$jwt_file"
	return "$status"
}

# run_federation_plan — the "Deployed federation entity" plan, run
# twice: against the leaf AS and against the Trust Anchor itself (see
# this file's own header comment for why it's driven by
# scripts/run-federation-plan.py rather than run-test-plan.py).
run_federation_plan() {
	local name="federation-deployed-entity"
	# Both Deployed Entity legs — this one and federation-trust-anchor
	# below — are registered now, so an early failure is still reported
	# for each rather than dropping the second from the summary.
	ALL_SUITES+=("Federation $name" "Federation federation-trust-anchor")

	# The Trust Anchor mounts $FEDERATION_TA_SUBORDINATES_FILE (see
	# docker-compose.yml): a copy in WORKDIR, synced below, so the run
	# never rewrites the tracked template in the working tree.
	local subordinates="$WORKDIR/federation-trust-anchor-subordinates.json"
	cp "$FEDERATION_TA_SUBORDINATES_CONFIG" "$subordinates"
	export FEDERATION_TA_SUBORDINATES_FILE="$subordinates"
	# conformance-as-federation's trust-anchor admin endpoint needs a
	# bearer token (docker-compose.yml passes this variable). Random per
	# run unless the caller set one, since its port is published on
	# every interface.
	if [[ -z "${FEDERATION_TRUST_ANCHOR_ADMIN_TOKEN:-}" ]]; then
		FEDERATION_TRUST_ANCHOR_ADMIN_TOKEN="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"
	fi
	export FEDERATION_TRUST_ANCHOR_ADMIN_TOKEN

	log "Federation: bringing up conformance-as-federation, conformance-federation-trust-anchor"
	(cd "$SERVER_DIR" && docker compose up -d --build conformance-as-federation conformance-federation-trust-anchor) >"$WORKDIR/docker-compose-federation.log" 2>&1
	wait_federation_ready 18456 conformance-as-federation
	wait_federation_ready 18457 conformance-federation-trust-anchor

	log "Federation: syncing AS's ephemeral Federation Entity Key into the Trust Anchor's subordinates config ($subordinates)"
	local as_jwks
	if ! as_jwks="$(entity_jwks https://127.0.0.1:18456)"; then
		OVERALL_CLEAN=false
		record_result "Federation $name" "DID NOT COMPLETE — could not fetch AS's own entity configuration"
		record_result "Federation federation-trust-anchor" "DID NOT COMPLETE — could not fetch AS's own entity configuration"
		return
	fi
	python3 -c '
import json, sys
path, jwks_json = sys.argv[1], sys.argv[2]
with open(path) as f:
    config = json.load(f)
config["subordinates"][0]["jwks"] = json.loads(jwks_json)
with open(path, "w") as f:
    json.dump(config, f, indent=2)
    f.write("\n")
' "$subordinates" "$as_jwks"

	# Restart rather than recreate: the subordinates file is bind-mounted
	# and was just rewritten in place, so restarting the same container
	# picks it up while keeping its IP address on the suite network.
	# Recreating it would give it a new IP, which breaks anything that
	# already resolved conformance-federation-trust-anchor (the suite
	# caches resolved addresses), should the order here ever change.
	(cd "$SERVER_DIR" && docker compose restart conformance-federation-trust-anchor) >>"$WORKDIR/docker-compose-federation.log" 2>&1
	wait_federation_ready 18457 conformance-federation-trust-anchor

	local ta_jwks
	if ! ta_jwks="$(entity_jwks https://127.0.0.1:18457)"; then
		OVERALL_CLEAN=false
		record_result "Federation $name" "DID NOT COMPLETE — could not fetch Trust Anchor's own entity configuration"
		record_result "Federation federation-trust-anchor" "DID NOT COMPLETE — could not fetch Trust Anchor's own entity configuration"
		return
	fi

	run_federation_deployed_entity "$name" "https://conformance-as-federation:8443" "$ta_jwks" \
		"$SERVER_DIR/expected-warnings-federation.json" "$SERVER_DIR/expected-skips-federation.json"
	# The same plan again, with the Trust Anchor itself as the entity
	# under test: it serves federation_fetch_endpoint/list/resolve, so
	# the fetch modules that skip for the leaf AS run for real here —
	# exercising SubordinateIssuer and friends against the suite.
	run_federation_deployed_entity "federation-trust-anchor" "https://conformance-federation-trust-anchor:8443" "$ta_jwks" \
		"$SERVER_DIR/expected-warnings-federation-trust-anchor.json" "$SERVER_DIR/expected-skips-federation-trust-anchor.json"
}

# run_federation_deployed_entity NAME ENTITY_ID TA_JWKS WARNINGS SKIPS —
# runs the Deployed Entity plan against ENTITY_ID (trusting
# conformance-federation-trust-anchor, whose keys are TA_JWKS) and
# records the result as "Federation NAME".
run_federation_deployed_entity() {
	local name="$1" entity_id="$2" ta_jwks="$3" warnings="$4" skips="$5"
	local log_file="$WORKDIR/$name.log"
	log "Federation $name: starting run-federation-plan.py against $entity_id"
	local exit_code=0
	CONFORMANCE_SERVER="$CONFORMANCE_SERVER" python3 "$SERVER_DIR/scripts/run-federation-plan.py" \
		--entity-identifier "$entity_id" \
		--trust-anchor "https://conformance-federation-trust-anchor:8443" \
		--trust-anchor-jwks "$ta_jwks" \
		--expected-warnings "$warnings" \
		--expected-skips "$skips" \
		>"$log_file" 2>&1 || exit_code=$?
	local totals
	totals="$(grep 'Overall totals' "$log_file" | tail -1)" || true
	if [[ "$exit_code" -eq 0 && -n "$totals" ]]; then
		record_result "Federation $name" "OK — ${totals#*Overall totals: }"
	else
		OVERALL_CLEAN=false
		if [[ -n "$totals" ]]; then
			record_result "Federation $name" "UNEXPECTED RESULTS — ${totals#*Overall totals: } (see $log_file)"
		else
			record_result "Federation $name" "DID NOT COMPLETE (see $log_file)"
		fi
	fi
}

check_suite_reachable

log "bringing up conformance-as containers"
# If cmd/conformance-as (or anything it imports) changed since the last
# build and results here look stale/wrong, rebuild manually first with
# `docker compose build --no-cache` — see this directory's README for
# why plain --build has been observed to reuse a stale cached `go
# build` layer even when the source changed. Not the default here
# since it'd make every routine run take minutes even when nothing
# changed.
python3 "$SERVER_DIR/scripts/generate-variants.py"
(cd "$SERVER_DIR" && docker compose up -d --build conformance-as-production conformance-as-client-auth-pki conformance-as-baseline conformance-as-pairwise conformance-as-message-signing conformance-as-ciba-mtls conformance-as-mtls conformance-as-message-signing-mtls conformance-as-client-auth-mtls conformance-as-client-auth-mtls-and-mtls) >"$WORKDIR/docker-compose.log" 2>&1
# The suite's callback is trusted only on loopback inside its own server container.
if [[ -z "${OIDF_SUITE_SERVER_CONTAINER:-}" ]]; then
	OIDF_SUITE_SERVER_CONTAINER=$(docker ps --filter "network=${SUITE_NETWORK:-conformance-suite_default}" --filter label=com.docker.compose.service=server --format '{{.ID}}')
	if [[ -z "$OIDF_SUITE_SERVER_CONTAINER" || "$OIDF_SUITE_SERVER_CONTAINER" == *$'\n'* ]]; then
		echo "Set OIDF_SUITE_SERVER_CONTAINER to the running suite server container." >&2
		exit 1
	fi
	export OIDF_SUITE_SERVER_CONTAINER
fi
(cd "$SERVER_DIR" && docker compose up -d ciba-approval-relay) >>"$WORKDIR/docker-compose.log" 2>&1
wait_as_ready 18443
wait_as_ready 18444
wait_as_ready 18446
wait_as_ready 18447
wait_as_ready 18450
wait_as_ready 18451
wait_as_ready 18452
wait_as_ready 18453
wait_as_ready 18448
wait_as_ready 18449
wait_as_ready 18454
wait_as_ready 18455
wait_as_ready 18458
wait_as_ready 18459
wait_as_ready 18460

run_as_plan "baseline" \
	'fapi2-security-profile-final-test-plan[client_auth_type=private_key_jwt][sender_constrain=dpop][fapi_profile=plain_fapi][openid=openid_connect]' \
	"$SERVER_DIR/oidf-config/baseline-plan.json" \
	"$SERVER_DIR/expected-warnings-baseline.json" \
	"$SERVER_DIR/expected-skips-baseline.json"

for variant in rar plain-oauth; do
	selection='[openid=openid_connect][authorization_request_type=rar]'
	if [[ "$variant" == plain-oauth ]]; then selection='[openid=plain_oauth]'; fi
	run_as_plan "$variant" \
		"fapi2-security-profile-final-test-plan[client_auth_type=private_key_jwt][sender_constrain=dpop][fapi_profile=plain_fapi]${selection}" \
		"$SERVER_DIR/oidf-config/$variant-plan.json" \
		"$SERVER_DIR/expected-warnings-baseline.json" "$SERVER_DIR/expected-skips-baseline.json"
done
run_as_plan "client-auth-pki" \
	'fapi2-security-profile-final-test-plan[client_auth_type=mtls][sender_constrain=dpop][fapi_profile=plain_fapi][openid=openid_connect]' \
	"$SERVER_DIR/oidf-config/client-auth-pki-plan.json" \
	"$SERVER_DIR/expected-warnings-client-auth-mtls.json" "$SERVER_DIR/expected-skips-client-auth-mtls.json"

# AS pairwise: the same plan and variant as AS baseline, against
# conformance-as-pairwise (cmd/conformance-as -pairwise-subjects), which
# gives every client a pairwise subject identifier (OpenID Connect Core
# §8) derived by pairwise.NewReversible — so every ID token, UserInfo
# response and refreshed ID token the suite checks carries the client's
# pairwise sub, with JWT access tokens mapped back to the end user at
# the resource side.
run_as_plan "pairwise" \
	'fapi2-security-profile-final-test-plan[client_auth_type=private_key_jwt][sender_constrain=dpop][fapi_profile=plain_fapi][openid=openid_connect]' \
	"$SERVER_DIR/oidf-config/pairwise-plan.json" \
	"$SERVER_DIR/expected-warnings-pairwise.json" \
	"$SERVER_DIR/expected-skips-pairwise.json"

run_production_plan

run_as_plan "message-signing" \
	'fapi2-message-signing-final-test-plan[client_auth_type=private_key_jwt][sender_constrain=dpop][fapi_profile=plain_fapi][openid=openid_connect][fapi_request_method=signed_non_repudiation][fapi_response_mode=jarm]' \
	"$SERVER_DIR/oidf-config/message-signing-plan.json" \
	"$SERVER_DIR/expected-warnings-message-signing.json" \
	"$SERVER_DIR/expected-skips-message-signing.json"

# CIBA needs its own AS: cmd/conformance-as -ciba -mtls, a second
# process/container from conformance-as-baseline/-message-signing (see
# ../server/docker-compose.yml's own conformance-as-ciba-mtls service),
# since fapi-ciba-id1-test-plan requires MTLS-bound access tokens
# unconditionally (see ARCHITECTURE.md's Conformance strategy section
# for why) — the baseline/message-signing containers run DPoP-only.
run_as_plan "ciba-mtls" \
	'fapi-ciba-id1-test-plan[client_auth_type=private_key_jwt][ciba_mode=poll][fapi_ciba_profile=plain_fapi][client_registration=static_client]' \
	"$SERVER_DIR/oidf-config/ciba-mtls-plan.json" \
	"$SERVER_DIR/expected-warnings-ciba-mtls.json" \
	"$SERVER_DIR/expected-skips-ciba-mtls.json"

# AS ciba-ping: same conformance-as-ciba-mtls container as the ciba-mtls
# leg above (see ../server/scripts/setup-config/main.go's setupCIBAPing
# and ../server/oidf-config/README.md) — two extra clients registered
# storage.BackchannelTokenDeliveryModePing on that same running AS, under
# their own suite plan alias ("gofapi-ciba-ping") so this plan's
# notification endpoint doesn't collide with the poll-mode plan's own.
# ciba_mode=ping is the only variant difference from the ciba-mtls leg
# above; no separate docker-compose service or `docker compose up`/
# wait_as_ready entry is needed since it's the exact same container.
run_as_plan "ciba-ping" \
	'fapi-ciba-id1-test-plan[client_auth_type=private_key_jwt][ciba_mode=ping][fapi_ciba_profile=plain_fapi][client_registration=static_client]' \
	"$SERVER_DIR/oidf-config/ciba-ping-plan.json" \
	"$SERVER_DIR/expected-warnings-ciba-ping.json" \
	"$SERVER_DIR/expected-skips-ciba-ping.json"

# AS mtls: sender_constrain=mtls under the ordinary PAR/authorize/token
# flow (see this file's own header comment for why this is a real,
# previously-untested combination) — its own conformance-as-mtls
# container.
run_as_plan "mtls" \
	'fapi2-security-profile-final-test-plan[client_auth_type=private_key_jwt][sender_constrain=mtls][fapi_profile=plain_fapi][openid=openid_connect]' \
	"$SERVER_DIR/oidf-config/mtls-plan.json" \
	"$SERVER_DIR/expected-warnings-mtls.json" \
	"$SERVER_DIR/expected-skips-mtls.json"

# AS message-signing-mtls: AS mtls's own message-signing counterpart —
# confirms sender_constrain=mtls composes correctly with signed request
# objects/JARM too.
run_as_plan "message-signing-mtls" \
	'fapi2-message-signing-final-test-plan[client_auth_type=private_key_jwt][sender_constrain=mtls][fapi_profile=plain_fapi][openid=openid_connect][fapi_request_method=signed_non_repudiation][fapi_response_mode=jarm]' \
	"$SERVER_DIR/oidf-config/message-signing-mtls-plan.json" \
	"$SERVER_DIR/expected-warnings-message-signing-mtls.json" \
	"$SERVER_DIR/expected-skips-message-signing-mtls.json"

# AS client-auth-mtls needs its own AS too (conformance-as-client-auth-mtls,
# ../server/docker-compose.yml) — same -mtls second listener
# infrastructure ciba-mtls uses, but sender_constrain stays "dpop" here:
# this plan is RFC 8705 §2 client authentication, not §3 sender-
# constraining, and the two are orthogonal (see ARCHITECTURE.md).
run_as_plan "client-auth-mtls" \
	'fapi2-security-profile-final-test-plan[client_auth_type=mtls][sender_constrain=dpop][fapi_profile=plain_fapi][openid=openid_connect]' \
	"$SERVER_DIR/oidf-config/client-auth-mtls-plan.json" \
	"$SERVER_DIR/expected-warnings-client-auth-mtls.json" \
	"$SERVER_DIR/expected-skips-client-auth-mtls.json"

# AS client-auth-mtls-and-mtls: FAPI2SP "MTLS + MTLS" — RFC 8705 §2
# client authentication *and* §3 sender-constraining together on the
# same client, its own conformance-as-client-auth-mtls-and-mtls
# container. Closes the one FAPI2SP register combination neither AS
# client-auth-mtls (§2 only) nor AS mtls (§3 only) covers alone.
run_as_plan "client-auth-mtls-and-mtls" \
	'fapi2-security-profile-final-test-plan[client_auth_type=mtls][sender_constrain=mtls][fapi_profile=plain_fapi][openid=openid_connect]' \
	"$SERVER_DIR/oidf-config/client-auth-mtls-and-mtls-plan.json" \
	"$SERVER_DIR/expected-warnings-client-auth-mtls-and-mtls.json" \
	"$SERVER_DIR/expected-skips-client-auth-mtls-and-mtls.json"

# AS ciba-client-auth-mtls / AS ciba-ping-client-auth-mtls: FAPI-CIBA OP
# register profiles "Poll w/ MTLS" / "Ping w/ MTLS" — RFC 8705 §2 client
# authentication for the backchannel authentication endpoint, on the
# same already-running conformance-as-ciba-mtls container "ciba-mtls"/
# "ciba-ping" above use (no new wait_as_ready needed). Every CIBA client
# this repo registered before this pair used private_key_jwt only —
# "ciba-mtls"/"ciba-ping" are actually FAPI-CIBA register profiles
# "...+ Private Key", not "...+ MTLS", despite the container name (which
# describes §3 token binding, mandatory unconditionally for FAPI-CIBA —
# not client authentication).
run_as_plan "ciba-client-auth-mtls" \
	'fapi-ciba-id1-test-plan[client_auth_type=mtls][ciba_mode=poll][fapi_ciba_profile=plain_fapi][client_registration=static_client]' \
	"$SERVER_DIR/oidf-config/ciba-client-auth-mtls-plan.json" \
	"$SERVER_DIR/expected-warnings-ciba-client-auth-mtls.json" \
	"$SERVER_DIR/expected-skips-ciba-client-auth-mtls.json"

run_as_plan "ciba-ping-client-auth-mtls" \
	'fapi-ciba-id1-test-plan[client_auth_type=mtls][ciba_mode=ping][fapi_ciba_profile=plain_fapi][client_registration=static_client]' \
	"$SERVER_DIR/oidf-config/ciba-ping-client-auth-mtls-plan.json" \
	"$SERVER_DIR/expected-warnings-ciba-ping-client-auth-mtls.json" \
	"$SERVER_DIR/expected-skips-ciba-ping-client-auth-mtls.json"

# AS {baseline,mtls,client-auth-mtls,client-auth-mtls-and-mtls}-client-credentials:
# the four FAPI2SP OP "Client Credentials Grant" register profiles
# (private key+DPoP, private key+MTLS, MTLS+DPoP, MTLS+MTLS) — RFC 6749
# §4.4, no PAR/authorize/redirect_uri/browser step at all, reusing each
# combo's already-running container (no new wait_as_ready needed).
run_as_plan "baseline-client-credentials" \
	'fapi2-security-profile-final-test-plan[client_auth_type=private_key_jwt][sender_constrain=dpop][fapi_profile=fapi_client_credentials_grant][openid=plain_oauth]' \
	"$SERVER_DIR/oidf-config/baseline-client-credentials-plan.json" \
	"$SERVER_DIR/expected-warnings-baseline-client-credentials.json" \
	"$SERVER_DIR/expected-skips-baseline-client-credentials.json"

run_as_plan "mtls-client-credentials" \
	'fapi2-security-profile-final-test-plan[client_auth_type=private_key_jwt][sender_constrain=mtls][fapi_profile=fapi_client_credentials_grant][openid=plain_oauth]' \
	"$SERVER_DIR/oidf-config/mtls-client-credentials-plan.json" \
	"$SERVER_DIR/expected-warnings-mtls-client-credentials.json" \
	"$SERVER_DIR/expected-skips-mtls-client-credentials.json"

run_as_plan "client-auth-mtls-client-credentials" \
	'fapi2-security-profile-final-test-plan[client_auth_type=mtls][sender_constrain=dpop][fapi_profile=fapi_client_credentials_grant][openid=plain_oauth]' \
	"$SERVER_DIR/oidf-config/client-auth-mtls-client-credentials-plan.json" \
	"$SERVER_DIR/expected-warnings-client-auth-mtls-client-credentials.json" \
	"$SERVER_DIR/expected-skips-client-auth-mtls-client-credentials.json"

run_as_plan "client-auth-mtls-and-mtls-client-credentials" \
	'fapi2-security-profile-final-test-plan[client_auth_type=mtls][sender_constrain=mtls][fapi_profile=fapi_client_credentials_grant][openid=plain_oauth]' \
	"$SERVER_DIR/oidf-config/client-auth-mtls-and-mtls-client-credentials-plan.json" \
	"$SERVER_DIR/expected-warnings-client-auth-mtls-and-mtls-client-credentials.json" \
	"$SERVER_DIR/expected-skips-client-auth-mtls-and-mtls-client-credentials.json"

run_rp_plan "baseline" "baseline"
run_rp_plan "message-signing" "message-signing"

# RP ciba-mtls: cmd/conformance-client -profile=ciba -mtls against the
# suite's own fapi-ciba-id1-client-test-plan — see
# ../client/scripts/README.md's own CIBA section for why -mtls (not
# DPoP) is what this driver runs here: the suite's own
# AbstractFAPICIBAClientTest.handleHttp hardcodes the token endpoint to
# require mTLS unconditionally, regardless of client_auth_type variant.
run_rp_plan "ciba-mtls" "ciba" -mtls

# RP client-auth-mtls: cmd/conformance-client -profile=baseline
# -client-auth-mtls, the RFC 8705 §2 counterpart to AS client-auth-mtls
# above — sender-constraining stays DPoP; only how this driver
# authenticates itself (client_id + certificate, no client_assertion)
# changes. See ../client/scripts/README.md's own client-authentication
# mTLS section.
run_rp_plan "client-auth-mtls" "baseline" -client-auth-mtls

# RP mtls: cmd/conformance-client -profile=baseline -mtls — RFC 8705
# §3 sender-constraining on the ordinary baseline plan, this driver's
# own counterpart to AS mtls above (private_key_jwt client auth as
# usual, mTLS-bound access tokens instead of DPoP). Completes the
# "FAPI2SP RP private key + MTLS" register profile.
run_rp_plan "mtls" "baseline" -mtls

# RP client-auth-mtls-and-mtls: both flags together — a single
# certificate covers RFC 8705 §2 client authentication and §3
# sender-constraining at once (see run's own doc comment in main.go).
# Completes the "FAPI2SP RP MTLS + MTLS" register profile, the last of
# the four FAPI2SP auth×sender-constrain combos.
run_rp_plan "client-auth-mtls-and-mtls" "baseline" -mtls -client-auth-mtls

run_federation_rp_plan

run_federation_plan

python3 "$SCRIPT_DIR/generate-report.py" "$WORKDIR" "$REPO_ROOT" || echo "warning: report generation failed (see above)" >&2

echo
echo "=== combined summary ==="
# Deliberately not a separate hardcoded list — that previously drifted
# out of sync with the run_as_plan/run_rp_plan calls above (nine legs,
# added across later PRs, ran and recorded results but never appeared
# here). ALL_SUITES is built right where each leg is actually invoked,
# so it can't silently fall behind again.
for suite in "${ALL_SUITES[@]}"; do
	result="$(lookup_result "$suite")"
	printf '%-20s %s\n' "$suite" "${result:-DID NOT RUN}"
done
echo
echo "full logs: $WORKDIR"
echo "report: $WORKDIR/report.md"

if [[ "$OVERALL_CLEAN" = true ]]; then
	echo
	echo "All ${#ALL_SUITES[@]} test configurations completed with no unexpected results."
	exit 0
else
	echo
	echo "One or more test configurations had unexpected results — see the log paths above."
	exit 1
fi
