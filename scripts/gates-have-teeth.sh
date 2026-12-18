#!/usr/bin/env bash
# Checks that the gates in `scripts/` still FAIL on the faults they exist to
# catch, still PASS on what they must not catch, and REFUSE to report success
# when they measured nothing at all.
#
# WHY
#
# Every gate here parses text, and a text parser does not break loudly: it
# stops matching and reports success. The mutants that proved each one existed
# as prose, in commit messages and in the `*(gate: ...)*` markers in CLAUDE.md,
# which is a record of what was true once. Nothing ran them again.
#
# A gate that has quietly stopped catching anything looks exactly like a gate
# with nothing to catch, and stays that way until the fault it guards ships.
#
# WHY THE THIRD PROPERTY IS SEPARATE FROM THE FIRST
#
# Three of these four gates already refuse when their subject is absent, and
# CLAUDE.md says so in invariants 11, 12 and 13. Those sentences were true and
# nothing re-established them. A check that cannot tell "did not fail" from
# "did not run" is the most expensive recurring mistake in this estate's
# tooling, and it lives in tooling rather than product code because tooling is
# where a silent pass looks like a result.
#
# HOW IT MUTATES WITHOUT LEAVING A MESS
#
# It edits tracked files in place, so it refuses to start unless the tree is
# clean, restores with `git checkout` after every case, restores again from a
# trap on any exit path including a kill, and asserts the tree is clean before
# reporting success.
#
#
# A GATE THAT IS ALREADY FAILING CANNOT BE JUDGED
#
# No case proves anything if the gate was already failing before the mutation.
# So every case runs the gate on the UNMUTATED tree first and reports
# UNJUDGEABLE. Found on 2026-08-09 in it-rat, where one gate was legitimately
# red and a case against it would have been indistinguishable from a working
# one.
#
# It covered only the fail-cases at first, which left the mirror of the same
# bug: on a red gate a pass-case reports OVEREAGER, "the gate failed on
# something it must not catch", and sends the reader to look at a harmless
# mutation. The verdict was being given without the predicate it depends on.
#
# A MUTATION THAT DID NOT APPLY PROVES NOTHING
#
# Every edit asserts it changed the file. A case whose edit applied nothing is
# a failure here, not a pass. That is not hypothetical: five such mutations
# were caught across idryx and tokenfuse on 2026-08-09, and three of the five
# had been verified BY HAND against the same gate minutes earlier. The hand
# version and the harness version differ only in how many layers of quoting sit
# between the text and python, which is exactly the difference nobody sees.

set -uo pipefail
cd "$(git rev-parse --show-toplevel)" || exit 1

if [ -n "$(git status --porcelain)" ]; then
	printf 'this script mutates tracked files, so it needs a clean tree.\n'
	printf 'commit or stash first; it restores with `git checkout` and cannot\n'
	printf 'tell your edits from its own.\n'
	exit 1
fi

# Untracked files too: a mutation may RENAME a tracked file, and `git checkout`
# restores the original while leaving the new name behind. And the INDEX, since
# a gate may read `git ls-files` rather than the disk, so a mutation has to move
# the file in both. Safe because this
# script refuses to start unless the tree is clean, so anything untracked
# during a run was created by the run. `-x` is deliberately absent: ignored
# build output is not ours to delete.
restore() {
	git reset -q --hard HEAD 2>/dev/null
	git clean -fdq 2>/dev/null
}
baseline_dir="$(mktemp -d)"

# One trap for both, because a second `trap ... EXIT` REPLACES the first
# rather than adding to it. Writing them separately disarmed `restore` on
# every interrupt path, which would leave a mutated tree behind on Ctrl-C.
cleanup() {
	restore
	rm -rf "$baseline_dir"
}
trap cleanup EXIT INT TERM


failures=0
cases=0

# run_case <name> <expect: fail|pass> <gate> <python edit> [required output]
#
# The needle separates "it failed" from "it failed for the reason this case is
# about". Without it, a case expecting failure is satisfied by any failure,
# including one this harness caused itself.
run_case() {
	local name="$1" expect="$2" gate="$3" edit="$4" needle="${5:-}"
	cases=$((cases + 1))

	# The baseline applies to EVERY case, not only the ones expecting a failure.
	# It was `fail`-only until 2026-08-09, which left the mirror of the bug it was
	# written for: on a gate that is already red, a `pass` case reports OVEREAGER,
	# "the gate failed on something it must not catch", and sends the reader to
	# look at a harmless mutation while the gate was failing without it. Neither
	# verdict means anything on a red gate, so neither is given.
	skip_baseline=0
	if [ "$expect" = fail_env ]; then
		# `fail` with the baseline skipped, for cases whose fault IS the command
		# rather than a mutation: red before and after is the point there.
		expect=fail
		skip_baseline=1
	fi

	if [ "$skip_baseline" = 0 ]; then
		local key base_out
		key="$baseline_dir/$(printf '%s' "$gate" | cksum | tr -d ' ')"
		if [ ! -f "$key" ]; then
			if eval "$gate" >/dev/null 2>&1; then printf 'green' >"$key"; else printf 'red' >"$key"; fi
		fi
		base_out="$(cat "$key")"
		if [ "$base_out" = red ]; then
			printf 'UNJUDGEABLE  %s\n             the gate is already failing on a clean tree, so neither a\n             failure nor a pass after the mutation would prove anything\n' "$name"
			failures=$((failures + 1))
			return
		fi
	fi

	if ! python3 -c "$edit"; then
		printf 'BROKEN  %s\n        its mutation did not apply, so this case proved nothing\n' "$name"
		failures=$((failures + 1))
		restore
		return
	fi

	local out rc
	out=$(eval "$gate" 2>&1)
	rc=$?
	restore

	# Exit code first, then wording. Checking the needle before the expectation
	# turns "it did not fail at all" into "it failed for the wrong reason",
	# which sends the reader to look at prose when the gate is toothless.
	#
	# The needle is searched in a here-string, NOT `printf '%s' "$out" | grep -qF`.
	# Under `set -o pipefail` that pipeline reports failure whenever grep -q
	# leaves before printf has finished, and the `!` then reads "the writer was
	# cut off" as "the needle is not there": WRONG REASON for a gate that said
	# exactly what the case expects, on logs as small as 324 bytes with the
	# needle on the first line. Measured 2026-10-05: in 6 of 104 runs of this
	# script with three copies running at once beside CPU hogs ("printf: write
	# error: Broken pipe" at this line, or nothing printed where SIGPIPE is not
	# ignored), and in none of 30 quiet serial runs.
	if [ "$expect" = fail ] && [ "$rc" -ne 0 ] && [ -n "$needle" ] &&
		! grep -qF -- "$needle" <<<"$out"; then
		printf 'WRONG REASON  %s\n              it failed, but not saying: %s\n' "$name" "$needle"
		failures=$((failures + 1))
		return
	fi
	if [ "$expect" = fail ] && [ "$rc" -eq 0 ]; then
		printf 'TOOTHLESS  %s\n           the gate passed on a fault it exists to catch\n' "$name"
		failures=$((failures + 1))
	elif [ "$expect" = pass ] && [ "$rc" -ne 0 ]; then
		printf 'OVEREAGER  %s\n           the gate failed on something it must not catch\n' "$name"
		failures=$((failures + 1))
		printf '%s\n' "$out" | sed -n '1,4s/^/           /p'
	else
		printf 'ok  %-58s (%s)\n' "$name" "$expect"
	fi
}

py() { printf 'def edit(p, a, b):\n    s = open(p).read()\n    assert a in s, "pattern not found in " + p\n    open(p, "w").write(s.replace(a, b, 1))\ndef edit_all(p, a, b):\n    s = open(p).read()\n    assert a in s, "pattern not found in " + p\n    open(p, "w").write(s.replace(a, b))\n%s\n' "$1"; }

echo "=== faults each gate must catch ==="

# invariant 1. The import is one the module already has, so go.mod does not
# move and the package still resolves: a mutation that stops the tree building
# fails the gate on the BUILD and proves nothing about the check.
run_case "deps-layering: a library package takes a third-party import" fail \
	'./scripts/deps-layering.sh' \
	"$(py 'edit("passport/load.go", "import (", "import (\n\t_ \"github.com/gowebpki/jcs\"")')" \
	"imports third-party"

run_case "readme-numbers: a stale test badge" fail \
	'./scripts/readme-numbers.sh' \
	"$(py 'import re
s = open("README.md").read()
m = re.search(r"badge/tests-(\d+)-", s)
assert m, "no test badge in README.md"
open("README.md","w").write(s.replace(m.group(0), "badge/tests-%d-" % (int(m.group(1))+7), 1))')" \
	"the badge says"

# The status badge names a tag, and the tag that matters is the newest
# reachable one, not whatever was true when the badge was last hand-edited.
run_case "readme-numbers: a stale version badge" fail \
	'./scripts/readme-numbers.sh' \
	"$(py 'import re
s = open("README.md").read()
m = re.search(r"badge/status-v[0-9]+\.[0-9]+\.[0-9]+-", s)
assert m, "no status badge in README.md"
open("README.md","w").write(s.replace(m.group(0), "badge/status-v0.0.1-", 1))')" \
	"the status badge says"

# invariant 11: the three flags must be in the workflow, not only in the script.
run_case "reproducible-build: the workflow loses a build flag" fail \
	'./scripts/reproducible-build.sh' \
	"$(py 'edit(".github/workflows/release.yml", "go build -trimpath", "go build")')" \
	"builds the release without"

# invariant 12: the published name is an address other people link to.
run_case "reproducible-build: a version back in the asset name" fail \
	'./scripts/reproducible-build.sh' \
	"$(py 'edit(".github/workflows/release.yml", "out=\"agent-conform_", "out=\"agent-conform_${VERSION}_")')" \
	"carries the version"

# invariant 11, the image half: the Dockerfile's build line names the same three
# flags. The Dockerfile's own comment still says "-trimpath" in prose after this
# edit, which is the point: a check that read the prose would pass.
run_case "reproducible-build: the Dockerfile loses a build flag" fail \
	'./scripts/reproducible-build.sh' \
	"$(py 'edit("Dockerfile", "go build -trimpath", "go build")')" \
	"builds the image without"

# invariant 26: a base image pinned by a tag can move under an operator.
run_case "base-images: a FROM loses its digest and falls back to a moving tag" fail \
	'./scripts/base-images-pinned-by-digest.sh' \
	"$(py 'edit("Dockerfile", "golang@sha256:08bcb99a38f85a265f9a93d1d3323e2440eec333380f3ea26ee0dec9264bb41c", "golang:1.27")')" \
	"names no @sha256:"

# invariant 13: a vendored copy that drifted from the owner of the contract.
# This check reads ANOTHER repository, and git hands a hook GIT_DIR pointing at
# the repository being pushed. `git -C <elsewhere>` keeps that variable, so
# every ref this script resolves and every blob it reads would come out of THIS
# repository's object database while pointed at agent-passport's working tree.
#
# Measured 2026-08-26, before and after the fix, with AGENT_PASSPORT_DIR set:
# the old script exits 0 in a shell and 1 under a leaked GIT_DIR; the fixed one
# exits 0 in both. That difference is what this case pins, and only running the
# gate under a hook's environment can see it.
#
# No matching `fail` case putting the leak back: this gate needs a real
# agent-passport checkout, which CI provides and a bare machine may not, so a
# case whose subject is conditional would report TOOTHLESS where it is absent.
# The fail direction is pinned by the measurement in schemas-in-sync.sh's own
# comment. tokenfuse and trailryx reached the same shape on the same day.
run_case "schemas-in-sync: the same answer under a hook's environment" pass \
	'GIT_DIR="$PWD/.git" ./scripts/schemas-in-sync.sh' \
	""

run_case "schemas-in-sync: a vendored schema drifts from the canonical" fail \
	'./scripts/schemas-in-sync.sh' \
	"$(py 'edit("cmd/agent-conform/schemas/agent-passport.schema.json", "\"type\"", "\"TYPE\"")')" \
	"has drifted from the canonical"

# invariant 19: a scenario pointing at a test that has been renamed reads as
# held, and only this direction can see it.
run_case "features-are-bound: a scenario names a test that is gone" fail \
	'./scripts/features-are-bound.sh' \
	"$(py 'edit("features/revocation.feature", "@test:TestARevokedTokenIsRefusedBySomethingThatActuallyReadTheList", "@test:TestARevokedTokenIsRefusedBySomethingThatOnceReadTheList")')" \
	"no such test exists"

run_case "features-are-bound: a scenario with no binding at all" fail \
	'./scripts/features-are-bound.sh' \
	"$(py 'edit("features/revocation.feature", "  Scenario: A revoked token is refused", "  Scenario: Something nobody bound\n    Given a paragraph\n\n  Scenario: A revoked token is refused")')" \
	"binding(s)"

echo
# invariant 2, gated since 1.0. The comparison runs both ways, so both
# directions are planted: a promised line the source no longer exports, and an
# export the file does not record.
run_case "api-surface: a promised declaration is gone from the source" fail \
	'./scripts/api-surface.sh' \
	"$(py 'p = "api/surface.txt"
s = open(p).read()
open(p, "w").write(s + "passport: func Vanished() error\n")')" \
	"lost or changed"

run_case "api-surface: an export the file does not record" fail \
	'./scripts/api-surface.sh' \
	"$(py 'open("passport/planted_export.go", "w").write("package passport\n\n// Planted is an export the teeth harness adds and api/surface.txt does not know.\nfunc Planted() {}\n")')" \
	"grew"

echo "=== and what they must NOT catch ==="

# A doc comment is not the surface: editing one must not read as an API change.
run_case "api-surface: a doc comment edited on an exported declaration" pass \
	'./scripts/api-surface.sh' \
	"$(py 'edit("passport/passport.go", "// AcceptedSchemas lists the Passport schema strings Parse accepts, oldest", "// AcceptedSchemas lists the Passport schema strings Parse accepts, OLDEST")')"

run_case "deps-layering: a stdlib import added to a library package" pass \
	'./scripts/deps-layering.sh' \
	"$(py 'edit("passport/load.go", "import (", "import (\n\t_ \"sort\"")')"

# invariant 31. delegation importing keyclient would also be an import cycle, so
# the rule is read as text first and named by it; the build never gets to speak.
run_case "deps-layering: delegation imports keyclient" fail \
	'./scripts/deps-layering.sh' \
	"$(py 'edit("delegation/verify.go", "import (", "import (\n\t_ \"github.com/TAIPANBOX/agent-stack-go/v2/keyclient\"")')" \
	"imports keyclient"

run_case "deps-layering: keyclient takes a third-party import" fail \
	'./scripts/deps-layering.sh' \
	"$(py 'edit("keyclient/client.go", "import (", "import (\n\t_ \"github.com/gowebpki/jcs\"")')" \
	"imports third-party"

run_case "deps-layering: a stdlib import added to keyclient" pass \
	'./scripts/deps-layering.sh' \
	"$(py 'edit("keyclient/client.go", "import (", "import (\n\t_ \"sort\"")')"

# The binding is read off the `# @test:` line, so prose in a scenario body that
# happens to name a test must not be mistaken for one. A gate that fires on a
# correct file gets deleted by whoever is unblocking CI.
run_case "features-are-bound: a test named in prose rather than in a binding" pass \
	'./scripts/features-are-bound.sh' \
	"$(py 'edit("features/revocation.feature", "  # @test:TestATokenTheListDoesNotNameIsNotRefused", "  # See also TestSomethingThatDoesNotExistAtAll below.\n  # @test:TestATokenTheListDoesNotNameIsNotRefused")')"

# An edit to the image's metadata that leaves every FROM pinned is not a fault.
run_case "base-images: an unrelated label changes, digests untouched" pass \
	'./scripts/base-images-pinned-by-digest.sh' \
	"$(py 'edit("Dockerfile", "org.opencontainers.image.title=\"agent-conform\"", "org.opencontainers.image.title=\"agent-conform\" ")')"

run_case "readme-numbers: a badge-shaped number elsewhere in the README" pass \
	'./scripts/readme-numbers.sh' \
	"$(py 'edit("README.md", "## ", "Once badge/tests-11- was the figure, long ago.\n\n## ")')"

echo
echo "=== and the one this estate learned the hard way ==="
echo "    a gate whose subject is gone must SAY so, not report OK on nothing"

run_case "api-surface: no promised surface left to compare against" fail \
	'./scripts/api-surface.sh' \
	"$(py 'import subprocess
subprocess.run(["git", "rm", "-q", "api/surface.txt"], check=True)')" \
	"measured nothing"

run_case "readme-numbers: no badge left to compare against" fail \
	'./scripts/readme-numbers.sh' \
	"$(py 'import re
s = open("README.md").read()
m = re.search(r"badge/tests-\d+-", s)
assert m, "no test badge in README.md"
open("README.md","w").write(s.replace(m.group(0), "badge/nothing-", 1))')" \
	"nothing to compare against"

# The version-badge half must say it measured nothing too, and say so in the
# same words, rather than silently reporting OK on a comparison it never made.
run_case "readme-numbers: no version badge left to compare against" fail \
	'./scripts/readme-numbers.sh' \
	"$(py 'import re
s = open("README.md").read()
m = re.search(r"!\[Status\]\(https://img\.shields\.io/badge/status-v[0-9]+\.[0-9]+\.[0-9]+-success\.svg\)\n", s)
assert m, "no status badge line in README.md"
open("README.md","w").write(s.replace(m.group(0), "", 1))')" \
	"measured nothing"

run_case "readme-numbers: VALIDATION.md stops stating the same figure" fail \
	'./scripts/readme-numbers.sh' \
	"$(py 'import re
s = open("VALIDATION.md").read()
m = re.search(r"^\d+ tests across", s, re.M)
assert m, "VALIDATION.md does not open with an N-tests line"
open("VALIDATION.md","w").write(s.replace(m.group(0), "Many tests across", 1))')" \
	"measured nothing"

run_case "features-are-bound: no scenarios left to check" fail \
	'./scripts/features-are-bound.sh' \
	"$(py 'import subprocess
out = subprocess.run(["git", "ls-files", "features"], capture_output=True, text=True).stdout.split()
assert out, "no feature files tracked in this repo"
for f in out:
    subprocess.run(["git", "rm", "-q", f], check=True)')" \
	"measured nothing"

run_case "reproducible-build: no build command left to read" fail \
	'./scripts/reproducible-build.sh' \
	"$(py 'edit(".github/workflows/release.yml", "go build -trimpath", "go vet -trimpath")')" \
	"no 'go build' command found"

run_case "base-images: no Dockerfile left to read" fail \
	'./scripts/base-images-pinned-by-digest.sh' \
	"$(py 'import subprocess
subprocess.run(["git", "rm", "-q", "Dockerfile"], check=True)')" \
	"measures nothing"

run_case "reproducible-build: no image build command left to read" fail \
	'./scripts/reproducible-build.sh' \
	"$(py 'edit("Dockerfile", "go build -trimpath", "go vet -trimpath")')" \
	"no 'go build' command found in Dockerfile"

run_case "schemas-in-sync: no vendored copy left to compare" fail \
	'./scripts/schemas-in-sync.sh' \
	"$(py 'import subprocess
out = subprocess.run(["git", "ls-files"], capture_output=True, text=True).stdout.split()
n = 0
for f in out:
    if f.endswith(".schema.json"):
        # git mv, not os.rename: this gate lists copies with `git ls-files`, so
        # a file moved only on disk is still named by the index and reads as a
        # drifted copy rather than an absent one.
        subprocess.run(["git", "mv", f, f[:-len(".schema.json")] + ".vendored.json"], check=True)
        n += 1
assert n, "no schema-shaped file tracked in this repo"')" \
	"measured nothing"

# --- the door and the record agree ------------------------------------------

# The fault, planted as it actually was: the record refuses a repeated
# principal and the door does not, so the door hands out a chain whose trail
# cannot be written.
run_case "door-and-record: the door drops a rule the record keeps" fail \
	"./scripts/door-and-record-agree.sh" \
	"$(py 'edit_all("delegation/chain.go", "ErrCycle", "ErrRepeat")')" \
	"has no"

# The subject list is DISCOVERED from `Validate`, so a gate that can no longer
# read it must say it measured nothing rather than agree over an empty set.
run_case "door-and-record: the record's rules cannot be read" fail \
	"./scripts/door-and-record-agree.sh" \
	"$(py 'edit("chain/chain.go", "func Validate(chain []string) error {", "func Check(chain []string) error {")')" \
	"measured nothing"

# The rule the gate's own alias used to hide: the record refuses a non-URI
# entry and the door must too, or the gate reports agreement over a weaker
# check. `_ =` rather than deleting the line, so the mutation is the RULE going
# away and not an unused import.
run_case "door-and-record: the door stops checking the entry scheme" fail \
	"./scripts/door-and-record-agree.sh" \
	"$(py 'edit_all("delegation/chain.go", "ErrInvalidEntry", "ErrBadEntry")')" \
	"has no"

# And it must not fire on a rename that keeps both sides in step.
run_case "door-and-record: a rule renamed on BOTH sides" pass \
	"./scripts/door-and-record-agree.sh" \
	"$(py 'edit_all("chain/chain.go", "ErrCycle", "ErrLoop")
edit_all("delegation/chain.go", "ErrCycle", "ErrLoop")')"

# invariant 30: the vendored checkpoint vectors are the canonical file, byte for
# byte. Drift, a missing sibling, and a copy that is not tracked are each a fault;
# a touch that changes no byte is the non-fault.
run_case "checkpoint-vectors-in-sync: the vendored vectors drift from the canonical file" fail \
	'./scripts/checkpoint-vectors-in-sync.sh' \
	"$(py 'edit("event/testdata/checkpoint-vectors.json", "\"description\"", "\"description \"")')" \
	"differs from"

run_case "checkpoint-vectors-in-sync: the canonical repository is not beside this one" fail_env \
	'AGENT_PASSPORT_DIR=/nonexistent/agent-passport ./scripts/checkpoint-vectors-in-sync.sh' \
	"$(py 'pass')" \
	"measured nothing"

run_case "checkpoint-vectors-in-sync: the vendored vectors are not tracked" fail \
	'./scripts/checkpoint-vectors-in-sync.sh' \
	"$(py 'import subprocess
subprocess.run(["git", "mv", "event/testdata/checkpoint-vectors.json", "event/testdata/checkpoint-vectors.json.disabled"], check=True)')" \
	"measured nothing"

run_case "checkpoint-vectors-in-sync: the vendored vectors touched but unchanged" pass \
	'./scripts/checkpoint-vectors-in-sync.sh' \
	"$(py 'import os
os.utime("event/testdata/checkpoint-vectors.json", None)')"

# invariant 36: a private key committed here is a test-only key, named so, kept
# under testdata/ inside test_only_keys, and read by tests alone. Each fault is
# one of those three slipping; the non-fault is a PUBLIC key anywhere, which is
# not key material at all.
run_case "test-keys: a private key not named TEST_ONLY" fail \
	'./scripts/test-keys-stay-test-only.sh' \
	"$(py 'edit("delegation/testdata/agent-token-vectors.json", "\"TEST_ONLY_thief\"", "\"thief_key\"")')" \
	"is not named TEST_ONLY_*"

run_case "test-keys: a private key committed outside testdata" fail \
	'./scripts/test-keys-stay-test-only.sh' \
	"$(py 'import json, subprocess
doc = json.load(open("delegation/testdata/agent-token-vectors.json"))
open("docs/key.json", "w").write(json.dumps({"test_only_keys": {"TEST_ONLY_x": doc["test_only_keys"]["TEST_ONLY_thief"]}}))
subprocess.run(["git", "add", "docs/key.json"], check=True)')" \
	"outside a testdata/ directory"

run_case "test-keys: product code names the file of test-only keys" fail \
	'./scripts/test-keys-stay-test-only.sh' \
	"$(py 'open("delegation/access.go", "a").write("\nvar _ = \"testdata/agent-token-vectors.json\"\n")')" \
	"outside a test"

run_case "test-keys: a public key committed outside testdata" pass \
	'./scripts/test-keys-stay-test-only.sh' \
	"$(py 'import json, subprocess
doc = json.load(open("delegation/testdata/agent-token-vectors.json"))
k = dict(doc["test_only_keys"]["TEST_ONLY_thief"])
del k["d"]
open("docs/public-key.json", "w").write(json.dumps({"keys": [k]}))
subprocess.run(["git", "add", "docs/public-key.json"], check=True)')"

run_case "test-keys: no file of test-only keys left to check" fail \
	'./scripts/test-keys-stay-test-only.sh' \
	"$(py 'import subprocess
subprocess.run(["git", "rm", "-q", "delegation/testdata/agent-token-vectors.json", "delegation/testdata/revocation-list-vectors.json"], check=True)')" \
	"measured nothing"

# invariant 37: the signed revocation list's named mutants. A named test that
# no longer checks what its mutant breaks, and a mutant whose text moved, each
# fail the script; a comment beside the mutated text changes nothing. R13
# alone, so each case runs one mutant.
run_case "revocation-list-mutants: the named test stops checking what its mutant breaks" fail \
	'REVOCATION_LIST_MUTANTS=R13 ./scripts/revocation-list-mutants.sh' \
	"$(py 'edit("delegation/revocationlist_test.go", "\t\tmustRefuse(t, \"iss \"+iss, got, err, ErrRevocationListIssuer)", "\t\t_, _ = got, err")')" \
	"SURVIVED"

run_case "revocation-list-mutants: the mutated text moved, so the mutant measures nothing" fail \
	'REVOCATION_LIST_MUTANTS=R13 ./scripts/revocation-list-mutants.sh' \
	"$(py 'edit("delegation/revocationlist.go", "\tif iss != issuer {", "\tif issuer != iss {")')" \
	"measured nothing"

run_case "revocation-list-mutants: a comment beside the mutated text" pass \
	'REVOCATION_LIST_MUTANTS=R13 ./scripts/revocation-list-mutants.sh' \
	"$(py 'edit("delegation/revocationlist.go", "// canonicalB64 refuses padding", "// canonicalB64 refuses (only) padding")')"

echo
if [ -n "$(git status --porcelain)" ]; then
	printf 'FAIL: this script left the tree dirty, so it cannot be trusted about anything above\n'
	git status --porcelain | sed -n '1,5p'
	exit 1
fi

# --- ./scripts/coverage-floor.sh -------------------------------------------
# The coverage floor reads a report the toolchain wrote, so its cases plant
# reports in a scratch directory instead of mutating a tracked file: one per
# format the gate reads (go, rust, python, js), each below the floor (must
# fail), above it (must pass), and with nothing in it (must say MEASURED
# NOTHING). Then the ratchet: a floor that went down must fail, one that rose
# must pass, and no floor file at all is MEASURED NOTHING.
cov_dir="$(mktemp -d)"
cov_failures=0
cov_case() { # name, expect (fail|pass|nothing), command...
	local name="$1" expect="$2" out rc ok=0 said=0
	shift 2
	cases=$((cases + 1))
	if out="$("$@" 2>&1)"; then rc=0; else rc=$?; fi
	if grep -q 'MEASURED NOTHING' <<<"$out"; then said=1; fi
	case "$expect" in
	fail) if [ "$rc" -ne 0 ] && [ "$said" -eq 0 ]; then ok=1; fi ;;
	pass) if [ "$rc" -eq 0 ]; then ok=1; fi ;;
	nothing) if [ "$rc" -ne 0 ] && [ "$said" -eq 1 ]; then ok=1; fi ;;
	esac
	if [ "$ok" -eq 1 ]; then
		printf 'ok    coverage-floor: %s\n' "$name"
	else
		printf 'FAIL  coverage-floor: %s (expected %s, exit %s)\n' "$name" "$expect" "$rc"
		printf '%s\n' "$out" | sed 's/^/      /'
		cov_failures=$((cov_failures + 1))
	fi
}
printf '50\n' >"$cov_dir/floor"
printf 'a.go:1:\tF\t40.0%%\ntotal:\t(statements)\t40.0%%\n' >"$cov_dir/go-low"
printf 'a.go:1:\tF\t60.0%%\ntotal:\t(statements)\t60.0%%\n' >"$cov_dir/go-high"
printf 'total:\t(statements)\t0.0%%\n' >"$cov_dir/go-empty"
printf '{"data":[{"totals":{"lines":{"count":10,"covered":4,"percent":40.0}}}]}' >"$cov_dir/rust-low"
printf '{"data":[{"totals":{"lines":{"count":10,"covered":6,"percent":60.0}}}]}' >"$cov_dir/rust-high"
printf '{"data":[{"totals":{"lines":{"count":0,"covered":0,"percent":0}}}]}' >"$cov_dir/rust-empty"
printf '{"totals":{"num_statements":10,"percent_covered":40.0}}' >"$cov_dir/py-low"
printf '{"totals":{"num_statements":10,"percent_covered":60.0}}' >"$cov_dir/py-high"
printf '{"totals":{"num_statements":0,"percent_covered":100.0}}' >"$cov_dir/py-empty"
printf '{"total":{"lines":{"total":10,"covered":4,"pct":40}}}' >"$cov_dir/js-low"
printf '{"total":{"lines":{"total":10,"covered":6,"pct":60}}}' >"$cov_dir/js-high"
printf '{"total":{"lines":{"total":0,"covered":0,"pct":100}}}' >"$cov_dir/js-empty"
for f in go rust py js; do
	cov_case "$f below the floor" fail ./scripts/coverage-floor.sh check "$cov_dir/$f-low" "$cov_dir/floor"
	cov_case "$f above the floor" pass ./scripts/coverage-floor.sh check "$cov_dir/$f-high" "$cov_dir/floor"
	cov_case "$f counting nothing" nothing ./scripts/coverage-floor.sh check "$cov_dir/$f-empty" "$cov_dir/floor"
done
cov_case "no report at all" nothing ./scripts/coverage-floor.sh check "$cov_dir/absent" "$cov_dir/floor"
printf 'not a report\n' >"$cov_dir/garbage"
cov_case "a file that is not a report" nothing ./scripts/coverage-floor.sh check "$cov_dir/garbage" "$cov_dir/floor"
cov_case "no floor recorded" nothing ./scripts/coverage-floor.sh check "$cov_dir/go-high" "$cov_dir/absent"
printf '49.5\n' >"$cov_dir/lower"
printf '# comment\n51\n' >"$cov_dir/higher"
cov_case "ratchet: floor went down" fail ./scripts/coverage-floor.sh ratchet "$cov_dir/floor" "$cov_dir/lower"
cov_case "ratchet: floor rose" pass ./scripts/coverage-floor.sh ratchet "$cov_dir/floor" "$cov_dir/higher"
cov_case "ratchet: no floor file" nothing ./scripts/coverage-floor.sh ratchet "$cov_dir/floor" "$cov_dir/absent"
# The floor this repository actually records must be one the gate can read.
cov_case "the recorded floor parses" pass ./scripts/coverage-floor.sh ratchet "$cov_dir/absent" "${COVERAGE_FLOOR_FILE:-.coverage-floor}"
rm -rf "$cov_dir"
if [ "$cov_failures" -gt 0 ]; then
	if [ -n "${failures+x}" ]; then
		failures=$((failures + cov_failures))
	else
		echo "TOOTHLESS: coverage-floor, $cov_failures case(s) above" >&2
		exit 1
	fi
fi
# ---------------------------------------------------------------------------

if [ "$failures" -gt 0 ]; then
	printf '%d of %d cases failed.\n' "$failures" "$cases"
	printf 'A gate that has quietly stopped catching anything looks exactly like a gate\n'
	printf 'with nothing to catch, and stays that way until the fault it guards ships.\n'
	exit 1
fi

printf 'OK: %d cases. Every gate fails on its own fault, passes on a non-fault,\n' "$cases"
printf '    and refuses to report success when it measured nothing.\n'
