# CLAUDE.md, working instructions for agent-stack-go

These instructions apply to any model working in this repo. Read this file
before writing code. It holds process and invariants only: **no status.**
Status goes stale, and a stale instruction file is worse than none. For where
the code actually is, read the git tags, `VALIDATION.md`, and the README.

## Read before you change anything

1. `README.md`, specifically the "Where this fits in the stack" diagram. This
   module is a contract, not a service, and the diagram says who depends on it.
2. The **agent-passport SPEC** in the sibling repo `TAIPANBOX/agent-passport`.
   This module implements it; the spec is normative and this code is not. When
   the two disagree, the spec wins and the code is the bug.
3. `cmd/agent-conform/schemas/`. The vendored JSON schemas are the machine
   form of the spec, and the conformance tests run against them.
4. `VALIDATION.md` for what has actually been measured versus asserted.

There is no prose architecture document in this repo. `docs/` holds the
rendered diagrams only. If you need the reasoning behind a wire-format choice,
it is in the agent-passport SPEC, not here.

## What this module is, and why it exists

One Go module holding the Agent Passport identity types, the agent-event NDJSON
envelope, the delegation chain, and the `prev_hash` integrity chain, so every Go
service in the stack speaks one wire language.

It exists because Idryx's equivalents live under `internal/` and cannot be
imported. Without this module the stack would carry six drifting copies of the
same types, one per importer in the table below. **Preventing that drift is the entire point of the repo**, and it is
the lens for every change here.

The stack this module serves is defensive: it exists so an organization can
govern and audit its own agents. Never describe it, in code comments, docs, or
commit messages, as tooling for acting against anyone else.

## Blast radius, read this before calling a change routine

This module is imported **by tag** by eight repos: `idryx`, `wardryx`,
`mockryx`, `qryx`, `heraldyx`, `scopyx`, `terraform-provider-taipan` and
`vouchryx`.

It said six until 2026-08-10 and seven until 2026-08-26, and each time the
newest importer had already been importing it. vouchryx was created on
2026-08-26 and imported this module the same day, which is the shortest that
gap has ever been and still long enough for all three places below to
disagree. scopyx joined the estate on 2026-08-09 and this paragraph, the README's
sentence and the architecture diagram's alt text all went on naming six, which
is the same shape the section below already describes about the version table:
a list kept by hand in a file that holds no status has no owner and no clock.

The count is not the fix, and writing it here again would repeat the mistake.
What found it is `estate-gates` C1, which reads every consumer's `go.mod` and
names each one it refuses. Run that rather than trusting this sentence.

A change to an exported type, an error value, or a hashing rule is a change to
all six, and consumers pin by tag specifically so they do not get it by
surprise. **They do not move together**, so "everyone gets it at once" is false
in timing and true in obligation, and the tag that has to keep working is the
oldest anybody is still on rather than the newest one cut.

**Which tag each is on is not written here, and that is the change.** This
section carried a table of it until 2026-08-09, measured by hand on 2026-08-06.
By the time it was removed every one of its six rows was wrong: five went stale
the day the consumers moved to `v0.6.0`, and the sixth had been wrong since some
earlier bump with nothing to notice, because a figure kept by hand in a file
that says it holds no status has no owner and no clock.

The owner is `estate-gates` C1, which reads the `go.mod` of every consumer and
refuses when one falls a minor behind:

```sh
cd ../estate-gates && ./run-gates.py --mode ref --ref origin/main
```

What stays here is the part that does not rot: the six NAMES, which the
README's importer list and the `docs/architecture` diagram also carry. Three
places name these repos, all three disagreed on 2026-08-05, and keeping them in
step is still somebody's job. Versions are not, any more.

Consequence: there is no such thing as a small change to a public signature in
this repo. Either it is additive and backward compatible, or it is a version
decision that needs the user before it is written.

## The working loop

This repo uses **PR flow**, not push to main (unlike idryx and qryx).

1. Branch off `main`, one logical increment per branch.
2. Run every gate below. All must pass locally before the push.
3. Commit with Conventional Commits. End the message with the standard
   co-author trailer naming the model that actually did the work.
4. Push the branch, open a PR with `gh`.
5. Wait for all CI checks to go green. Fix forward, do not force-push over red.
6. **Merge when every required check is green on the current head** (squash, fresh base first). `@decided 2026-10-22`: the agent opens and merges its own PRs; tags, releases, publishing and anything that spends money still need the owner's explicit go.

If you are working in parallel with another session, use `git worktree add`.
The main checkout is shared.

## Gates

```sh
test -z "$(gofmt -l .)"
go vet ./...
staticcheck ./...
go test -race ./...
go build ./...
./scripts/deps-layering.sh
./scripts/api-surface.sh
./scripts/features-are-bound.sh
./scripts/base-images-pinned-by-digest.sh
./scripts/schemas-in-sync.sh   # needs TAIPANBOX/agent-passport checked out beside this repo
./scripts/readme-numbers.sh
./scripts/reproducible-build.sh
./scripts/checkpoint-vectors-in-sync.sh   # invariant 30; needs agent-passport checked out beside this repo
./scripts/test-keys-stay-test-only.sh   # invariant 36
./scripts/revocation-list-mutants.sh   # invariant 37
./scripts/gates-have-teeth.sh   # invariant 14; needs a clean tree, run it after committing
```

`readme-numbers.sh` and `reproducible-build.sh` were CI-only until 2026-08-06
and were missing from this list, which meant "run every gate below" was a
smaller instruction than CI's. Every script named above runs locally and in CI.
(The sentence here used to count them, and the count went stale the moment the
list grew. A number in prose beside the thing it counts is invariant 12's shape
one file in.) Note that `reproducible-build.sh` builds from
`git archive HEAD`, so it judges the last commit and not the working tree: run
it after committing, or it will tell you about code you have already changed.

`make lint` runs gofmt plus vet plus staticcheck. Note that `make staticcheck`
**skips silently** when staticcheck is not installed, so a green `make lint` on
a machine without it proves less than it looks. CI installs it and does not
skip. Install locally with
`go install honnef.co/go/tools/cmd/staticcheck@latest`.

CI additionally runs `govulncheck ./...` in a separate `security` job. Run it
before touching `go.mod`.

## Hard invariants

Each one carries how it is held today. Three markers only, and `(not enforced)`
is used wherever it is true. An invariant with no check, written as though it
had one, is worse than an absent invariant.

1. **Library packages stay dependency-clean.** `passport` and `chain` import
   the standard library only. `event` has exactly one third-party import,
   `github.com/gowebpki/jcs`, and it is there because RFC 8785 canonicalization
   is required by SPEC 6.5. `github.com/santhosh-tekuri/jsonschema/v6` is for
   `cmd/agent-conform` and tests only and must never appear in a library
   package. A dependency added here lands in six consumers at once.
   `keyclient` (invariant 31) imports the standard library and `delegation`,
   this module's own package, and nothing else.
   *(gate: `scripts/deps-layering.sh`)*
2. **A change to an exported type, constant, or error value is a version
   decision, not an edit.** Consumers pin by tag. Additive and backward
   compatible, or ask the user first. Since 1.0 (2026-09-12) the surface is a
   file: `api/surface.txt` lists every exported declaration of `chain`,
   `delegation`, `event`, `keyclient` and `passport`, read out of the source by
   `internal/apisurface`. *(gate: `scripts/api-surface.sh`: a line lost or
   changed fails unless the gate is run with `--major`, a line added fails
   until the file records it, and no file is measured nothing; four cases in
   `gates-have-teeth.sh`. What stays judgement is whether an addition is the
   right one; that a signature moved is no longer a matter of noticing)*
3. **This module is the single source of the wire types.** If a consumer needs
   a type that is nearly one of these, the answer is to widen the type here,
   never to copy it there. *(not enforced)*
4. **`chain.Append` never mutates or aliases its input.** It always allocates
   its own backing array, so two chains derived from one parent cannot corrupt
   each other. *(test: `TestAppendDoesNotMutateInput`,
   `TestAppendNoAliasingBetweenSiblingChains`)*
5. **Delegation-chain rules are the spec's, not ours:** acyclic, at most
   `MaxDepth` (32) entries, every entry an `agent://` or `user://` URI, and an
   empty chain is valid and means the agent acts autonomously. A service
   appends exactly one entry, its own principal, and rejects a chain already
   containing it. Root-first ordering is a property of how a chain was BUILT
   and cannot be verified from the finished list, so nothing here may claim to
   check it. *(test: `TestAppend`, `TestAppendCycle`, and from the CLI side
   `TestChainReportsACyclicDelegationChain`,
   `TestChainReportsAnOverlongDelegationChain`,
   `TestChainReportsTheTwoFailureKindsDistinctly`)*
6. **`prev_hash` is computed over RFC 8785 canonical JSON with the `prev_hash`
   field removed by construction, never by string surgery**, and always
   carries the `sha256:` prefix. Removing the field textually is the bug this
   invariant exists to prevent. *(test: `TestChainPassesACleanStream`,
   `TestChainFailsOnATamperedLine`)*
7. **A chain restart is not a chain break.** The spec keeps `prev_hash`
   optional, so a stream may legally restart, for example after a process
   restart that could not resume. Report restarts separately from breaks, and
   only a genuine mismatch is a break. *(test: `TestChainRestartIsNotAFailure`)*
8. **`prev_hash` is tamper-evidence, not tamper-proof.** Somebody who can
   rewrite the whole file can re-chain it. The value is that a partial edit, a
   truncation, or a reordered shipment stops passing silently. Never let a
   README, doc comment, or commit message imply more than that.
   *(not enforced)*
9. **Every schema version keeps passing.** Event `v0.1`, `v0.2`, `v0.3` and
   `v1.0` streams, and Passport `v0.1` and `v1.0` documents, are all valid
   input to this tool, each validated against its own version's schema and
   never another; dropping support for an older one is a breaking change under
   invariant 2. `passport.Parse` accepts both Passport versions and, under
   v1.0 only, refuses a top-level key the schema never named (SPEC 6.4.1).

   **`agent-conform` accepts v0.3 and a CONSUMER may refuse it, and the two are
   not in tension.** v0.3 is the version an observer stamps when `agent_id`
   carries a claimed subject (SPEC 3.3, 6.4), and a consumer that has not
   decided what a self-declaration means to it is right to refuse. This tool is
   a conformance checker rather than a consumer: refusing here would make an
   honest journal fail its whole file under invariant 10, which would say the
   producer broke the contract when it did not.
   *(test: `TestCheckFileValidEventStreamV01`,
   `TestCheckFileValidEventStreamV02`, `TestCheckFileValidEventStreamV03`,
   `TestCheckFileValidEventStreamV10`,
   `TestCheckFileClaimedSubjectConformsOnlyUnderV03`,
   `TestCheckFileClaimedSubjectConformsUnderV10`,
   `TestCheckFileValidPassportV10`,
   `TestCheckFileV10PassportRefusesAKeyTheSchemaNeverNamed`,
   `TestCheckFileV01PassportToleratesTheSameKey`,
   `TestCheckFileUnrecognizedPassportSchemaFails`; in `passport`,
   `TestParseAcceptsAV10Passport`, `TestParseStillAcceptsAV01Passport`,
   `TestParseRefusesAV10PassportWithAKeyTheSchemaNeverNamed`,
   `TestParseToleratesTheSameKeyUnderV01`; scenarios in
   `features/contract-1.0.feature`)*
10. **One bad line fails the whole file.** `agent-conform` does not partially
    accept a stream. Blank lines are skipped and are not content.
    *(test: `TestCheckFileEventOneBadLineFailsWholeFile`,
    `TestCheckFileBlankLinesSkippedNotCountedAsContent`)*

11. **A published `agent-conform` can be rebuilt, byte for byte, by the person
    receiving its verdict.** This tool decides whether somebody else's payload
    conforms to the contract, and a verdict is worth what its checker is worth,
    so the checker is the first thing a careful reader pins down. "The source is
    open" is not an answer to them; it always was. Three flags hold it,
    `CGO_ENABLED=0`, `-trimpath` and `-s -w`, and they must stay identical in
    `scripts/reproducible-build.sh` and `.github/workflows/release.yml`. Losing
    one breaks the property in **silence**: the build still succeeds, the
    binaries stop matching, and the only person who finds out is the one trying
    to verify us.
    *(gate: `scripts/reproducible-build.sh`, in two halves. It reads the `go
    build` command out of `.github/workflows/release.yml`, joining backslash
    continuations first so it judges the whole command, and refuses if any of
    the three flags is absent there or if no build command is found at all.
    Then it builds the same source in two directories of deliberately different
    lengths and refuses if a byte differs. Verified by breaking, four ways:
    deleting each flag from the workflow in turn, and swapping the hand-rolled
    matrix for a tool, each of which fails it. The same three flags were
    measured against real published artifacts in qryx and idryx on 2026-08-05,
    each rebuilding to its release byte for byte from a different host OS.)*

    Since the image (invariant 26) the first half also reads the `Dockerfile`'s
    `go build` line, comment lines dropped, and refuses the same three flags
    missing there. The Dockerfile names them in prose above the build line, so a
    check that read the prose would pass on a build line that had lost them.

    The first half was added on 2026-08-05 because the sentence above claimed
    the two files agree and nothing compared them. The script kept all three
    flags, so it kept passing, and it would have gone on passing while the
    workflow lost one. A gate that holds only its own side of an agreement is
    not holding the agreement.

12. **The release asset names carry no version, and that is a contract with
    the outside world rather than a style choice.** it-rat.com links straight to
    `releases/latest/download/<name>`, an address that resolves only while the
    name is stable, so putting a version back into `out=` in `release.yml` turns
    every download link on that site into a 404 at the next tag. Nothing in CI
    would say so; the person who finds out is somebody trying to install this.
    The version is not lost, it moves into the binary, where `-X main.version`
    already puts it and where `agent-conform -version` reads it back. That is the harder of
    the two places to fake: anything between us and a reader can rename a file,
    and nothing between us and a reader can restamp the bytes.
    *(gate: `scripts/reproducible-build.sh`, which reads `out=` out of the
    workflow and refuses if it contains VERSION, and refuses just as loudly if it
    finds no asset name at all, because a check that goes green once its subject
    has vanished is worse than no check. Verified by breaking: putting the version
    back fails it in all four repositories that share this shape.)*

13. **Every vendored schema is byte-identical to the copy agent-passport
    owns.** This module does not define the wire contract, it implements one,
    and the schemas under `cmd/agent-conform/schemas/` and in the packages'
    `testdata/` are copies, vendored so the tool is one static binary and the
    tests run offline. Copies drift; preventing exactly that is why this repo
    exists, so a copy of somebody else's file with nothing comparing the two is
    this repo's own failure mode one level down.
    *(gate: `scripts/schemas-in-sync.sh`, which compares every tracked file
    named like a canonical schema against `../agent-passport/schemas/`, byte
    for byte. Copies are discovered rather than listed, so a new one is covered
    the day it is committed. It refuses when the sibling is absent, when it
    found nothing to compare, and when this repo holds a schema-shaped file
    agent-passport does not own. Verified by breaking, three ways: a drifted
    copy, a missing sibling, and a canonical set sharing no names with ours,
    each of which fails it. CI checks the sibling out beside this repo in the
    `schemas` job.)*

    Added 2026-08-05, after the vendored Passport schema was found to be 69
    lines against the canonical 114: the whole `filesystem` (SPEC 4.4) and
    `models` (SPEC 4.5) declarations were missing. The way it failed is the
    part worth keeping. A Passport allows `additionalProperties`, so a property
    the schema does not DECLARE is not checked loosely, it is not looked at at
    all: `agent-conform` read `"mode": "delete"`, a mode SPEC 4.4 does not
    have, and printed `OK` under what the README calls full schema validation.
    A silent pass on a field nobody validates is worse than a missing check,
    because it is indistinguishable from a real one.

    The canonical is read from its default branch, unpinned. A change over
    there turns this red with no change here, and that is the signal rather
    than the bug. A recorded digest was the alternative and was rejected: it
    holds our own side of the agreement only, which is the shape invariant 11
    exists to name.

14. **A check must be able to tell "did not fail" from "did not run", and every
    gate here has been made to fail on purpose to prove it can.** Three of the
    four gates above already refuse when their subject is absent, and
    invariants 11, 12 and 13 each say so in a sentence. Those sentences were
    true. Every one of them was established by hand, once, in the session that
    wrote the script, and nothing re-ran them.

    That is the shape this invariant is about rather than any one gate. A text
    parser does not break loudly: it stops matching and reports success. The
    mutants that proved these gates lived in commit messages and in the
    `*(gate: ...)*` markers above, which is a record of what was true once.

    Across idryx and tokenfuse on 2026-08-09 the same harness caught five
    mutations that changed no bytes, and three of the five had been verified by
    hand against the same gate minutes earlier. The hand version and the
    harness version differ only in how many layers of quoting sit between the
    text and python. So every mutation asserts it applied: a case whose edit
    changed nothing is a failure, not a pass.
    *(gate: `scripts/gates-have-teeth.sh`, 46 cases: twenty-four real faults each
    gate must catch, ten non-faults they must not, and twelve subjects taken away
    entirely, where the gate must say it measured nothing rather than report
    OK. It said 12 until `features-are-bound.sh` arrived on 2026-08-26 with four
    cases of its own, it said 16 until the version-badge half of
    `readme-numbers.sh` arrived on 2026-09-03 with two cases of its own, and it
    said 18 until `api-surface.sh` arrived on 2026-09-12 with four, which is
    invariant 12's shape inside the file that holds it: the count is updated in
    the commit that changes it, because somebody looks. It said 22 until
    2026-10-04, when it was found to run 26: the four `door-and-record-agree.sh`
    cases had been added without the count, and sat below the check that turns a
    failed case into a failed run, so they could never have failed it. They sit
    above it now, and the image gate and the Dockerfile half of
    `reproducible-build.sh` brought five of their own. It said 35 until
    2026-10-18, when the keyclient layering rules arrived with two faults and one
    non-fault, and it said 38 until the test-only key gate (invariant 36) arrived
    the same day with three faults, one non-fault and one subject taken away,
    and it said 43 until the signed revocation list's mutants (invariant 37)
    arrived on 2026-12-18 with two faults and one non-fault.
    `./scripts/gates-have-teeth.sh | grep -c '^ok '` is the command. The third non-fault arrived on 2026-08-26 and is the first here that
    runs a gate under a HOOK'S ENVIRONMENT rather than in a plain shell,
    because the fault it pins exists only there: `schemas-in-sync.sh` reads
    another repository, git exports GIT_DIR into a hook, and `git -C` keeps it. It runs in the `schemas` CI job rather than `build`, because one of the
    four gates needs the sibling repository checked out beside this one, and in
    `build` that case would fail for the wrong reason.)*

    **What it does not cover.** It cannot test itself; nothing watches this one
    fail. It proves each gate catches the faults named in it, not every fault
    of that kind. And it found no hole in any of the four, which is the result
    to expect from a ratchet on the day it is installed.

## Decisions that have no gate yet

This list is debt, and it is here to stay visible rather than to be tidy.

**Held by this file alone: invariants 3 and 8.** Both are judgement calls
about intent, not structure, and they probably stay judgement: nothing can
tell an honest README from an over-claiming one, and nothing can tell a type
that belongs here from one that belongs downstream.

Invariant 2 was on this list until 2026-09-12. What a script can hold is the
half that is structure: whether an exported declaration was removed or its
signature changed, which `scripts/api-surface.sh` now refuses by comparing the
source with `api/surface.txt`. Whether an addition is the RIGHT addition stays
judgement, and the gate does not pretend otherwise: it asks only that the
addition be recorded in the same commit.

Invariant 1 used to be on this list. It is now `scripts/deps-layering.sh`, and
that script is the ONE copy of the check: the local hook and CI both call it,
never their own inline version, because two copies of one check always diverge.

When you add an invariant here, ask whether it is structure or judgement. If it
is structure, it belongs in a script the same session, not on this list.

## Standing rule

An approved architecture decision is **not finished** until it is two things: a
numbered invariant in this file, and a gate in a script if it can be checked
structurally. Until then it is a document, and documents do not stop code.

When the user approves a decision, add it here in the same session. Do not defer
it to "later", because later is where the drift lives.

## Escalate, do not push through

Stop and tell the user, then wait, when a task hits any of these:

- Any change to an exported type, error value, or hashing rule. See blast
  radius above.
- Cutting a tag or a release, or any other outward-facing action.
- Adding a dependency to `go.mod`.
- Any disagreement between this code and the agent-passport SPEC, because the
  resolution may belong in the spec repo instead.

Routine work that does not need escalation: tests, doc comments, internal
refactors that keep every exported signature identical, and additions to
`cmd/agent-conform` that do not change library packages.

## Conventions

- **No long dashes** anywhere: not in code comments, docs, commit messages, or
  PR bodies. Use a comma, a colon, parentheses, or a short hyphen.
- Nothing paid or metered gets enabled without telling the user first and
  getting agreement. This includes anything that would start metering CI.
- Do not delete or revoke keys, tokens, or certificates on your own initiative.

15. **`delegation` verifies with what the process already holds, and never
    reaches out.** `Options` carries a key set, an issuer, an audience, a
    clock, a proof and two optional hooks. There is no client, no URL and no
    timeout, so a check cannot become a network round trip by accident. wardryx
    decides at a 3.2 ms p50 and audits every decision; putting signature
    verification behind a round trip taxes every decision in the estate and
    makes the token service a hard dependency of every enforcement point at
    once, which is the shape `dependency_failed` was cut to record.
    *(test: `TestVerificationTouchesNothingOutsideTheProcess`, which asserts the
    SHAPE of `Options` rather than observing no traffic today)*

16. **A sender-constrained token is never checked as a bearer token.** A token
    carrying `cnf.jkt` presented with no proof is REFUSED, not accepted with
    the binding skipped. An enforcement point that simply forgot to pass a
    proof would otherwise report success while honouring a stolen token, and
    that is the failure this whole scheme exists to prevent.
    *(test: `TestASenderConstrainedTokenCheckedWithoutAProofIsRefused`,
    `TestATokenPresentedByTheWrongHolderIsRefused`)*

17. **`delegation` READS a chain and does not claim to verify its order.**
    Invariant 5 already says root-first ordering is a property of how a chain
    was BUILT and cannot be checked from the finished list. The signature
    guarantees the issuer put those names in that nesting; that the nesting
    means what the issuer intended is the issuer's to get right. `Verified`
    says so in its own doc comment, because a field called `Chain` on a struct
    called `Verified` invites exactly the wrong reading.
    *(not enforced; it is a claim this module declines to make)*

18. **The chain hash is computed over the object as written, never over a
    re-marshal of this package's model of it.** SPEC 6.5 says `C` is the JCS
    serialization of "the event object" with `prev_hash` removed. An `Event` is
    a MODEL of an event object, and the two stop being the same thing the
    moment the spec registers a member this struct does not carry.

    `delegation_proof` (SPEC 5.2) did exactly that on 2026-08-26, and it is a
    top-level sibling of `data` rather than a member of it precisely because
    `data` is the producer's free-form room and a proof is not free-form. So
    the one decision that made the field trustworthy also walked it into the
    one place this package was lossy: `data` is `map[string]any` and survives,
    the top level does not.

    Two call sites had the line in hand and hashed the parse of it instead.
    `VerifyChain` reported an honestly chained stream as a break, which is our
    own conformance tool accusing a conformant producer of tampering. Worse,
    `NewChainedWriter` resumed a chain from the same lossy digest, so appending
    to a file whose tail carried the member FORKED the chain on disk rather
    than reporting anything. A false accusation is loud; a silent fork is not.

    `Canonicalize` and `ChainHash` are kept and are correct where the struct is
    the ORIGIN of the line, which is the producer's case and nothing else.
    Their doc comments say so at length. `CanonicalizeRaw` and `ChainHashRaw`
    take the line, and every verification and every resume goes through them.
    *(test: `TestAChainedStreamSurvivesAMemberThisStructDoesNotModel`,
    `TestResumingAChainHashesTheLineOnDiskAsWritten`. Nothing STOPS a future
    call site from reaching for the struct-shaped pair; the names and the doc
    comments are what stand between it and this bug returning.)*


19. **A list somebody can be told about is a list something reads, and its AGE
    is a decision rather than an accident.** vouchryx has served
    `GET /v1/revocations` since the day it was written, with an `as_of` cursor
    put there so a poller could tell an empty list from a failed fetch. Measured
    2026-08-26: nothing polled it. No consumer of this module set
    `Options.Revoked`, tokenfuse's two doors passed a closure answering false,
    and four documents in two repositories said in the present tense that every
    enforcement point consults it. This module's README was one of them, and it
    is corrected in the same wave: the rule here is to change the text rather
    than to narrate the change.

    `Revocations` is the local cache `Options.Revoked` is filled from.
    **Invariant 15 is intact and this is the seam that keeps it so: the FETCH is
    out of band and the CHECK is local.** `Check`, `Hook`, `Age`, `AsOf` and
    `RejectedBackwards` take no `context.Context` and return no `error`, so they
    cannot block and have nowhere to send a request; `Fetch` and `Refresh` take
    one, because they can. That is a shape rather than a promise, and the test
    asserts the shape from both sides, since a check that found no context
    anywhere would pass on a package with no network code at all.

    **Age decides what a MISS means and never what a HIT means.** The estate has
    answered "a dependency is unreachable" twice, both times with an
    operator-chosen fail mode defaulting to open. `FailMode` here is the same
    word and DELIBERATELY not the same default, and the difference is stated
    rather than hidden: an unreachable PDP says nothing, so opening decides a
    question no answer was coming for, while an unreachable revocation list
    says one narrow thing, which is that this authority can no longer be
    confirmed. Open there is also an attack primitive, since it makes revoking
    conditional on one service being reachable and does so silently. What a
    revocation list adds on top is that a stale list is still mostly right: one
    from four minutes ago holds every revocation older than four minutes. So a hit
    stands at any age, because nothing un-revokes a token and discarding one we
    hold would call a token we know is dead a live one. A miss is an inference
    from the list being COMPLETE, completeness is what expires, and past
    `DefaultRevocationMaxAge` the fail mode answers a miss instead.

    **One minute is the number, and it is the window in which a revoked token
    still works.** It comes from the token rather than from taste: vouchryx
    mints at a five-minute default TTL and caps at an hour, so a list allowed to
    outlive a token would let one minted after the last poll be revoked and go
    on working for its whole life, which makes the control decorative for a
    whole generation of tokens rather than merely late.

    **Never fetched is not stale, and an older answer never replaces a newer
    one.** `BasisNever` and `BasisStale` both defer to the fail mode and are
    different faults: a poller nobody wired does not clear itself and nothing
    else in the estate will mention it. A snapshot whose `as_of` moved backwards
    is refused and counted, because installing it would reset the age and a view
    that had stopped moving would start reading as fresh, which turns every
    other rule here off. Equal cursors ARE accepted: `as_of` is a Unix second
    and refusing that would break any poller faster than 1 Hz.
    *(scenarios: `features/revocation.feature`, each bound to a named test, held
    by `scripts/features-are-bound.sh`, which is invariant 20. Test:
    twenty-five in `delegation`, of which
    `TestARevokedDelegationIsRefusedByVerifyAfterAPollPicksItUp` is the one this
    exists for, running the whole path over a real socket, and
    `TestATokenTheListDoesNotNameIsNotRefused` is its negative control, since a
    cache that refused everything would pass it. Every one of the twenty-five was run against
    a `Check` stubbed to what a nil `Options.Revoked` does today, and sixteen
    went red there, verbatim among them `after the revocation Verify must refuse
    it, got <nil>`. Fifteen of the sixteen were run in one pass before the code
    existed; the sixteenth,
    `TestANonTwoHundredAnswerIsNeverReadAsAnEmptyList`, was written afterwards to
    close a surviving mutant and was run against the same stub separately rather
    than being folded into that count on the strength of an argument.

    Eleven mutants planted in the product code on 2026-08-26. Ten were caught
    and **one survived, which is the finding worth keeping**: with the HTTP
    status check deleted, the whole suite stayed green, because the test that
    was supposed to hold it served a 500 whose body was not JSON, so the PARSER
    was doing the refusing and the status check could have been removed in
    silence. `TestANonTwoHundredAnswerIsNeverReadAsAnEmptyList` closes it with a
    503 carrying a perfectly well-formed body, which is what a gateway, a mesh
    or a cache in front of vouchryx actually answers, and it goes red under that
    mutant.)*

    **Where it says nothing.** Nothing here polls: a caller runs `Refresh` on
    its own schedule, and no consumer of this module does yet, so this is a
    cache with no poller exactly as `Verify` is a verifier with no caller. It
    holds no store, so a restart starts at `BasisNever` and the fail mode
    governs until the first poll lands. And it cannot tell a vouchryx that
    restarted and forgot its whole list from one whose entries legitimately
    expired: both answer an empty list with a current cursor, and vouchryx's own
    README names the in-memory store under Limits for that reason.

20. **Every scenario names a test that exists, and every scenario names one at
    all.** A scenario bound to nothing is a paragraph describing what somebody
    wanted and proves nothing about the code; a binding pointing at a renamed or
    deleted test is worse, because it reads as held and no reader can tell
    without grepping. Two different lies, and only one of them is visible from
    either side alone.

    Not a BDD runner, deliberately: godog here, cucumber-rs in the Rust repos
    and pytest-bdd in the Python ones would be three runners and three
    step-definition styles across an estate whose ask was readability, which the
    binding delivers at a fraction of the surface. tokenfuse and vouchryx
    reached the same conclusion and this script is vouchryx's, with the counting
    made safe on a machine without `bc`.

    What it does NOT do is check that a test asserts what its scenario says, and
    nothing mechanical can: the steps are prose and the binding is a pointer.
    What it catches is the pointer breaking, which is the failure that happens
    on its own while nobody is looking.
    *(gate: `scripts/features-are-bound.sh`, with four cases in
    `gates-have-teeth.sh`: a binding renamed to a test that does not exist, a
    scenario with no binding, a test named in PROSE which must NOT fire it, and
    every feature file removed, where it must say it measured nothing rather
    than report OK on an empty set)*

21. **The door never hands out a chain the record will refuse, and the two
    enforce that twice on purpose.** `chain.Validate` is what the RECORD
    applies. `delegation.Chain` is what a DOOR applies to a token it has just
    verified. `scripts/deps-layering.sh` requires `delegation` to depend on the
    standard library alone, so it cannot call `chain.Validate`: the rules exist
    in two places by construction, and two rules that must agree with nothing
    comparing them is the shape this estate found nine times in two days.

    Measured 2026-08-27, twice in one afternoon. The DEPTH cap: the door bounded
    ACTORS at 32 while the record counts ENTRIES, so a subject plus 32 actors
    verified and every record it produced was refused as 33 entries. The CYCLE
    rule: the record has refused a repeated principal since it was written and
    the door did not, so a chain naming one principal twice verified and its
    trail could not be written.

    The second is the trap `BuildAct` invites. Its doc example passes a whole
    root-first chain, root included, so the root lands inside `act` while also
    being the token's `sub`. vouchryx does not do that, measured on a live token
    the same day, which is why it was a trap and not an outage. A documented
    trap is not a removed one, so the door refuses the shape instead.
    **A third rule was hidden by the gate's own alias.** Its first draft mapped
    the record's `ErrInvalidEntry` onto the door's `ErrNoSubject`, and those are
    not the same rule: the record refuses an entry that is not an `agent://` or
    `user://` URI, and the door refused only an EMPTY one. So a token naming
    `mailto:alice` verified and its trail could not be written, while the gate
    reported agreement. **A gate that agrees over a weaker check is worse than no
    gate, because it says the question was asked.** The door has the rule now,
    the alias map is empty, and an alias may go back only where two packages
    genuinely name ONE rule two ways.
    *(gate: `scripts/door-and-record-agree.sh`, which DISCOVERS the record's
    rules from the errors `Validate` can return rather than listing them, and
    strips comments before reading either side. Its own first draft did not:
    it scanned the whole file, `delegation/chain.go` names its errors in the doc
    comments above them, and renaming a rule away left the name in prose and the
    gate went on agreeing. Three teeth cases in `gates-have-teeth.sh`)*

22. **A key's size is bounded before any arithmetic is done with it.** The
    standard library bounds an RSA modulus from BELOW only, and a DPoP proof
    carries its own key, so without a ceiling whoever presents a proof decides
    how much of one core it costs to refuse it. `rsaPublic` refuses a modulus
    wider than 8192 bits (`maxRSAModulusBytes`), beside the exponent bound it
    has always had; measured 2026-09-16, a 48 KiB modulus cost 1.34 s per
    verification unbounded and microseconds refused.
    *(test: `TestAnAbsurdRsaModulusIsRefusedRatherThanComputed` at the key,
    `TestAProofCarryingAnOversizedRsaKeyIsRefusedBeforeAnyArithmetic` at the
    door; scenarios in `features/proof-key-bounds.feature`; both run red
    against the unbounded code first, 1.43 s and an accepted 1025-byte
    modulus, and a `>=` mutant on the bound is caught by the first)*

23. **A subject revocation names a party, wherever that party stands in the
    chain.** `Verify` asks `Options.Revoked` once per chain entry, root first,
    the subject and then every actor, and the first hit refuses. Until
    2026-09-17 it asked about `sub` alone, so an entry naming a compromised
    agent in `act` matched nothing and revoked nobody, while every test of the
    path planted the agent as the argument and stayed green. At most 32 calls
    (`MaxDepth`), none for a token that failed an earlier step and none for a
    chain that does not parse; the hook's `observe` now fires per entry.
    *(test: `TestARevocationNamingAnyPartyInTheChainRefusesTheToken`, a seeded
    sweep of 200 chains, and `TestRevocationIsNotConsultedForATokenWhoseChainIsMalformed`
    for the order; mutants: the loop collapsed to the root alone, and the hook
    hoisted above the chain decode, each caught by its test; scenario in
    `features/revocation.feature`)*

24. **A verifier that resolves an ambiguous boundary toward acceptance has
    chosen the attacker's reading, even when nothing else about the check is
    wrong.** Measured 2026-09-17 with the finding-closing tests named below
    (the controls and the mutant-catching tests never were red), red at
    `da26c65` and green at `222702f`: the 2026-09-17 delegation
    review's probe suite (`TestCodexReplayWindowRemembersFutureDatedProofUntilItExpires`,
    `TestCodexDPoPBindingPreservesCaseSensitivePathAndMethod`,
    `TestCodexInvariant1ES256MustNotAcceptP384Key`,
    `TestCodexInvariant19MalformedSnapshotCannotEraseKnownRevocation`, kept in
    a private evidence archive and not runnable from this repository) first
    showed it. Four checks in this package each read a boundary case as the
    friendlier of two answers instead of the strict one their own doc
    comments already promised.

    **The DPoP replay window forgot a future-dated proof before the proof
    itself went stale.** `remember` pruned an entry `Window` after the moment
    it was first seen rather than `Window` after the `iat` it was seen with, so
    a proof presented with `iat` up to 60 seconds ahead of `now` was forgotten
    as early as 60 seconds after first sight and then accepted again for as
    long as its own freshness window still had left. An entry now lives until
    `now.Sub(iat) > Window`, the exact instant `Check` would start refusing
    that same proof as stale, which bounds the seen-set by twice `Window` from
    first sight in the worst case rather than narrowing the fix to the moment
    it was noticed.
    *(test: `TestAFutureDatedProofIsRememberedUntilItsOwnFreshnessEnds`, a
    swept `skew` of 1 to 60 seconds, and
    `TestABackwardDatedProofIsForgottenNoLaterThanItsOwnFreshnessEnds` for the
    other direction; a mutant that restored storing `now` instead of `iat` was
    caught by the sweep)*

    **`htm` and `htu` folded case where RFC 9449 does not ask for it.**
    `strings.EqualFold` ran over the whole method and the whole URL, so a
    proof bound to `POST /v1/token` also verified `post` and `/v1/TOKEN`, and
    nothing tested the host or the scheme on their own either, so a proof
    captured for `https://evil.internal/v1/token` or for
    `http://vouchryx.internal/v1/token` could have verified too without
    anything here noticing. RFC 9110 methods are case sensitive. RFC 9449
    section 4.3 asks for the scheme and host rule of RFC 3986 section
    6.2.2.1, which also folds the case of percent-encoding hex digits;
    comparing the path without that fold is a stricter choice section 4.3
    permits rather than forbids, since it states its own normalisations as a
    SHOULD, and it is what keeps `/v1%2Ftoken` from matching `/v1/token`. The
    method compares exactly now; the URL is parsed with `net/url`, the scheme
    and the host fold and nothing else does, and either side failing to
    parse or naming no scheme or host refuses rather than comparing empty
    strings as equal.
    *(test: `TestTheMethodBindingIsCaseSensitive`,
    `TestThePathBindingIsCaseSensitive`,
    `TestAProofForAnotherHostOrSchemeIsRefused`,
    `TestAnEscapedPathSeparatorDoesNotMatchADecodedOne`,
    `TestTheSchemeAndHostStillFoldCase` as the control that keeps this from
    over-refusing, and `TestARelativeOrUnparseableHtuIsRefused`; mutants
    restoring `EqualFold` on the method, folding `EscapedPath` itself,
    folding the host to a bare `true`, folding the scheme to a bare `true`,
    and comparing the decoded `Path` instead of `EscapedPath` were each
    caught by name)*

    **The algorithm name promised a curve it never checked.** `allowed` bounds
    the key TYPE, and nothing bounded which CURVE a name like `ES256` may be
    used with, so a P-384 key verified under `alg: ES256` with its own 96-byte
    signature, `SignES256` signed with whatever curve it was handed, and
    `curveName` labelled every curve that is not P-384 as `P-256`, which made
    `FromPublic` publish a P-521 key advertising itself as `crv: P-256`.
    `ES256` now requires a P-256 key and a 64-byte signature, `ES384` a P-384
    key and a 96-byte signature, `SignES256` refuses any other curve, and
    `curveName` returns an empty string for a curve it does not name, which
    `FromPublic` treats as the same refusal it already gives an unencodable
    key, naming the algorithm from the curve instead of the constant `ES256`.
    *(test: `TestES256RefusesAP384KeyAndItsNinetySixByteSignature` and
    `TestES384RefusesAP256Key` for both directions,
    `TestACorrectlySignedEs384TokenStillVerifies` and
    `TestTheThumbprintDoesNotMoveWhenAlgDoes` as controls,
    `TestSignES256RefusesEveryCurveButP256`, `TestFromPublicRefusesAP521Key`,
    `TestFromPublicNamesTheAlgorithmFromTheCurve`,
    `TestAShortECSignatureIsRefusedRatherThanPanicking` for the
    signature-length guard beside the curve check, and from the DPoP side
    `TestADPoPProofCarryingAP384KeyIsRefusedUnderTheNameES256`, which since
    the second-model review also pins `VerifyWith`'s own reason as
    `ErrAlgNotAllowed` rather than only asserting a refusal; mutants deleting
    the curve check, reverting `curveName`'s fallback, letting `SignES256`
    sign any curve, and deleting the signature-length check (a panic slicing
    a too-short signature, not a normal failure) were each caught by name)*

    **A snapshot missing its list was read as a complete, empty one.**
    `ParseSnapshot` accepted a body with no `revocations` member, a `null`
    one, or one holding a `null` entry, each as zero valid revocations, and
    `Install` then replaced the held list with it, so a known revocation
    answered `Basis:absent` rather than staying held. Invariant 19's line
    between a synchronised empty list and an unanswerable miss depends on the
    list actually being read, not assumed. `ParseSnapshot` now requires a
    present, non-null `revocations` array whose every element opens a JSON
    object, and refuses otherwise before `Install` ever sees it.
    *(test: `TestAMalformedRevocationsMemberCannotEraseAKnownRevocation`, all
    three malformed bodies refused and a cache seeded with a known revocation
    still answering `Revoked:true` after each attempted install; mutants
    removing the presence/null check and the per-element check were each
    caught; scenarios in `features/proof-binding-and-key-shape.feature`)*

    @decided 2026-09-17: the four findings F3, F4, F6 and F7 of that review
    (two MEDIUM, two LOW) are closed as measured. No exported identifier
    changed; `api/surface.txt` is unchanged at 143 declarations.

25. **A chain verifier that runs on a box writes only its own output and its
    own state, and never reports a bus it did not read as clean.** Measured
    2026-09-17 (agent-stack-go#64): a byte flipped on a sealed line of the
    shared events bus was seen by nothing, because `agent-conform -chain`
    existed as source and archives and nothing on the box ran it.
    `agent-conform watch-dir <dir>` walks one flat directory (not recursive; a
    symlink is skipped, never followed), verifies every `*.ndjson` with
    `event.VerifyChain`, and appends one event per NEW finding to its own
    stream with `event.ChainedWriter`: `chain_broken` (high) naming the file,
    the first break's line and the kind of break, `chain_unchained` (low) for a
    stream of two or more events with no `prev_hash` at all. Each
    `(file, kind, line)` is announced once, remembered in a state file that is
    saved after the event is written, so a crash costs a duplicate and never an
    alert. Exit 0 nothing new, 1 a new break, 2 usage or I/O error, and 2 wins.

    Three properties are the invariant, because each fails in silence if lost:
    it opens every stream read-only and its only writes are `-out` (which must
    be named `agent-conform.ndjson`, so its name is the source its events claim
    and it cannot be aimed at another writer's stream) and `-state` (which may
    not look like a stream); a missing, empty or unreadable bus, a file over the
    byte cap and a line over the line cap are exit 2 and never a pass, while a
    break found before the oversize line is still alerted; and nothing from
    inside a file reaches an alert but two hash strings clipped to 96 bytes, so
    a forged `prev_hash` does not choose how big the bus's next line is.
    `-every` loops in one process for an image with no shell, and exits 2 the
    moment a pass cannot do its job so a supervisor shows the failure.
    *(test: `TestWatchDirOneFlippedByteInAMiddleLineIsChainBrokenAtTheRightLine`,
    `TestWatchDirASecondRunDoesNotAlertAgainForTheSameBreak`,
    `TestWatchDirAnUnchainedFileIsReportedOnceAtLowAndNotAsBroken`,
    `TestWatchDirAnEmptyOrMissingDirectoryIsAnErrorNotASilentPass`,
    `TestWatchDirNeverModifiesAFileItReads`,
    `TestWatchDirRefusesAnOutputThatIsAnotherWritersStream`,
    `TestWatchDirSurvivesHostileInput`,
    `TestWatchDirCapsTheBytesItReadsPerFile`,
    `TestWatchDirAnOversizeClaimedPrevHashDoesNotInflateTheAlert`,
    `TestWatchDirAnAlertThatFailedToWriteIsNotRecordedAsReported`,
    `TestWatchDirThroughTheRealBinaryExitsWithTheDocumentedCodes`; scenarios in
    `features/watch-dir.feature`, each bound to a named test and held by
    invariant 20. Twenty-three mutants of `watchdir.go` and `main.go` were planted on
    2026-10-04 and each was caught by a named test, among them the last break
    reported instead of the first, the dedup switched off, the state key
    ignoring the line, a failed write recorded as sent, the byte and line caps
    removed, `-out` accepting any name, exit 1 winning over exit 2, and a
    symlink followed as a stream.)*

    **Where it says nothing.** `prev_hash` is tamper-evidence (invariant 8): a
    writer compromised in its own uid forges its own stream with a valid chain,
    and truncation from the end changes no hash. Only a genuine mismatch is a
    break (invariant 7), so a line whose `prev_hash` was stripped reads as a
    restart and a line replaced by garbage leaves the next one unverifiable;
    both are counted in the alert and neither raises one, because a crash in the
    middle of a write makes the second shape and an alert that cried wolf on it
    would be switched off. Only the first break per file is announced, and a
    break at the same line after a repair is not announced again.
    *(not enforced beyond the tests above; those are named limits and not
    defects)*

    @decided 2026-10-04: the estate closes the gap named in agent-stack-go#64
    with a verifier that runs on the box and emits its finding onto the bus.
    This invariant is the library side of that. The launchers' half (the
    routine, the uid, the file it owns on the bus) is a change in each launcher.

26. **The published image is built from pinned inputs with the release flags,
    and it publishes from a tag and from nothing else.** `Dockerfile` builds
    `agent-conform` static (`CGO_ENABLED=0`, `-trimpath`, `-s -w`) onto
    `gcr.io/distroless/static-debian12` as uid 65532, both bases named by
    digest: a tag can move under an operator without anybody choosing that, a
    digest cannot. `release.yml` builds it on a pull request that touches the
    Dockerfile or the workflow and pushes nothing; the job that pushes is guarded
    by `if: github.event_name == 'push'` by name, so a pull_request trigger
    reaching it later still publishes nothing (estate-gates C17), and it signs
    the pushed digest keyless and attests provenance, the same two moves the
    archives get. There is no `latest`.
    *(gate: `scripts/base-images-pinned-by-digest.sh`, and the Dockerfile half of
    `scripts/reproducible-build.sh`, with four cases in `gates-have-teeth.sh`: a
    FROM losing its digest, an unrelated label edit which must NOT fire, no
    Dockerfile left to read, and a build line that lost a flag while the
    prose above it still names it. test:
    `TestTheImageJobPublishesOnATagOnlyAndSignsWhatItPublishes` and
    `TestTheDockerfileIsStaticNonRootAndNamesTheCommand` read the workflow and
    the Dockerfile as text, since the module has no YAML dependency, after
    `TestJobBlockFindsAPlantedJobAndNothingElse` proves the reader; five
    mutants of `release.yml` (the push guard dropped, the signing step
    replaced, the Dockerfile left out of the pull_request paths, a moving
    `latest` tag, the no-push build set to push) were each caught by the first
    of them on 2026-10-04. Not
    enforced: that a published image's bytes rebuild identically. Invariant 11
    claims that for the archives only.)*

27. **A chained stream's prev_hash comes from the file, read under an exclusive
    lock on the file that is held until the line is appended.** The file is
    the chain's authority, never the writer's memory of its own last write.
    `ChainedWriter.Write` takes `flock(2)` `LOCK_EX`, reads the last line on
    disk, stamps `prev_hash` from it, appends, and unlocks; a file whose last
    byte is not a newline gets one first, so an event is never glued onto a
    dead writer's fragment. Nothing is appended when the lock cannot be taken
    or the tail cannot be read, and a writer whose file cannot be locked fails
    at `NewChainedWriter` rather than at its first event.

    Measured 2026-10-14 on a three-node cluster: after a pod delete the old
    pod kept appending through its five-second preStop while its replacement
    had already resumed the chain, one RWX file, and `watch-dir` reported
    `chain_broken` on an honest stream. A Deployment under either rollout
    strategy runs two writers across a pod delete, and costcrew's service and
    its CronJob share one stream by design, so "one writer per file" is not a
    property the estate has and the library cannot assume it.

    flock and not fcntl: a flock lock belongs to the open file description,
    so two writers in one process exclude each other as two processes do, and
    a verifier closing its own descriptor of the file does not release a
    writer's lock. A Linux NFS client emulates flock with a whole-file lock the
    server arbitrates, takes it as a cache coherency point (size and pages
    revalidated) and writes back on release, which is what makes it hold
    across nodes on an RWX volume. Write does not fsync: ordering and
    visibility to the next writer are what the chain needs and the lock gives
    both; durability across a host's power loss is a property no writer here
    has claimed, and a truncated tail resumes cleanly. On a platform without
    flock (Windows) there is no cross-process lock, only the re-read; no bus
    runs there. `resumeWindow` is VerifyChain's own 4 MiB line cap, so a
    writer can chain from any line the verifier can judge, and a longer last
    line starts a fresh chain (a restart, never a break).
    *(test: `TestAWriteChainsFromTheLineAnotherWriterAppended`,
    `TestConcurrentWritersOnOneFileKeepOneChain` (12 seeds, goroutines with
    their own and with a shared writer), `TestConcurrentProcessesOnOneFileKeepOneChain`
    (four processes re-executing the test binary),
    `TestAWriteWaitsForTheFileLockAndReadsTheTailAfterIt`,
    `TestTheFileLockIsHeldWhileTheLineIsAppended`,
    `TestAWriteAfterATornTailStartsALineOfItsOwn`,
    `TestNothingIsWrittenWhenTheFileCannotBeLocked`,
    `TestAPanicWhileAppendingStillReleasesTheLock`; scenarios in
    `features/chained-writer-lock.feature`. Eleven of the fourteen new tests
    went red on the unfixed writer, among them 783 breaks in 800 lines from four
    processes; the other three guard paths the old writer did not have. Mutants planted 2026-10-14 and caught by name: no lock in
    Write; the lock held but prev_hash from the in-memory hash of the writer's
    own last line; the lock released before the append; the tail read before
    the lock; no newline before a torn tail; the mutex removed; the last line
    looked for in the first read only; the tail read error ignored; no release
    when the append panics. Two more,
    the lock never released after Write and NewChainedWriter keeping it, are
    caught as a deadlock by the test timeout. One survives, by construction:
    the EINTR retry around flock cannot be reached, because Go installs its
    signal handlers with SA_RESTART and the kernel restarts flock; it stays as
    cmd/go's own lockedfile keeps it.)*

    @decided 2026-10-14: the shared-stream fault is closed in the library, by
    a lock on the file and a prev_hash read from disk, before any consumer is
    bumped; a lease-based single writer was the fallback if flock turned out
    not to be honoured across nodes on the RWX share.

28. **A plain `Writer` appends under the same exclusive lock on the file as a
    `ChainedWriter`, for the length of one append.** The chained writer's
    unlocked append lost half of two writers' events on an NFS share (measured
    2026-10-14, invariant 27). The plain writer had the same unlocked append
    and is not measured on its own; the same loss is expected there, by
    inference, which is why the lock is taken. `Write` takes `flock(2)`
    `LOCK_EX`, appends and unlocks; a lock that cannot be taken appends nothing
    and returns the error; an unlock that fails is returned although the line is
    on disk; a panic in between still releases the lock. Write does not fsync,
    as before. Windows has no cross-process lock, as invariant 27 says.
    *(test: `TestTheWriterLockIsHeldWhileTheLineIsAppended`,
    `TestAWriteWaitsForAnotherWritersLock`,
    `TestTheWriterLockIsReleasedWhenAnAppendPanics` (flock probes from a second
    open file description, which flock excludes as a second process would);
    `TestNothingIsWrittenWhenTheWriterCannotBeLocked`,
    `TestAFailureToReleaseTheWriterLockIsReported`; scenarios in
    `features/writer-lock.feature`. All five went red on the unfixed writer.
    Mutants planted 2026-10-14 and caught by name: no lock taken, lock refusal
    ignored, unlock before the append, no release on panic, unlock failure
    ignored.)*

29. **A writer creates a stream or a checkpoint file mode 0640, and only in a
    directory this process owns.** The bus is shared by planes that run under
    different uids, so the mode is what keeps a stream readable by its group and
    unwritable by everybody else, and a file created in a directory somebody else
    controls is one its owner cannot write (F-021). A file that already exists is
    opened as it is. No writer re-modes it or creates it again, because the create
    is exclusive (`openAppend` in `event/create.go`). The uid check reads the
    directory's owner through `syscall.Stat_t`, and on a platform where that cannot
    be read no file is created: a writer that cannot place a file refuses to.
    *(test: `TestNewWriterCreatesTheStreamMode0640`,
    `TestNewChainedWriterCreatesTheStreamMode0640`,
    `TestAWriterCreatesNoFileInADirectoryItDoesNotOwn`,
    `TestACheckpointIsNotCreatedInADirectoryItDoesNotOwn`,
    `TestTheSidecarIsCreatedMode0640`,
    `TestAWriterStillAppendsToAnExistingStreamInAForeignDirectory`; the
    ownership seam is `dirOwner`, which the tests replace so that a directory is
    somebody else's. A test cannot create a foreign-owned directory without root.
    Mutants to plant: the mode back to 0644, and the ownership check removed.)*

30. **A checkpoint record is the bytes SPEC 6.5.1 defines, and the vendored vectors
    are the canonical file byte for byte.** The encoder writes each record as its
    RFC 8785 serialization, and signs the serialization of the record without
    `sig`. The verifier refuses a record that is not its own canonical bytes; a
    `head` that is not the SPEC 6.5 chain hash of the line `count` names; a
    `prefix` that is not the SHA-256 of the stream through that count; a `prev`
    that does not chain from the record before it; and a stream shorter than
    `count`, which it reports as a truncation. A record written unsigned is never
    reported valid. *(not enforced beyond the tests and the gate: a writer outside
    this module, in Rust or Python, which the same vectors are meant to hold.)*
    *(gate: `scripts/checkpoint-vectors-in-sync.sh`, which compares
    `event/testdata/checkpoint-vectors.json` with `examples/checkpoint-vectors.json`
    on the default branch of TAIPANBOX/agent-passport, byte for byte, and refuses
    when the sibling is absent, the canonical file is not on that branch, or the
    copy is not tracked; test: `TestTheEncoderReproducesEveryVendoredRecordByteForByte`,
    `TestTheVendoredNegativeVariantsAreRefusedExactlyAsNamed`,
    `TestTheVendoredRecordsVerifyOnTheirStream`, and the `TestVerifyCheckpoints*`
    refusals; four cases in `gates-have-teeth.sh`: drift, a missing sibling, an
    untracked copy, and a touch that changes no byte, which must pass.)*

31. **Verification never waits on custody.** `delegation` does not import
    `keyclient`, and `keyclient` imports only the standard library and
    `delegation`. Its reads (`JWKS.Set`, `JWKS.Lookup`, `Delegated.Current`,
    `Delegated.Sign`) make no request, so a token is checked against what the
    process already holds, as invariant 15 requires of `delegation`. Custody is
    called by `Refresh`, `RenewIfDue` and `Sign` (held keys) only, on a schedule
    or at human rate.
    *(gate: `scripts/deps-layering.sh`, which reads `delegation`'s imports as
    text before any build and refuses `keyclient` by name, with teeth cases for
    that and for a third-party import in `keyclient`. test:
    `TestReadingTheCacheNeverReachesCustody`)*

32. **A delegated key signs only inside its own statement's life, and a key set
    is installed whole or not at all.** `Delegated.Sign` refuses a key whose
    `not_before` has not begun and one whose `not_after` has passed
    (`ErrNoValidKey`). A renewal is asked for at half the life. A `JWKS.Refresh`
    that finds one key malformed, not on its curve, with a kid that is not its
    RFC 7638 thumbprint, or a kid repeated, keeps the cache it held, and a kid
    the cache never installed is `delegation.ErrUnknownKid` whatever custody
    answers now, never a fallback to another key.
    *(test: `TestAnExpiredStatementIsNeverUsedToSign`,
    `TestAPublishAheadKeyIsNotUsedBeforeItsNotBefore`,
    `TestRenewalIsAskedForAtHalfLife`,
    `TestAMalformedSetIsRefusedWholeAndTheCacheKept`,
    `TestAnUnknownKidIsRefusedFromTheCache`; mutants planted 2026-10-18 and
    caught by name: renewal never asked, an expired statement signing, a kid
    accepted from the cache, a bad point skipped instead of refusing the set, the
    thumbprint check removed, the cache cleared by a failed poll, `not_before`
    ignored, renewal at full life)*

33. **A credential goes to the one host it was configured for, and never into an
    error.** `keyclient.New` refuses a configuration that names two credentials,
    none, or a socket by a relative path, and the client does not follow a
    redirect, so a bearer credential is never sent to a host custody did not
    name. A refusal carries the status and the route, never the credential.
    *(test: `TestACredentialNamingTwoWaysOrNoneIsRefused`,
    `TestARedirectIsNotFollowedWithTheCredential`,
    `TestAnErrorNeverCarriesTheCredential`; mutants planted 2026-10-18: redirects
    followed, the credential echoed into a refusal; each caught by its test)*

34. **An agent's own token is verified by tokenfuse's rules, and neither
    verifier reads the other's token.** `VerifyAccess` checks an agent's access
    token (RFC 9068, typ `at+jwt`, DPoP-bound by RFC 9449) in tokenfuse's order
    (`crates/delegation` `verify_agent_token` at `ddf8dc5`): typ exactly; the key
    the `kid` names in a set that may hold several, with the algorithm from the
    key type; exact `iss`; a REQUIRED exact `aud`, so an empty configured
    audience refuses every token and a token with no `aud` is refused; refused
    when `now >= exp + 30 s` (`AgentTokenLeeway`) and `ErrNotYetValid` when
    `iat > now + 30 s`; `sub` an `agent://` URI with something after the scheme
    and equal to `client_id`; a `jti`; no `act`; a `cnf.jkt`; then a proof for
    this request and moment, by that key, with a `jti` of at most 256 bytes and
    an `ath` equal to `AccessTokenHash(token)`; then the revocation hook for the
    token's `jti`, its agent and its `iat`, asked last; then the replay cache.
    `VerifyRelayedAccess` makes every check but the proof. `Verify`, the
    delegation verifier, refuses typ `at+jwt`. A nil replay cache or a nil
    revocation hook is `ErrNotConfigured`, never a check skipped: a door that
    has decided a signature is enough passes a hook that answers false. The
    clock is read in whole seconds, as the Rust door reads it, and a claim the
    Rust verifier's typed deserializer cannot read is refused here too: an `exp`
    or `iat` that is not a whole number of seconds within 64 bits, a `unit` or
    `org` that is not a string. Before that rule this side verified a token with
    `"iat": "soon"`, and one with `"exp": 1e19`, which arm64 converts to a
    token that never expires.

    Where the two languages still differ, the difference is named rather than
    hidden: the shared table records each in a `known_divergence` (an `aud`
    left out and an `iss` written as an array, both accepted by jsonwebtoken
    10.4.0 under tokenfuse's validation; `htm` folded and `htu` compared as a
    string by tokenfuse's `verify_proof`, where invariant 24 holds this side).
    *(test: `TestAnAgentTokenVerifiesAndCarriesItsUnitAndOrg`,
    `TestADelegationTokenIsNeverAnAgentTokenAndTheReverse`,
    `TestAnAgentTokensAudienceIsRequiredAndExact`,
    `TestAnAgentTokenExpiresAtItsLeewayAndNotBefore`,
    `TestAProofThatDoesNotNameThisTokenIsRefused`,
    `TestRevocationIsAskedLastAndOnlyForATokenThatPassedEverythingElse`,
    `TestAVerifierWithoutAReplayCacheOrARevocationHookRefusesEverything`,
    `TestARelayedAgentTokenSkipsTheProofAndNothingElse`, and the shared table,
    `TestEveryAgentTokenVectorIsAnsweredAsItStates`; scenarios in
    `features/agent-token.feature`. Of the thirty new tests (beside the
    table's generator, which runs only when asked), twenty-six went red against
    the code before them: twenty-five against stubs that verified nothing, and
    `TestAClaimTheRustVerifierCannotReadIsRefusedHereToo` against the first
    version of this verifier; the four that cannot are a negative control, two
    shape guards and the saturating arithmetic's test, each caught by a planted
    mutant. Forty-seven mutants planted 2026-10-18 and each caught by name,
    among them typ unchecked, an `aud` prefix accepted, an absent `aud`
    accepted, `ath` skipped, the leeway's sign flipped on `exp` and on `iat`,
    the replay cache skipped, revocation asked before the proof, the replay
    recorded before revocation, a claim of the wrong type read as absent, and
    `Verify` accepting `at+jwt`.)*

    @decided 2026-10-18: each agent is issued a five-minute, DPoP-bound access
    token by vouchryx, and every door verifies it offline with identical rules,
    the Rust and the Go verifier held together by one shared table of cases.

35. **A proof is single use at every door of a process, and the cache that
    makes it so refuses rather than forgets.** `ReplayCache` is tokenfuse's
    (`crates/dpop` `ReplayCache::check_and_record`): two generations of
    `2 * Window`, consulted together, so a `jti` is remembered for as long as a
    proof carrying it could still be fresh; a cap per generation, at which a
    new `jti` is `ErrReplayCacheFull` and a remembered one is still
    `ErrReplay`; and a start time that only moves forward, so a clock stepped
    back never rotates it. It is per process and in memory, and says so on the
    type: two doors behind a load balancer each keep their own.
    *(test: `TestASecondUseOfOneJtiIsRefused`, `TestDistinctJtisAreAllAdmitted`,
    `TestAJtiSurvivesEveryMomentAProofCarryingItCouldStillBeFresh`,
    `TestAFullCacheRefusesRatherThanForgetting`,
    `TestAClockThatWalksBackwardsDoesNotEmptyTheCache`,
    `TestTheReplayCacheAdmitsAJtiOnceUnderConcurrentUse`, and
    `TestEveryReplayVectorIsAnsweredAsItStates` over the table's six sequences;
    mutants caught by name: the previous generation not consulted, a generation
    of one window, a clock stepped back rotating it, a full cache forgetting, the
    previous generation cleared on every rotation, the cap off by one, and the
    lock removed, the last under `-race`)*

36. **The agent-token table is the one both languages run, and a private key
    committed here is a test-only key.** `delegation/testdata/agent-token-vectors.json`
    is canonical here and found by its `$source` (estate-gates C14 holds every
    vendored copy to it): fixed tokens and proofs, a clock and an expected
    answer per case in tokenfuse's `Refusal` vocabulary, replay sequences, and
    the constants (`typ`, the leeway, the proof window, the `jti` bound, the
    replay generation) that the test pins to this package's own. It carries the
    private halves of the keys that minted it, so another language can mint more;
    every one is named `TEST_ONLY_*` inside `test_only_keys`, kept under
    `testdata/`, and read by tests alone. Regenerating it keeps the keys:
    `go test ./delegation -run TestRegenerateAgentTokenVectors -update-agent-vectors`.
    *(gate: `scripts/test-keys-stay-test-only.sh`, which discovers every tracked
    JSON object carrying a private JWK member, with five cases in
    `gates-have-teeth.sh`: a key not named TEST_ONLY, a key outside testdata, a
    product file naming the table, a public key outside testdata which must NOT
    fire, and no file of test-only keys left, which must say it measured
    nothing. test: `TestTheVectorsFileNamesItsKeysTestOnlyAndPinsTheConstants`)*

37. **A peer's signed revocation list is verified whole or not at all, and only
    by the key its `kid` names.** `VerifyRevocationList` reads the compact JWS a
    peer serves at `/v1/revocations.jws` and checks, in order: at most
    `MaxSnapshotBytes`; three non-empty segments of canonical unpadded
    base64url and no other byte (encoding/base64 skips `\r` and `\n` even in
    Strict mode, so the alphabet is checked before any decoder runs); a header
    of `alg`, `kid` and `typ` only; `typ` exactly `RevocationListTyp`; the key
    `Set.Find` returns for the `kid` and no other; an algorithm the key's type
    and curve permit (`allowed` and `check`, as for a token); the signature; a
    body of `iss`, `as_of` and `revocations` only, each entry of `jti`,
    `subject`, `issued_before` and `expires` only, in the shapes vouchryx's
    store accepts; `iss` exactly the issuer asked for, and none asked for
    refuses every list; `as_of` positive and at most `RevocationListMaxSkew`
    (30 s) ahead of the clock the caller passed. Every refusal is one named
    error and the zero `Snapshot`.

    The body is decoded strictly where `ParseSnapshot` is lenient, and the
    difference is the point: a repeated member is refused rather than resolved
    (encoding/json keeps the last, other parsers the first, and
    `"revocations":[...],"revocations":[]` is a full list to one and an empty one
    to the other), member names are exact (encoding/json folds case), numbers
    are base-10 integers within 64 bits and never `-0` (Go reads it as 0,
    serde_json as a float), nothing follows the value, the bytes are valid
    UTF-8, and a string holds no control character and no escaped lone
    surrogate (encoding/json turns `\ud800` into U+FFFD in silence, serde_json
    refuses it). A member the list does not carry is refused, which is also why a
    signed object with `aud`, `sub` or `exp` is never read as a list. An OLD list
    is not refused here: its age is the `Revocations` cache's, installed at the
    signed moment (`Install(snap, time.Unix(snap.AsOf, 0))`), and a list older
    than the one held is refused there. A refusal quotes and clips every value
    it took from the list to 64 bytes, so a peer does not choose what a log
    line says.

    **One list per `as_of` is the producer's half.** `Install` replaces a held
    list with one of the SAME `as_of` (invariant 19 accepts equal cursors), so
    a peer that signs a different list must give it a later `as_of`; two
    lists signed within one second are not told apart here, and the later
    install wins (`TestTwoListsSignedWithOneAsOfMeanTheLaterInstallWins`).
    *(test: the twenty-five tests in `delegation/revocationlist_test.go`, among
    them `TestTheKeyIsTheOneTheKidNamesAndNoOther`,
    `TestTheAlgorithmComesFromTheKeyNeverFromTheHeader` (an RSA key in the set,
    where the key-type allowlist is the only guard),
    `TestTheBodyIsDecodedStrictly`, `TestTheCompactFormIsExact` and
    `TestAHostileListNeverVerifiesAndNeverPanics` (every cut and every changed
    byte); the shared table, `TestEveryRevocationListVectorIsAnsweredAsItStates`
    over `delegation/testdata/revocation-list-vectors.json`, whose keys
    invariant 36 holds; scenarios in `features/signed-revocation-list.feature`.
    gate: `scripts/revocation-list-mutants.sh`, thirty-six named mutants each
    required to turn its named test red on an assertion, run in CI, with three
    cases in `gates-have-teeth.sh`)*

    @decided 2026-12-18: a peer site's revocations are read for every peer line,
    signed by the peer and verified with the peer key set already pinned, and
    this module holds the one verifier so a second consumer never writes its own.

## Coverage floor

Total test coverage measured in CI may not fall below the number in `.coverage-floor`, and that number may only rise: it was set to the first CI measurement minus one point, and is raised when coverage rises. The goal is 90% (the `# target:` line in that file); the floor is raised towards it, and the job summary prints the total, the slack above the floor and the gap to the target. *(gate: `scripts/coverage-floor.sh check` and `ratchet` in CI; teeth cases in `scripts/gates-have-teeth.sh`)*
