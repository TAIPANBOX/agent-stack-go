#!/usr/bin/env bash
# Invariant 37's named mutants: each planted alone in delegation/revocationlist.go
# and each required to be caught by the test named beside it, failing on its
# assertions (a build failure or a panic does not count). The named tests are
# run first against the unchanged tree and must pass there, so a red result
# means the mutant and not the tree.
#
#   scripts/revocation-list-mutants.sh              every mutant
#   scripts/revocation-list-mutants.sh R3 R17       the ones named
#   REVOCATION_LIST_MUTANTS="R3" scripts/revocation-list-mutants.sh   the same
#
# A mutant replaces one exact piece of source text, which must occur exactly
# once, so a refactor that moves it makes this script fail loudly instead of
# measuring nothing. The file is restored from memory after each mutant,
# whatever happens.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"

python3 - "$@" <<'PY'
import os, subprocess, sys

F = "delegation/revocationlist.go"
PKG = "delegation"
M = [
 # id, what the mutant does, text, replacement, killing tests
 ("R1", "the size cap is not checked",
  "\tif len(jws) > MaxSnapshotBytes {", "\tif false && len(jws) > MaxSnapshotBytes {",
  ["TestAnOversizedListIsRefusedBeforeItIsRead"]),
 ("R2", "a list exactly at the cap is refused",
  "\tif len(jws) > MaxSnapshotBytes {", "\tif len(jws) >= MaxSnapshotBytes {",
  ["TestAnOversizedListIsRefusedBeforeItIsRead"]),
 ("R3", "bytes outside the base64url alphabet pass to the decoder",
  "\t\tif !isB64URLOrDot(jws[i]) {", "\t\tif false && !isB64URLOrDot(jws[i]) {",
  ["TestTheCompactFormIsExact", "TestEveryRevocationListVectorIsAnsweredAsItStates"]),
 ("R4", "base64url decoding is not strict about spare bits",
  "var canonicalB64 = base64.RawURLEncoding.Strict()", "var canonicalB64 = base64.RawURLEncoding",
  ["TestTheCompactFormIsExact", "TestEveryRevocationListVectorIsAnsweredAsItStates"]),
 ("R5", "an empty segment is decoded",
  "\t\tif err != nil || len(b) == 0 {", "\t\tif err != nil {",
  ["TestTheCompactFormIsExact"]),
 ("R6", "typ is not checked",
  "\tif h.typ != RevocationListTyp {", "\tif false && h.typ != RevocationListTyp {",
  ["TestTheTypMustBeExact", "TestATokenIsNeverAcceptedAsAList"]),
 ("R7", "typ is compared without case",
  "\tif h.typ != RevocationListTyp {", "\tif !strings.EqualFold(h.typ, RevocationListTyp) {",
  ["TestTheTypMustBeExact"]),
 ("R8", "a missing kid is looked up anyway",
  "\tif h.kid == \"\" {", "\tif false && h.kid == \"\" {",
  ["TestAKidTheSetDoesNotHoldIsRefused"]),
 ("R9", "the first key in the set is used instead of the named one",
  "\tkey, ok := keys.Find(h.kid)", "\tkey, ok := JWK{}, len(keys.Keys) > 0\n\tif ok {\n\t\tkey = keys.Keys[0]\n\t}",
  ["TestTheKeyIsTheOneTheKidNamesAndNoOther", "TestAKidTheSetDoesNotHoldIsRefused"]),
 ("R10", "the algorithm is taken from the header, not bounded by the key type",
  "\tif !allowed(key.Kty, h.alg) {", "\tif false && !allowed(key.Kty, h.alg) {",
  ["TestTheAlgorithmComesFromTheKeyNeverFromTheHeader"]),
 ("R11", "the signature is not checked",
  "\tif err := check(key, h.alg, []byte(parts[0]+\".\"+parts[1]), seg[2]); err != nil {",
  "\tif err := error(nil); err != nil {",
  ["TestATamperedListIsRefused", "TestTheKeyIsTheOneTheKidNamesAndNoOther"]),
 ("R12", "a caller with no issuer accepts a list with none",
  "\tif issuer == \"\" {", "\tif false && issuer == \"\" {",
  ["TestAListFromAnotherIssuerIsRefused"]),
 ("R13", "iss is not checked",
  "\tif iss != issuer {", "\tif false && iss != issuer {",
  ["TestAListFromAnotherIssuerIsRefused"]),
 ("R14", "a list with no positive as_of is read",
  "\tif snap.AsOf <= 0 {", "\tif false && snap.AsOf <= 0 {",
  ["TestAsOfMustBeAPositiveWholeSecond"]),
 ("R15", "a list from the future is read",
  "\tif snap.AsOf > now.Unix()+int64(RevocationListMaxSkew/time.Second) {",
  "\tif false && snap.AsOf > now.Unix()+int64(RevocationListMaxSkew/time.Second) {",
  ["TestAListFromTheFutureIsRefusedPastTheSkew"]),
 ("R16", "a list exactly at the skew bound is refused",
  "\tif snap.AsOf > now.Unix()+int64(RevocationListMaxSkew/time.Second) {",
  "\tif snap.AsOf >= now.Unix()+int64(RevocationListMaxSkew/time.Second) {",
  ["TestAListFromTheFutureIsRefusedPastTheSkew"]),
 ("R17", "the future bound reads the wall clock, not the injected one",
  "\tif snap.AsOf > now.Unix()+int64(RevocationListMaxSkew/time.Second) {",
  "\tif snap.AsOf > time.Now().Unix()+int64(RevocationListMaxSkew/time.Second) {",
  ["TestAListFromTheFutureIsRefusedPastTheSkew"]),
 ("R18", "a repeated member is resolved, not refused",
  "\t\tif seen[name] {", "\t\tif false && seen[name] {",
  ["TestTheHeaderIsDecodedStrictly", "TestTheBodyIsDecodedStrictly"]),
 ("R19", "data after the JSON value is ignored",
  "\tif _, err := dec.Token(); !errors.Is(err, io.EOF) {", "\tif _, err := dec.Token(); false && !errors.Is(err, io.EOF) {",
  ["TestTheHeaderIsDecodedStrictly", "TestTheBodyIsDecodedStrictly"]),
 ("R20", "invalid UTF-8 is decoded",
  "\tif !utf8.Valid(raw) {", "\tif false && !utf8.Valid(raw) {",
  ["TestTheHeaderIsDecodedStrictly", "TestTheBodyIsDecodedStrictly"]),
 ("R21", "a missing revocations member is read as an empty list",
  "\tif !sawList {", "\tif false && !sawList {",
  ["TestTheBodyIsDecodedStrictly"]),
 ("R22", "an entry naming nothing, or a subject with no moment, is read",
  "\tcase e.Subject != \"\" && e.IssuedBefore > 0:", "\tcase true:",
  ["TestTheBodyIsDecodedStrictly"]),
 ("R23", "an entry with no expiry is read",
  "\tcase e.Expires <= 0:", "\tcase false:",
  ["TestTheBodyIsDecodedStrictly"]),
 ("R24", "a negative issued_before is read",
  "\tcase e.IssuedBefore < 0:", "\tcase false:",
  ["TestTheBodyIsDecodedStrictly"]),
 ("R25", "an empty id is read",
  "\tif err == nil && s == \"\" {", "\tif false && err == nil && s == \"\" {",
  ["TestTheBodyIsDecodedStrictly"]),
 ("R26", "a number with a fraction or an exponent is read as seconds",
  "\tv, err := strconv.ParseInt(n.String(), 10, 64)", "\tf, err := strconv.ParseFloat(n.String(), 64)\n\tv := int64(f)",
  ["TestAsOfMustBeAPositiveWholeSecond", "TestTheBodyIsDecodedStrictly"]),
 ("R27", "a refusal hands back the decoded list",
  "\t\treturn Snapshot{}, fmt.Errorf(\"%w: got %q, want %q\", ErrRevocationListIssuer, clip(iss), clip(issuer))",
  "\t\treturn snap, fmt.Errorf(\"%w: got %q, want %q\", ErrRevocationListIssuer, clip(iss), clip(issuer))",
  ["TestAListFromAnotherIssuerIsRefused"]),
 ("R28", "a member the header does not carry is skipped, not refused",
  "\t\t\treturn fmt.Errorf(\"member %q is not one a list's header carries\", clip(name))",
  "\t\t\tvar skip json.RawMessage\n\t\t\treturn dec.Decode(&skip)",
  ["TestTheHeaderIsDecodedStrictly"]),
 ("R29", "a member the body does not carry (aud, sub, exp) is skipped, not refused",
  "\t\t\terr = fmt.Errorf(\"member %q is not one a revocation list carries\", clip(name))",
  "\t\t\tvar skip json.RawMessage\n\t\t\terr = dec.Decode(&skip)",
  ["TestTheBodyIsDecodedStrictly"]),
 ("R30", "a member a public entry does not carry (actor, reason, ban) is skipped, not refused",
  "\t\t\terr = fmt.Errorf(\"member %q is not one a public entry carries\", clip(name))",
  "\t\t\tvar skip json.RawMessage\n\t\t\terr = dec.Decode(&skip)",
  ["TestTheBodyIsDecodedStrictly"]),
 ("R31", "the body is parsed before the signature is checked",
  "\tif err := check(key, h.alg, []byte(parts[0]+\".\"+parts[1]), seg[2]); err != nil {\n\t\treturn Snapshot{}, err\n\t}\n\n\tsnap, iss, err := decodeListBody(seg[1])\n\tif err != nil {\n\t\treturn Snapshot{}, fmt.Errorf(\"%w: %v\", ErrRevocationListBody, err)\n\t}\n",
  "\tsnap, iss, err := decodeListBody(seg[1])\n\tif err != nil {\n\t\treturn Snapshot{}, fmt.Errorf(\"%w: %v\", ErrRevocationListBody, err)\n\t}\n\tif err := check(key, h.alg, []byte(parts[0]+\".\"+parts[1]), seg[2]); err != nil {\n\t\treturn Snapshot{}, err\n\t}\n",
  ["TestATamperedListIsRefused"]),
 ("R32", "an escaped half of a surrogate pair is decoded as U+FFFD",
  "\tif loneSurrogate(raw) {", "\tif false && loneSurrogate(raw) {",
  ["TestAnEscapedLoneSurrogateIsRefused"]),
 ("R33", "a control character in a string is read",
  "\t\tif r < 0x20 || r == 0x7f {", "\t\tif false && (r < 0x20 || r == 0x7f) {",
  ["TestAControlCharacterInAStringIsRefused"]),
 ("R34", "-0 is read as zero",
  "\tif n.String() == \"-0\" {", "\tif false && n.String() == \"-0\" {",
  ["TestMinusZeroAndTheEdgesOfInt64"]),
 ("R35", "a refusal quotes a string from the list whole",
  "\tif len(s) <= maxLoggedBytes {", "\tif true {",
  ["TestARefusalNeverWritesTheListsBytesIntoALog"]),
 ("R36", "a refusal prints the token it did not expect",
  "\t\treturn fmt.Errorf(\"want %q, got %s\", want, kindOf(tok))", "\t\treturn fmt.Errorf(\"want %q, got %v\", want, tok)",
  ["TestARefusalNeverWritesTheListsBytesIntoALog"]),
]

only = set(sys.argv[1:]) or set(os.environ.get("REVOCATION_LIST_MUTANTS", "").split())
chosen = [m for m in M if not only or m[0] in only]
if only - {m[0] for m in M}:
    sys.exit(f"unknown mutant(s): {sorted(only - {m[0] for m in M})}")
if not chosen:
    sys.exit("FAIL: no mutant chosen, so this measured nothing")

def run(tests, verbose=False):
    args = ["go", "test", "-count=1", "-run", "^(" + "|".join(tests) + ")$", "./" + PKG + "/"]
    if verbose:
        args.insert(3, "-v")
    p = subprocess.run(args, capture_output=True, text=True)
    return p.returncode, p.stdout + p.stderr

def failed(out):
    return sorted({l.split()[2] for l in out.splitlines() if l.startswith("--- FAIL: ")})

# The named tests exist and pass on the unchanged tree.
tests = sorted({t for m in chosen for t in m[4]})
_, out = run(tests, verbose=True)
passed = {l.split()[2] for l in out.splitlines() if l.startswith("--- PASS: ")}
bad = [t for t in tests if t not in passed]
if bad:
    print("FAIL: these named tests do not pass on the unchanged tree:\n  " + "\n  ".join(bad), file=sys.stderr)
    sys.exit(1)

src = open(F).read()
survivors = []
for mid, what, old, new, killers in chosen:
    n = src.count(old)
    if n != 1:
        survivors.append(f"{mid} ({what}): its text occurs {n} times in {F}, so it measured nothing")
        print(f"{mid} STALE    {what}")
        continue
    try:
        with open(F, "w") as f:
            f.write(src.replace(old, new))
        code, out = run(killers)
    finally:
        with open(F, "w") as f:
            f.write(src)
    caught = [t for t in failed(out) if t in killers]
    if "build failed" in out or "[setup failed]" in out:
        verdict = "BUILD"
    elif "panic:" in out and not caught:
        verdict = "PANIC"
    elif code != 0 and caught:
        verdict = "KILLED"
    else:
        verdict = "SURVIVED"
    print(f"{mid} {verdict:8} {what} -> {', '.join(caught) or '-'}", flush=True)
    if verdict != "KILLED":
        survivors.append(f"{mid} ({what}): {verdict}")
        if verdict == "BUILD":
            print("   " + "\n   ".join([l for l in out.splitlines() if ".go:" in l][:3]))

print(f"{len(chosen) - len(survivors)} of {len(chosen)} killed by their named tests")
if survivors:
    print("FAIL:\n" + "\n".join(survivors), file=sys.stderr)
    sys.exit(1)
PY
