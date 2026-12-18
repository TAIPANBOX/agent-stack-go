package delegation

import (
	"crypto/elliptic"
	"encoding/json"
	"errors"
	"flag"
	"math/big"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"
)

// The signed revocation list's shared table: fixed bytes and the answer every
// verifier must give, so the Rust side (tokenfuse) can vendor the file and run
// the same cases. Canonical here, found by its $source (estate-gates C14).
//
// Regenerate it (new signatures, the same keys) with:
//
//	go test ./delegation -run TestRegenerateRevocationListVectors -update-revocation-vectors
var updateRevocationVectors = flag.Bool("update-revocation-vectors", false,
	"rewrite testdata/revocation-list-vectors.json from the cases in revocationlist_vectors_test.go, keeping its test-only keys")

const (
	revocationVectorsPath   = "testdata/revocation-list-vectors.json"
	revocationVectorsSource = "agent-stack-go/delegation/testdata/revocation-list-vectors.json"
)

type revocationVectors struct {
	Source       string                 `json:"$source"`
	WhySource    string                 `json:"$why_source"`
	Comment      string                 `json:"comment"`
	Outcomes     map[string]string      `json:"outcomes"`
	NotHere      []string               `json:"not_in_this_table"`
	Constants    revocationConstants    `json:"constants"`
	TestOnlyKeys map[string]testOnlyKey `json:"test_only_keys"`
	Config       revocationConfig       `json:"config"`
	Cases        []revocationCase       `json:"cases"`
}

type revocationConstants struct {
	Typ         string `json:"typ"`
	MaxSkewSecs int64  `json:"max_skew_secs"`
	MaxBytes    int    `json:"max_bytes"`
}

type revocationConfig struct {
	Issuer string          `json:"issuer"`
	JWKS   json.RawMessage `json:"jwks"`
}

type revocationCase struct {
	Name     string    `json:"name"`
	Why      string    `json:"why"`
	Now      int64     `json:"now"`
	Issuer   *string   `json:"issuer,omitempty"`
	JWS      string    `json:"jws"`
	Expect   string    `json:"expect"`
	Verified *Snapshot `json:"verified,omitempty"`
}

var revocationOutcomes = map[string]string{
	"accept":          "the list verifies; `verified` is what it yields",
	"too_large":       "the compact JWS is longer than max_bytes",
	"malformed":       "not exactly three non-empty, unpadded, canonical base64url segments",
	"header":          "the header is not a JSON object of alg, kid and typ only, each once, as strings with no control character and no escaped lone surrogate, in valid UTF-8, with nothing after it",
	"typ":             "typ is absent or not exactly constants.typ",
	"no_kid":          "the header names no kid",
	"unknown_kid":     "no key in the set has that kid",
	"alg_not_allowed": "the alg is not one the named key's type and curve permit",
	"bad_signature":   "the signature does not verify under the key the kid names",
	"body":            "the payload is not a JSON object of iss, as_of and revocations only, each once, with entries of jti, subject, issued_before and expires only; integers within 64 bits and never -0; strings in valid UTF-8 with no control character and no escaped lone surrogate",
	"issuer":          "iss is not exactly the configured issuer, or no issuer is configured",
	"no_cursor":       "as_of is absent, zero or negative",
	"from_the_future": "as_of is more than max_skew_secs ahead of now",
}

func loadRevocationVectors(t testing.TB) revocationVectors {
	t.Helper()
	raw, err := os.ReadFile(revocationVectorsPath)
	if err != nil {
		t.Fatalf("the shared revocation-list table is unreadable: %v", err)
	}
	var doc revocationVectors
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&doc); err != nil {
		t.Fatalf("the shared revocation-list table is not JSON this test can read: %v", err)
	}
	return doc
}

// revocationRefusalName maps an error onto the table's vocabulary.
func revocationRefusalName(err error) string {
	if err == nil {
		return "accept"
	}
	// A slice, so the order is fixed: a map would answer at random the day an
	// error wraps two of these.
	for _, n := range []struct {
		name string
		err  error
	}{
		{"too_large", ErrRevocationListTooLarge},
		{"malformed", ErrRevocationListMalformed},
		{"header", ErrRevocationListHeader},
		{"typ", ErrRevocationListTyp},
		{"no_kid", ErrNoKid},
		{"unknown_kid", ErrUnknownKid},
		{"alg_not_allowed", ErrAlgNotAllowed},
		{"bad_signature", ErrBadSignature},
		{"body", ErrRevocationListBody},
		{"issuer", ErrRevocationListIssuer},
		{"no_cursor", ErrNoCursor},
		{"from_the_future", ErrRevocationListFromTheFuture},
	} {
		if errors.Is(err, n.err) {
			return n.name
		}
	}
	return "unnamed: " + err.Error()
}

func TestEveryRevocationListVectorIsAnsweredAsItStates(t *testing.T) {
	doc := loadRevocationVectors(t)
	var set Set
	if err := json.Unmarshal(doc.Config.JWKS, &set); err != nil || len(set.Keys) == 0 {
		t.Fatalf("the table's key set is unreadable or empty: %v", err)
	}
	if len(doc.Cases) == 0 {
		t.Fatal("the table carries no cases, so nothing here measured anything")
	}
	seen := map[string]bool{}
	for _, c := range doc.Cases {
		if _, ok := doc.Outcomes[c.Expect]; !ok {
			t.Errorf("%s: expects %q, which the table's outcomes do not name", c.Name, c.Expect)
		}
		seen[c.Expect] = true
		issuer := doc.Config.Issuer
		if c.Issuer != nil {
			issuer = *c.Issuer
		}
		got, err := VerifyRevocationList(c.JWS, set, issuer, time.Unix(c.Now, 0))
		if name := revocationRefusalName(err); name != c.Expect {
			t.Errorf("%s: want %s, got %s", c.Name, c.Expect, name)
			continue
		}
		if c.Expect == "accept" {
			if c.Verified == nil || !reflect.DeepEqual(got, *c.Verified) {
				t.Errorf("%s: yielded %+v, the table says %+v", c.Name, got, c.Verified)
			}
		} else if !reflect.DeepEqual(got, Snapshot{}) {
			t.Errorf("%s: a refusal handed back a list: %+v", c.Name, got)
		}
	}
	for name := range doc.Outcomes {
		if !seen[name] && name != "too_large" {
			t.Errorf("no case in the table expects %s", name)
		}
	}
}

func TestTheRevocationListVectorsNameTheirKeysTestOnlyAndPinTheConstants(t *testing.T) {
	doc := loadRevocationVectors(t)
	if doc.Source != revocationVectorsSource {
		t.Errorf("$source is %q, want %q: C14 finds copies by it", doc.Source, revocationVectorsSource)
	}
	want := revocationConstants{
		Typ:         RevocationListTyp,
		MaxSkewSecs: int64(RevocationListMaxSkew / time.Second),
		MaxBytes:    MaxSnapshotBytes,
	}
	if doc.Constants != want {
		t.Errorf("constants:\n table %+v\n code  %+v", doc.Constants, want)
	}
	if !reflect.DeepEqual(doc.Outcomes, revocationOutcomes) {
		t.Errorf("the table's outcomes are not the ones this test maps")
	}
	byKid := map[string]testOnlyKey{}
	for name, k := range doc.TestOnlyKeys {
		if !strings.HasPrefix(name, "TEST_ONLY_") {
			t.Errorf("key %q is not named TEST_ONLY_", name)
		}
		priv := testOnlyPrivate(t, name, k)
		if pub := FromPublic(&priv.PublicKey, ""); pub.X != k.X || pub.Y != k.Y || k.Crv != "P-256" {
			t.Errorf("key %q: its public half is not what its d derives", name)
		}
		if k.Kid != "" && name != "TEST_ONLY_stranger" {
			byKid[k.Kid] = k
		}
	}
	var set struct {
		Keys []testOnlyKey `json:"keys"`
	}
	if err := json.Unmarshal(doc.Config.JWKS, &set); err != nil || len(set.Keys) == 0 {
		t.Fatalf("the table's key set is unreadable or empty: %v", err)
	}
	for _, pub := range set.Keys {
		k, ok := byKid[pub.Kid]
		if !ok || pub.D != "" || pub.X != k.X || pub.Y != k.Y {
			t.Errorf("the key set's %q is not exactly a test-only key's public half", pub.Kid)
		}
	}
}

func TestRegenerateRevocationListVectors(t *testing.T) {
	if !*updateRevocationVectors {
		t.Skip("rewrites the shared table; run with -update-revocation-vectors")
	}
	old := map[string]testOnlyKey{}
	if raw, err := os.ReadFile(revocationVectorsPath); err == nil {
		var doc revocationVectors
		if err := json.Unmarshal(raw, &doc); err != nil {
			t.Fatalf("the table exists and does not parse, so its keys cannot be kept: %v", err)
		}
		old = doc.TestOnlyKeys
	}
	keys := map[string]testOnlyKey{}
	for name, kid := range map[string]string{
		"TEST_ONLY_peer_p1": "p-1", "TEST_ONLY_peer_p2": "p-2", "TEST_ONLY_stranger": "p-1",
	} {
		if k, ok := old[name]; ok {
			keys[name] = k
		} else {
			keys[name] = newTestOnlyEC(t, kid)
		}
	}
	doc := buildRevocationVectors(t, keys)
	out, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(revocationVectorsPath, append(out, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Logf("wrote %s: %d cases", revocationVectorsPath, len(doc.Cases))
}

func buildRevocationVectors(t *testing.T, keys map[string]testOnlyKey) revocationVectors {
	t.Helper()
	p1 := testOnlyPrivate(t, "TEST_ONLY_peer_p1", keys["TEST_ONLY_peer_p1"])
	p2 := testOnlyPrivate(t, "TEST_ONLY_peer_p2", keys["TEST_ONLY_peer_p2"])
	stranger := testOnlyPrivate(t, "TEST_ONLY_stranger", keys["TEST_ONLY_stranger"])
	pub := func(name string) testOnlyKey { k := keys[name]; k.D = ""; return k }
	jwks, err := json.Marshal(map[string]any{"keys": []testOnlyKey{pub("TEST_ONLY_peer_p1"), pub("TEST_ONLY_peer_p2")}})
	if err != nil {
		t.Fatal(err)
	}

	skew := int64(RevocationListMaxSkew / time.Second)
	typ := `"typ":"` + RevocationListTyp + `"`
	entries := `{"jti":"tok-1","expires":1800000300},{"subject":"agent://peer/triage","issued_before":1799999990,"expires":1800003600}`
	two := &Snapshot{AsOf: rlNow - 5, Revocations: []Revocation{
		{JTI: "tok-1", Expires: 1800000300},
		{Subject: "agent://peer/triage", IssuedBefore: 1799999990, Expires: 1800003600},
	}}
	body := func(asOf int64, e string) string { return rlBody(rlIssuer, asOf, e) }
	good := signRaw(t, p1, rlHeader("p-1"), body(rlNow-5, entries))
	parts := strings.Split(good, ".")
	empty := ""

	cases := []revocationCase{
		{Name: "a list signed by the pinned key verifies", Why: "The shape vouchryx serves at /v1/revocations.jws. If this refuses, every peer exchange is refused.",
			JWS: good, Expect: "accept", Verified: two},
		{Name: "an empty list is a list", Why: "Nothing revoked is a real answer and must come back as an empty, non-null list.",
			JWS: signRaw(t, p1, rlHeader("p-1"), body(rlNow, "")), Expect: "accept", Verified: &Snapshot{AsOf: rlNow, Revocations: []Revocation{}}},
		{Name: "the second pinned key verifies under its own kid", Why: "A rotation: the set holds two keys and the kid names the one that signed.",
			JWS: signRaw(t, p2, rlHeader("p-2"), body(rlNow-5, entries)), Expect: "accept", Verified: two},
		{Name: "as_of exactly at the skew bound", Why: "The bound is inclusive: as_of = now + max_skew_secs is accepted.",
			JWS: signRaw(t, p1, rlHeader("p-1"), body(rlNow+skew, "")), Expect: "accept", Verified: &Snapshot{AsOf: rlNow + skew, Revocations: []Revocation{}}},
		{Name: "an hour-old list is still a list", Why: "Age is the cache's business: installed at its signed moment, a hit stands and a miss falls to the fail mode.",
			JWS: signRaw(t, p1, rlHeader("p-1"), body(rlNow-3600, "")), Expect: "accept", Verified: &Snapshot{AsOf: rlNow - 3600, Revocations: []Revocation{}}},
		{Name: "a jti entry that also names its subject", Why: "vouchryx's store accepts a token entry carrying its subject.",
			JWS: signRaw(t, p1, rlHeader("p-1"), body(rlNow, `{"jti":"tok-2","subject":"agent://peer/triage","expires":1800000300}`)), Expect: "accept",
			Verified: &Snapshot{AsOf: rlNow, Revocations: []Revocation{{JTI: "tok-2", Subject: "agent://peer/triage", Expires: 1800000300}}}},

		{Name: "one second past the skew", Why: "A list from the future would read fresh for longer than it is.",
			JWS: signRaw(t, p1, rlHeader("p-1"), body(rlNow+skew+1, "")), Expect: "from_the_future"},
		{Name: "as_of zero", Why: "No cursor: it can neither be ordered nor aged.",
			JWS: signRaw(t, p1, rlHeader("p-1"), body(0, "")), Expect: "no_cursor"},
		{Name: "no as_of member", Why: "No cursor.",
			JWS: signRaw(t, p1, rlHeader("p-1"), `{"iss":"`+rlIssuer+`","revocations":[]}`), Expect: "no_cursor"},
		{Name: "another issuer", Why: "A list is the peer's only if its iss is exactly the peer's.",
			JWS: signRaw(t, p1, rlHeader("p-1"), rlBody("https://vouchryx.other.example", rlNow, "")), Expect: "issuer"},
		{Name: "the issuer with a trailing slash", Why: "Exact, not normalised.",
			JWS: signRaw(t, p1, rlHeader("p-1"), rlBody(rlIssuer+"/", rlNow, "")), Expect: "issuer"},
		{Name: "no issuer configured", Why: "A verifier with no issuer refuses everything, even a list whose iss is empty too.", Issuer: &empty,
			JWS: signRaw(t, p1, rlHeader("p-1"), rlBody("", rlNow, "")), Expect: "issuer"},
		{Name: "typ JWT", Why: "A delegation token's typ: a token is never a list.",
			JWS: signRaw(t, p1, `{"alg":"ES256","kid":"p-1","typ":"JWT"}`, body(rlNow, "")), Expect: "typ"},
		{Name: "typ at+jwt", Why: "An agent token's typ.",
			JWS: signRaw(t, p1, `{"alg":"ES256","kid":"p-1","typ":"at+jwt"}`, body(rlNow, "")), Expect: "typ"},
		{Name: "typ in another case", Why: "Exact, not case-folded.",
			JWS: signRaw(t, p1, `{"alg":"ES256","kid":"p-1","typ":"Vouchryx-Revocations+JWT"}`, body(rlNow, "")), Expect: "typ"},
		{Name: "typ with the application/ prefix", Why: "Exact: the one spelling the producer writes.",
			JWS: signRaw(t, p1, `{"alg":"ES256","kid":"p-1","typ":"application/`+RevocationListTyp+`"}`, body(rlNow, "")), Expect: "typ"},
		{Name: "no typ", Why: "Absent is not exact.",
			JWS: signRaw(t, p1, `{"alg":"ES256","kid":"p-1"}`, body(rlNow, "")), Expect: "typ"},
		{Name: "no kid", Why: "Nothing names a key, and no key is tried in its place.",
			JWS: signRaw(t, p1, `{"alg":"ES256",`+typ+`}`, body(rlNow, "")), Expect: "no_kid"},
		{Name: "a kid the set does not hold", Why: "By kid only.",
			JWS: signRaw(t, p1, rlHeader("p-9"), body(rlNow, "")), Expect: "unknown_kid"},
		{Name: "signed by p-2 under kid p-1", Why: "The kid names the one key tried; a verifier that tried every key would accept this.",
			JWS: signRaw(t, p2, rlHeader("p-1"), body(rlNow, "")), Expect: "bad_signature"},
		{Name: "a stranger's key under kid p-1", Why: "A key nobody pinned.",
			JWS: signRaw(t, stranger, rlHeader("p-1"), body(rlNow, "")), Expect: "bad_signature"},
		{Name: "the entries removed under the old signature", Why: "The carrier can withhold, never edit.",
			JWS: parts[0] + "." + b64([]byte(body(rlNow-5, ""))) + "." + parts[2], Expect: "bad_signature"},
		{Name: "alg none", Why: "The oldest downgrade.",
			JWS: b64([]byte(`{"alg":"none","kid":"p-1",`+typ+`}`)) + "." + b64([]byte(body(rlNow, ""))) + "." + b64([]byte("x")), Expect: "alg_not_allowed"},
		{Name: "HS256 keyed with the public key", Why: "Alg confusion: the algorithm comes from the key, never from the header.",
			JWS: hs256Forgery(t, keys["TEST_ONLY_peer_p1"], `{"alg":"HS256","kid":"p-1",`+typ+`}`, body(rlNow, "")), Expect: "alg_not_allowed"},
		{Name: "ES384 named for a P-256 key", Why: "ES384 names P-384 and nothing else.",
			JWS: signRaw(t, p1, `{"alg":"ES384","kid":"p-1",`+typ+`}`, body(rlNow, "")), Expect: "alg_not_allowed"},
		{Name: "typ twice, the last one JWT", Why: "A parser that keeps the last member reads a token here; duplicates are refused.",
			JWS: signRaw(t, p1, `{"alg":"ES256","kid":"p-1",`+typ+`,"typ":"JWT"}`, body(rlNow, "")), Expect: "header"},
		{Name: "a jwk member in the header", Why: "The key is the pinned one, never one the list carries.",
			JWS: signRaw(t, p1, `{"alg":"ES256","kid":"p-1",`+typ+`,"jwk":{"kty":"EC"}}`, body(rlNow, "")), Expect: "header"},
		{Name: "revocations twice, the second empty", Why: "A parser that keeps the last member reads an empty list.",
			JWS: signRaw(t, p1, rlHeader("p-1"), `{"iss":"`+rlIssuer+`","as_of":1800000000,"revocations":[{"jti":"tok-1","expires":1800000300}],"revocations":[]}`), Expect: "body"},
		{Name: "iss twice by an escaped spelling", Why: "Duplicates are judged after escapes are decoded.",
			JWS: signRaw(t, p1, rlHeader("p-1"), `{"iss":"https://vouchryx.other.example","\u0069ss":"`+rlIssuer+`","as_of":1800000000,"revocations":[]}`), Expect: "body"},
		{Name: "iss in another case", Why: "Member names are exact, as encoding/json alone would not make them.",
			JWS: signRaw(t, p1, rlHeader("p-1"), `{"ISS":"`+rlIssuer+`","as_of":1800000000,"revocations":[]}`), Expect: "body"},
		{Name: "an aud member", Why: "A list has no audience; a body with members a list does not carry is not a list.",
			JWS: signRaw(t, p1, rlHeader("p-1"), `{"iss":"`+rlIssuer+`","as_of":1800000000,"aud":"https://vouchryx.here.example","revocations":[]}`), Expect: "body"},
		{Name: "an entry carrying actor and reason", Why: "The signed list carries the public entry and nothing more.",
			JWS: signRaw(t, p1, rlHeader("p-1"), body(rlNow, `{"jti":"tok-1","expires":1800000300,"actor":"ops","reason":"x"}`)), Expect: "body"},
		{Name: "a null entry", Why: "A null is not an entry and is not skipped.",
			JWS: signRaw(t, p1, rlHeader("p-1"), body(rlNow, `{"jti":"tok-1","expires":1800000300},null`)), Expect: "body"},
		{Name: "revocations null", Why: "Absent or null is not an empty list.",
			JWS: signRaw(t, p1, rlHeader("p-1"), `{"iss":"`+rlIssuer+`","as_of":1800000000,"revocations":null}`), Expect: "body"},
		{Name: "revocations nested", Why: "Nesting where an entry belongs.",
			JWS: signRaw(t, p1, rlHeader("p-1"), body(rlNow, `[{"jti":"tok-1","expires":1800000300}]`)), Expect: "body"},
		{Name: "a jti that is an object", Why: "Nested JSON where a string belongs.",
			JWS: signRaw(t, p1, rlHeader("p-1"), body(rlNow, `{"jti":{"id":"tok-1"},"expires":1800000300}`)), Expect: "body"},
		{Name: "an entry naming nothing", Why: "An entry with no token and no subject matches nothing and is not one the producer writes.",
			JWS: signRaw(t, p1, rlHeader("p-1"), body(rlNow, `{"expires":1800000300}`)), Expect: "body"},
		{Name: "a subject with no moment", Why: "A subject entry revokes what was issued at or before its moment, so it needs one.",
			JWS: signRaw(t, p1, rlHeader("p-1"), body(rlNow, `{"subject":"agent://peer/triage","expires":1800000300}`)), Expect: "body"},
		{Name: "an entry with no expiry", Why: "The producer always states one.",
			JWS: signRaw(t, p1, rlHeader("p-1"), body(rlNow, `{"jti":"tok-1"}`)), Expect: "body"},
		{Name: "as_of written as a float", Why: "Unix seconds are integers; 1.8e9 is not one in this grammar.",
			JWS: signRaw(t, p1, rlHeader("p-1"), `{"iss":"`+rlIssuer+`","as_of":1.8e9,"revocations":[]}`), Expect: "body"},
		{Name: "invalid UTF-8 in an id", Why: "A parser that replaces the byte with U+FFFD reads a different id than one that refuses it.",
			JWS: signRaw(t, p1, rlHeader("p-1"), body(rlNow, `{"jti":"tok-`+"\xff"+`","expires":1800000300}`)), Expect: "body"},
		{Name: "trailing data after the body", Why: "One JSON value, then nothing.",
			JWS: signRaw(t, p1, rlHeader("p-1"), body(rlNow, "")+`{}`), Expect: "body"},
		{Name: "a padded signature", Why: "Unpadded base64url only.",
			JWS: good + "==", Expect: "malformed"},
		{Name: "a signature with non-zero unused bits", Why: "A lenient decoder reads two different files as one signature.",
			JWS: parts[0] + "." + parts[1] + "." + parts[2][:len(parts[2])-1] + string(parts[2][len(parts[2])-1]+1), Expect: "malformed"},
		{Name: "four segments", Why: "Compact serialization is three segments.",
			JWS: good + "." + parts[2], Expect: "malformed"},
		{Name: "a trailing newline", Why: "The carrier writes the body as served, and the producer serves no newline.",
			JWS: good + "\n", Expect: "malformed"},
	}
	one := func(e Revocation) *Snapshot { return &Snapshot{AsOf: rlNow, Revocations: []Revocation{e}} }
	jtiBody := func(jti string) string { return body(rlNow, `{"jti":"`+jti+`","expires":1800000300}`) }
	raw, err := unb64(parts[2])
	if err != nil {
		t.Fatal(err)
	}
	n := elliptic.P256().Params().N
	highS := new(big.Int).Sub(n, new(big.Int).SetBytes(raw[32:]))
	twin := append(append([]byte{}, raw[:32]...), pad(highS.Bytes(), 32)...)
	cases = append(cases,
		revocationCase{Name: "the (r, n-s) twin of a valid signature", Why: "ECDSA's second valid signature over the same bytes. It yields the same list, so a verifier must not refuse it: a Rust verifier that enforces low-S would answer differently.",
			JWS: parts[0] + "." + parts[1] + "." + b64(twin), Expect: "accept", Verified: two},
		revocationCase{Name: "whitespace and members in another order", Why: "JSON whitespace and member order carry no meaning.",
			JWS: signRaw(t, p1, " { \"typ\" : \""+RevocationListTyp+"\" , \"kid\":\"p-1\",\n\"alg\":\"ES256\" } ",
				"\n{ \"revocations\" : [ { \"expires\" : 1800000300 , \"jti\" : \"tok-1\" } ] ,\t\"as_of\":1800000000, \"iss\":\""+rlIssuer+"\" }\r\n"),
			Expect: "accept", Verified: one(Revocation{JTI: "tok-1", Expires: 1800000300})},
		revocationCase{Name: "an escaped surrogate pair", Why: "A whole pair is one character.",
			JWS: signRaw(t, p1, rlHeader("p-1"), jtiBody(`\ud83d\ude00`)), Expect: "accept", Verified: one(Revocation{JTI: "\U0001F600", Expires: 1800000300})},
		revocationCase{Name: "an escaped lone high surrogate", Why: "encoding/json reads it as U+FFFD and serde_json refuses it; refused, so both agree.",
			JWS: signRaw(t, p1, rlHeader("p-1"), jtiBody(`\ud800`)), Expect: "body"},
		revocationCase{Name: "an escaped lone low surrogate", Why: "As above, for the other half.",
			JWS: signRaw(t, p1, rlHeader("p-1"), jtiBody(`a\udc00`)), Expect: "body"},
		revocationCase{Name: "a NUL in a jti", Why: "No control character in a string, escaped or not.",
			JWS: signRaw(t, p1, rlHeader("p-1"), jtiBody(`tok\u0000`)), Expect: "body"},
		revocationCase{Name: "a newline in a jti", Why: "No control character in a string, escaped or not.",
			JWS: signRaw(t, p1, rlHeader("p-1"), jtiBody(`tok\n1`)), Expect: "body"},
		revocationCase{Name: "issued_before written as -0", Why: "Go's integer parser reads -0 as 0 and serde_json reads it as a float; refused, so both agree.",
			JWS: signRaw(t, p1, rlHeader("p-1"), body(rlNow, `{"jti":"tok-1","issued_before":-0,"expires":1800000300}`)), Expect: "body"},
		revocationCase{Name: "as_of written as -0", Why: "As above; a body, not a missing cursor.",
			JWS: signRaw(t, p1, rlHeader("p-1"), `{"iss":"`+rlIssuer+`","as_of":-0,"revocations":[]}`), Expect: "body"},
		revocationCase{Name: "expires at 2^63-1", Why: "The largest whole second a signed 64-bit integer holds.",
			JWS: signRaw(t, p1, rlHeader("p-1"), body(rlNow, `{"jti":"tok-1","expires":9223372036854775807}`)), Expect: "accept",
			Verified: one(Revocation{JTI: "tok-1", Expires: 9223372036854775807})},
		revocationCase{Name: "expires at 2^63", Why: "One past it.",
			JWS: signRaw(t, p1, rlHeader("p-1"), body(rlNow, `{"jti":"tok-1","expires":9223372036854775808}`)), Expect: "body"},
		revocationCase{Name: "an entry with jti twice", Why: "Repeated members are refused inside an entry too.",
			JWS: signRaw(t, p1, rlHeader("p-1"), body(rlNow, `{"jti":"tok-1","jti":"tok-2","expires":1800000300}`)), Expect: "body"},
		revocationCase{Name: "an entry member in another case", Why: "Member names are exact inside an entry too.",
			JWS: signRaw(t, p1, rlHeader("p-1"), body(rlNow, `{"JTI":"tok-1","expires":1800000300}`)), Expect: "body"},
	)
	for i := range cases {
		cases[i].Now = rlNow
	}
	return revocationVectors{
		Source:    revocationVectorsSource,
		WhySource: "The canonical copy lives at the path above. Every other language VENDORS this file byte for byte and is found by this field rather than by a list somebody maintains (estate-gates C14).",
		Comment: "Cross-language vectors for a signed revocation list (GET /v1/revocations.jws on a vouchryx site), which a peer site verifies with the peer key set it already pinned. " +
			"Every verifier (Go: this repository's delegation.VerifyRevocationList; Rust: tokenfuse, when it reads peer lists) MUST answer each case as stated. " +
			"A case is fixed bytes: `jws` is the compact JWS, `now` the verifier's clock in Unix seconds, `issuer` overrides `config.issuer` when present. " +
			"`expect` is `accept` or a refusal named in `outcomes`; `verified` is what an accepted list yields. A refusal yields no list at all. " +
			"The size cap is in `constants` and not a case: a 4 MiB case would make this file unreadable. " +
			"The private keys in `test_only_keys` exist for this table and nothing else, so another language can mint more cases.",
		Outcomes: revocationOutcomes,
		NotHere: []string{
			"too_large: constants.max_bytes, tested in TestAnOversizedListIsRefusedBeforeItIsRead",
			"whether a list older than the one held replaces it: Revocations.Install refuses it (ErrCursorWentBackwards), not the verifier",
		},
		Constants: revocationConstants{
			Typ:         RevocationListTyp,
			MaxSkewSecs: skew,
			MaxBytes:    MaxSnapshotBytes,
		},
		TestOnlyKeys: keys,
		Config:       revocationConfig{Issuer: rlIssuer, JWKS: jwks},
		Cases:        cases,
	}
}

func hs256Forgery(t *testing.T, k testOnlyKey, header, payload string) string {
	t.Helper()
	x, err := unb64(k.X)
	if err != nil {
		t.Fatal(err)
	}
	signing := b64([]byte(header)) + "." + b64([]byte(payload))
	return signing + "." + b64(hmacSHA256(x, signing))
}
