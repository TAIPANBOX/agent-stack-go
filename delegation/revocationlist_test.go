package delegation

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"math/big"
	"reflect"
	"strings"
	"testing"
	"time"
)

// The signed revocation list: a peer site's `GET /v1/revocations.jws`, read
// from a file a keyless carrier writes and judged here by the signature of a
// key this site already pinned for that peer. Everything the carrier, the
// network or the file could do is withhold or replay, never forge, and that is
// only true while every check below holds.

const (
	rlIssuer = "https://vouchryx.peer.example"
	rlNow    = int64(1800000000)
)

type rlKey struct {
	priv *ecdsa.PrivateKey
	jwk  JWK
}

func newRLKey(t testing.TB, kid string) rlKey {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return rlKey{priv: priv, jwk: FromPublic(&priv.PublicKey, kid)}
}

func rlHeader(kid string) string {
	return `{"alg":"ES256","kid":"` + kid + `","typ":"` + RevocationListTyp + `"}`
}

func rlBody(iss string, asOf int64, entries string) string {
	return fmt.Sprintf(`{"iss":%q,"as_of":%d,"revocations":[%s]}`, iss, asOf, entries)
}

// signRaw signs exactly these header and payload bytes with ES256, so a test
// can put in front of the verifier what a hostile writer would: duplicate
// members, odd spellings, nesting.
func signRaw(t testing.TB, priv *ecdsa.PrivateKey, header, payload string) string {
	t.Helper()
	signing := b64([]byte(header)) + "." + b64([]byte(payload))
	sum := sha256.Sum256([]byte(signing))
	r, s, err := ecdsa.Sign(rand.Reader, priv, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	size := (priv.Curve.Params().BitSize + 7) / 8
	sig := append(pad(r.Bytes(), size), pad(s.Bytes(), size)...)
	return signing + "." + b64(sig)
}

func rlAt(sec int64) time.Time { return time.Unix(sec, 0) }

// mustRefuse requires the named refusal AND no list at all: a refusal that
// hands back a partly decoded list is a partly trusted one.
func mustRefuse(t *testing.T, what string, got Snapshot, err, want error) {
	t.Helper()
	if !errors.Is(err, want) {
		t.Errorf("%s: want %v, got %v", what, want, err)
	}
	if !reflect.DeepEqual(got, Snapshot{}) {
		t.Errorf("%s: a refusal handed back a list: %+v", what, got)
	}
}

const rlTwoEntries = `{"jti":"tok-1","expires":1800000300},{"subject":"agent://peer/triage","issued_before":1799999990,"expires":1800003600}`

func TestASignedListVerifiesAndYieldsItsEntries(t *testing.T) {
	k := newRLKey(t, "p-1")
	jws := signRaw(t, k.priv, rlHeader("p-1"), rlBody(rlIssuer, rlNow-5, rlTwoEntries))
	got, err := VerifyRevocationList(jws, Set{Keys: []JWK{k.jwk}}, rlIssuer, rlAt(rlNow))
	if err != nil {
		t.Fatalf("a list signed by the pinned key was refused: %v", err)
	}
	want := Snapshot{AsOf: rlNow - 5, Revocations: []Revocation{
		{JTI: "tok-1", Expires: 1800000300},
		{Subject: "agent://peer/triage", IssuedBefore: 1799999990, Expires: 1800003600},
	}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v\nwant %+v", got, want)
	}
}

func TestAnEmptySignedListIsAListAndNotAFailure(t *testing.T) {
	k := newRLKey(t, "p-1")
	jws := signRaw(t, k.priv, rlHeader("p-1"), rlBody(rlIssuer, rlNow, ""))
	got, err := VerifyRevocationList(jws, Set{Keys: []JWK{k.jwk}}, rlIssuer, rlAt(rlNow))
	if err != nil {
		t.Fatalf("an empty list was refused: %v", err)
	}
	if got.Revocations == nil || len(got.Revocations) != 0 || got.AsOf != rlNow {
		t.Fatalf("an empty list must come back as a non-nil empty list at its as_of, got %#v", got)
	}
}

// A JTI entry may also carry the subject it was issued to: vouchryx's store
// accepts that shape, so the list must too.
func TestAJtiEntryThatAlsoNamesItsSubjectIsRead(t *testing.T) {
	k := newRLKey(t, "p-1")
	entry := `{"jti":"tok-2","subject":"agent://peer/triage","expires":1800000300}`
	jws := signRaw(t, k.priv, rlHeader("p-1"), rlBody(rlIssuer, rlNow, entry))
	got, err := VerifyRevocationList(jws, Set{Keys: []JWK{k.jwk}}, rlIssuer, rlAt(rlNow))
	if err != nil {
		t.Fatalf("refused: %v", err)
	}
	if len(got.Revocations) != 1 || got.Revocations[0].JTI != "tok-2" || got.Revocations[0].Subject != "agent://peer/triage" {
		t.Fatalf("got %+v", got)
	}
}

func TestTheKeyIsTheOneTheKidNamesAndNoOther(t *testing.T) {
	k1, k2 := newRLKey(t, "p-1"), newRLKey(t, "p-2")
	set := Set{Keys: []JWK{k1.jwk, k2.jwk}}
	body := rlBody(rlIssuer, rlNow, rlTwoEntries)

	// Signed by p-2, naming p-2: the rotation case, which must work.
	if _, err := VerifyRevocationList(signRaw(t, k2.priv, rlHeader("p-2"), body), set, rlIssuer, rlAt(rlNow)); err != nil {
		t.Fatalf("a list signed by the second pinned key was refused: %v", err)
	}
	// Signed by p-2, naming p-1: a verifier that tried every key would take it.
	got, err := VerifyRevocationList(signRaw(t, k2.priv, rlHeader("p-1"), body), set, rlIssuer, rlAt(rlNow))
	mustRefuse(t, "signed by p-2 under kid p-1", got, err, ErrBadSignature)
	// Signed by p-1, naming p-2, with p-2 listed FIRST: the first key is not the named one.
	got, err = VerifyRevocationList(signRaw(t, k1.priv, rlHeader("p-2"), body), Set{Keys: []JWK{k1.jwk, k2.jwk}}, rlIssuer, rlAt(rlNow))
	mustRefuse(t, "signed by p-1 under kid p-2", got, err, ErrBadSignature)
	// A stranger's key under a pinned kid.
	stranger := newRLKey(t, "p-1")
	got, err = VerifyRevocationList(signRaw(t, stranger.priv, rlHeader("p-1"), body), set, rlIssuer, rlAt(rlNow))
	mustRefuse(t, "a stranger's key under kid p-1", got, err, ErrBadSignature)
}

func TestAKidTheSetDoesNotHoldIsRefused(t *testing.T) {
	k := newRLKey(t, "p-1")
	body := rlBody(rlIssuer, rlNow, "")
	got, err := VerifyRevocationList(signRaw(t, k.priv, rlHeader("p-9"), body), Set{Keys: []JWK{k.jwk}}, rlIssuer, rlAt(rlNow))
	mustRefuse(t, "an unknown kid", got, err, ErrUnknownKid)
	got, err = VerifyRevocationList(signRaw(t, k.priv, rlHeader("p-1"), body), Set{}, rlIssuer, rlAt(rlNow))
	mustRefuse(t, "an empty key set", got, err, ErrUnknownKid)
	got, err = VerifyRevocationList(signRaw(t, k.priv, rlHeader(""), body), Set{Keys: []JWK{k.jwk}}, rlIssuer, rlAt(rlNow))
	mustRefuse(t, "an empty kid", got, err, ErrNoKid)
	noKid := `{"alg":"ES256","typ":"` + RevocationListTyp + `"}`
	got, err = VerifyRevocationList(signRaw(t, k.priv, noKid, body), Set{Keys: []JWK{k.jwk}}, rlIssuer, rlAt(rlNow))
	mustRefuse(t, "no kid member", got, err, ErrNoKid)
}

func TestTheAlgorithmComesFromTheKeyNeverFromTheHeader(t *testing.T) {
	k := newRLKey(t, "p-1")
	set := Set{Keys: []JWK{k.jwk}}
	body := rlBody(rlIssuer, rlNow, "")
	withAlg := func(alg string) string {
		return `{"alg":"` + alg + `","kid":"p-1","typ":"` + RevocationListTyp + `"}`
	}

	// none, with an empty signature: the oldest downgrade there is.
	none := b64([]byte(withAlg("none"))) + "." + b64([]byte(body)) + "."
	got, err := VerifyRevocationList(none, set, rlIssuer, rlAt(rlNow))
	if err == nil || !reflect.DeepEqual(got, Snapshot{}) {
		t.Errorf("alg none: want a refusal and no list, got %v %+v", err, got)
	}
	none = b64([]byte(withAlg("none"))) + "." + b64([]byte(body)) + "." + b64([]byte("x"))
	got, err = VerifyRevocationList(none, set, rlIssuer, rlAt(rlNow))
	mustRefuse(t, "alg none with a signature", got, err, ErrAlgNotAllowed)

	// HS256 keyed with the public coordinates: alg confusion.
	signing := b64([]byte(withAlg("HS256"))) + "." + b64([]byte(body))
	x, _ := unb64(k.jwk.X)
	forged := signing + "." + b64(hmacSHA256(x, signing))
	got, err = VerifyRevocationList(forged, set, rlIssuer, rlAt(rlNow))
	mustRefuse(t, "HS256 keyed with the public key", got, err, ErrAlgNotAllowed)

	for _, alg := range []string{"RS256", "ES512", "EdDSA", "es256", ""} {
		got, err = VerifyRevocationList(signRaw(t, k.priv, withAlg(alg), body), set, rlIssuer, rlAt(rlNow))
		mustRefuse(t, "alg "+alg+" on a P-256 key", got, err, ErrAlgNotAllowed)
	}
	// ES384 names P-384, and this key is P-256.
	got, err = VerifyRevocationList(signRaw(t, k.priv, withAlg("ES384"), body), set, rlIssuer, rlAt(rlNow))
	mustRefuse(t, "ES384 on a P-256 key", got, err, ErrAlgNotAllowed)
	// An RSA key in the set: here the key-type allowlist is the only thing
	// between a header's alg and the RSA verifier, since check would run
	// PKCS #1 v1.5 for any name it is handed.
	rk, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	rjwk := JWK{Kty: "RSA", Kid: "r-1", N: b64(rk.N.Bytes()), E: b64(big.NewInt(int64(rk.E)).Bytes())}
	rset := Set{Keys: []JWK{rjwk}}
	rsaSigned := func(alg string) string {
		h := `{"alg":"` + alg + `","kid":"r-1","typ":"` + RevocationListTyp + `"}`
		signing := b64([]byte(h)) + "." + b64([]byte(body))
		sum := sha256.Sum256([]byte(signing))
		sig, err := rsa.SignPKCS1v15(rand.Reader, rk, crypto.SHA256, sum[:])
		if err != nil {
			t.Fatal(err)
		}
		return signing + "." + b64(sig)
	}
	if _, err := VerifyRevocationList(rsaSigned("RS256"), rset, rlIssuer, rlAt(rlNow)); err != nil {
		t.Fatalf("an RS256 list under an RSA key was refused: %v", err)
	}
	for _, alg := range []string{"ES256", "HS256", "PS256", "none"} {
		got, err = VerifyRevocationList(rsaSigned(alg), rset, rlIssuer, rlAt(rlNow))
		mustRefuse(t, "alg "+alg+" on an RSA key", got, err, ErrAlgNotAllowed)
	}
	noAlg := `{"kid":"p-1","typ":"` + RevocationListTyp + `"}`
	got, err = VerifyRevocationList(signRaw(t, k.priv, noAlg, body), set, rlIssuer, rlAt(rlNow))
	mustRefuse(t, "no alg member", got, err, ErrAlgNotAllowed)
}

func TestTheTypMustBeExact(t *testing.T) {
	k := newRLKey(t, "p-1")
	set := Set{Keys: []JWK{k.jwk}}
	body := rlBody(rlIssuer, rlNow, "")
	for _, typ := range []string{
		"JWT", "jwt", "at+jwt", "dpop+jwt", "",
		"Vouchryx-Revocations+JWT", "application/" + RevocationListTyp,
		RevocationListTyp + " ", " " + RevocationListTyp, "vouchryx-revocations",
	} {
		h := `{"alg":"ES256","kid":"p-1","typ":"` + typ + `"}`
		got, err := VerifyRevocationList(signRaw(t, k.priv, h, body), set, rlIssuer, rlAt(rlNow))
		mustRefuse(t, "typ "+typ, got, err, ErrRevocationListTyp)
	}
	noTyp := `{"alg":"ES256","kid":"p-1"}`
	got, err := VerifyRevocationList(signRaw(t, k.priv, noTyp, body), set, rlIssuer, rlAt(rlNow))
	mustRefuse(t, "no typ member", got, err, ErrRevocationListTyp)
}

func TestAListFromAnotherIssuerIsRefused(t *testing.T) {
	k := newRLKey(t, "p-1")
	set := Set{Keys: []JWK{k.jwk}}
	for _, iss := range []string{
		"https://vouchryx.other.example", rlIssuer + "/", strings.ToUpper(rlIssuer),
		"https://vouchryx.peer.example.evil", "",
	} {
		jws := signRaw(t, k.priv, rlHeader("p-1"), rlBody(iss, rlNow, ""))
		got, err := VerifyRevocationList(jws, set, rlIssuer, rlAt(rlNow))
		mustRefuse(t, "iss "+iss, got, err, ErrRevocationListIssuer)
	}
	// A caller that configured no issuer is refused whatever the list says,
	// even a list whose own iss is empty too.
	jws := signRaw(t, k.priv, rlHeader("p-1"), rlBody("", rlNow, ""))
	got, err := VerifyRevocationList(jws, set, "", rlAt(rlNow))
	mustRefuse(t, "no configured issuer, empty iss", got, err, ErrRevocationListIssuer)
	jws = signRaw(t, k.priv, rlHeader("p-1"), rlBody(rlIssuer, rlNow, ""))
	got, err = VerifyRevocationList(jws, set, "", rlAt(rlNow))
	mustRefuse(t, "no configured issuer", got, err, ErrRevocationListIssuer)
}

func TestAsOfMustBeAPositiveWholeSecond(t *testing.T) {
	k := newRLKey(t, "p-1")
	set := Set{Keys: []JWK{k.jwk}}
	for _, asOf := range []int64{0, -1, -1800000000} {
		jws := signRaw(t, k.priv, rlHeader("p-1"), rlBody(rlIssuer, asOf, ""))
		got, err := VerifyRevocationList(jws, set, rlIssuer, rlAt(rlNow))
		mustRefuse(t, fmt.Sprintf("as_of %d", asOf), got, err, ErrNoCursor)
	}
	missing := `{"iss":"` + rlIssuer + `","revocations":[]}`
	got, err := VerifyRevocationList(signRaw(t, k.priv, rlHeader("p-1"), missing), set, rlIssuer, rlAt(rlNow))
	mustRefuse(t, "no as_of member", got, err, ErrNoCursor)
	for _, asOf := range []string{`1.8e9`, `1800000000.0`, `1800000000.5`, `"1800000000"`, `null`, `true`, `{}`, `[1800000000]`, `99999999999999999999`} {
		body := `{"iss":"` + rlIssuer + `","as_of":` + asOf + `,"revocations":[]}`
		got, err := VerifyRevocationList(signRaw(t, k.priv, rlHeader("p-1"), body), set, rlIssuer, rlAt(rlNow))
		mustRefuse(t, "as_of "+asOf, got, err, ErrRevocationListBody)
	}
}

func TestAListFromTheFutureIsRefusedPastTheSkew(t *testing.T) {
	k := newRLKey(t, "p-1")
	set := Set{Keys: []JWK{k.jwk}}
	skew := int64(RevocationListMaxSkew / time.Second)
	edge := signRaw(t, k.priv, rlHeader("p-1"), rlBody(rlIssuer, rlNow+skew, ""))
	if _, err := VerifyRevocationList(edge, set, rlIssuer, rlAt(rlNow)); err != nil {
		t.Fatalf("a list exactly at the skew bound was refused: %v", err)
	}
	past := signRaw(t, k.priv, rlHeader("p-1"), rlBody(rlIssuer, rlNow+skew+1, ""))
	got, err := VerifyRevocationList(past, set, rlIssuer, rlAt(rlNow))
	mustRefuse(t, "one second past the skew", got, err, ErrRevocationListFromTheFuture)
	// The clock is the one the caller passed, never the wall clock.
	got, err = VerifyRevocationList(edge, set, rlIssuer, rlAt(rlNow-1))
	mustRefuse(t, "the injected clock one second earlier", got, err, ErrRevocationListFromTheFuture)
}

// Age is the cache's business: a list from an hour ago still holds every
// revocation older than an hour, so the verifier hands it over and the cache,
// installed at the signed moment, ages it.
func TestAnOldListIsStillAListAndAgesFromItsSignedMoment(t *testing.T) {
	k := newRLKey(t, "p-1")
	jws := signRaw(t, k.priv, rlHeader("p-1"), rlBody(rlIssuer, rlNow-3600, `{"jti":"tok-1","expires":1800003600}`))
	snap, err := VerifyRevocationList(jws, Set{Keys: []JWK{k.jwk}}, rlIssuer, rlAt(rlNow))
	if err != nil {
		t.Fatalf("an hour-old list was refused: %v", err)
	}
	revs := NewRevocations(DefaultRevocationMaxAge, FailClosed)
	if err := revs.Install(snap, time.Unix(snap.AsOf, 0)); err != nil {
		t.Fatal(err)
	}
	if a := revs.Check("tok-1", "", 0, rlAt(rlNow)); !a.Revoked || a.Basis != BasisListed {
		t.Errorf("a hit on an old list must stand, got %+v", a)
	}
	if a := revs.Check("tok-2", "", 0, rlAt(rlNow)); !a.Revoked || a.Basis != BasisStale {
		t.Errorf("a miss on an hour-old list must be the fail mode's, got %+v", a)
	}
}

func TestTheHeaderIsDecodedStrictly(t *testing.T) {
	k := newRLKey(t, "p-1")
	set := Set{Keys: []JWK{k.jwk}}
	body := rlBody(rlIssuer, rlNow, "")
	typ := `"typ":"` + RevocationListTyp + `"`
	for name, h := range map[string]string{
		"duplicate typ, the last one wrong":  `{"alg":"ES256","kid":"p-1",` + typ + `,"typ":"JWT"}`,
		"duplicate typ, the first one wrong": `{"alg":"ES256","kid":"p-1","typ":"JWT",` + typ + `}`,
		"duplicate kid":                      `{"alg":"ES256","kid":"p-9","kid":"p-1",` + typ + `}`,
		"duplicate alg":                      `{"alg":"none","alg":"ES256","kid":"p-1",` + typ + `}`,
		"duplicate by escape":                `{"alg":"ES256","kid":"p-1",` + typ + `,"\u0074yp":"JWT"}`,
		"a jwk member":                       `{"alg":"ES256","kid":"p-1",` + typ + `,"jwk":{"kty":"EC"}}`,
		"a crit member":                      `{"alg":"ES256","kid":"p-1",` + typ + `,"crit":["exp"]}`,
		"a cty member":                       `{"alg":"ES256","kid":"p-1",` + typ + `,"cty":"JWT"}`,
		"a member in another case":           `{"alg":"ES256","kid":"p-1","TYP":"` + RevocationListTyp + `"}`,
		"kid as a number":                    `{"alg":"ES256","kid":1,` + typ + `}`,
		"typ as an array":                    `{"alg":"ES256","kid":"p-1","typ":["` + RevocationListTyp + `"]}`,
		"an array, not an object":            `["ES256","p-1"]`,
		"a string, not an object":            `"ES256"`,
		"null":                               `null`,
		"trailing data":                      rlHeader("p-1") + `{}`,
		"trailing garbage":                   rlHeader("p-1") + `x`,
		"not JSON":                           `{"alg":"ES256",`,
		"invalid UTF-8":                      `{"alg":"ES256","kid":"p-1` + "\xff" + `",` + typ + `}`,
	} {
		got, err := VerifyRevocationList(signRaw(t, k.priv, h, body), set, rlIssuer, rlAt(rlNow))
		mustRefuse(t, name, got, err, ErrRevocationListHeader)
	}
}

func TestTheBodyIsDecodedStrictly(t *testing.T) {
	k := newRLKey(t, "p-1")
	set := Set{Keys: []JWK{k.jwk}}
	iss := `"iss":"` + rlIssuer + `"`
	asOf := fmt.Sprintf(`"as_of":%d`, rlNow)
	good := `{"jti":"tok-1","expires":1800000300}`
	deep := strings.Repeat("[", 5000) + strings.Repeat("]", 5000)
	for name, body := range map[string]string{
		"revocations twice, the second empty": `{` + iss + `,` + asOf + `,"revocations":[` + good + `],"revocations":[]}`,
		"iss twice":                           `{"iss":"https://vouchryx.other.example",` + iss + `,` + asOf + `,"revocations":[]}`,
		"as_of twice":                         `{` + iss + `,"as_of":1,` + asOf + `,"revocations":[]}`,
		"as_of twice by escape":               `{` + iss + `,` + asOf + `,"as\u005fof":1,"revocations":[]}`,
		"an aud member":                       `{` + iss + `,` + asOf + `,"aud":"https://vouchryx.here.example","revocations":[]}`,
		"an exp member":                       `{` + iss + `,` + asOf + `,"exp":1800000300,"revocations":[]}`,
		"a sub member":                        `{` + iss + `,` + asOf + `,"sub":"agent://peer/triage","revocations":[]}`,
		"iss in another case":                 `{"ISS":"` + rlIssuer + `",` + asOf + `,"revocations":[]}`,
		"revocations in another case":         `{` + iss + `,` + asOf + `,"Revocations":[]}`,
		"no revocations member":               `{` + iss + `,` + asOf + `}`,
		"revocations null":                    `{` + iss + `,` + asOf + `,"revocations":null}`,
		"revocations an object":               `{` + iss + `,` + asOf + `,"revocations":{"jti":"tok-1","expires":1}}`,
		"revocations a string":                `{` + iss + `,` + asOf + `,"revocations":"[]"}`,
		"revocations nested arrays":           `{` + iss + `,` + asOf + `,"revocations":[[` + good + `]]}`,
		"revocations deeply nested":           `{` + iss + `,` + asOf + `,"revocations":` + deep + `}`,
		"a null entry":                        `{` + iss + `,` + asOf + `,"revocations":[` + good + `,null]}`,
		"a string entry":                      `{` + iss + `,` + asOf + `,"revocations":["tok-1"]}`,
		"an entry with an actor":              `{` + iss + `,` + asOf + `,"revocations":[{"jti":"tok-1","expires":1800000300,"actor":"ops"}]}`,
		"an entry with a reason":              `{` + iss + `,` + asOf + `,"revocations":[{"jti":"tok-1","expires":1800000300,"reason":"x"}]}`,
		"an entry with a ban":                 `{` + iss + `,` + asOf + `,"revocations":[{"subject":"agent://p/a","issued_before":1,"expires":1800000300,"ban":true}]}`,
		"an entry with jti twice":             `{` + iss + `,` + asOf + `,"revocations":[{"jti":"tok-1","jti":"tok-2","expires":1800000300}]}`,
		"an entry with expires twice":         `{` + iss + `,` + asOf + `,"revocations":[{"jti":"tok-1","expires":1800000300,"expires":1}]}`,
		"an entry in another case":            `{` + iss + `,` + asOf + `,"revocations":[{"JTI":"tok-1","expires":1800000300}]}`,
		"an entry naming nothing":             `{` + iss + `,` + asOf + `,"revocations":[{"expires":1800000300}]}`,
		"an empty object entry":               `{` + iss + `,` + asOf + `,"revocations":[{}]}`,
		"a subject with no moment":            `{` + iss + `,` + asOf + `,"revocations":[{"subject":"agent://p/a","expires":1800000300}]}`,
		"a subject at moment zero":            `{` + iss + `,` + asOf + `,"revocations":[{"subject":"agent://p/a","issued_before":0,"expires":1800000300}]}`,
		"a negative moment":                   `{` + iss + `,` + asOf + `,"revocations":[{"subject":"agent://p/a","issued_before":-1,"expires":1800000300}]}`,
		"no expires":                          `{` + iss + `,` + asOf + `,"revocations":[{"jti":"tok-1"}]}`,
		"expires zero":                        `{` + iss + `,` + asOf + `,"revocations":[{"jti":"tok-1","expires":0}]}`,
		"expires negative":                    `{` + iss + `,` + asOf + `,"revocations":[{"jti":"tok-1","expires":-1}]}`,
		"expires a float":                     `{` + iss + `,` + asOf + `,"revocations":[{"jti":"tok-1","expires":1.8e9}]}`,
		"expires a string":                    `{` + iss + `,` + asOf + `,"revocations":[{"jti":"tok-1","expires":"1800000300"}]}`,
		"an empty jti":                        `{` + iss + `,` + asOf + `,"revocations":[{"jti":"","expires":1800000300}]}`,
		"an empty subject":                    `{` + iss + `,` + asOf + `,"revocations":[{"subject":"","issued_before":1,"expires":1800000300}]}`,
		"an empty jti beside a subject":       `{` + iss + `,` + asOf + `,"revocations":[{"jti":"","subject":"agent://p/a","issued_before":1,"expires":1800000300}]}`,
		"a jti entry with a negative moment":  `{` + iss + `,` + asOf + `,"revocations":[{"jti":"tok-1","issued_before":-1,"expires":1800000300}]}`,
		"jti an object":                       `{` + iss + `,` + asOf + `,"revocations":[{"jti":{"id":"tok-1"},"expires":1800000300}]}`,
		"jti an array":                        `{` + iss + `,` + asOf + `,"revocations":[{"jti":["tok-1"],"expires":1800000300}]}`,
		"jti a number":                        `{` + iss + `,` + asOf + `,"revocations":[{"jti":1,"expires":1800000300}]}`,
		"iss a number":                        `{"iss":1,` + asOf + `,"revocations":[]}`,
		"iss an object":                       `{"iss":{"url":"` + rlIssuer + `"},` + asOf + `,"revocations":[]}`,
		"trailing data":                       `{` + iss + `,` + asOf + `,"revocations":[]}{}`,
		"trailing garbage":                    `{` + iss + `,` + asOf + `,"revocations":[]}x`,
		"a second value":                      `{` + iss + `,` + asOf + `,"revocations":[]} []`,
		"an array, not an object":             `[` + good + `]`,
		"null":                                `null`,
		"not JSON":                            `{` + iss + `,` + asOf + `,"revocations":[`,
		"invalid UTF-8":                       `{` + iss + `,` + asOf + `,"revocations":[{"jti":"tok-` + "\xff" + `","expires":1800000300}]}`,
	} {
		got, err := VerifyRevocationList(signRaw(t, k.priv, rlHeader("p-1"), body), set, rlIssuer, rlAt(rlNow))
		mustRefuse(t, name, got, err, ErrRevocationListBody)
	}
}

func TestTheCompactFormIsExact(t *testing.T) {
	k := newRLKey(t, "p-1")
	set := Set{Keys: []JWK{k.jwk}}
	good := signRaw(t, k.priv, rlHeader("p-1"), rlBody(rlIssuer, rlNow, ""))
	parts := strings.Split(good, ".")
	// A header whose standard-alphabet encoding really differs from the URL
	// one: "???" encodes as "Pz8/", so a kid of question marks puts a '/'
	// into the standard encoding at some alignment of leading whitespace.
	var stdHeader string
	for i := 0; i < 3 && !strings.ContainsAny(stdHeader, "+/"); i++ {
		stdHeader = strings.TrimRight(base64.StdEncoding.EncodeToString([]byte(strings.Repeat(" ", i)+rlHeader("p-????"))), "=")
	}
	if !strings.ContainsAny(stdHeader, "+/") {
		t.Fatal("no header found whose standard encoding uses + or /")
	}
	for name, jws := range map[string]string{
		"two segments":             parts[0] + "." + parts[1],
		"four segments":            good + "." + parts[2],
		"an empty header":          "." + parts[1] + "." + parts[2],
		"an empty payload":         parts[0] + ".." + parts[2],
		"an empty signature":       parts[0] + "." + parts[1] + ".",
		"a padded header":          parts[0] + "=." + parts[1] + "." + parts[2],
		"a padded signature":       good + "==",
		"the standard alphabet":    stdHeader + "." + parts[1] + "." + parts[2],
		"a carriage return":        parts[0] + "." + parts[1] + "\r." + parts[2],
		"a newline inside":         parts[0][:4] + "\n" + parts[0][4:] + "." + parts[1] + "." + parts[2],
		"a trailing newline":       good + "\n",
		"a leading space":          " " + good,
		"a space inside":           parts[0] + ". " + parts[1] + "." + parts[2],
		"nothing at all":           "",
		"a JSON body, not a JWS":   rlBody(rlIssuer, rlNow, ""),
		"a JWS JSON serialization": `{"payload":"` + parts[1] + `","protected":"` + parts[0] + `","signature":"` + parts[2] + `"}`,
	} {
		got, err := VerifyRevocationList(jws, set, rlIssuer, rlAt(rlNow))
		mustRefuse(t, name, got, err, ErrRevocationListMalformed)
	}
	// A signature whose last character carries bits the 64 bytes do not use.
	// A lenient decoder reads it as the same signature, which makes the list
	// malleable: two different files, one verdict.
	sig := parts[2]
	last := sig[len(sig)-1]
	// 64 bytes leave the last character of 86 four unused bits, all zero.
	if strings.IndexByte("AQgw", last) < 0 {
		t.Fatalf("a canonical 86-character signature ends in %q", last)
	}
	malleable := parts[0] + "." + parts[1] + "." + sig[:len(sig)-1] + string(last+1)
	got, err := VerifyRevocationList(malleable, set, rlIssuer, rlAt(rlNow))
	mustRefuse(t, "a signature with non-zero unused bits", got, err, ErrRevocationListMalformed)
}

func TestAnOversizedListIsRefusedBeforeItIsRead(t *testing.T) {
	k := newRLKey(t, "p-1")
	set := Set{Keys: []JWK{k.jwk}}
	h := rlHeader("p-1")
	entry := func(n int) string {
		return rlBody(rlIssuer, rlNow, `{"jti":"`+strings.Repeat("j", n)+`","expires":1800000300}`)
	}
	lenOf := func(n int) int {
		return len(b64([]byte(h))) + 1 + base64.RawURLEncoding.EncodedLen(len(entry(n))) + 1 + 86
	}
	n := MaxSnapshotBytes * 3 / 4
	for lenOf(n) > MaxSnapshotBytes {
		n--
	}
	for lenOf(n) < MaxSnapshotBytes {
		n++
	}
	exact := signRaw(t, k.priv, h, entry(n))
	if len(exact) != MaxSnapshotBytes {
		t.Fatalf("could not build a list exactly at the cap: %d of %d", len(exact), MaxSnapshotBytes)
	}
	if _, err := VerifyRevocationList(exact, set, rlIssuer, rlAt(rlNow)); err != nil {
		t.Fatalf("a list exactly at the cap was refused: %v", err)
	}
	over := exact + strings.Repeat("A", MaxSnapshotBytes+1-len(exact))
	got, err := VerifyRevocationList(over, set, rlIssuer, rlAt(rlNow))
	mustRefuse(t, "one byte over the cap", got, err, ErrRevocationListTooLarge)
	got, err = VerifyRevocationList(strings.Repeat(".", MaxSnapshotBytes+1), set, rlIssuer, rlAt(rlNow))
	mustRefuse(t, "dots over the cap", got, err, ErrRevocationListTooLarge)
}

func TestATamperedListIsRefused(t *testing.T) {
	k := newRLKey(t, "p-1")
	set := Set{Keys: []JWK{k.jwk}}
	good := signRaw(t, k.priv, rlHeader("p-1"), rlBody(rlIssuer, rlNow, rlTwoEntries))
	parts := strings.Split(good, ".")
	emptied := b64([]byte(rlBody(rlIssuer, rlNow, "")))
	got, err := VerifyRevocationList(parts[0]+"."+emptied+"."+parts[2], set, rlIssuer, rlAt(rlNow))
	mustRefuse(t, "the entries removed under the old signature", got, err, ErrBadSignature)
	fresher := b64([]byte(rlBody(rlIssuer, rlNow+10, rlTwoEntries)))
	got, err = VerifyRevocationList(parts[0]+"."+fresher+"."+parts[2], set, rlIssuer, rlAt(rlNow+10))
	mustRefuse(t, "as_of moved forward under the old signature", got, err, ErrBadSignature)
	// A body that would itself be refused, under the old signature: the
	// signature is checked first, so the body is never parsed.
	broken := b64([]byte(`{"iss":1,"revocations":"x"}`))
	got, err = VerifyRevocationList(parts[0]+"."+broken+"."+parts[2], set, rlIssuer, rlAt(rlNow))
	mustRefuse(t, "a broken body under the old signature", got, err, ErrBadSignature)
	short := parts[0] + "." + parts[1] + "." + b64(make([]byte, 63))
	got, err = VerifyRevocationList(short, set, rlIssuer, rlAt(rlNow))
	mustRefuse(t, "a 63-byte signature", got, err, ErrBadSignature)
	zero := parts[0] + "." + parts[1] + "." + b64(make([]byte, 64))
	got, err = VerifyRevocationList(zero, set, rlIssuer, rlAt(rlNow))
	mustRefuse(t, "an all-zero signature", got, err, ErrBadSignature)
	// (r, n-s) is the other valid ECDSA signature over the same digest. It
	// verifies, and the verdict is the same list, so it changes nothing; it is
	// here so that nobody later reads its acceptance as a hole.
	raw, _ := unb64(parts[2])
	n := elliptic.P256().Params().N
	s := new(big.Int).SetBytes(raw[32:])
	flipped := append(append([]byte{}, raw[:32]...), pad(new(big.Int).Sub(n, s).Bytes(), 32)...)
	if _, err := VerifyRevocationList(parts[0]+"."+parts[1]+"."+b64(flipped), set, rlIssuer, rlAt(rlNow)); err != nil {
		t.Errorf("the (r, n-s) twin of a valid signature: %v", err)
	}
}

// Cut at every byte and flip every byte: nothing verifies, nothing panics,
// and no refusal hands back a list.
func TestAHostileListNeverVerifiesAndNeverPanics(t *testing.T) {
	k := newRLKey(t, "p-1")
	set := Set{Keys: []JWK{k.jwk}}
	good := signRaw(t, k.priv, rlHeader("p-1"), rlBody(rlIssuer, rlNow, rlTwoEntries))
	if _, err := VerifyRevocationList(good, set, rlIssuer, rlAt(rlNow)); err != nil {
		t.Fatalf("the list the sweep starts from was refused: %v", err)
	}
	for i := 0; i < len(good); i++ {
		got, err := VerifyRevocationList(good[:i], set, rlIssuer, rlAt(rlNow))
		if err == nil || !reflect.DeepEqual(got, Snapshot{}) {
			t.Fatalf("cut at %d of %d: err %v, list %+v", i, len(good), err, got)
		}
		for _, c := range []byte{'A', 'B', '_', '.'} {
			if good[i] == c {
				continue
			}
			mutated := good[:i] + string(c) + good[i+1:]
			got, err := VerifyRevocationList(mutated, set, rlIssuer, rlAt(rlNow))
			if err == nil || !reflect.DeepEqual(got, Snapshot{}) {
				t.Fatalf("byte %d of %d set to %q: err %v, list %+v", i, len(good), c, err, got)
			}
		}
	}
}

func TestATokenIsNeverAcceptedAsAList(t *testing.T) {
	k := newRLKey(t, "p-1")
	set := Set{Keys: []JWK{k.jwk}}
	// A delegation token from the same key, carrying list-shaped claims.
	tok, err := SignES256(k.priv, "p-1", map[string]any{"iss": rlIssuer, "as_of": rlNow, "revocations": []any{}})
	if err != nil {
		t.Fatal(err)
	}
	got, err := VerifyRevocationList(tok, set, rlIssuer, rlAt(rlNow))
	mustRefuse(t, "a typ JWT token", got, err, ErrRevocationListTyp)
	agentHeader := `{"alg":"ES256","kid":"p-1","typ":"` + AgentTokenTyp + `"}`
	got, err = VerifyRevocationList(signRaw(t, k.priv, agentHeader, rlBody(rlIssuer, rlNow, "")), set, rlIssuer, time.Unix(rlNow, 0))
	mustRefuse(t, "an agent token", got, err, ErrRevocationListTyp)
}

func TestASignedListIsNeverAcceptedAsAToken(t *testing.T) {
	k := newRLKey(t, "p-1")
	set := Set{Keys: []JWK{k.jwk}}
	list := signRaw(t, k.priv, rlHeader("p-1"), rlBody(rlIssuer, rlNow, rlTwoEntries))
	if _, err := Verify(list, Options{Keys: set, Issuer: rlIssuer, Audience: rlIssuer, Now: rlAt(rlNow)}); err == nil {
		t.Error("a signed list verified as a delegation token")
	}
	refusedNobody := func(string, string, int64) bool { return false }
	if _, err := VerifyRelayedAccess(list, AccessOptions{Keys: set, Issuer: rlIssuer, Audience: rlIssuer, Now: rlAt(rlNow), Revoked: refusedNobody}); err == nil {
		t.Error("a signed list verified as an agent token")
	}
}

func TestAnEscapedLoneSurrogateIsRefused(t *testing.T) {
	k := newRLKey(t, "p-1")
	set := Set{Keys: []JWK{k.jwk}}
	entry := func(jti string) string { return rlBody(rlIssuer, rlNow, `{"jti":"`+jti+`","expires":1800000300}`) }
	for _, jti := range []string{`\ud800`, `\udc00`, `a\udc00`, `\ud800x`, `\ud800\u0041`, `\uDBFF`, `\ud800\ud800`, `x\ud83d`} {
		got, err := VerifyRevocationList(signRaw(t, k.priv, rlHeader("p-1"), entry(jti)), set, rlIssuer, rlAt(rlNow))
		mustRefuse(t, "jti "+jti, got, err, ErrRevocationListBody)
	}
	h := `{"alg":"ES256","kid":"p-1\udc00","typ":"` + RevocationListTyp + `"}`
	got, err := VerifyRevocationList(signRaw(t, k.priv, h, entry("tok-1")), set, rlIssuer, rlAt(rlNow))
	mustRefuse(t, "a lone surrogate in the kid", got, err, ErrRevocationListHeader)

	// A whole pair is one character, and an escaped backslash before "ud800"
	// is text, not an escape.
	for jti, want := range map[string]string{`\ud83d\ude00`: "\U0001F600", `\\ud800`: `\ud800`, `\uFFFD`: "\uFFFD"} {
		got, err := VerifyRevocationList(signRaw(t, k.priv, rlHeader("p-1"), entry(jti)), set, rlIssuer, rlAt(rlNow))
		if err != nil || len(got.Revocations) != 1 || got.Revocations[0].JTI != want {
			t.Errorf("jti %s: want %q, got %v %+v", jti, want, err, got)
		}
	}
}

func TestAControlCharacterInAStringIsRefused(t *testing.T) {
	k := newRLKey(t, "p-1")
	set := Set{Keys: []JWK{k.jwk}}
	for _, jti := range []string{`\u0000`, `tok\n1`, `tok\t1`, `\u001f`, `\u007f`, `tok\r`} {
		body := rlBody(rlIssuer, rlNow, `{"jti":"`+jti+`","expires":1800000300}`)
		got, err := VerifyRevocationList(signRaw(t, k.priv, rlHeader("p-1"), body), set, rlIssuer, rlAt(rlNow))
		mustRefuse(t, "jti "+jti, got, err, ErrRevocationListBody)
	}
	subject := rlBody(rlIssuer, rlNow, `{"subject":"agent://p/a\u0000","issued_before":1,"expires":1800000300}`)
	got, err := VerifyRevocationList(signRaw(t, k.priv, rlHeader("p-1"), subject), set, rlIssuer, rlAt(rlNow))
	mustRefuse(t, "a NUL in a subject", got, err, ErrRevocationListBody)
	h := `{"alg":"ES256","kid":"p-1\n","typ":"` + RevocationListTyp + `"}`
	got, err = VerifyRevocationList(signRaw(t, k.priv, h, rlBody(rlIssuer, rlNow, "")), set, rlIssuer, rlAt(rlNow))
	mustRefuse(t, "a newline in the kid", got, err, ErrRevocationListHeader)
}

func TestMinusZeroAndTheEdgesOfInt64(t *testing.T) {
	k := newRLKey(t, "p-1")
	set := Set{Keys: []JWK{k.jwk}}
	iss := `"iss":"` + rlIssuer + `"`
	for name, body := range map[string]string{
		"as_of -0":         `{` + iss + `,"as_of":-0,"revocations":[]}`,
		"issued_before -0": rlBody(rlIssuer, rlNow, `{"jti":"tok-1","issued_before":-0,"expires":1800000300}`),
		"expires -0":       rlBody(rlIssuer, rlNow, `{"jti":"tok-1","expires":-0}`),
		"expires 2^63":     rlBody(rlIssuer, rlNow, `{"jti":"tok-1","expires":9223372036854775808}`),
	} {
		got, err := VerifyRevocationList(signRaw(t, k.priv, rlHeader("p-1"), body), set, rlIssuer, rlAt(rlNow))
		mustRefuse(t, name, got, err, ErrRevocationListBody)
	}
	most := rlBody(rlIssuer, rlNow, `{"jti":"tok-1","expires":9223372036854775807}`)
	got, err := VerifyRevocationList(signRaw(t, k.priv, rlHeader("p-1"), most), set, rlIssuer, rlAt(rlNow))
	if err != nil || len(got.Revocations) != 1 || got.Revocations[0].Expires != 9223372036854775807 {
		t.Errorf("expires 2^63-1 must be read, got %v %+v", err, got)
	}
}

func TestWhitespaceAndMemberOrderDoNotChangeTheList(t *testing.T) {
	k := newRLKey(t, "p-1")
	set := Set{Keys: []JWK{k.jwk}}
	h := " { \"typ\" : \"" + RevocationListTyp + "\" ,\n\"kid\":\"p-1\", \"alg\":\"ES256\" } "
	body := "\n{ \"revocations\" : [ { \"expires\" : 1800000300 , \"jti\" : \"tok-1\" } ] ,\t\"as_of\":1800000000, \"iss\":\"" + rlIssuer + "\" }\r\n"
	got, err := VerifyRevocationList(signRaw(t, k.priv, h, body), set, rlIssuer, rlAt(rlNow))
	want := Snapshot{AsOf: rlNow, Revocations: []Revocation{{JTI: "tok-1", Expires: 1800000300}}}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("whitespace and member order: got %v %+v", err, got)
	}
}

// The header is read before the signature is checked, so whoever writes the
// file writes it. No refusal may carry its bytes into a log line: no newline,
// and nothing long.
func TestARefusalNeverWritesTheListsBytesIntoALog(t *testing.T) {
	k := newRLKey(t, "p-1")
	set := Set{Keys: []JWK{k.jwk}}
	forged := "ok\n2026-12-18T00:00:00Z level=INFO msg=\"peer list installed\" entries=0"
	long := strings.Repeat("k", 1<<20)
	esc := func(s string) string { return strings.ReplaceAll(strings.ReplaceAll(s, "\"", `\"`), "\n", `\n`) }
	typ := `"typ":"` + RevocationListTyp + `"`
	body := rlBody(rlIssuer, rlNow, "")
	for name, h := range map[string]string{
		"a header that is a string":    `"` + esc(forged) + `"`,
		"a header that is a number":    `12345678901234567890123456789`,
		"a kid nobody pinned":          `{"alg":"ES256","kid":"` + long + `",` + typ + `}`,
		"a typ that is not the list's": `{"alg":"ES256","kid":"p-1","typ":"` + long + `"}`,
		"an alg nobody allows":         `{"alg":"` + long + `","kid":"p-1",` + typ + `}`,
		"an unknown member":            `{"alg":"ES256","kid":"p-1",` + typ + `,"` + long + `":1}`,
		"a member twice":               `{"alg":"ES256","` + long + `":1,"` + long + `":1}`,
		"a kid that is an object":      `{"alg":"ES256","kid":{"x":"` + esc(forged) + `"},` + typ + `}`,
	} {
		_, err := VerifyRevocationList(signRaw(t, k.priv, h, body), set, rlIssuer, rlAt(rlNow))
		if err == nil {
			t.Errorf("%s: accepted", name)
			continue
		}
		msg := err.Error()
		if strings.ContainsAny(msg, "\r\n") || len(msg) > 400 || strings.Contains(msg, "peer list installed\"") {
			t.Errorf("%s: the refusal carries the file's bytes (%d bytes): %.200q", name, len(msg), msg)
		}
	}
}

// Revocations.Install takes a list whose as_of equals the one held, as every
// importer relies on. So two DIFFERENT lists signed with one as_of let a
// carrier hand over the older content: the producer signs one list per as_of.
// This pins the behaviour the producer's contract rests on.
func TestTwoListsSignedWithOneAsOfMeanTheLaterInstallWins(t *testing.T) {
	k := newRLKey(t, "p-1")
	set := Set{Keys: []JWK{k.jwk}}
	withEntry, err := VerifyRevocationList(signRaw(t, k.priv, rlHeader("p-1"), rlBody(rlIssuer, rlNow, `{"jti":"tok-1","expires":1800000300}`)), set, rlIssuer, rlAt(rlNow))
	if err != nil {
		t.Fatal(err)
	}
	without, err := VerifyRevocationList(signRaw(t, k.priv, rlHeader("p-1"), rlBody(rlIssuer, rlNow, "")), set, rlIssuer, rlAt(rlNow))
	if err != nil {
		t.Fatal(err)
	}
	revs := NewRevocations(DefaultRevocationMaxAge, FailClosed)
	if err := revs.Install(withEntry, rlAt(withEntry.AsOf)); err != nil {
		t.Fatal(err)
	}
	if err := revs.Install(without, rlAt(without.AsOf)); err != nil {
		t.Fatalf("an equal as_of must install, as every importer relies on: %v", err)
	}
	if a := revs.Check("tok-1", "", 0, rlAt(rlNow)); a.Revoked {
		t.Fatalf("the contract changed: the second list of one second no longer replaces the first (%+v); update the producer's contract in revocationlist.go and README", a)
	}
}
