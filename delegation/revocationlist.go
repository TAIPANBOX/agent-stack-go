package delegation

// The signed revocation list: a peer site's `GET /v1/revocations.jws`.
//
// # Why a signature, and why this site reads it from a file
//
// A site that accepts a peer's agents has to know what the peer revoked. The
// unsigned `/v1/revocations` is trusted on the channel it arrives by, which is
// fine inside one site and wrong across two: whoever is on the path serves a
// fresh `as_of` with the entries removed, and that is fail OPEN. So the peer
// signs the list with the key this site already pinned for the peer's
// assertions, a carrier that holds no key writes it to a file, and this
// function decides. The carrier, the network and the file can then withhold a
// list (it ages into the fail mode) or replay an older one (refused as
// backwards by [Revocations.Install], or aged by its own signed moment). None of
// them can remove an entry, on one condition the producer has to keep.
// Whoever can forge the list can already forge an assertion, so the list adds
// no trust the site had not already given.
//
// # The producer's half: one list per as_of
//
// [Revocations.Install] takes a list whose `as_of` EQUALS the one held and
// replaces it, because `as_of` is a Unix second and a door polling the
// unsigned list faster than 1 Hz must not be refused (pinned by
// TestACursorThatDidNotMoveIsAcceptedBecauseASecondIsACoarseClock, and shared
// by every importer). So if a producer ever signs two DIFFERENT lists with one
// `as_of`, a carrier holding both can hand over the one without the newer
// entry, and it installs. The contract is the producer's: a list that differs
// from one already signed carries a later `as_of` (for example
// max(now, last signed + 1)), so two signed lists with one moment are always
// the same list. vouchryx's signed route is where that holds.
//
// # Strict where [ParseSnapshot] is lenient, on purpose
//
// [ParseSnapshot] reads the unsigned list and tolerates what it does not know,
// because the doors poll it inside one site and a new member must not make
// every consumer a release blocker. This reads a list across a trust boundary,
// and a second language reads the same bytes (the two run one shared table of
// cases, kept beside the tests). Two parsers agree on a body only when
// neither has a choice to make, so this one makes none:
//
//   - a member repeated is refused, never resolved: encoding/json keeps the
//     last, other parsers keep the first, and `"revocations":[...],"revocations":[]`
//     is an empty list to one and a full one to the other;
//   - member names are exact: encoding/json matches them case-insensitively,
//     so `"ISS"` would be read as `iss` here and as nothing elsewhere;
//   - a member this list does not carry is refused, which is also the only
//     audience check a list needs: it names no audience, so a signed object
//     carrying `aud`, `sub` or `exp` is a token, not a list;
//   - numbers are base-10 integers and `-0` is not one, strings are strings,
//     nothing is nested where a scalar belongs, nothing follows the one JSON
//     value;
//   - text is valid Unicode: no invalid UTF-8 byte and no escaped half of a
//     surrogate pair (`"\ud800"`), both of which encoding/json replaces with
//     U+FFFD silently where serde_json refuses them, so three different ids
//     would read as one here; and no control character in a string, escaped or
//     not;
//   - base64url is unpadded and canonical, so each segment has one spelling.
//     That is a property of the ENCODING and not of the signature: ECDSA's
//     (r, n-s) is a second valid signature over the same bytes, verifies, and
//     yields the same list, which is why nothing here depends on the bytes of
//     the JWS beyond what it says.
//
// # What a refusal says
//
// The header is read before the signature is checked, so whoever writes the
// file writes it, the keyless carrier included. No refusal prints a value from
// the list as it stands: a token is named by its kind, and a string is quoted
// with %q and cut to [maxLoggedBytes], so a refusal is one short line however
// hostile the file.
//
// # What a refusal hands back
//
// Nothing. Every refusal returns the zero [Snapshot] with an error naming the
// check that failed, so a caller can log which one and has no partly decoded
// list to be tempted by.

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// RevocationListTyp is the JOSE `typ` of a signed revocation list, compared
// exactly: not case-folded and not with an `application/` prefix, because the
// one producer writes this one spelling and a second spelling is a second
// parser's decision.
const RevocationListTyp = "vouchryx-revocations+jwt"

// RevocationListMaxSkew is how far ahead of the verifier's clock a list's
// `as_of` may be. A list from the future would read fresh for longer than it
// is, since the cache ages it from its signed moment. Thirty seconds is the
// leeway the estate already allows a token's `iat` ([AgentTokenLeeway]).
const RevocationListMaxSkew = 30 * time.Second

// Refusals [VerifyRevocationList] can give, beside [ErrNoKid], [ErrUnknownKid],
// [ErrAlgNotAllowed], [ErrBadSignature] and [ErrNoCursor], which mean here what
// they mean for a token. Each failure is exactly one of these, wrapped with
// detail for a log line.
var (
	// ErrRevocationListTooLarge: the compact JWS is longer than
	// [MaxSnapshotBytes]. Refused before a byte of it is decoded.
	ErrRevocationListTooLarge = errors.New("delegation: the signed revocation list is over the size cap")
	// ErrRevocationListMalformed: not exactly three non-empty segments of
	// unpadded, canonical base64url.
	ErrRevocationListMalformed = errors.New("delegation: the signed revocation list is not a compact JWS")
	// ErrRevocationListHeader: the header is not a JSON object holding alg,
	// kid and typ only, each once and each a string.
	ErrRevocationListHeader = errors.New("delegation: the signed revocation list's header is not the one a list carries")
	// ErrRevocationListTyp: typ is absent or not exactly [RevocationListTyp].
	ErrRevocationListTyp = errors.New("delegation: the signed revocation list's typ is not " + RevocationListTyp)
	// ErrRevocationListBody: the payload is not exactly a revocation list.
	ErrRevocationListBody = errors.New("delegation: the signed revocation list's body is not a revocation list")
	// ErrRevocationListIssuer: iss is not exactly the issuer asked for, or the
	// caller asked for none.
	ErrRevocationListIssuer = errors.New("delegation: the signed revocation list was not issued by the expected issuer")
	// ErrRevocationListFromTheFuture: as_of is more than
	// [RevocationListMaxSkew] ahead of the verifier's clock.
	ErrRevocationListFromTheFuture = errors.New("delegation: the signed revocation list describes a moment too far ahead of this clock")
)

// VerifyRevocationList verifies a peer's signed revocation list and returns it
// as a [Snapshot], or refuses it whole.
//
// keys is the peer's key set this site already holds; issuer is the peer's
// exact issuer; now is the verifier's clock, used for the future bound only.
// The list is checked in this order: its size, its compact form, its header,
// its typ, the key its kid names (and no other), an algorithm that key's type
// and curve permit (never the header's choice), the signature, the body, the
// issuer, and the moment.
//
// An old list is NOT refused. A list signed an hour ago still holds every
// revocation older than an hour, so it is handed over and its age is the
// cache's business: install it at its signed moment,
//
//	revs.Install(snap, time.Unix(snap.AsOf, 0))
//
// so it ages from when the peer signed it rather than from when a carrier
// delivered it, and a list older than the one held is refused there
// ([ErrCursorWentBackwards]). A list with the SAME `as_of` replaces the one
// held, which is safe only while the producer signs one list per `as_of`
// (see the comment at the top of this file).
func VerifyRevocationList(jws string, keys Set, issuer string, now time.Time) (Snapshot, error) {
	if len(jws) > MaxSnapshotBytes {
		return Snapshot{}, fmt.Errorf("%w: %d bytes, the cap is %d", ErrRevocationListTooLarge, len(jws), MaxSnapshotBytes)
	}
	// Before the split and before any decoder: encoding/base64 skips '\r' and
	// '\n' wherever they appear, even in Strict mode, so a decoder alone would
	// read a list with a newline in it as the list without one.
	for i := 0; i < len(jws); i++ {
		if !isB64URLOrDot(jws[i]) {
			return Snapshot{}, fmt.Errorf("%w: byte %d is outside the base64url alphabet", ErrRevocationListMalformed, i)
		}
	}
	parts := strings.Split(jws, ".")
	if len(parts) != 3 {
		return Snapshot{}, fmt.Errorf("%w: %d segments", ErrRevocationListMalformed, len(parts))
	}
	var seg [3][]byte
	for i, p := range parts {
		b, err := canonicalB64.DecodeString(p)
		if err != nil || len(b) == 0 {
			return Snapshot{}, fmt.Errorf("%w: segment %d is not canonical unpadded base64url", ErrRevocationListMalformed, i+1)
		}
		seg[i] = b
	}

	h, err := decodeListHeader(seg[0])
	if err != nil {
		return Snapshot{}, fmt.Errorf("%w: %v", ErrRevocationListHeader, err)
	}
	if h.typ != RevocationListTyp {
		return Snapshot{}, fmt.Errorf("%w: got %q", ErrRevocationListTyp, clip(h.typ))
	}
	if h.kid == "" {
		return Snapshot{}, ErrNoKid
	}
	key, ok := keys.Find(h.kid)
	if !ok {
		return Snapshot{}, fmt.Errorf("%w: %q", ErrUnknownKid, clip(h.kid))
	}
	// THE DEFENCE, as for a token: the algorithm comes from the key's type,
	// and check bounds the curve the name promises.
	if !allowed(key.Kty, h.alg) {
		return Snapshot{}, fmt.Errorf("%w: %q for a %s key", ErrAlgNotAllowed, clip(h.alg), key.Kty)
	}
	if err := check(key, h.alg, []byte(parts[0]+"."+parts[1]), seg[2]); err != nil {
		return Snapshot{}, err
	}

	snap, iss, err := decodeListBody(seg[1])
	if err != nil {
		return Snapshot{}, fmt.Errorf("%w: %v", ErrRevocationListBody, err)
	}
	if issuer == "" {
		return Snapshot{}, fmt.Errorf("%w: no issuer was configured, so no list is anybody's", ErrRevocationListIssuer)
	}
	if iss != issuer {
		return Snapshot{}, fmt.Errorf("%w: got %q, want %q", ErrRevocationListIssuer, clip(iss), clip(issuer))
	}
	if snap.AsOf <= 0 {
		return Snapshot{}, ErrNoCursor
	}
	if snap.AsOf > now.Unix()+int64(RevocationListMaxSkew/time.Second) {
		return Snapshot{}, fmt.Errorf("%w: as_of %d, clock %d", ErrRevocationListFromTheFuture, snap.AsOf, now.Unix())
	}
	return snap, nil
}

func isB64URLOrDot(c byte) bool {
	return c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.'
}

// canonicalB64 refuses padding and spare bits set in the last character.
var canonicalB64 = base64.RawURLEncoding.Strict()

type listHeader struct{ alg, kid, typ string }

func decodeListHeader(raw []byte) (listHeader, error) {
	var h listHeader
	dec, err := strictDecoder(raw)
	if err != nil {
		return h, err
	}
	err = readObject(dec, func(name string) error {
		var dst *string
		switch name {
		case "alg":
			dst = &h.alg
		case "kid":
			dst = &h.kid
		case "typ":
			dst = &h.typ
		default:
			return fmt.Errorf("member %q is not one a list's header carries", clip(name))
		}
		s, err := readString(dec)
		*dst = s
		return err
	})
	if err != nil {
		return listHeader{}, err
	}
	return h, endOfValue(dec)
}

// decodeListBody reads the payload: `iss`, `as_of` and `revocations`, and in
// each entry the public fields vouchryx serves (`revoke.PublicEntry`).
// `as_of` may be absent here; the caller refuses that as ErrNoCursor, which is
// what it is.
func decodeListBody(raw []byte) (Snapshot, string, error) {
	var (
		snap    Snapshot
		iss     string
		sawList bool
	)
	dec, err := strictDecoder(raw)
	if err != nil {
		return Snapshot{}, "", err
	}
	err = readObject(dec, func(name string) error {
		var err error
		switch name {
		case "iss":
			iss, err = readString(dec)
		case "as_of":
			snap.AsOf, err = readInt(dec)
		case "revocations":
			sawList = true
			snap.Revocations, err = readEntries(dec)
		default:
			err = fmt.Errorf("member %q is not one a revocation list carries", clip(name))
		}
		return err
	})
	if err != nil {
		return Snapshot{}, "", err
	}
	if err := endOfValue(dec); err != nil {
		return Snapshot{}, "", err
	}
	if !sawList {
		return Snapshot{}, "", errors.New("no revocations member, and a missing list is not an empty one")
	}
	return snap, iss, nil
}

func readEntries(dec *json.Decoder) ([]Revocation, error) {
	if err := expectDelim(dec, '['); err != nil {
		return nil, fmt.Errorf("revocations: %w", err)
	}
	list := []Revocation{}
	for dec.More() {
		e, err := readEntry(dec)
		if err != nil {
			return nil, fmt.Errorf("revocations entry %d: %w", len(list)+1, err)
		}
		list = append(list, e)
	}
	if err := expectDelim(dec, ']'); err != nil {
		return nil, err
	}
	return list, nil
}

func readEntry(dec *json.Decoder) (Revocation, error) {
	var e Revocation
	err := readObject(dec, func(name string) error {
		var err error
		switch name {
		case "jti":
			e.JTI, err = readNonEmptyString(dec)
		case "subject":
			e.Subject, err = readNonEmptyString(dec)
		case "issued_before":
			e.IssuedBefore, err = readInt(dec)
		case "expires":
			e.Expires, err = readInt(dec)
		default:
			err = fmt.Errorf("member %q is not one a public entry carries", clip(name))
		}
		return err
	})
	if err != nil {
		return Revocation{}, err
	}
	// The shapes vouchryx's store accepts (revoke.whole): a token, or a
	// subject with its moment, and an expiry either way. Anything else is not
	// the producer's, and an entry that names nothing matches nothing.
	switch {
	case e.Expires <= 0:
		return Revocation{}, errors.New("an entry needs a positive expires")
	case e.IssuedBefore < 0:
		return Revocation{}, errors.New("issued_before is negative")
	case e.JTI != "":
		return e, nil
	case e.Subject != "" && e.IssuedBefore > 0:
		return e, nil
	default:
		return Revocation{}, errors.New("an entry names a jti, or a subject with a positive issued_before")
	}
}

// strictDecoder refuses invalid UTF-8 up front, because encoding/json would
// replace it with U+FFFD and two parsers would read two different strings.
func strictDecoder(raw []byte) (*json.Decoder, error) {
	if !utf8.Valid(raw) {
		return nil, errors.New("not valid UTF-8")
	}
	if loneSurrogate(raw) {
		return nil, errors.New("an escaped half of a surrogate pair without its other half")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	return dec, nil
}

// readObject walks one JSON object, refusing a repeated member. Member names
// are compared as decoded, so `"\u0074yp"` repeats `"typ"`. member must
// consume exactly the member's value.
func readObject(dec *json.Decoder, member func(name string) error) error {
	if err := expectDelim(dec, '{'); err != nil {
		return err
	}
	seen := map[string]bool{}
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return err
		}
		name, ok := tok.(string)
		if !ok {
			return errors.New("an object member has no name")
		}
		if seen[name] {
			return fmt.Errorf("member %q appears twice", clip(name))
		}
		seen[name] = true
		if err := member(name); err != nil {
			return err
		}
	}
	return expectDelim(dec, '}')
}

func expectDelim(dec *json.Decoder, want json.Delim) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	if d, ok := tok.(json.Delim); !ok || d != want {
		return fmt.Errorf("want %q, got %s", want, kindOf(tok))
	}
	return nil
}

func readString(dec *json.Decoder) (string, error) {
	tok, err := dec.Token()
	if err != nil {
		return "", err
	}
	s, ok := tok.(string)
	if !ok {
		return "", fmt.Errorf("want a string, got %s", kindOf(tok))
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return "", errors.New("a control character in a string")
		}
	}
	return s, nil
}

func readNonEmptyString(dec *json.Decoder) (string, error) {
	s, err := readString(dec)
	if err == nil && s == "" {
		err = errors.New("an empty string where an id belongs")
	}
	return s, err
}

// readInt takes a base-10 integer that fits in 64 bits: not `1.8e9`, not
// `1800000000.0`, not a string.
func readInt(dec *json.Decoder) (int64, error) {
	tok, err := dec.Token()
	if err != nil {
		return 0, err
	}
	n, ok := tok.(json.Number)
	if !ok {
		return 0, fmt.Errorf("want an integer, got %s", kindOf(tok))
	}
	if n.String() == "-0" {
		return 0, errors.New("-0 is not a whole number this list carries")
	}
	v, err := strconv.ParseInt(n.String(), 10, 64)
	if err != nil {
		return 0, fmt.Errorf("%q is not a whole number of seconds", clip(n.String()))
	}
	return v, nil
}

// endOfValue refuses anything after the one JSON value but whitespace.
func endOfValue(dec *json.Decoder) error {
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return errors.New("data after the JSON value")
	}
	return nil
}

// maxLoggedBytes bounds how much of a string from the list a refusal quotes.
const maxLoggedBytes = 64

// clip cuts a string from the list to [maxLoggedBytes] for a refusal's text.
// %q does the rest: it escapes every control character, so the result is one
// line.
func clip(s string) string {
	if len(s) <= maxLoggedBytes {
		return s
	}
	return s[:maxLoggedBytes] + "..."
}

// kindOf names a JSON token by its kind, never by its value.
func kindOf(tok json.Token) string {
	switch t := tok.(type) {
	case json.Delim:
		return fmt.Sprintf("%q", string(t))
	case string:
		return "a string"
	case json.Number:
		return "a number"
	case bool:
		return "a boolean"
	case nil:
		return "null"
	default:
		return "a value"
	}
}

// loneSurrogate reports whether raw holds a \u escape naming one half of a
// UTF-16 surrogate pair without the other. A backslash appears only inside a
// JSON string, so the escapes are found without tracking strings, and `\\`
// is stepped over whole, so the text `\\ud800` (an escaped backslash, then
// "ud800") is not read as an escape. A malformed escape is left to the
// decoder, which refuses it.
func loneSurrogate(raw []byte) bool {
	for i := 0; i < len(raw); i++ {
		if raw[i] != '\\' || i+1 >= len(raw) {
			continue
		}
		if raw[i+1] != 'u' {
			i++
			continue
		}
		v, ok := hex4(raw, i+2)
		if !ok {
			i++
			continue
		}
		switch {
		case v >= 0xDC00 && v <= 0xDFFF:
			return true
		case v >= 0xD800 && v <= 0xDBFF:
			if i+12 <= len(raw) && raw[i+6] == '\\' && raw[i+7] == 'u' {
				if w, ok := hex4(raw, i+8); ok && w >= 0xDC00 && w <= 0xDFFF {
					i += 11
					continue
				}
			}
			return true
		}
		i += 5
	}
	return false
}

func hex4(raw []byte, at int) (rune, bool) {
	if at+4 > len(raw) {
		return 0, false
	}
	var v rune
	for _, c := range raw[at : at+4] {
		switch {
		case c >= '0' && c <= '9':
			v = v<<4 | rune(c-'0')
		case c >= 'a' && c <= 'f':
			v = v<<4 | rune(c-'a'+10)
		case c >= 'A' && c <= 'F':
			v = v<<4 | rune(c-'A'+10)
		default:
			return 0, false
		}
	}
	return v, true
}
