package delegation

import (
	"errors"
	"time"
)

// RevocationListTyp is the JOSE `typ` of a signed revocation list.
const RevocationListTyp = "vouchryx-revocations+jwt"

// RevocationListMaxSkew is how far ahead of the verifier's clock a list's
// `as_of` may be.
const RevocationListMaxSkew = 30 * time.Second

// Refusals [VerifyRevocationList] can give, beside ErrNoKid, ErrUnknownKid,
// ErrAlgNotAllowed, ErrBadSignature and ErrNoCursor.
var (
	ErrRevocationListTooLarge      = errors.New("delegation: the signed revocation list is over the size cap")
	ErrRevocationListMalformed     = errors.New("delegation: the signed revocation list is not a compact JWS")
	ErrRevocationListHeader        = errors.New("delegation: the signed revocation list's header is not the one a list carries")
	ErrRevocationListTyp           = errors.New("delegation: the signed revocation list's typ is not " + RevocationListTyp)
	ErrRevocationListBody          = errors.New("delegation: the signed revocation list's body is not a revocation list")
	ErrRevocationListIssuer        = errors.New("delegation: the signed revocation list was not issued by the expected issuer")
	ErrRevocationListFromTheFuture = errors.New("delegation: the signed revocation list describes a moment too far ahead of this clock")
)

// VerifyRevocationList is a scaffold.
func VerifyRevocationList(jws string, keys Set, issuer string, now time.Time) (Snapshot, error) {
	return Snapshot{}, nil
}
