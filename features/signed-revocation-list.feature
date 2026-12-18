Feature: A peer's revocation list, trusted only as far as the peer's own signature

  A site that accepts agents from a peer site has to know what the peer has
  revoked. The peer signs its list with the key this site already pinned for it,
  a carrier that holds no key writes the list to a file, and this site verifies
  it here. The carrier, the network and the file can then only withhold a list
  or replay an older one; neither forges a revocation away.

  @decided 2026-12-18: reading a peer's revocations is required for every peer
  line, and the one verifier for the signed list lives in this module so that
  vouchryx and the doors share it.

  # @test:TestASignedListVerifiesAndYieldsItsEntries
  Scenario: A list signed by the pinned key is read whole
    Given a peer's list signed by the key this site pinned for the peer
    When this site verifies it
    Then it yields every entry and the moment the peer signed

  # @test:TestAnEmptySignedListIsAListAndNotAFailure
  Scenario: Nothing revoked is an answer
    Given a signed list with no entries
    When this site verifies it
    Then it yields an empty list, not a failure

  # @test:TestTheKeyIsTheOneTheKidNamesAndNoOther
  Scenario: The list is checked with the key its kid names and no other
    Given a peer key set holding two keys
    When a list is signed by one key but names the other
    Then it is refused, and no other key is tried in its place

  # @test:TestTheAlgorithmComesFromTheKeyNeverFromTheHeader
  Scenario: The algorithm comes from the key, never from the list
    Given a list whose header claims none, an HMAC, or another curve
    When this site verifies it
    Then it is refused

  # @test:TestTheTypMustBeExact
  Scenario: Only a list is read as a list
    Given a signed object whose typ is not exactly the list's typ
    When this site verifies it
    Then it is refused

  # @test:TestATokenIsNeverAcceptedAsAList
  Scenario: A token from the same key is not a list
    Given a delegation token or an agent token signed by the peer's key
    When it is offered as the peer's list
    Then it is refused

  # @test:TestASignedListIsNeverAcceptedAsAToken
  Scenario: A list is not a token
    Given a signed list from the peer's key
    When it is presented as a delegation token or an agent token
    Then it is refused

  # @test:TestAListFromAnotherIssuerIsRefused
  Scenario: A list from another site is not this peer's list
    Given a list whose issuer is not exactly the peer's
    When this site verifies it
    Then it is refused, and a verifier with no issuer configured refuses every list

  # @test:TestAListFromTheFutureIsRefusedPastTheSkew
  Scenario: A list dated ahead of this clock is refused
    Given a list whose moment is more than thirty seconds ahead of this site's clock
    When this site verifies it
    Then it is refused, and at exactly thirty seconds it is read

  # @test:TestAsOfMustBeAPositiveWholeSecond
  Scenario: A list without a moment cannot be aged
    Given a list whose moment is missing, zero, negative or not a whole number
    When this site verifies it
    Then it is refused

  # @test:TestAnOldListIsStillAListAndAgesFromItsSignedMoment
  Scenario: An old list still holds its revocations and ages from the signed moment
    Given a list the peer signed an hour ago
    When this site verifies it and holds it from the moment it was signed
    Then a revocation it names still refuses, and a token it does not name falls to the fail mode

  # @test:TestTheBodyIsDecodedStrictly
  Scenario: A body that is not exactly a list is not read
    Given a list body with a repeated member, an unknown member, another case, nesting or trailing data
    When this site verifies it
    Then it is refused, and no part of it is trusted

  # @test:TestTheHeaderIsDecodedStrictly
  Scenario: A header that is not exactly a list's header is not read
    Given a header with a repeated member, a key of its own, or anything beyond alg, kid and typ
    When this site verifies it
    Then it is refused

  # @test:TestTheCompactFormIsExact
  Scenario: Only the exact compact form is read
    Given a list with padding, a fourth segment, whitespace or a signature with spare bits set
    When this site verifies it
    Then it is refused

  # @test:TestAnOversizedListIsRefusedBeforeItIsRead
  Scenario: An oversized list is refused before it is read
    Given a list one byte over the size cap
    When this site verifies it
    Then it is refused, and a list exactly at the cap is read

  # @test:TestATamperedListIsRefused
  Scenario: A list edited under its old signature is refused
    Given a signed list whose entries were removed or whose moment was moved
    When this site verifies it
    Then it is refused

  # @test:TestAHostileListNeverVerifiesAndNeverPanics
  Scenario: Every cut and every changed byte is refused without a crash
    Given a valid list cut at every byte, and changed at every byte
    When this site verifies each one
    Then none verifies, none panics, and none hands back a list

  # @test:TestEveryRevocationListVectorIsAnsweredAsItStates
  Scenario: Both languages answer one table of cases
    Given the shared table of signed lists and the answer each must get
    When this verifier reads every case
    Then it answers each one as the table states

  # @test:TestAnEscapedLoneSurrogateIsRefused
  Scenario: A string two parsers would read differently is refused
    Given a signed list whose jti is an escaped half of a surrogate pair
    When this site verifies it
    Then it is refused as a malformed body, since one parser would read it as a replacement character and another refuses it

  # @test:TestARefusalNeverWritesTheListsBytesIntoALog
  Scenario: A refusal does not let the peer write this site's log
    Given a list whose header names a typ carrying a newline and a megabyte of text
    When this site refuses it
    Then the error quotes that value and clips it to 64 bytes

  # @test:TestTwoListsSignedWithOneAsOfMeanTheLaterInstallWins
  Scenario: Two lists signed in one second are the producer's to avoid
    Given two different lists signed by the peer with the same as_of
    When this site installs both, one after the other
    Then the one installed last is the one held, which is why a producer gives a changed list a later as_of
