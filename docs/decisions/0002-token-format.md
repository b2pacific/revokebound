# 2. JWT access tokens, plus introspection

**Status:** accepted (introspection arrives in milestone 2)

**Options.** Opaque tokens with introspection; JWTs checked locally; JWTs with
introspection.

**Decision.** Five-minute ES256 JWTs (RFC 9068), one audience each, with an
`act` claim shaped as draft-ietf-oauth-actor-profile-00 requires. The resource
server also introspects each call.

**Why.** A JWT lets the server reject forged, expired or misdirected tokens
without a network call. Introspection is what makes revocation prompt.

**Cost.** Some redundancy: opaque tokens with introspection would also be safe.
JWTs also show their claims to whoever holds them. The actor profile is a
week-old working group draft and may change.
