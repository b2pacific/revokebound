# 3. Write the OAuth layer, not the cryptography

**Status:** accepted

**Options.** `go-oidc` (OpenID certified, but pre-1.0 and essentially one
maintainer), Fosite (standalone repository quiet since July 2025), or a small
layer of our own.

**Decision.** Implement the few OAuth endpoints we need. All signing,
verification and encryption goes through `go-jose`; password hashing uses
`golang.org/x/crypto`.

**Why.** Delegation and revocation *are* the project, and they sit inside the
token endpoint. A framework would hide the part worth reviewing.

**Cost.** Protocol bugs are ours. Every rule gets a test that tries to break it.
