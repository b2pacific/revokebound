# 10. External login

**Status:** accepted

Local accounts exist for demos. For anything else, users log in through an OpenID
Connect provider: code flow with PKCE, state and nonce, using
`coreos/go-oidc` and `golang.org/x/oauth2`.

Users are identified by the provider's (issuer, subject) pair. We never link an
external login to a local account by name or email, because the provider's other
users may be able to choose those.

Logging out at the provider does not end the session here, which lasts 8 hours.
Tested against a fake provider only, not yet against a real one.
