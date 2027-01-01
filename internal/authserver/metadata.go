package authserver

import (
	"net/http"

	"github.com/modelcontextprotocol/go-sdk/oauthex"

	"github.com/b2pacific/revokebound/dpop"
	"github.com/b2pacific/revokebound/token"
)

// serverMetadata adds the DPoP field that the SDK's type lacks.
type serverMetadata struct {
	oauthex.AuthServerMeta
	DPoPAlgorithms []string `json:"dpop_signing_alg_values_supported"`
	// From draft-ietf-oauth-actor-profile-00, section 10.1.
	TokenExchange map[string][]string `json:"actor_profile_token_exchange"`
}

// metadata serves the authorization server metadata (RFC 8414). It lists only
// what is implemented.
func (s *Server) metadata(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Access-Control-Allow-Origin", "*") // public information
	clientAuth := []string{"private_key_jwt"}
	if s.cfg.UnregisteredPublic {
		clientAuth = append(clientAuth, "none")
	}
	meta := serverMetadata{DPoPAlgorithms: []string{dpop.Algorithm},
		TokenExchange: map[string][]string{"subject_token_types_supported": {token.TypeURI}, "requested_token_types_supported": {token.TypeURI}},
		AuthServerMeta: oauthex.AuthServerMeta{
			ClientIDMetadataDocumentSupported: len(s.cfg.UnregisteredScopes) > 0,
			Issuer:                            s.cfg.Issuer,
			AuthorizationEndpoint:             s.cfg.Issuer + "/authorize",
			TokenEndpoint:                     s.cfg.Issuer + "/token",
			JWKSURI:                           s.cfg.Issuer + "/jwks.json",
			IntrospectionEndpoint:             s.cfg.Issuer + "/introspect",
			IntrospectionEndpointAuthMethodsSupported:          []string{"private_key_jwt"},
			IntrospectionEndpointAuthSigningAlgValuesSupported: []string{"ES256"},
			RevocationEndpoint:                              s.cfg.Issuer + "/revoke",
			RevocationEndpointAuthMethodsSupported:          clientAuth,
			RevocationEndpointAuthSigningAlgValuesSupported: []string{"ES256"},
			ResponseTypesSupported:                          []string{"code"},
			GrantTypesSupported:                             []string{"authorization_code", "refresh_token", exchangeGrantType},
			CodeChallengeMethodsSupported:                   []string{"S256"},
			TokenEndpointAuthMethodsSupported:               clientAuth,
			TokenEndpointAuthSigningAlgValuesSupported:      []string{"ES256"},
			AuthorizationResponseIssParameterSupported:      true,
		}}
	writeJSON(w, http.StatusOK, meta)
}

func (s *Server) jwks(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, s.keys.public())
}
