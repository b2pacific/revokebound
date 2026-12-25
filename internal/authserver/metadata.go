package authserver

import (
	"net/http"

	"github.com/modelcontextprotocol/go-sdk/oauthex"

	"github.com/b2pacific/revokebound/dpop"
)

// serverMetadata adds the DPoP field that the SDK's type lacks.
type serverMetadata struct {
	oauthex.AuthServerMeta
	DPoPAlgorithms []string `json:"dpop_signing_alg_values_supported"`
}

// metadata serves the authorization server metadata (RFC 8414). It lists only
// what is implemented.
func (s *Server) metadata(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Access-Control-Allow-Origin", "*") // public information
	meta := serverMetadata{DPoPAlgorithms: []string{dpop.Algorithm}, AuthServerMeta: oauthex.AuthServerMeta{
		Issuer:                s.cfg.Issuer,
		AuthorizationEndpoint: s.cfg.Issuer + "/authorize",
		TokenEndpoint:         s.cfg.Issuer + "/token",
		JWKSURI:               s.cfg.Issuer + "/jwks.json",
		IntrospectionEndpoint: s.cfg.Issuer + "/introspect",
		IntrospectionEndpointAuthMethodsSupported:          []string{"private_key_jwt"},
		IntrospectionEndpointAuthSigningAlgValuesSupported: []string{"ES256"},
		ResponseTypesSupported:                             []string{"code"},
		GrantTypesSupported:                                []string{"authorization_code", "refresh_token"},
		CodeChallengeMethodsSupported:                      []string{"S256"},
		TokenEndpointAuthMethodsSupported:                  []string{"private_key_jwt"},
		TokenEndpointAuthSigningAlgValuesSupported:         []string{"ES256"},
		AuthorizationResponseIssParameterSupported:         true,
	}}
	writeJSON(w, http.StatusOK, meta)
}

func (s *Server) jwks(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, s.signer.public)
}
