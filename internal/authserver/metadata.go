package authserver

import (
	"net/http"

	"github.com/modelcontextprotocol/go-sdk/oauthex"
)

// metadata serves the authorization server metadata (RFC 8414). It lists only
// what is implemented.
func (s *Server) metadata(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Access-Control-Allow-Origin", "*") // public information
	writeJSON(w, http.StatusOK, oauthex.AuthServerMeta{
		Issuer:                            s.cfg.Issuer,
		AuthorizationEndpoint:             s.cfg.Issuer + "/authorize",
		TokenEndpoint:                     s.cfg.Issuer + "/token",
		JWKSURI:                           s.cfg.Issuer + "/jwks.json",
		ResponseTypesSupported:            []string{"code"},
		GrantTypesSupported:               []string{"authorization_code"},
		CodeChallengeMethodsSupported:     []string{"S256"},
		TokenEndpointAuthMethodsSupported: []string{"private_key_jwt"},
		TokenEndpointAuthSigningAlgValuesSupported: []string{"ES256"},
		AuthorizationResponseIssParameterSupported: true,
	})
}

func (s *Server) jwks(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, s.signer.public)
}
