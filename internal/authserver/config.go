// Package authserver implements the OAuth authorization server: login, consent,
// grants and access tokens.
package authserver

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"
	"golang.org/x/crypto/bcrypt"
)

// Config is the static configuration of the server.
type Config struct {
	Issuer    string     `json:"issuer"`
	Resources []Resource `json:"resources"`
	Clients   []Client   `json:"clients"`
	// Users are the local login accounts. Removing one ends its access when the
	// server next starts. Changing a password ends the user's sessions then, but
	// not the access of agents the user approved.
	Users []User `json:"users"`
	// UnregisteredScopes is the most that agents without registration may get,
	// by resource ID. Empty means that such agents are refused.
	UnregisteredScopes map[string][]string `json:"unregistered_scopes,omitempty"`
	// UnregisteredPublic also accepts agents without registration that have no
	// key, as most MCP clients today. Nothing proves which program is asking, so
	// the consent page warns. Most of them also need AllowBearer.
	UnregisteredPublic bool `json:"unregistered_public,omitempty"`
	// MaxGrantMinutes is the longest that users may let an agent act before it has
	// to ask again, from 5 minutes to 30 days. The default is an hour. A lower
	// value does not shorten what users already approved.
	MaxGrantMinutes int `json:"max_grant_minutes,omitempty"`
	// TrustedProxies are the addresses of our own reverse proxies, such as
	// "10.0.0.0/8". Only they are believed about where a request came from. Set it
	// behind a proxy, or failed logins cannot be limited by address.
	TrustedProxies []netip.Prefix `json:"trusted_proxies,omitempty"`
	// ExternalLogin adds login through an OpenID Connect provider.
	ExternalLogin *ExternalLogin `json:"external_login,omitempty"`
}

// ExternalLogin describes this server's registration at an OpenID Connect
// provider. The redirect URI to register there is Issuer + "/login/external/callback".
type ExternalLogin struct {
	Name         string `json:"name"` // shown on the login page
	Issuer       string `json:"issuer"`
	ClientID     string `json:"client_id"`
	ClientSecret string `json:"-"` // from a separate secret file, or empty
}

// Resource is an MCP server that accepts our tokens.
type Resource struct {
	ID     string  `json:"id"` // resource identifier (RFC 8707); becomes "aud"
	Name   string  `json:"name"`
	Scopes []Scope `json:"scopes"`
	// Keys are the public keys the server authenticates with when it asks about
	// tokens.
	Keys jose.JSONWebKeySet `json:"jwks"`
	// EventsURL receives signed revocation events. Without it, a call that is
	// already running can still make changes until revocation.CallLimit.
	EventsURL string `json:"events_url,omitempty"`
	// AllowBearer lets agents without DPoP use this resource. Their tokens work
	// for anyone who steals them, so it is off unless a client needs it.
	AllowBearer bool `json:"allow_bearer,omitempty"`
}

// Scope describes a permission. The wording on the consent page comes from
// here, never from the agent asking for it.
type Scope struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Writes      bool   `json:"writes"` // highlighted on the consent page
}

// Client is a registered agent.
type Client struct {
	ID           string              `json:"client_id"`
	Name         string              `json:"client_name"`
	RedirectURIs []string            `json:"redirect_uris"`
	Keys         jose.JSONWebKeySet  `json:"jwks"`   // public keys for private_key_jwt
	Allowed      map[string][]string `json:"scopes"` // resource ID to the most it may ever get
	// DelegatesTo lists the agents it may pass part of its authority to.
	DelegatesTo []string `json:"delegates_to,omitempty"`
	// Unregistered marks a client known only from its own metadata document.
	Unregistered bool `json:"-"`
	// Public marks an unregistered client that has no key to authenticate with.
	Public bool `json:"-"`
}

// User is a local login account.
type User struct {
	ID           string `json:"id"`
	Username     string `json:"username"`
	PasswordHash string `json:"password_hash"` // bcrypt
}

// LoadConfig reads and validates a configuration.
func LoadConfig(r io.Reader) (*Config, error) {
	dec := json.NewDecoder(r)
	dec.DisallowUnknownFields()
	var c Config
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("parse config: %w", err)
	}
	return &c, c.validate()
}

func (c *Config) validate() error {
	var errs []error
	if err := checkURL(c.Issuer); err != nil || strings.HasSuffix(c.Issuer, "/") {
		errs = append(errs, fmt.Errorf("issuer %q must be an HTTPS (or loopback) URL without a trailing slash", c.Issuer))
	}
	if u, err := url.Parse(c.Issuer); err == nil && u.Path != "" {
		errs = append(errs, errors.New("an issuer with a path is not supported"))
	}
	if e := c.ExternalLogin; e != nil && (e.Name == "" || e.ClientID == "" || checkURL(e.Issuer) != nil) {
		errs = append(errs, errors.New("external login needs a name, a client ID and an HTTPS (or loopback) issuer"))
	}
	for _, r := range c.Resources {
		if err := checkURL(r.ID); err != nil {
			errs = append(errs, fmt.Errorf("resource %q: %w", r.ID, err))
		}
		if r.EventsURL != "" {
			if err := checkURL(r.EventsURL); err != nil {
				errs = append(errs, fmt.Errorf("resource %q: events URL: %w", r.ID, err))
			}
		}
		if !publicKeys(r.Keys) {
			errs = append(errs, fmt.Errorf("resource %q: jwks must hold valid public keys only", r.ID))
		}
		for _, s := range r.Scopes {
			if s.Name == "" || strings.ContainsAny(s.Name, " \"\\") || s.Description == "" {
				errs = append(errs, fmt.Errorf("resource %q: scope %q needs a valid name and a description", r.ID, s.Name))
			}
		}
	}
	for _, cl := range c.Clients {
		if c.resource(cl.ID) != nil {
			errs = append(errs, fmt.Errorf("client %q has the ID of a resource", cl.ID))
		}
		if cl.ID == "" || cl.Name == "" || len(cl.Keys.Keys) == 0 {
			errs = append(errs, fmt.Errorf("client %q needs an ID, a name and a key", cl.ID))
		}
		if !publicKeys(cl.Keys) {
			errs = append(errs, fmt.Errorf("client %q: jwks must hold valid public keys only", cl.ID))
		}
		for _, uri := range cl.RedirectURIs {
			if err := checkURL(uri); err != nil {
				errs = append(errs, fmt.Errorf("client %q: redirect URI %q: %w", cl.ID, uri, err))
			}
		}
		for _, id := range cl.DelegatesTo {
			if id == cl.ID || c.client(id) == nil {
				errs = append(errs, fmt.Errorf("client %q cannot delegate to %q", cl.ID, id))
			}
		}
		errs = append(errs, c.checkScopes(fmt.Sprintf("client %q", cl.ID), cl.Allowed))
	}
	errs = append(errs, c.checkScopes("unregistered clients", c.UnregisteredScopes))
	if m := c.MaxGrantMinutes; m != 0 && (m < int(minGrantTTL/time.Minute) || m > int(maxGrantTTL/time.Minute)) {
		errs = append(errs, fmt.Errorf("max_grant_minutes must be from %d to %d", minGrantTTL/time.Minute, maxGrantTTL/time.Minute))
	}
	for _, p := range c.TrustedProxies {
		if !p.IsValid() || p.Bits() == 0 {
			errs = append(errs, fmt.Errorf("trusted proxy %q would let anyone make up an address", p))
		}
	}
	if c.UnregisteredPublic && len(c.UnregisteredScopes) == 0 {
		errs = append(errs, errors.New("unregistered_public needs unregistered_scopes"))
	}
	errs = append(errs, c.checkUsers(), c.checkUnique())
	return errors.Join(errs...)
}

// checkUsers also refuses an empty password hash, because in the database that
// marks a user who logs in elsewhere.
func (c *Config) checkUsers() error {
	var errs []error
	for _, u := range c.Users {
		if u.ID == "" || u.Username == "" {
			errs = append(errs, fmt.Errorf("user %q needs an ID and a username", u.ID))
		}
		if _, err := bcrypt.Cost([]byte(u.PasswordHash)); err != nil {
			errs = append(errs, fmt.Errorf("user %q needs a bcrypt password hash", u.ID)) // never quote it
		}
	}
	return errors.Join(errs...)
}

// checkUnique refuses entries that share an ID, because only one would count.
func (c *Config) checkUnique() error {
	var errs []error
	seen := map[[2]string]bool{}
	check := func(what, value string) {
		if key := [2]string{what, value}; seen[key] {
			errs = append(errs, fmt.Errorf("%s %q is used twice", what, value))
		} else {
			seen[key] = true
		}
	}
	for _, r := range c.Resources {
		check("resource ID", r.ID)
	}
	for _, cl := range c.Clients {
		check("client ID", cl.ID)
	}
	for _, u := range c.Users {
		check("user ID", u.ID)
		check("username", u.Username)
	}
	return errors.Join(errs...)
}

func (c *Config) checkScopes(who string, allowed map[string][]string) error {
	var errs []error
	for id, scopes := range allowed {
		r := c.resource(id)
		if r == nil {
			errs = append(errs, fmt.Errorf("%s: unknown resource %q", who, id))
			continue
		}
		for _, s := range scopes {
			if r.scope(s) == nil {
				errs = append(errs, fmt.Errorf("%s: resource %q has no scope %q", who, id, s))
			}
		}
	}
	return errors.Join(errs...)
}

func publicKeys(set jose.JSONWebKeySet) bool {
	return !slices.ContainsFunc(set.Keys, func(k jose.JSONWebKey) bool { return !k.Valid() || !k.IsPublic() })
}

// checkURL accepts HTTPS anywhere, and plain HTTP on loopback only.
func checkURL(s string) error {
	u, err := url.Parse(s)
	if err != nil {
		return err
	}
	if u.Host == "" || u.Fragment != "" || u.RawQuery != "" || u.User != nil {
		return errors.New("must be an absolute URL without user info, query or fragment")
	}
	if u.Scheme == "https" || u.Scheme == "http" && isLoopback(u.Hostname()) {
		return nil
	}
	return errors.New("must use HTTPS unless it is a loopback address")
}

func isLoopback(host string) bool {
	return host == "localhost" || net.ParseIP(host).IsLoopback()
}

func (c *Config) resource(id string) *Resource {
	i := slices.IndexFunc(c.Resources, func(r Resource) bool { return r.ID == id })
	if i < 0 {
		return nil
	}
	return &c.Resources[i]
}

func (c *Config) client(id string) *Client {
	i := slices.IndexFunc(c.Clients, func(cl Client) bool { return cl.ID == id })
	if i < 0 {
		return nil
	}
	return &c.Clients[i]
}

func (r *Resource) scope(name string) *Scope {
	i := slices.IndexFunc(r.Scopes, func(s Scope) bool { return s.Name == name })
	if i < 0 {
		return nil
	}
	return &r.Scopes[i]
}
