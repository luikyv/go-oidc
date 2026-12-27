package client

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/luikyv/go-oidc/internal/oidc"
	"github.com/luikyv/go-oidc/internal/oidctest"
	"github.com/luikyv/go-oidc/internal/storage"
	"github.com/luikyv/go-oidc/internal/timeutil"
	"github.com/luikyv/go-oidc/pkg/goidc"
)

func TestCIMDClient(t *testing.T) {
	tests := []struct {
		name string
		// doc returns the document served at clientID. If nil, a valid document is served.
		doc        func(clientID string) map[string]any
		status     int
		clientID   func(serverURL string) string
		wantScopes string
		wantErr    bool
	}{
		{
			name:       "valid document",
			wantScopes: "openid scope1",
		},
		{
			name: "unknown scopes are dropped",
			doc: func(clientID string) map[string]any {
				doc := validCIMD(clientID)
				doc["scope"] = "openid payments scope1"
				return doc
			},
			wantScopes: "openid scope1",
		},
		{
			name:     "url without path",
			clientID: func(serverURL string) string { return serverURL },
			wantErr:  true,
		},
		{
			name:     "url with dot segments",
			clientID: func(serverURL string) string { return serverURL + "/a/../client.json" },
			wantErr:  true,
		},
		{
			name:     "url with fragment",
			clientID: func(serverURL string) string { return serverURL + "/client.json#fragment" },
			wantErr:  true,
		},
		{
			name: "url with credentials",
			clientID: func(serverURL string) string {
				return strings.Replace(serverURL, "https://", "https://user:pass@", 1) + "/client.json"
			},
			wantErr: true,
		},
		{
			name:     "http url",
			clientID: func(serverURL string) string { return "http://example.com/client.json" },
			wantErr:  true,
		},
		{
			name: "client_id does not match the url",
			doc: func(clientID string) map[string]any {
				doc := validCIMD(clientID)
				doc["client_id"] = "https://attacker.example.com/client.json"
				return doc
			},
			wantErr: true,
		},
		{
			name: "document with a client secret",
			doc: func(clientID string) map[string]any {
				doc := validCIMD(clientID)
				doc["client_secret"] = "secret"
				return doc
			},
			wantErr: true,
		},
		{
			name: "secret based authn method",
			doc: func(clientID string) map[string]any {
				doc := validCIMD(clientID)
				doc["token_endpoint_auth_method"] = goidc.AuthnMethodSecretBasic
				return doc
			},
			wantErr: true,
		},
		{
			name: "invalid metadata",
			doc: func(clientID string) map[string]any {
				doc := validCIMD(clientID)
				doc["token_endpoint_auth_method"] = "invalid"
				return doc
			},
			wantErr: true,
		},
		{
			name:    "error status",
			status:  http.StatusNotFound,
			wantErr: true,
		},
		{
			name: "oversized document",
			doc: func(clientID string) map[string]any {
				doc := validCIMD(clientID)
				doc["client_name"] = strings.Repeat("a", int(maxResponseByteSize))
				return doc
			},
			wantErr: true,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			// Given.
			var clientID string
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if test.status != 0 {
					w.WriteHeader(test.status)
					return
				}
				doc := validCIMD(clientID)
				if test.doc != nil {
					doc = test.doc(clientID)
				}
				_ = json.NewEncoder(w).Encode(doc) //nolint:errchkjson
			}))
			defer server.Close()

			clientID = server.URL + "/client.json"
			if test.clientID != nil {
				clientID = test.clientID(server.URL)
			}
			ctx := newCIMDContext(t, server)

			// When.
			c, err := Client(ctx, clientID)

			// Then.
			if test.wantErr {
				var oidcErr goidc.Error
				if !errors.As(err, &oidcErr) || oidcErr.Code != goidc.ErrorCodeInvalidClient {
					t.Fatalf("error = %v, want %s", err, goidc.ErrorCodeInvalidClient)
				}
				return
			}

			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}

			if c.ID != clientID {
				t.Errorf("ID = %s, want %s", c.ID, clientID)
			}

			if c.ScopeIDs != test.wantScopes {
				t.Errorf("ScopeIDs = %q, want %q", c.ScopeIDs, test.wantScopes)
			}

			if c.TokenAuthnMethod != goidc.AuthnMethodNone {
				t.Errorf("TokenAuthnMethod = %s, want %s", c.TokenAuthnMethod, goidc.AuthnMethodNone)
			}
		})
	}
}

func TestCIMDClient_Cache(t *testing.T) {
	tests := []struct {
		name         string
		cacheControl string
		// expire makes the cached client expired before the second lookup.
		expire        bool
		wantFetches   int
		wantLifetime  int
		wantNotCached bool
	}{
		{
			name:         "cached for the configured lifetime",
			wantFetches:  1,
			wantLifetime: 3600,
		},
		{
			name:         "max-age shorter than the configured lifetime",
			cacheControl: "public, max-age=60",
			wantFetches:  1,
			wantLifetime: 60,
		},
		{
			name:         "max-age longer than the configured lifetime",
			cacheControl: "max-age=86400",
			wantFetches:  1,
			wantLifetime: 3600,
		},
		{
			name:          "no-store",
			cacheControl:  "no-store",
			wantFetches:   2,
			wantNotCached: true,
		},
		{
			name:         "expired client is fetched again",
			expire:       true,
			wantFetches:  2,
			wantLifetime: 3600,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			// Given.
			var clientID string
			fetches := 0
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				fetches++
				if test.cacheControl != "" {
					w.Header().Set("Cache-Control", test.cacheControl)
				}
				_ = json.NewEncoder(w).Encode(validCIMD(clientID)) //nolint:errchkjson
			}))
			defer server.Close()

			clientID = server.URL + "/client.json"
			ctx := newCIMDContext(t, server)

			// When.
			for i := range 2 {
				c, err := Client(ctx, clientID)
				if err != nil {
					t.Fatalf("unexpected error during attempt %d: %v", i+1, err)
				}
				if i == 0 && test.expire {
					c.ExpiresAt = timeutil.TimestampNow()
				}
			}

			// Then.
			if fetches != test.wantFetches {
				t.Errorf("fetches = %d, want %d", fetches, test.wantFetches)
			}

			c, err := ctx.CIMDClient(clientID)
			if test.wantNotCached {
				if !errors.Is(err, goidc.ErrNotFound) {
					t.Fatalf("error = %v, want %v", err, goidc.ErrNotFound)
				}
				return
			}

			if err != nil {
				t.Fatalf("the client was not cached: %v", err)
			}

			if lifetime := c.ExpiresAt - c.CreatedAt; lifetime != test.wantLifetime {
				t.Errorf("lifetime = %d, want %d", lifetime, test.wantLifetime)
			}
		})
	}
}

func TestCIMDClient_HandleClient(t *testing.T) {
	// Given.
	var clientID string
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(validCIMD(clientID)) //nolint:errchkjson
	}))
	defer server.Close()

	clientID = server.URL + "/client.json"
	ctx := newCIMDContext(t, server)
	ctx.CIMDHandleClientFunc = func(context.Context, *goidc.Client) error {
		return goidc.NewError(goidc.ErrorCodeAccessDenied, "client not allowed")
	}

	// When.
	_, err := Client(ctx, clientID)

	// Then.
	var oidcErr goidc.Error
	if !errors.As(err, &oidcErr) || oidcErr.Code != goidc.ErrorCodeAccessDenied {
		t.Fatalf("error = %v, want %s", err, goidc.ErrorCodeAccessDenied)
	}

	if _, err := ctx.CIMDClient(clientID); !errors.Is(err, goidc.ErrNotFound) {
		t.Errorf("a rejected client was cached: %v", err)
	}
}

func newCIMDContext(t *testing.T, server *httptest.Server) oidc.Context {
	t.Helper()

	ctx := oidctest.NewContext(t)
	ctx.CIMDEnabled = true
	ctx.CIMDManager = storage.NewManager(100)
	ctx.CIMDHTTPClientFunc = func(context.Context) *http.Client { return server.Client() }
	ctx.CIMDHandleClientFunc = func(context.Context, *goidc.Client) error { return nil }
	ctx.CIMDLifetimeSecs = 3600
	return ctx
}

func validCIMD(clientID string) map[string]any {
	return map[string]any{
		"client_id":                  clientID,
		"client_name":                "Example Client",
		"redirect_uris":              []string{"https://client.example.com/callback"},
		"token_endpoint_auth_method": goidc.AuthnMethodNone,
		"scope":                      "openid scope1",
	}
}
