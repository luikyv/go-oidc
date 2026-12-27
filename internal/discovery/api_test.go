package discovery

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/luikyv/go-oidc/internal/oidctest"
)

func TestRegisterHandlers_WellKnownPaths(t *testing.T) {
	tests := []struct {
		name       string
		issuer     string
		path       string
		wantStatus int
	}{
		{
			name:       "oidc discovery without issuer path",
			issuer:     "https://example.com",
			path:       "/.well-known/openid-configuration",
			wantStatus: http.StatusOK,
		},
		{
			name:       "rfc 8414 metadata without issuer path",
			issuer:     "https://example.com",
			path:       "/.well-known/oauth-authorization-server",
			wantStatus: http.StatusOK,
		},
		{
			name:       "oidc discovery appends the issuer path",
			issuer:     "https://example.com/tenant",
			path:       "/tenant/.well-known/openid-configuration",
			wantStatus: http.StatusOK,
		},
		{
			name:       "rfc 8414 metadata inserts the issuer path",
			issuer:     "https://example.com/tenant",
			path:       "/.well-known/oauth-authorization-server/tenant",
			wantStatus: http.StatusOK,
		},
		{
			name:       "oidc discovery no longer inserts the issuer path",
			issuer:     "https://example.com/tenant",
			path:       "/.well-known/openid-configuration/tenant",
			wantStatus: http.StatusNotFound,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := oidctest.NewContext(t)
			ctx.Host = tt.issuer
			mux := http.NewServeMux()
			RegisterHandlers(mux, ctx.Configuration)

			rec := httptest.NewRecorder()
			mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, tt.path, nil))

			if rec.Code != tt.wantStatus {
				t.Errorf("GET %s status = %d, want %d", tt.path, rec.Code, tt.wantStatus)
			}
		})
	}
}
