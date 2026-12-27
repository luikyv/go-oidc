package token

import (
	"context"
	"errors"
	"testing"

	"github.com/luikyv/go-oidc/internal/oidc"
	"github.com/luikyv/go-oidc/internal/oidctest"
	"github.com/luikyv/go-oidc/pkg/goidc"
)

func TestNewGrant(t *testing.T) {
	details := []goidc.AuthDetail{{"type": "type1"}}
	tests := []struct {
		name     string
		setup    func(*oidc.Context)
		wantErr  bool
		validate func(*testing.T, oidc.Context, *goidc.Grant)
	}{
		{
			name: "does not save or issue a refresh token",
			validate: func(t *testing.T, ctx oidc.Context, grant *goidc.Grant) {
				if grant.RefreshToken != "" {
					t.Errorf("grant.RefreshToken = %q, want empty", grant.RefreshToken)
				}
				if grants := oidctest.Grants(t, ctx); len(grants) != 0 {
					t.Errorf("len(grants) = %d, want 0", len(grants))
				}
			},
		},
		{
			name: "drops auth details when RAR is disabled",
			validate: func(t *testing.T, _ oidc.Context, grant *goidc.Grant) {
				if grant.AuthDetails != nil {
					t.Errorf("grant.AuthDetails = %v, want nil", grant.AuthDetails)
				}
			},
		},
		{
			name:  "keeps auth details when RAR is enabled",
			setup: func(ctx *oidc.Context) { ctx.RAREnabled = true },
			validate: func(t *testing.T, _ oidc.Context, grant *goidc.Grant) {
				if len(grant.AuthDetails) != len(details) {
					t.Errorf("grant.AuthDetails = %v, want %v", grant.AuthDetails, details)
				}
			},
		},
		{
			name: "fails when the grant handler fails",
			setup: func(ctx *oidc.Context) {
				ctx.HandleGrantFunc = func(context.Context, goidc.GrantType, *goidc.Grant) error {
					return errors.New("handler error")
				}
			},
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := oidctest.NewContext(t)
			if tt.setup != nil {
				tt.setup(&ctx)
			}
			c, _ := oidctest.NewClient(t)

			grant, err := NewGrant(ctx, c, GrantOptions{
				Type:        goidc.GrantAuthorizationCode,
				Subject:     "subject",
				ClientID:    c.ID,
				Scopes:      c.ScopeIDs,
				AuthDetails: details,
				Store:       map[string]any{},
			})
			if tt.wantErr {
				if err == nil {
					t.Fatal("expected an error")
				}
				return
			}
			if err != nil {
				t.Fatalf("NewGrant() error = %v", err)
			}
			tt.validate(t, ctx, grant)
		})
	}
}

func TestIssueRefreshToken(t *testing.T) {
	tests := []struct {
		name          string
		lifetimeSecs  int
		subject       func(*goidc.Client) string
		clientGrants  func(*goidc.Client) []goidc.GrantType
		wantToken     bool
		wantExpiresAt bool
	}{
		{
			name:      "non expiring",
			subject:   func(*goidc.Client) string { return "subject" },
			wantToken: true,
		},
		{
			name:          "expiring",
			lifetimeSecs:  60,
			subject:       func(*goidc.Client) string { return "subject" },
			wantToken:     true,
			wantExpiresAt: true,
		},
		{
			name:    "subject is the client",
			subject: func(c *goidc.Client) string { return c.ID },
		},
		{
			name:         "client not allowed to refresh",
			subject:      func(*goidc.Client) string { return "subject" },
			clientGrants: func(*goidc.Client) []goidc.GrantType { return []goidc.GrantType{goidc.GrantAuthorizationCode} },
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := oidctest.NewContext(t)
			ctx.RefreshTokenLifetimeSecs = tt.lifetimeSecs
			ctx.RefreshTokenFunc = func(context.Context) string { return "refresh_token" }
			c, _ := oidctest.NewClient(t)
			if tt.clientGrants != nil {
				c.GrantTypes = tt.clientGrants(c)
			}
			grant := &goidc.Grant{Subject: tt.subject(c), ClientID: c.ID}

			issueRefreshToken(ctx, c, grant)

			if got := grant.RefreshToken != ""; got != tt.wantToken {
				t.Errorf("grant.RefreshToken = %q, want token = %t", grant.RefreshToken, tt.wantToken)
			}
			if got := grant.RefreshTokenExpiresAt != 0; got != tt.wantExpiresAt {
				t.Errorf("grant.RefreshTokenExpiresAt = %d, want expiry = %t", grant.RefreshTokenExpiresAt, tt.wantExpiresAt)
			}
		})
	}
}
