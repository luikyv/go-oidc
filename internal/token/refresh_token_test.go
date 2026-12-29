package token

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"testing"

	"github.com/go-jose/go-jose/v4"
	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"
	"github.com/luikyv/go-oidc/internal/oidc"
	"github.com/luikyv/go-oidc/internal/oidctest"
	"github.com/luikyv/go-oidc/internal/strutil"
	"github.com/luikyv/go-oidc/internal/timeutil"
	"github.com/luikyv/go-oidc/pkg/goidc"
)

const testRefreshToken = "random_refresh_token"

func TestGenerateRefreshToken(t *testing.T) {
	setup := func(tb testing.TB) (oidc.Context, request, *goidc.Client, *goidc.Grant) {
		tb.Helper()

		c, secret := oidctest.NewClient(tb)

		ctx := oidctest.NewContext(tb)
		ctx.RefreshTokenManager = oidctest.Manager(tb, ctx)
		ctx.RefreshTokenFunc = func(ctx context.Context) string { return strutil.Random(30) }
		ctx.StaticClients = append(ctx.StaticClients, c)
		ctx.Request.PostForm = map[string][]string{
			"client_id":     {c.ID},
			"client_secret": {secret},
		}

		now := timeutil.TimestampNow()
		grant := &goidc.Grant{
			RefreshToken:          testRefreshToken,
			RefreshTokenExpiresAt: now + 60,
			CreatedAt:             now,
			Subject:               "random_user",
			ClientID:              c.ID,
			Scopes:                c.ScopeIDs,
			Store:                 make(map[string]any),
		}
		if err := ctx.SaveGrant(grant); err != nil {
			tb.Fatalf("error while creating the grant: %v", err)
		}

		req := request{
			grantType:    goidc.GrantRefreshToken,
			refreshToken: testRefreshToken,
		}

		return ctx, req, c, grant
	}

	tests := []struct {
		name            string
		setup           func() (oidc.Context, request, *goidc.Client, *goidc.Grant)
		wantErr         goidc.ErrorCode
		wantDescription string
		validateErr     func(*testing.T, error, *goidc.Client, *goidc.Grant)
		validate        func(*testing.T, oidc.Context, response, *goidc.Client, *goidc.Grant)
	}{
		{
			name: "happy path",
			setup: func() (oidc.Context, request, *goidc.Client, *goidc.Grant) {
				return setup(t)
			},
			validate: func(t *testing.T, ctx oidc.Context, resp response, c *goidc.Client, g *goidc.Grant) {
				grants := oidctest.Grants(t, ctx)
				if len(grants) != 1 {
					t.Fatalf("len(grants) = %d, want 1", len(grants))
				}
				grant := grants[0]
				if grant.RefreshToken != testRefreshToken {
					t.Errorf("grant.RefreshToken = %q, want %q", grant.RefreshToken, testRefreshToken)
				}

				claims, err := oidctest.SafeClaims(resp.AccessToken, oidctest.PrivateJWKS(t, ctx).Keys[0])
				if err != nil {
					t.Fatalf("error parsing claims: %v", err)
				}
				wantClaims := map[string]any{
					"iss":       ctx.Issuer(),
					"sub":       g.Subject,
					"client_id": c.ID,
					"scope":     grant.Scopes,
					"grant_id":  grant.ID,
				}
				if diff := cmp.Diff(claims, wantClaims, cmpopts.EquateApprox(0, 1), cmpopts.IgnoreMapEntries(func(k string, _ any) bool {
					return k == "jti" || k == "exp" || k == "iat"
				})); diff != "" {
					t.Error(diff)
				}

				if resp.RefreshToken != "" {
					t.Errorf("resp.RefreshToken = %q, want empty", resp.RefreshToken)
				}
			},
		},
		{
			name: "auth details",
			setup: func() (oidc.Context, request, *goidc.Client, *goidc.Grant) {
				ctx, req, c, grant := setup(t)
				ctx.RAREnabled = true
				ctx.RARDetailTypes = []goidc.AuthDetailType{"type1", "type2"}
				ctx.RARCompareDetailsFunc = func(_ context.Context, _, _ []goidc.AuthDetail) error {
					return nil
				}
				grant.AuthDetails = []goidc.AuthDetail{
					{
						"type":         "type1",
						"random_claim": "random_value",
					},
					{
						"type":         "type2",
						"random_claim": "random_value",
					},
				}
				if err := ctx.SaveGrant(grant); err != nil {
					t.Fatalf("error while updating the grant: %v", err)
				}
				return ctx, req, c, grant
			},
			validate: func(t *testing.T, ctx oidc.Context, resp response, _ *goidc.Client, g *goidc.Grant) {
				claims, err := oidctest.SafeClaims(resp.AccessToken, oidctest.PrivateJWKS(t, ctx).Keys[0])
				if err != nil {
					t.Fatalf("error parsing claims: %v", err)
				}
				wantAuthDetails := []any{
					map[string]any{
						"type":         "type1",
						"random_claim": "random_value",
					},
					map[string]any{
						"type":         "type2",
						"random_claim": "random_value",
					},
				}
				if diff := cmp.Diff(claims["authorization_details"], wantAuthDetails); diff != "" {
					t.Error(diff)
				}
			},
		},
		{
			name: "auth details subset",
			setup: func() (oidc.Context, request, *goidc.Client, *goidc.Grant) {
				ctx, req, c, grant := setup(t)
				ctx.RAREnabled = true
				ctx.RARDetailTypes = []goidc.AuthDetailType{"type1", "type2"}
				ctx.RARCompareDetailsFunc = func(_ context.Context, _, _ []goidc.AuthDetail) error {
					return nil
				}
				grant.AuthDetails = []goidc.AuthDetail{
					{
						"type":         "type1",
						"random_claim": "random_value",
					},
					{
						"type":         "type2",
						"random_claim": "random_value",
					},
				}
				req.authDetails = []goidc.AuthDetail{
					{
						"type":         "type1",
						"random_claim": "random_value",
					},
				}
				if err := ctx.SaveGrant(grant); err != nil {
					t.Fatalf("error while updating the grant: %v", err)
				}
				return ctx, req, c, grant
			},
			validate: func(t *testing.T, ctx oidc.Context, resp response, _ *goidc.Client, _ *goidc.Grant) {
				wantAuthDetails := []goidc.AuthDetail{
					{
						"type":         "type1",
						"random_claim": "random_value",
					},
				}

				if diff := cmp.Diff(resp.AuthorizationDetails, wantAuthDetails); diff != "" {
					t.Error(diff)
				}
			},
		},
		{
			name: "resource indicators subset",
			setup: func() (oidc.Context, request, *goidc.Client, *goidc.Grant) {
				ctx, req, c, grant := setup(t)
				ctx.ResourceIndicatorsEnabled = true
				ctx.ResourceIndicators = []string{"https://resource1.com", "https://resource2.com", "https://resource3.com"}
				grant.Resources = []string{"https://resource1.com", "https://resource2.com", "https://resource3.com"}
				req.resources = []string{"https://resource1.com", "https://resource2.com"}
				if err := ctx.SaveGrant(grant); err != nil {
					t.Fatalf("error while updating the grant: %v", err)
				}
				return ctx, req, c, grant
			},
			validate: func(t *testing.T, ctx oidc.Context, resp response, _ *goidc.Client, _ *goidc.Grant) {
				wantResources := goidc.Resources{"https://resource1.com", "https://resource2.com"}

				if diff := cmp.Diff(resp.Resources, wantResources); diff != "" {
					t.Error(diff)
				}

				claims, err := oidctest.SafeClaims(resp.AccessToken, oidctest.PrivateJWKS(t, ctx).Keys[0])
				if err != nil {
					t.Fatalf("error parsing claims: %v", err)
				}
				wantAud := []any{"https://resource1.com", "https://resource2.com"}
				if diff := cmp.Diff(claims["aud"], wantAud); diff != "" {
					t.Error(diff)
				}
			},
		},
		{
			name: "revoked grant",
			setup: func() (oidc.Context, request, *goidc.Client, *goidc.Grant) {
				ctx, req, c, grant := setup(t)
				grant.RevokedAt = timeutil.TimestampNow()
				if err := ctx.SaveGrant(grant); err != nil {
					t.Fatalf("error while updating the grant: %v", err)
				}
				return ctx, req, c, grant
			},
			wantErr:         goidc.ErrorCodeInvalidGrant,
			wantDescription: "invalid grant",
			validateErr: func(t *testing.T, err error, _ *goidc.Client, _ *goidc.Grant) {
				t.Helper()

				var oidcErr goidc.Error
				if !errors.As(err, &oidcErr) {
					t.Fatalf("expected goidc.Error, got %v", err)
				}
				want := "the grant associated to the refresh token was revoked"
				if unwrapped := errors.Unwrap(oidcErr); unwrapped == nil || unwrapped.Error() != want {
					t.Fatalf("wrapped error = %v, want %q", unwrapped, want)
				}
			},
			validate: func(t *testing.T, _ oidc.Context, _ response, _ *goidc.Client, _ *goidc.Grant) {},
		},
		{
			name: "expired refresh token",
			setup: func() (oidc.Context, request, *goidc.Client, *goidc.Grant) {
				ctx, req, c, grant := setup(t)
				grant.RefreshTokenExpiresAt = timeutil.TimestampNow()
				if err := ctx.SaveGrant(grant); err != nil {
					t.Fatalf("error while updating the grant: %v", err)
				}
				return ctx, req, c, grant
			},
			wantErr:         goidc.ErrorCodeInvalidGrant,
			wantDescription: "invalid grant",
			validateErr: func(t *testing.T, err error, _ *goidc.Client, grant *goidc.Grant) {
				t.Helper()

				var oidcErr goidc.Error
				if !errors.As(err, &oidcErr) {
					t.Fatalf("expected goidc.Error, got %v", err)
				}
				want := "the refresh token expired at " + strconv.Itoa(grant.RefreshTokenExpiresAt)
				if unwrapped := errors.Unwrap(oidcErr); unwrapped == nil || unwrapped.Error() != want {
					t.Fatalf("wrapped error = %v, want %q", unwrapped, want)
				}
			},
			validate: func(t *testing.T, _ oidc.Context, _ response, _ *goidc.Client, _ *goidc.Grant) {},
		},
		{
			name: "non-expiring refresh token",
			setup: func() (oidc.Context, request, *goidc.Client, *goidc.Grant) {
				ctx, req, c, grant := setup(t)
				grant.RefreshTokenExpiresAt = 0
				if err := ctx.SaveGrant(grant); err != nil {
					t.Fatalf("error while updating the grant: %v", err)
				}
				return ctx, req, c, grant
			},
			validate: func(t *testing.T, ctx oidc.Context, resp response, _ *goidc.Client, _ *goidc.Grant) {
				grants := oidctest.Grants(t, ctx)
				if len(grants) != 1 {
					t.Fatalf("len(grants) = %d, want 1", len(grants))
				}
				if grants[0].RefreshTokenExpiresAt != 0 {
					t.Fatalf("grant.RefreshTokenExpiresAt = %d, want 0", grants[0].RefreshTokenExpiresAt)
				}

				if resp.AccessToken == "" {
					t.Fatal("expected access token to be issued")
				}
			},
		},
		{
			name: "scope narrowing",
			setup: func() (oidc.Context, request, *goidc.Client, *goidc.Grant) {
				ctx, req, c, grant := setup(t)
				req.scopes = goidc.ScopeOpenID.ID
				return ctx, req, c, grant
			},
			validate: func(t *testing.T, ctx oidc.Context, resp response, _ *goidc.Client, g *goidc.Grant) {
				if resp.Scopes != goidc.ScopeOpenID.ID {
					t.Errorf("resp.Scopes = %q, want %q", resp.Scopes, goidc.ScopeOpenID.ID)
				}

				grants := oidctest.Grants(t, ctx)
				if len(grants) != 1 {
					t.Fatalf("len(grants) = %d, want 1", len(grants))
				}
				if grants[0].Scopes != g.Scopes {
					t.Errorf("grant.Scopes = %q, want %q", grants[0].Scopes, g.Scopes)
				}
			},
		},
		{
			name: "invalid scope",
			setup: func() (oidc.Context, request, *goidc.Client, *goidc.Grant) {
				ctx, req, c, grant := setup(t)
				req.scopes = "not_granted_scope"
				return ctx, req, c, grant
			},
			wantErr:  goidc.ErrorCodeInvalidScope,
			validate: func(t *testing.T, _ oidc.Context, _ response, _ *goidc.Client, _ *goidc.Grant) {},
		},
		{
			name: "rotation enabled",
			setup: func() (oidc.Context, request, *goidc.Client, *goidc.Grant) {
				ctx, req, c, grant := setup(t)
				ctx.RefreshTokenRotationEnabled = true
				return ctx, req, c, grant
			},
			validate: func(t *testing.T, ctx oidc.Context, resp response, _ *goidc.Client, _ *goidc.Grant) {
				if resp.RefreshToken == "" {
					t.Fatal("expected a new refresh token")
				}
				if resp.RefreshToken == testRefreshToken {
					t.Fatal("expected rotated refresh token to differ from original")
				}

				grants := oidctest.Grants(t, ctx)
				if len(grants) != 1 {
					t.Fatalf("len(grants) = %d, want 1", len(grants))
				}
				if grants[0].RefreshToken != resp.RefreshToken {
					t.Errorf("grant.RefreshToken = %q, want %q", grants[0].RefreshToken, resp.RefreshToken)
				}
			},
		},
		{
			name: "rotation enabled clears expiry when lifetime is zero",
			setup: func() (oidc.Context, request, *goidc.Client, *goidc.Grant) {
				ctx, req, c, grant := setup(t)
				ctx.RefreshTokenRotationEnabled = true
				ctx.RefreshTokenLifetimeSecs = 0
				return ctx, req, c, grant
			},
			validate: func(t *testing.T, ctx oidc.Context, resp response, _ *goidc.Client, _ *goidc.Grant) {
				if resp.RefreshToken == "" {
					t.Fatal("expected a new refresh token")
				}

				grants := oidctest.Grants(t, ctx)
				if len(grants) != 1 {
					t.Fatalf("len(grants) = %d, want 1", len(grants))
				}
				if grants[0].RefreshTokenExpiresAt != 0 {
					t.Fatalf("grant.RefreshTokenExpiresAt = %d, want 0", grants[0].RefreshTokenExpiresAt)
				}
			},
		},
		{
			name: "client mismatch",
			setup: func() (oidc.Context, request, *goidc.Client, *goidc.Grant) {
				ctx, req, c, grant := setup(t)
				grant.ClientID = "different_client"
				if err := ctx.SaveGrant(grant); err != nil {
					t.Fatalf("error while updating the grant: %v", err)
				}
				return ctx, req, c, grant
			},
			wantErr:         goidc.ErrorCodeInvalidGrant,
			wantDescription: "invalid grant",
			validateErr: func(t *testing.T, err error, c *goidc.Client, grant *goidc.Grant) {
				t.Helper()

				var oidcErr goidc.Error
				if !errors.As(err, &oidcErr) {
					t.Fatalf("expected goidc.Error, got %v", err)
				}
				want := "the refresh token belongs to client \"" + grant.ClientID + "\", not \"" + c.ID + "\""
				if unwrapped := errors.Unwrap(oidcErr); unwrapped == nil || unwrapped.Error() != want {
					t.Fatalf("wrapped error = %v, want %q", unwrapped, want)
				}
			},
			validate: func(t *testing.T, _ oidc.Context, _ response, _ *goidc.Client, _ *goidc.Grant) {},
		},
		{
			name: "client lacks grant type",
			setup: func() (oidc.Context, request, *goidc.Client, *goidc.Grant) {
				ctx, req, c, grant := setup(t)
				c.GrantTypes = []goidc.GrantType{goidc.GrantAuthorizationCode}
				return ctx, req, c, grant
			},
			wantErr:         goidc.ErrorCodeUnauthorizedClient,
			wantDescription: "unauthorized client",
			validateErr: func(t *testing.T, err error, _ *goidc.Client, _ *goidc.Grant) {
				t.Helper()

				var oidcErr goidc.Error
				if !errors.As(err, &oidcErr) {
					t.Fatalf("expected goidc.Error, got %v", err)
				}
				want := "the client is not allowed to use the refresh_token grant type"
				if unwrapped := errors.Unwrap(oidcErr); unwrapped == nil || unwrapped.Error() != want {
					t.Fatalf("wrapped error = %v, want %q", unwrapped, want)
				}
			},
			validate: func(t *testing.T, _ oidc.Context, _ response, _ *goidc.Client, _ *goidc.Grant) {},
		},
		{
			name: "missing refresh token",
			setup: func() (oidc.Context, request, *goidc.Client, *goidc.Grant) {
				ctx, req, c, grant := setup(t)
				req.refreshToken = ""
				return ctx, req, c, grant
			},
			wantErr:         goidc.ErrorCodeInvalidRequest,
			wantDescription: "invalid request",
			validate:        func(t *testing.T, _ oidc.Context, _ response, _ *goidc.Client, _ *goidc.Grant) {},
		},
		{
			name: "invalid refresh token",
			setup: func() (oidc.Context, request, *goidc.Client, *goidc.Grant) {
				ctx, req, c, grant := setup(t)
				req.refreshToken = "invalid_refresh_token"
				return ctx, req, c, grant
			},
			wantErr:         goidc.ErrorCodeInvalidGrant,
			wantDescription: "invalid grant",
			validate:        func(t *testing.T, _ oidc.Context, _ response, _ *goidc.Client, _ *goidc.Grant) {},
		},
		{
			name: "mtls binding",
			setup: func() (oidc.Context, request, *goidc.Client, *goidc.Grant) {
				ctx, req, c, grant := setup(t)
				ctx.MTLSTokenBindingEnabled = true
				ctx.ClientCertFunc = func(context.Context) (*x509.Certificate, error) {
					return &x509.Certificate{Raw: []byte("test_client_cert")}, nil
				}
				grant.CertThumbprint = tlsThumbprint(ctx)
				if err := ctx.SaveGrant(grant); err != nil {
					t.Fatalf("error while updating the grant: %v", err)
				}
				return ctx, req, c, grant
			},
			validate: func(t *testing.T, ctx oidc.Context, resp response, _ *goidc.Client, _ *goidc.Grant) {
				grants := oidctest.Grants(t, ctx)
				if len(grants) != 1 {
					t.Fatalf("len(grants) = %d, want 1", len(grants))
				}
				if grants[0].CertThumbprint == "" {
					t.Fatal("expected certificate thumbprint to be set on grant")
				}

				claims, err := oidctest.SafeClaims(resp.AccessToken, oidctest.PrivateJWKS(t, ctx).Keys[0])
				if err != nil {
					t.Fatalf("error parsing claims: %v", err)
				}
				wantConfirmation := map[string]any{
					"x5t#S256": grants[0].CertThumbprint,
				}
				if diff := cmp.Diff(claims["cnf"], wantConfirmation); diff != "" {
					t.Error(diff)
				}
			},
		},
		{
			name: "confidential client must re-bind mtls refresh token",
			setup: func() (oidc.Context, request, *goidc.Client, *goidc.Grant) {
				ctx, req, c, grant := setup(t)
				ctx.MTLSTokenBindingEnabled = true
				grant.CertThumbprint = "bound_thumbprint"
				if err := ctx.SaveGrant(grant); err != nil {
					t.Fatalf("error while updating the grant: %v", err)
				}
				return ctx, req, c, grant
			},
			wantErr:  goidc.ErrorCodeInvalidRequest,
			validate: func(t *testing.T, _ oidc.Context, _ response, _ *goidc.Client, _ *goidc.Grant) {},
		},
		{
			name: "public client must prove possession of mtls-bound refresh token",
			setup: func() (oidc.Context, request, *goidc.Client, *goidc.Grant) {
				ctx, req, c, grant := setup(t)
				c.TokenAuthnMethod = goidc.AuthnMethodNone
				ctx.MTLSTokenBindingEnabled = true
				ctx.Request.PostForm = map[string][]string{
					"client_id": {c.ID},
				}
				grant.CertThumbprint = "bound_thumbprint"
				if err := ctx.SaveGrant(grant); err != nil {
					t.Fatalf("error while updating the grant: %v", err)
				}
				return ctx, req, c, grant
			},
			wantErr:  goidc.ErrorCodeInvalidToken,
			validate: func(t *testing.T, _ oidc.Context, _ response, _ *goidc.Client, _ *goidc.Grant) {},
		},
		{
			name: "unbound grant stays unbound without a dpop proof",
			setup: func() (oidc.Context, request, *goidc.Client, *goidc.Grant) {
				ctx, req, c, grant := setup(t)
				ctx.DPoPEnabled = true
				ctx.DPoPSigAlgs = []goidc.SignatureAlgorithm{goidc.SigAlgES256}
				return ctx, req, c, grant
			},
			validate: func(t *testing.T, ctx oidc.Context, resp response, _ *goidc.Client, _ *goidc.Grant) {
				grants := oidctest.Grants(t, ctx)
				if len(grants) != 1 {
					t.Fatalf("len(grants) = %d, want 1", len(grants))
				}
				if grants[0].JWKThumbprint != "" {
					t.Errorf("grant.JWKThumbprint = %q, want empty", grants[0].JWKThumbprint)
				}
				if resp.TokenType != goidc.TokenTypeBearer {
					t.Errorf("resp.TokenType = %q, want %q", resp.TokenType, goidc.TokenTypeBearer)
				}
			},
		},
		{
			name: "unbound grant is bound to dpop",
			setup: func() (oidc.Context, request, *goidc.Client, *goidc.Grant) {
				ctx, req, c, grant := setup(t)
				ctx.DPoPEnabled = true
				ctx.DPoPSigAlgs = []goidc.SignatureAlgorithm{goidc.SigAlgES256}
				ctx.Request.Method = http.MethodPost
				ctx.Request.RequestURI = "/token"
				dpopJWT, _ := oidctest.DPoPProof(t, oidctest.DPoPProofOptions{Method: http.MethodPost, URI: ctx.Host + "/token"})
				ctx.Request.Header.Set(goidc.HeaderDPoP, dpopJWT)
				return ctx, req, c, grant
			},
			validate: func(t *testing.T, ctx oidc.Context, resp response, _ *goidc.Client, _ *goidc.Grant) {
				grants := oidctest.Grants(t, ctx)
				if len(grants) != 1 {
					t.Fatalf("len(grants) = %d, want 1", len(grants))
				}
				if grants[0].JWKThumbprint != dpopThumbprint(ctx) {
					t.Errorf("grant.JWKThumbprint = %q, want %q", grants[0].JWKThumbprint, dpopThumbprint(ctx))
				}
				if resp.TokenType != goidc.TokenTypeDPoP {
					t.Errorf("resp.TokenType = %q, want %q", resp.TokenType, goidc.TokenTypeDPoP)
				}

				claims, err := oidctest.SafeClaims(resp.AccessToken, oidctest.PrivateJWKS(t, ctx).Keys[0])
				if err != nil {
					t.Fatalf("error parsing claims: %v", err)
				}
				if diff := cmp.Diff(claims["cnf"], map[string]any{"jkt": grants[0].JWKThumbprint}); diff != "" {
					t.Error(diff)
				}
			},
		},
		{
			name: "unbound grant of a public client is bound to dpop",
			setup: func() (oidc.Context, request, *goidc.Client, *goidc.Grant) {
				ctx, req, c, grant := setup(t)
				c.TokenAuthnMethod = goidc.AuthnMethodNone
				ctx.Request.PostForm = map[string][]string{
					"client_id": {c.ID},
				}
				ctx.DPoPEnabled = true
				ctx.DPoPSigAlgs = []goidc.SignatureAlgorithm{goidc.SigAlgES256}
				ctx.Request.Method = http.MethodPost
				ctx.Request.RequestURI = "/token"
				dpopJWT, _ := oidctest.DPoPProof(t, oidctest.DPoPProofOptions{Method: http.MethodPost, URI: ctx.Host + "/token"})
				ctx.Request.Header.Set(goidc.HeaderDPoP, dpopJWT)
				return ctx, req, c, grant
			},
			validate: func(t *testing.T, ctx oidc.Context, resp response, _ *goidc.Client, _ *goidc.Grant) {
				grants := oidctest.Grants(t, ctx)
				if len(grants) != 1 {
					t.Fatalf("len(grants) = %d, want 1", len(grants))
				}
				if grants[0].JWKThumbprint != dpopThumbprint(ctx) {
					t.Errorf("grant.JWKThumbprint = %q, want %q", grants[0].JWKThumbprint, dpopThumbprint(ctx))
				}
				if resp.TokenType != goidc.TokenTypeDPoP {
					t.Errorf("resp.TokenType = %q, want %q", resp.TokenType, goidc.TokenTypeDPoP)
				}
			},
		},
		{
			name: "unbound grant with an invalid dpop proof",
			setup: func() (oidc.Context, request, *goidc.Client, *goidc.Grant) {
				ctx, req, c, grant := setup(t)
				ctx.DPoPEnabled = true
				ctx.DPoPSigAlgs = []goidc.SignatureAlgorithm{goidc.SigAlgES256}
				ctx.Request.Method = http.MethodPost
				ctx.Request.RequestURI = "/token"
				dpopJWT, _ := oidctest.DPoPProof(t, oidctest.DPoPProofOptions{Method: http.MethodPost, URI: ctx.Host + "/token"})
				// Replace the signature so the proof carries a key its signer doesn't hold.
				parts := strings.Split(dpopJWT, ".")
				parts[2] = base64.RawURLEncoding.EncodeToString(make([]byte, 64))
				ctx.Request.Header.Set(goidc.HeaderDPoP, strings.Join(parts, "."))
				return ctx, req, c, grant
			},
			wantErr:         goidc.ErrorCodeInvalidRequest,
			wantDescription: "invalid DPoP proof",
			validate: func(t *testing.T, ctx oidc.Context, _ response, _ *goidc.Client, _ *goidc.Grant) {
				grants := oidctest.Grants(t, ctx)
				if len(grants) != 1 {
					t.Fatalf("len(grants) = %d, want 1", len(grants))
				}
				if grants[0].JWKThumbprint != "" {
					t.Errorf("grant.JWKThumbprint = %q, want empty", grants[0].JWKThumbprint)
				}
			},
		},
		{
			name: "unbound grant with a replayed dpop proof",
			setup: func() (oidc.Context, request, *goidc.Client, *goidc.Grant) {
				ctx, req, c, grant := setup(t)
				ctx.DPoPEnabled = true
				ctx.DPoPSigAlgs = []goidc.SignatureAlgorithm{goidc.SigAlgES256}
				ctx.Request.Method = http.MethodPost
				ctx.Request.RequestURI = "/token"
				ctx.ConsumeJTIFunc = func(context.Context, string) error {
					return errors.New("the jti was already used")
				}
				dpopJWT, _ := oidctest.DPoPProof(t, oidctest.DPoPProofOptions{Method: http.MethodPost, URI: ctx.Host + "/token"})
				ctx.Request.Header.Set(goidc.HeaderDPoP, dpopJWT)
				return ctx, req, c, grant
			},
			wantErr:         goidc.ErrorCodeInvalidRequest,
			wantDescription: "invalid DPoP proof",
			validate: func(t *testing.T, ctx oidc.Context, _ response, _ *goidc.Client, _ *goidc.Grant) {
				grants := oidctest.Grants(t, ctx)
				if len(grants) != 1 {
					t.Fatalf("len(grants) = %d, want 1", len(grants))
				}
				if grants[0].JWKThumbprint != "" {
					t.Errorf("grant.JWKThumbprint = %q, want empty", grants[0].JWKThumbprint)
				}
			},
		},
		{
			name: "unbound grant stays unbound when dpop is disabled",
			setup: func() (oidc.Context, request, *goidc.Client, *goidc.Grant) {
				ctx, req, c, grant := setup(t)
				ctx.Request.Method = http.MethodPost
				ctx.Request.RequestURI = "/token"
				dpopJWT, _ := oidctest.DPoPProof(t, oidctest.DPoPProofOptions{Method: http.MethodPost, URI: ctx.Host + "/token"})
				ctx.Request.Header.Set(goidc.HeaderDPoP, dpopJWT)
				return ctx, req, c, grant
			},
			validate: func(t *testing.T, ctx oidc.Context, resp response, _ *goidc.Client, _ *goidc.Grant) {
				grants := oidctest.Grants(t, ctx)
				if len(grants) != 1 {
					t.Fatalf("len(grants) = %d, want 1", len(grants))
				}
				if grants[0].JWKThumbprint != "" {
					t.Errorf("grant.JWKThumbprint = %q, want empty", grants[0].JWKThumbprint)
				}
				if resp.TokenType != goidc.TokenTypeBearer {
					t.Errorf("resp.TokenType = %q, want %q", resp.TokenType, goidc.TokenTypeBearer)
				}
			},
		},
		{
			name: "unbound grant is bound to mtls",
			setup: func() (oidc.Context, request, *goidc.Client, *goidc.Grant) {
				ctx, req, c, grant := setup(t)
				ctx.MTLSTokenBindingEnabled = true
				ctx.ClientCertFunc = func(context.Context) (*x509.Certificate, error) {
					return &x509.Certificate{Raw: []byte("test_client_cert")}, nil
				}
				return ctx, req, c, grant
			},
			validate: func(t *testing.T, ctx oidc.Context, resp response, _ *goidc.Client, _ *goidc.Grant) {
				grants := oidctest.Grants(t, ctx)
				if len(grants) != 1 {
					t.Fatalf("len(grants) = %d, want 1", len(grants))
				}
				if grants[0].CertThumbprint != tlsThumbprint(ctx) {
					t.Errorf("grant.CertThumbprint = %q, want %q", grants[0].CertThumbprint, tlsThumbprint(ctx))
				}

				claims, err := oidctest.SafeClaims(resp.AccessToken, oidctest.PrivateJWKS(t, ctx).Keys[0])
				if err != nil {
					t.Fatalf("error parsing claims: %v", err)
				}
				if diff := cmp.Diff(claims["cnf"], map[string]any{"x5t#S256": grants[0].CertThumbprint}); diff != "" {
					t.Error(diff)
				}
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			ctx, req, c, grant := test.setup()

			resp, err := generateToken(ctx, req)

			if gotErr, wantErr := err != nil, test.wantErr != ""; gotErr != wantErr {
				t.Fatalf("got err=%v, wantErr=%v", err, test.wantErr)
			}

			if test.wantErr != "" {
				var oidcErr goidc.Error
				if !errors.As(err, &oidcErr) || oidcErr.Code != test.wantErr {
					t.Fatalf("got %v, want error code %s", err, test.wantErr)
				}
				if test.wantDescription != "" && oidcErr.Description != test.wantDescription {
					t.Fatalf("error description = %q, want %q", oidcErr.Description, test.wantDescription)
				}
				if test.validateErr != nil {
					test.validateErr(t, err, c, grant)
				}
			}

			if test.validate != nil {
				test.validate(t, ctx, resp, c, grant)
			}
		})
	}
}

// TestGenerateRefreshToken_AttestationDPoP covers a client that authenticates
// with an attestation and proves possession of its key with the DPoP proof
// instead of the attestation PoP, while refreshing an unbound grant.
func TestGenerateRefreshToken_AttestationDPoP(t *testing.T) {
	setup := func(t *testing.T) (oidc.Context, *ecdsa.PrivateKey) {
		t.Helper()

		ctx := oidctest.NewContext(t)
		ctx.AuthnMethods = []goidc.AuthnMethod{goidc.AuthnMethodAttestationJWT}
		ctx.AuthnMethodAttestationJWTSigAlgs = []goidc.SignatureAlgorithm{goidc.SigAlgRS256}
		ctx.JWTLifetimeSecs = 600
		ctx.DPoPEnabled = true
		ctx.DPoPSigAlgs = []goidc.SignatureAlgorithm{goidc.SigAlgES256}
		ctx.RefreshTokenManager = oidctest.Manager(t, ctx)
		ctx.RefreshTokenFunc = func(context.Context) string { return strutil.Random(30) }
		ctx.Request.Method = http.MethodPost
		ctx.Request.RequestURI = "/token"

		issuerKey := oidctest.PrivateRS256JWK(t, "issuer_key", goidc.KeyUsageSignature)
		ctx.AuthnMethodAttestationJWTIssuerFunc = func(context.Context, goidc.ClientAttestation, *goidc.Client) (goidc.AttestationIssuer, error) {
			return goidc.AttestationIssuer{
				Issuer: "https://attester.example.com",
				JWKS: func(context.Context) (goidc.JSONWebKeySet, error) {
					return goidc.JSONWebKeySet{Keys: []goidc.JSONWebKey{issuerKey.Public()}}, nil
				},
			}, nil
		}

		c := &goidc.Client{
			ID: "attested_client",
			ClientMeta: goidc.ClientMeta{
				TokenAuthnMethod: goidc.AuthnMethodAttestationJWT,
				GrantTypes:       []goidc.GrantType{goidc.GrantRefreshToken},
				ScopeIDs:         oidctest.Scope1.ID,
			},
		}
		ctx.StaticClients = append(ctx.StaticClients, c)

		clientKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		attestation := oidctest.SignWithOptions(t, map[string]any{
			goidc.ClaimIssuer:  "https://attester.example.com",
			goidc.ClaimSubject: c.ID,
			goidc.ClaimExpiry:  timeutil.TimestampNow() + 300,
			"cnf": map[string]any{
				"jwk": jose.JSONWebKey{Key: clientKey.Public(), Algorithm: string(goidc.SigAlgES256)},
			},
		}, issuerKey, (&jose.SignerOptions{}).WithType("oauth-client-attestation+jwt"))
		ctx.Request.Header.Set("Oauth-Client-Attestation", attestation)

		now := timeutil.TimestampNow()
		if err := ctx.SaveGrant(&goidc.Grant{
			RefreshToken:          testRefreshToken,
			RefreshTokenExpiresAt: now + 60,
			CreatedAt:             now,
			Subject:               "random_user",
			ClientID:              c.ID,
			Scopes:                c.ScopeIDs,
			Store:                 make(map[string]any),
		}); err != nil {
			t.Fatal(err)
		}

		return ctx, clientKey
	}

	req := request{grantType: goidc.GrantRefreshToken, refreshToken: testRefreshToken}

	t.Run("dpop proof signed by the attestation key", func(t *testing.T) {
		ctx, clientKey := setup(t)
		dpopJWT, _ := oidctest.DPoPProof(t, oidctest.DPoPProofOptions{
			Method: http.MethodPost, URI: ctx.Host + "/token", Key: clientKey,
		})
		ctx.Request.Header.Set(goidc.HeaderDPoP, dpopJWT)

		resp, err := generateToken(ctx, req)
		if err != nil {
			t.Fatalf("generateToken() error = %v", err)
		}
		if resp.TokenType != goidc.TokenTypeDPoP {
			t.Errorf("resp.TokenType = %q, want %q", resp.TokenType, goidc.TokenTypeDPoP)
		}
	})

	t.Run("dpop proof with a forged signature", func(t *testing.T) {
		ctx, clientKey := setup(t)
		dpopJWT, _ := oidctest.DPoPProof(t, oidctest.DPoPProofOptions{
			Method: http.MethodPost, URI: ctx.Host + "/token", Key: clientKey,
		})
		// Keep the attestation key in the header, but drop the signature made with it.
		parts := strings.Split(dpopJWT, ".")
		parts[2] = base64.RawURLEncoding.EncodeToString(make([]byte, 64))
		ctx.Request.Header.Set(goidc.HeaderDPoP, strings.Join(parts, "."))

		_, err := generateToken(ctx, req)
		var oidcErr goidc.Error
		if !errors.As(err, &oidcErr) || oidcErr.Code != goidc.ErrorCodeInvalidClient {
			t.Fatalf("error = %v, want code %q", err, goidc.ErrorCodeInvalidClient)
		}

		grants := oidctest.Grants(t, ctx)
		if len(grants) != 1 || grants[0].JWKThumbprint != "" {
			t.Errorf("the grant must stay unbound")
		}
	})
}
