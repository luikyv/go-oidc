package token

import (
	"errors"
	"fmt"
	"slices"

	"github.com/luikyv/go-oidc/internal/client"
	"github.com/luikyv/go-oidc/internal/oidc"
	"github.com/luikyv/go-oidc/internal/strutil"
	"github.com/luikyv/go-oidc/internal/timeutil"
	vcutil "github.com/luikyv/go-oidc/internal/vc/util"
	"github.com/luikyv/go-oidc/pkg/goidc"
)

func generateAuthCodeToken(ctx oidc.Context, req request) (response, error) {
	c, err := client.Authenticated(ctx, client.AuthnContextToken)
	if err != nil {
		return response{}, err
	}

	if req.code == "" {
		return response{}, goidc.WrapError(goidc.ErrorCodeInvalidRequest, "invalid request",
			errors.New("code is required"))
	}

	grant, err := ctx.GrantByAuthCode(req.code)
	if err != nil {
		if !errors.Is(err, goidc.ErrNotFound) {
			return response{}, fmt.Errorf("could not load the grant by auth code: %w", err)
		}
		return response{}, goidc.WrapError(goidc.ErrorCodeInvalidGrant, "invalid grant", err)
	}

	if grant.RevokedAt != 0 {
		return response{}, goidc.WrapError(goidc.ErrorCodeExpiredToken, "invalid grant", errors.New("grant was revoked"))
	}

	if !slices.Contains(c.GrantTypes, goidc.GrantAuthorizationCode) {
		return response{}, goidc.WrapError(goidc.ErrorCodeUnauthorizedClient, "unauthorized client", errors.New("the client is not allowed to use the authorization_code grant type"))
	}

	// [RFC 6749 §4.1.2] says reuse SHOULD revoke the grant. Only the code's own
	// client triggers that, as with token revocation (RFC 7009 §2.1), so a client
	// holding a leaked code can't revoke another client's grant.
	if c.ID != grant.ClientID {
		return response{}, goidc.WrapError(goidc.ErrorCodeInvalidGrant, "invalid grant", errors.New("the authorization code belongs to a different client"))
	}

	if grant.AuthCodeConsumedAt != 0 {
		grant.RevokedAt = timeutil.TimestampNow()
		if err := ctx.SaveGrant(grant); err != nil {
			return response{}, fmt.Errorf("could not revoke grant: %w", err)
		}
		return response{}, goidc.WrapError(goidc.ErrorCodeInvalidGrant, "invalid grant", errors.New("the authorization code has already been redeemed"))
	}

	if err := validateAuthCodeRequest(ctx, req, c, grant); err != nil {
		if _, ok := errors.AsType[goidc.Error](err); !ok {
			return response{}, err
		}
		grant.RevokedAt = timeutil.TimestampNow()
		if err := ctx.SaveGrant(grant); err != nil {
			return response{}, fmt.Errorf("could not revoke grant: %w", err)
		}
		return response{}, err
	}

	grant.JWKThumbprint = dpopThumbprint(ctx)
	grant.CertThumbprint = tlsThumbprint(ctx)
	grant.AuthCodeConsumedAt = timeutil.TimestampNow()
	issueRefreshToken(ctx, c, grant)
	if err := ctx.SaveGrant(grant); err != nil {
		return response{}, err
	}

	tkn, tokenValue, err := Issue(ctx, grant, c, &IssuanceOptions{
		Scopes:      req.scopes,
		AuthDetails: req.authDetails,
		Resources:   req.resources,
	})
	if err != nil {
		return response{}, err
	}

	resp := response{
		AccessToken:          tokenValue,
		ExpiresIn:            tkn.LifetimeSecs(),
		TokenType:            tkn.Type,
		RefreshToken:         grant.RefreshToken,
		Scopes:               tkn.Scopes,
		AuthorizationDetails: tkn.AuthDetails,
		Resources:            tkn.Resources,
	}
	if strutil.ContainsOpenID(tkn.Scopes) {
		resp.IDToken, err = MakeIDToken(ctx, c, IDTokenOptions{
			Subject: grant.Subject,
			Nonce:   grant.AuthParams.Nonce,
			Claims:  ctx.IDTokenClaims(grant),
		})
		if err != nil {
			return response{}, fmt.Errorf("could not generate id token for the authorization code grant: %w", err)
		}
	}
	return resp, nil
}

func validateAuthCodeRequest(ctx oidc.Context, req request, c *goidc.Client, grant *goidc.Grant) error {
	if timeutil.TimestampNow() >= grant.AuthCodeExpiresAt {
		return goidc.WrapError(goidc.ErrorCodeInvalidGrant, "invalid grant", errors.New("the authorization code has expired"))
	}

	if err := ValidateBinding(ctx, c, &bindindValidationOptions{
		tlsRequired:       grant.CertThumbprint != "",
		tlsCertThumbprint: grant.CertThumbprint,
		dpopRequired:      grant.JWKThumbprint != "",
		dpopJWKThumbprint: grant.JWKThumbprint,
	}); err != nil {
		return err
	}

	if req.redirectURI != grant.AuthParams.RedirectURI {
		return goidc.WrapError(goidc.ErrorCodeInvalidGrant, "invalid grant", errors.New("the redirect_uri does not match the authorization code"))
	}

	if err := validatePKCE(ctx, req, grant); err != nil {
		return err
	}

	if err := validateResources(ctx, req, &resourceValidationOptions{granted: grant.Resources}); err != nil {
		return err
	}

	if err := validateAuthDetails(ctx, req, c, &authDetailsValidationOptions{granted: grant.AuthDetails}); err != nil {
		return err
	}

	if err := validateVerifiableCredentials(ctx, grant); err != nil {
		return err
	}

	return validateScopes(ctx, req, c, &scopeValidationOptions{granted: grant.Scopes})
}

func validateVerifiableCredentials(ctx oidc.Context, grant *goidc.Grant) error {
	if !ctx.VCIEnabled {
		return nil
	}

	if _, _, err := vcutil.Resolve(ctx, vcutil.Request{
		Scopes:    grant.Scopes,
		Details:   grant.AuthDetails,
		Resources: grant.Resources,
	}); err != nil {
		return err
	}

	return nil
}
