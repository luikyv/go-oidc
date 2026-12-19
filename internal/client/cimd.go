package client

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/luikyv/go-oidc/internal/oidc"
	"github.com/luikyv/go-oidc/internal/timeutil"
	"github.com/luikyv/go-oidc/pkg/goidc"
)

// cimdClient resolves a client whose client_id is the URL of its metadata
// document. A cached client is used until it expires, then the document is
// fetched again.
func cimdClient(ctx oidc.Context, id string) (*goidc.Client, error) {
	u, err := url.Parse(id)
	if err != nil {
		return nil, goidc.WrapError(goidc.ErrorCodeInvalidClient, "invalid client", err)
	}
	if u.Scheme != "https" || u.Host == "" || u.Path == "" || u.Fragment != "" || u.User != nil {
		return nil, goidc.WrapError(goidc.ErrorCodeInvalidClient, "invalid client",
			errors.New("the client id must be an https url with a path and without fragment or credentials"))
	}
	for segment := range strings.SplitSeq(u.Path, "/") {
		if segment == "." || segment == ".." {
			return nil, goidc.WrapError(goidc.ErrorCodeInvalidClient, "invalid client",
				errors.New("the client id must not contain dot path segments"))
		}
	}

	c, err := ctx.CIMDClient(id)
	if err != nil && !errors.Is(err, goidc.ErrNotFound) {
		return nil, fmt.Errorf("could not load the client: %w", err)
	}
	if err == nil && timeutil.TimestampNow() < c.ExpiresAt {
		return c, nil
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, id, nil)
	if err != nil {
		return nil, goidc.WrapError(goidc.ErrorCodeInvalidClient, "invalid client", err)
	}
	req.Header.Set("Accept", "application/json")

	resp, err := ctx.CIMDHTTPClient().Do(req)
	if err != nil {
		return nil, goidc.WrapError(goidc.ErrorCodeInvalidClient, "invalid client", err)
	}
	defer resp.Body.Close() //nolint:errcheck

	if resp.StatusCode != http.StatusOK {
		return nil, goidc.WrapError(goidc.ErrorCodeInvalidClient, "invalid client",
			fmt.Errorf("fetching the client metadata document returned status %d", resp.StatusCode))
	}

	if resp.ContentLength > maxResponseByteSize {
		return nil, goidc.WrapError(goidc.ErrorCodeInvalidClient, "invalid client",
			fmt.Errorf("client metadata document exceeds max size of %d bytes", maxResponseByteSize))
	}

	var doc struct {
		ClientID     string `json:"client_id"`
		ClientSecret string `json:"client_secret"`
		Meta
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxResponseByteSize+1)).Decode(&doc); err != nil {
		return nil, goidc.WrapError(goidc.ErrorCodeInvalidClient, "invalid client", err)
	}

	if doc.ClientID != id {
		return nil, goidc.WrapError(goidc.ErrorCodeInvalidClient, "invalid client",
			fmt.Errorf("the document client_id %q does not match the url", doc.ClientID))
	}

	// The document is public, so it can't hold a secret.
	if doc.ClientSecret != "" {
		return nil, goidc.WrapError(goidc.ErrorCodeInvalidClient, "invalid client",
			errors.New("the client metadata document must not contain a client_secret"))
	}

	// The document is shared across servers, so scopes this provider doesn't
	// know are dropped instead of failing the client.
	var scopes []string
	for scopeID := range strings.FieldsSeq(doc.ScopeIDs) {
		if slices.ContainsFunc(ctx.Scopes, func(s goidc.Scope) bool { return s.ID == scopeID }) {
			scopes = append(scopes, scopeID)
		}
	}
	doc.ScopeIDs = strings.Join(scopes, " ")

	if err := Resolve(ctx, &doc.Meta); err != nil {
		// Remapped from invalid_client_metadata, which is a DCR code and not valid at the endpoints where the client is resolved.
		return nil, goidc.WrapError(goidc.ErrorCodeInvalidClient, "invalid client", fmt.Errorf("could not resolve the client metadata document: %w", err))
	}

	if slices.Contains([]goidc.AuthnMethod{goidc.AuthnMethodSecretBasic, goidc.AuthnMethodSecretPost, goidc.AuthnMethodSecretJWT}, doc.TokenAuthnMethod) {
		return nil, goidc.WrapError(goidc.ErrorCodeInvalidClient, "invalid client",
			fmt.Errorf("token_endpoint_auth_method %s is not allowed for client metadata documents", doc.TokenAuthnMethod))
	}

	// Honor Cache-Control, capped at the configured lifetime.
	lifetimeSecs := ctx.CIMDLifetimeSecs
	for directive := range strings.SplitSeq(resp.Header.Get("Cache-Control"), ",") {
		directive = strings.ToLower(strings.TrimSpace(directive))
		switch {
		case directive == "no-store" || directive == "no-cache":
			lifetimeSecs = 0
		case strings.HasPrefix(directive, "max-age="):
			secs, err := strconv.Atoi(strings.TrimPrefix(directive, "max-age="))
			if err == nil {
				lifetimeSecs = min(lifetimeSecs, max(secs, 0))
			}
		}
	}

	now := timeutil.TimestampNow()
	c = &goidc.Client{
		ID:         id,
		CreatedAt:  now,
		ExpiresAt:  now + lifetimeSecs,
		ClientMeta: doc.ClientMeta,
	}

	if err := ctx.CIMDHandleClient(c); err != nil {
		return nil, err
	}

	if lifetimeSecs == 0 {
		return c, nil
	}

	if err := ctx.CIMDSaveClient(c); err != nil {
		return nil, fmt.Errorf("could not save the client: %w", err)
	}

	return c, nil
}
