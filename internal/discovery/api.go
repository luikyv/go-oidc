package discovery

import (
	"net/http"
	"net/url"
	"strings"

	"github.com/luikyv/go-oidc/internal/oidc"
	"github.com/luikyv/go-oidc/pkg/goidc"
)

func RegisterHandlers(router *http.ServeMux, config *oidc.Configuration, middlewares ...goidc.MiddlewareFunc) {
	issuer, _ := url.Parse(config.Host)
	issuerPath := strings.TrimSuffix(issuer.Path, "/")
	// OpenID Connect Discovery appends the well-known segment to the issuer
	// path, while RFC 8414 inserts it between the host and the path.
	router.Handle("GET "+issuerPath+"/.well-known/openid-configuration",
		goidc.ApplyMiddlewares(oidc.Handler(config, handleWellKnown), middlewares...))
	router.Handle("GET /.well-known/oauth-authorization-server"+issuerPath,
		goidc.ApplyMiddlewares(oidc.Handler(config, handleWellKnown), middlewares...))

	router.Handle("GET "+config.EndpointPrefix+config.JWKSEndpoint,
		goidc.ApplyMiddlewares(oidc.Handler(config, handleJWKS), middlewares...))
}

func handleWellKnown(ctx oidc.Context) {
	openidConfig := NewConfiguration(ctx)
	if err := ctx.Write(openidConfig, http.StatusOK); err != nil {
		ctx.WriteError(err)
	}
}

func handleJWKS(ctx oidc.Context) {
	jwks, err := ctx.PublicJWKS()
	if err != nil {
		ctx.WriteError(err)
		return
	}

	if err := ctx.Write(jwks, http.StatusOK); err != nil {
		ctx.WriteError(err)
	}
}
