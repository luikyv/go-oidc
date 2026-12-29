module github.com/luikyv/go-oidc/examples/vci

go 1.27

require (
	github.com/go-jose/go-jose/v4 v4.1.9
	github.com/google/uuid v1.6.0
	github.com/luikyv/go-oidc v0.23.0
	github.com/luikyv/go-sdjwt v0.2.0
)

// The example runs against the library in this repository.
replace github.com/luikyv/go-oidc => ../..
