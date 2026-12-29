package vc

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/go-jose/go-jose/v4"
	"github.com/google/go-cmp/cmp"
	"github.com/luikyv/go-oidc/internal/joseutil"
	"github.com/luikyv/go-oidc/internal/oidc"
	"github.com/luikyv/go-oidc/internal/oidctest"
	"github.com/luikyv/go-oidc/internal/timeutil"
	vcutil "github.com/luikyv/go-oidc/internal/vc/util"
	"github.com/luikyv/go-oidc/pkg/goidc"
)

func TestNewMetadata(t *testing.T) {
	issuerEncJWK := oidctest.PrivateRSAOAEPJWK(t, "issuer_enc_key")
	encJWKSFunc := func(context.Context) (goidc.JSONWebKeySet, error) {
		return goidc.JSONWebKeySet{Keys: []goidc.JSONWebKey{issuerEncJWK}}, nil
	}

	baseConfig := func() *oidc.Configuration {
		return &oidc.Configuration{
			Host:                      "https://op.example.com",
			VCISelfHost:               "https://credential-issuer.example.com",
			VCISelfCredentialEndpoint: "/credential",
			VCISelfConfigurations:     map[goidc.VCConfigurationID]goidc.VCConfiguration{},
		}
	}

	tests := []struct {
		name   string
		config func() *oidc.Configuration
		check  func(t *testing.T, m metadata)
	}{
		{
			name: "batch credential issuance omitted when batch size is one",
			config: func() *oidc.Configuration {
				config := baseConfig()
				config.VCISelfBatchSize = 1
				return config
			},
			check: func(t *testing.T, m metadata) {
				if m.BatchCredentialIssuance != nil {
					t.Fatal("batch_credential_issuance must be omitted")
				}
			},
		},
		{
			name: "batch credential issuance advertised when batch size is greater than one",
			config: func() *oidc.Configuration {
				config := baseConfig()
				config.VCISelfBatchSize = 10
				return config
			},
			check: func(t *testing.T, m metadata) {
				if m.BatchCredentialIssuance == nil {
					t.Fatal("batch_credential_issuance must be advertised")
				}
				if m.BatchCredentialIssuance.BatchSize != 10 {
					t.Fatalf("batch_size = %d, want 10", m.BatchCredentialIssuance.BatchSize)
				}
			},
		},
		{
			name: "encryption omitted when disabled",
			config: func() *oidc.Configuration {
				config := baseConfig()
				config.VCISelfEncKeyAlgs = []goidc.KeyEncryptionAlgorithm{goidc.KeyEncRSAOAEP}
				config.VCISelfEncContentAlgs = []goidc.ContentEncryptionAlgorithm{goidc.ContentEncAlgA128GCM}
				return config
			},
			check: func(t *testing.T, m metadata) {
				if m.CredentialResponseEncryption != nil {
					t.Fatal("credential_response_encryption must be omitted")
				}
				if m.CredentialRequestEncryption != nil {
					t.Fatal("credential_request_encryption must be omitted")
				}
			},
		},
		{
			name: "encryption advertised when enabled",
			config: func() *oidc.Configuration {
				config := baseConfig()
				config.VCISelfEncEnabled = true
				config.VCISelfEncJWKSFunc = encJWKSFunc
				config.VCISelfEncKeyAlgs = []goidc.KeyEncryptionAlgorithm{goidc.KeyEncRSAOAEP}
				config.VCISelfEncContentAlgs = []goidc.ContentEncryptionAlgorithm{goidc.ContentEncAlgA128GCM}
				return config
			},
			check: func(t *testing.T, m metadata) {
				if m.CredentialResponseEncryption == nil {
					t.Fatal("credential_response_encryption must be advertised")
				}
				if diff := cmp.Diff(m.CredentialResponseEncryption.AlgValuesSupported, []goidc.KeyEncryptionAlgorithm{goidc.KeyEncRSAOAEP}); diff != "" {
					t.Error(diff)
				}
				if diff := cmp.Diff(m.CredentialResponseEncryption.EncValuesSupported, []goidc.ContentEncryptionAlgorithm{goidc.ContentEncAlgA128GCM}); diff != "" {
					t.Error(diff)
				}
				if m.CredentialResponseEncryption.EncryptionRequired {
					t.Fatal("credential_response_encryption.encryption_required = true, want false")
				}

				if m.CredentialRequestEncryption == nil {
					t.Fatal("credential_request_encryption must be advertised")
				}
				if len(m.CredentialRequestEncryption.JWKS.Keys) != 1 || m.CredentialRequestEncryption.JWKS.Keys[0].KeyID != issuerEncJWK.KeyID {
					t.Fatalf("credential_request_encryption.jwks = %v, want the issuer encryption key", m.CredentialRequestEncryption.JWKS)
				}
				if !m.CredentialRequestEncryption.JWKS.Keys[0].IsPublic() {
					t.Fatal("credential_request_encryption.jwks must only have public keys")
				}
				if diff := cmp.Diff(m.CredentialRequestEncryption.EncValuesSupported, []goidc.ContentEncryptionAlgorithm{goidc.ContentEncAlgA128GCM}); diff != "" {
					t.Error(diff)
				}
				if m.CredentialRequestEncryption.EncryptionRequired {
					t.Fatal("credential_request_encryption.encryption_required = true, want false")
				}
			},
		},
		{
			name: "encryption advertised when required",
			config: func() *oidc.Configuration {
				config := baseConfig()
				config.VCISelfEncEnabled = true
				config.VCISelfEncRequired = true
				config.VCISelfEncJWKSFunc = encJWKSFunc
				config.VCISelfEncKeyAlgs = []goidc.KeyEncryptionAlgorithm{goidc.KeyEncRSAOAEP}
				config.VCISelfEncContentAlgs = []goidc.ContentEncryptionAlgorithm{goidc.ContentEncAlgA128GCM}
				return config
			},
			check: func(t *testing.T, m metadata) {
				if m.CredentialResponseEncryption == nil || !m.CredentialResponseEncryption.EncryptionRequired {
					t.Fatal("credential_response_encryption.encryption_required must be true")
				}
				if m.CredentialRequestEncryption == nil || !m.CredentialRequestEncryption.EncryptionRequired {
					t.Fatal("credential_request_encryption.encryption_required must be true")
				}
			},
		},
		{
			name:   "deferred credential endpoint omitted when disabled",
			config: baseConfig,
			check: func(t *testing.T, m metadata) {
				if m.DeferredCredentialEndpoint != "" {
					t.Fatal("deferred_credential_endpoint must be omitted")
				}
			},
		},
		{
			name: "deferred credential endpoint advertised when enabled",
			config: func() *oidc.Configuration {
				config := baseConfig()
				config.VCISelfDeferredEnabled = true
				config.VCISelfDeferredCredentialEndpoint = "/deferred_credential"
				return config
			},
			check: func(t *testing.T, m metadata) {
				want := "https://credential-issuer.example.com/deferred_credential"
				if m.DeferredCredentialEndpoint != want {
					t.Fatalf("deferred_credential_endpoint = %q, want %q", m.DeferredCredentialEndpoint, want)
				}
			},
		},
		{
			name:   "notification endpoint omitted when disabled",
			config: baseConfig,
			check: func(t *testing.T, m metadata) {
				if m.NotificationEndpoint != "" {
					t.Fatal("notification_endpoint must be omitted")
				}
			},
		},
		{
			name: "notification endpoint advertised when enabled",
			config: func() *oidc.Configuration {
				config := baseConfig()
				config.VCISelfNotificationEnabled = true
				config.VCISelfNotificationEndpoint = "/notification"
				return config
			},
			check: func(t *testing.T, m metadata) {
				want := "https://credential-issuer.example.com/notification"
				if m.NotificationEndpoint != want {
					t.Fatalf("notification_endpoint = %q, want %q", m.NotificationEndpoint, want)
				}
			},
		},
		{
			name: "credential configuration type advertised as vct",
			config: func() *oidc.Configuration {
				config := baseConfig()
				config.VCISelfConfigurations = map[goidc.VCConfigurationID]goidc.VCConfiguration{
					"identity": {
						Format: goidc.VCFormatDCSDJWT,
						Type:   "IdentityCredential",
					},
				}
				return config
			},
			check: func(t *testing.T, m metadata) {
				got := m.CredentialConfigurations["identity"].Type
				if got != "IdentityCredential" {
					t.Fatalf("vct = %q, want %q", got, "IdentityCredential")
				}
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			m, err := newMetadata(oidc.Context{Configuration: test.config()})
			if err != nil {
				t.Fatal(err)
			}
			test.check(t, m)
		})
	}
}

func TestResolve_Disabled(t *testing.T) {
	ctx := oidctest.NewContext(t)
	ctx.VCIEnabled = false

	_, _, err := vcutil.Resolve(ctx, vcutil.Request{})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestIssue(t *testing.T) {
	scope := goidc.NewScope("identity")
	encJWK := oidctest.PrivateRSAOAEPJWK(t, "wallet_key")
	encJWKOAEP256 := oidctest.PrivateRSAOAEP256JWK(t, "wallet_key")
	issuerEncJWK := oidctest.PrivateRSAOAEPJWK(t, "issuer_key")
	issuerEncJWKSFunc := func(context.Context) (goidc.JSONWebKeySet, error) {
		return goidc.JSONWebKeySet{Keys: []goidc.JSONWebKey{issuerEncJWK}}, nil
	}

	checkDeferred := func(t *testing.T, ctx oidc.Context, resp response, wantInterval int) {
		t.Helper()

		if !resp.Deferred {
			t.Fatal("resp.Deferred must be true")
		}
		if resp.TransactionID != "txn_id" {
			t.Fatalf("transaction_id = %q, want %q", resp.TransactionID, "txn_id")
		}
		if resp.Interval != wantInterval {
			t.Fatalf("interval = %d, want %d", resp.Interval, wantInterval)
		}
		if len(resp.Credentials) != 0 {
			t.Fatal("credentials must be empty when deferred")
		}

		deferral, err := ctx.VCDeferral("txn_id")
		if err != nil {
			t.Fatalf("VCDeferral() error = %v", err)
		}
		if deferral.GrantID != "grant" {
			t.Fatalf("grant_id = %q, want %q", deferral.GrantID, "grant")
		}
		if deferral.CredentialConfigurationID != "identity" {
			t.Fatalf("credential_configuration_id = %q, want %q", deferral.CredentialConfigurationID, "identity")
		}
	}

	tests := []struct {
		name     string
		ctx      func(t *testing.T) oidc.Context
		req      request
		wantCode goidc.ErrorCode
		check    func(t *testing.T, ctx oidc.Context, resp response)
	}{
		{
			name: "encrypted response",
			ctx: func(t *testing.T) oidc.Context {
				ctx := newCredentialIssueContext(t, scope)
				ctx.VCISelfEncEnabled = true
				ctx.VCISelfEncRequired = true
				ctx.VCISelfEncJWKSFunc = issuerEncJWKSFunc
				ctx.VCISelfEncKeyAlgs = []goidc.KeyEncryptionAlgorithm{goidc.KeyEncRSAOAEP}
				ctx.VCISelfEncContentAlgs = []goidc.ContentEncryptionAlgorithm{goidc.ContentEncAlgA128GCM}
				return ctx
			},
			req: request{
				JWE: encryptRequest(t, request{
					CredentialConfigurationID: "identity",
					CredentialResponseEncryption: &credentialResponseEncryption{
						JWK:           encJWK.Public(),
						ContentEncAlg: goidc.ContentEncAlgA128GCM,
					},
				}, issuerEncJWK, goidc.ContentEncAlgA128GCM),
			},
			check: func(t *testing.T, ctx oidc.Context, resp response) {
				if resp.JWT == "" {
					t.Fatal("encrypted credential response is empty")
				}

				jwe, err := jose.ParseEncryptedCompact(
					resp.JWT,
					[]goidc.KeyEncryptionAlgorithm{goidc.KeyEncRSAOAEP},
					[]goidc.ContentEncryptionAlgorithm{goidc.ContentEncAlgA128GCM},
				)
				if err != nil {
					t.Fatalf("ParseEncrypted() error = %v", err)
				}
				payload, err := jwe.Decrypt(encJWK.Key)
				if err != nil {
					t.Fatalf("Decrypt() error = %v", err)
				}

				var decrypted response
				if err := json.Unmarshal(payload, &decrypted); err != nil {
					t.Fatalf("Unmarshal() error = %v", err)
				}
				if len(decrypted.Credentials) != 1 || decrypted.Credentials[0].Credential != "credential" {
					t.Fatalf("credentials = %+v, want credential", decrypted.Credentials)
				}
			},
		},
		{
			name: "no credential configuration id or identifier",
			ctx: func(t *testing.T) oidc.Context {
				return newCredentialIssueContext(t, scope)
			},
			req:      request{},
			wantCode: goidc.ErrorCodeInvalidCredentialRequest,
		},
		{
			name: "both credential configuration id and identifier",
			ctx: func(t *testing.T) oidc.Context {
				return newCredentialIssueContext(t, scope)
			},
			req:      request{CredentialConfigurationID: "identity", CredentialIdentifier: "identity_1"},
			wantCode: goidc.ErrorCodeInvalidCredentialRequest,
		},
		{
			name: "unknown credential configuration",
			ctx: func(t *testing.T) oidc.Context {
				return newCredentialIssueContext(t, scope)
			},
			req:      request{CredentialConfigurationID: "unknown"},
			wantCode: goidc.ErrorCodeUnknownCredentialConfiguration,
		},
		{
			name: "unknown credential identifier",
			ctx: func(t *testing.T) oidc.Context {
				return newCredentialIssueContext(t, scope)
			},
			req:      request{CredentialIdentifier: "identity_1"},
			wantCode: goidc.ErrorCodeUnknownCredentialIdentifier,
		},
		{
			name: "credential configuration scope not granted",
			ctx: func(t *testing.T) oidc.Context {
				ctx := newCredentialIssueContext(t, scope)
				config := ctx.VCISelfConfigurations["identity"]
				config.Scope = goidc.NewScope("other")
				ctx.VCISelfConfigurations["identity"] = config
				return ctx
			},
			req:      request{CredentialConfigurationID: "identity"},
			wantCode: goidc.ErrorCodeInvalidToken,
		},
		{
			name: "proof missing",
			ctx: func(t *testing.T) oidc.Context {
				return newProofContext(t, scope)
			},
			req:      request{CredentialConfigurationID: "identity"},
			wantCode: goidc.ErrorCodeInvalidProof,
		},
		{
			name: "proof invalid signature",
			ctx: func(t *testing.T) oidc.Context {
				return newProofContext(t, scope)
			},
			req: func() request {
				signingKey := oidctest.PrivatePS256JWK(t, "signing_key", goidc.KeyUsageSignature)
				otherKey := oidctest.PrivatePS256JWK(t, "other_key", goidc.KeyUsageSignature)
				proof := oidctest.SignWithOptions(t, map[string]any{
					goidc.ClaimIssuer:   "client",
					goidc.ClaimAudience: oidctest.NewContext(t).Host,
					goidc.ClaimIssuedAt: timeutil.TimestampNow(),
				}, signingKey, (&jose.SignerOptions{}).WithType(jwtTypeProofJWT).WithHeader("jwk", otherKey.Public()))
				req := request{CredentialConfigurationID: "identity"}
				req.Proofs.JWT = []string{proof}
				return req
			}(),
			wantCode: goidc.ErrorCodeInvalidProof,
		},
		{
			name: "required encryption missing",
			ctx: func(t *testing.T) oidc.Context {
				ctx := newCredentialIssueContext(t, scope)
				ctx.VCISelfEncEnabled = true
				ctx.VCISelfEncRequired = true
				return ctx
			},
			req:      request{CredentialConfigurationID: "identity"},
			wantCode: goidc.ErrorCodeInvalidEncryptionParameters,
		},
		{
			name: "response encryption in unencrypted request",
			ctx: func(t *testing.T) oidc.Context {
				ctx := newCredentialIssueContext(t, scope)
				ctx.VCISelfEncEnabled = true
				ctx.VCISelfEncJWKSFunc = issuerEncJWKSFunc
				ctx.VCISelfEncKeyAlgs = []goidc.KeyEncryptionAlgorithm{goidc.KeyEncRSAOAEP}
				ctx.VCISelfEncContentAlgs = []goidc.ContentEncryptionAlgorithm{goidc.ContentEncAlgA128GCM}
				return ctx
			},
			req: request{
				CredentialConfigurationID: "identity",
				CredentialResponseEncryption: &credentialResponseEncryption{
					JWK:           encJWK.Public(),
					ContentEncAlg: goidc.ContentEncAlgA128GCM,
				},
			},
			wantCode: goidc.ErrorCodeInvalidEncryptionParameters,
		},
		{
			name: "encrypted request",
			ctx: func(t *testing.T) oidc.Context {
				ctx := newCredentialIssueContext(t, scope)
				ctx.VCISelfEncEnabled = true
				ctx.VCISelfEncJWKSFunc = issuerEncJWKSFunc
				ctx.VCISelfEncKeyAlgs = []goidc.KeyEncryptionAlgorithm{goidc.KeyEncRSAOAEP}
				ctx.VCISelfEncContentAlgs = []goidc.ContentEncryptionAlgorithm{goidc.ContentEncAlgA128GCM}
				return ctx
			},
			req: request{
				JWE: encryptRequest(t, request{CredentialConfigurationID: "identity"}, issuerEncJWK, goidc.ContentEncAlgA128GCM),
			},
			check: func(t *testing.T, ctx oidc.Context, resp response) {
				if resp.JWT != "" {
					t.Fatal("the response must not be encrypted")
				}
				if len(resp.Credentials) != 1 || resp.Credentials[0].Credential != "credential" {
					t.Fatalf("credentials = %+v, want credential", resp.Credentials)
				}
			},
		},
		{
			name: "encrypted request when encryption disabled",
			ctx: func(t *testing.T) oidc.Context {
				return newCredentialIssueContext(t, scope)
			},
			req: request{
				JWE: encryptRequest(t, request{CredentialConfigurationID: "identity"}, issuerEncJWK, goidc.ContentEncAlgA128GCM),
			},
			wantCode: goidc.ErrorCodeInvalidCredentialRequest,
		},
		{
			name: "encrypted request with unknown key",
			ctx: func(t *testing.T) oidc.Context {
				ctx := newCredentialIssueContext(t, scope)
				ctx.VCISelfEncEnabled = true
				ctx.VCISelfEncJWKSFunc = issuerEncJWKSFunc
				ctx.VCISelfEncKeyAlgs = []goidc.KeyEncryptionAlgorithm{goidc.KeyEncRSAOAEP}
				ctx.VCISelfEncContentAlgs = []goidc.ContentEncryptionAlgorithm{goidc.ContentEncAlgA128GCM}
				return ctx
			},
			req: request{
				JWE: encryptRequest(t, request{CredentialConfigurationID: "identity"}, oidctest.PrivateRSAOAEPJWK(t, "unknown_key"), goidc.ContentEncAlgA128GCM),
			},
			wantCode: goidc.ErrorCodeInvalidEncryptionParameters,
		},
		{
			name: "encrypted request with alg different from the key",
			ctx: func(t *testing.T) oidc.Context {
				ctx := newCredentialIssueContext(t, scope)
				ctx.VCISelfEncEnabled = true
				ctx.VCISelfEncJWKSFunc = issuerEncJWKSFunc
				ctx.VCISelfEncKeyAlgs = []goidc.KeyEncryptionAlgorithm{goidc.KeyEncRSAOAEP, goidc.KeyEncRSAOAEP256}
				ctx.VCISelfEncContentAlgs = []goidc.ContentEncryptionAlgorithm{goidc.ContentEncAlgA128GCM}
				return ctx
			},
			req: request{
				JWE: func() string {
					jwk := issuerEncJWK
					jwk.Algorithm = string(goidc.KeyEncRSAOAEP256)
					return encryptRequest(t, request{CredentialConfigurationID: "identity"}, jwk, goidc.ContentEncAlgA128GCM)
				}(),
			},
			wantCode: goidc.ErrorCodeInvalidEncryptionParameters,
		},
		{
			name: "encrypted request with unsupported content algorithm",
			ctx: func(t *testing.T) oidc.Context {
				ctx := newCredentialIssueContext(t, scope)
				ctx.VCISelfEncEnabled = true
				ctx.VCISelfEncJWKSFunc = issuerEncJWKSFunc
				ctx.VCISelfEncKeyAlgs = []goidc.KeyEncryptionAlgorithm{goidc.KeyEncRSAOAEP}
				ctx.VCISelfEncContentAlgs = []goidc.ContentEncryptionAlgorithm{goidc.ContentEncAlgA256GCM}
				return ctx
			},
			req: request{
				JWE: encryptRequest(t, request{CredentialConfigurationID: "identity"}, issuerEncJWK, goidc.ContentEncAlgA128GCM),
			},
			wantCode: goidc.ErrorCodeInvalidEncryptionParameters,
		},
		{
			name: "malformed encrypted request",
			ctx: func(t *testing.T) oidc.Context {
				ctx := newCredentialIssueContext(t, scope)
				ctx.VCISelfEncEnabled = true
				ctx.VCISelfEncJWKSFunc = issuerEncJWKSFunc
				ctx.VCISelfEncKeyAlgs = []goidc.KeyEncryptionAlgorithm{goidc.KeyEncRSAOAEP}
				ctx.VCISelfEncContentAlgs = []goidc.ContentEncryptionAlgorithm{goidc.ContentEncAlgA128GCM}
				return ctx
			},
			req:      request{JWE: "invalid"},
			wantCode: goidc.ErrorCodeInvalidEncryptionParameters,
		},
		{
			name: "private jwk",
			ctx: func(t *testing.T) oidc.Context {
				ctx := newCredentialIssueContext(t, scope)
				ctx.VCISelfEncEnabled = true
				ctx.VCISelfEncJWKSFunc = issuerEncJWKSFunc
				ctx.VCISelfEncKeyAlgs = []goidc.KeyEncryptionAlgorithm{goidc.KeyEncRSAOAEP}
				ctx.VCISelfEncContentAlgs = []goidc.ContentEncryptionAlgorithm{goidc.ContentEncAlgA128GCM}
				return ctx
			},
			req: request{
				JWE: encryptRequest(t, request{
					CredentialConfigurationID: "identity",
					CredentialResponseEncryption: &credentialResponseEncryption{
						JWK:           encJWK,
						ContentEncAlg: goidc.ContentEncAlgA128GCM,
					},
				}, issuerEncJWK, goidc.ContentEncAlgA128GCM),
			},
			wantCode: goidc.ErrorCodeInvalidEncryptionParameters,
		},
		{
			name: "unsupported key algorithm",
			ctx: func(t *testing.T) oidc.Context {
				ctx := newCredentialIssueContext(t, scope)
				ctx.VCISelfEncEnabled = true
				ctx.VCISelfEncJWKSFunc = issuerEncJWKSFunc
				ctx.VCISelfEncKeyAlgs = []goidc.KeyEncryptionAlgorithm{goidc.KeyEncRSAOAEP}
				ctx.VCISelfEncContentAlgs = []goidc.ContentEncryptionAlgorithm{goidc.ContentEncAlgA128GCM}
				return ctx
			},
			req: request{
				JWE: encryptRequest(t, request{
					CredentialConfigurationID: "identity",
					CredentialResponseEncryption: &credentialResponseEncryption{
						JWK:           encJWKOAEP256.Public(),
						ContentEncAlg: goidc.ContentEncAlgA128GCM,
					},
				}, issuerEncJWK, goidc.ContentEncAlgA128GCM),
			},
			wantCode: goidc.ErrorCodeInvalidEncryptionParameters,
		},
		{
			name: "unsupported content algorithm",
			ctx: func(t *testing.T) oidc.Context {
				ctx := newCredentialIssueContext(t, scope)
				ctx.VCISelfEncEnabled = true
				ctx.VCISelfEncJWKSFunc = issuerEncJWKSFunc
				ctx.VCISelfEncKeyAlgs = []goidc.KeyEncryptionAlgorithm{goidc.KeyEncRSAOAEP}
				ctx.VCISelfEncContentAlgs = []goidc.ContentEncryptionAlgorithm{goidc.ContentEncAlgA256GCM}
				return ctx
			},
			req: request{
				JWE: encryptRequest(t, request{
					CredentialConfigurationID: "identity",
					CredentialResponseEncryption: &credentialResponseEncryption{
						JWK:           encJWK.Public(),
						ContentEncAlg: goidc.ContentEncAlgA128GCM,
					},
				}, issuerEncJWK, goidc.ContentEncAlgA256GCM),
			},
			wantCode: goidc.ErrorCodeInvalidEncryptionParameters,
		},
		{
			name: "zip unsupported",
			ctx: func(t *testing.T) oidc.Context {
				ctx := newCredentialIssueContext(t, scope)
				ctx.VCISelfEncEnabled = true
				ctx.VCISelfEncJWKSFunc = issuerEncJWKSFunc
				ctx.VCISelfEncKeyAlgs = []goidc.KeyEncryptionAlgorithm{goidc.KeyEncRSAOAEP}
				ctx.VCISelfEncContentAlgs = []goidc.ContentEncryptionAlgorithm{goidc.ContentEncAlgA128GCM}
				ctx.VCISelfResponseEncCompressionEnabled = true
				return ctx
			},
			req: request{
				JWE: encryptRequest(t, request{
					CredentialConfigurationID: "identity",
					CredentialResponseEncryption: &credentialResponseEncryption{
						JWK:           encJWK.Public(),
						ContentEncAlg: goidc.ContentEncAlgA128GCM,
						ZipAlg:        "DEF",
					},
				}, issuerEncJWK, goidc.ContentEncAlgA128GCM),
			},
			wantCode: goidc.ErrorCodeInvalidEncryptionParameters,
		},
		{
			name: "notification id",
			ctx: func(t *testing.T) oidc.Context {
				ctx := newCredentialIssueContext(t, scope)
				ctx.VCISelfNotificationEnabled = true
				ctx.VCISelfNotificationManager = oidctest.Manager(t, ctx)
				ctx.VCISelfNotificationIDFunc = func(context.Context) string { return "notification_id" }

				config := ctx.VCISelfConfigurations["identity"]
				config.Issue = func(_ context.Context, _ *goidc.Grant, opts goidc.VCIssuanceOptions) (string, error) {
					if opts.NotificationID != "notification_id" {
						t.Fatalf("VCIssuanceOptions.NotificationID = %q, want %q", opts.NotificationID, "notification_id")
					}
					return "credential", nil
				}
				ctx.VCISelfConfigurations["identity"] = config
				return ctx
			},
			req: request{CredentialConfigurationID: "identity"},
			check: func(t *testing.T, ctx oidc.Context, resp response) {
				if resp.NotificationID != "notification_id" {
					t.Fatalf("notification_id = %q, want %q", resp.NotificationID, "notification_id")
				}
				notification, err := ctx.VCNotification("notification_id")
				if err != nil {
					t.Fatalf("VCNotification() error = %v", err)
				}
				if notification.GrantID != "grant" {
					t.Fatalf("grant_id = %q, want %q", notification.GrantID, "grant")
				}
				if notification.ClientID != "client" {
					t.Fatalf("client_id = %q, want %q", notification.ClientID, "client")
				}
				if notification.CredentialConfigurationID != "identity" {
					t.Fatalf("credential_configuration_id = %q, want %q", notification.CredentialConfigurationID, "identity")
				}
			},
		},
		{
			name: "notification disabled",
			ctx: func(t *testing.T) oidc.Context {
				ctx := newCredentialIssueContext(t, scope)

				config := ctx.VCISelfConfigurations["identity"]
				config.Issue = func(_ context.Context, _ *goidc.Grant, opts goidc.VCIssuanceOptions) (string, error) {
					if opts.NotificationID != "" {
						t.Fatalf("VCIssuanceOptions.NotificationID = %q, want empty", opts.NotificationID)
					}
					return "credential", nil
				}
				ctx.VCISelfConfigurations["identity"] = config
				return ctx
			},
			req: request{CredentialConfigurationID: "identity"},
			check: func(t *testing.T, ctx oidc.Context, resp response) {
				if resp.NotificationID != "" {
					t.Fatalf("notification_id = %q, want empty", resp.NotificationID)
				}
			},
		},
		{
			name: "deferred with default interval",
			ctx: func(t *testing.T) oidc.Context {
				return newDeferredContext(t, func(context.Context, *goidc.Grant, *goidc.VCDeferral) (goidc.VCDeferralResult, error) {
					return goidc.VCDeferralResult{Pending: true}, nil
				})
			},
			req: request{CredentialConfigurationID: "identity"},
			check: func(t *testing.T, ctx oidc.Context, resp response) {
				checkDeferred(t, ctx, resp, 5)
			},
		},
		{
			name: "deferred with custom interval",
			ctx: func(t *testing.T) oidc.Context {
				return newDeferredContext(t, func(context.Context, *goidc.Grant, *goidc.VCDeferral) (goidc.VCDeferralResult, error) {
					return goidc.VCDeferralResult{Pending: true, IntervalSecs: 42}, nil
				})
			},
			req: request{CredentialConfigurationID: "identity"},
			check: func(t *testing.T, ctx oidc.Context, resp response) {
				checkDeferred(t, ctx, resp, 42)
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			ctx := test.ctx(t)
			resp, err := issue(ctx, test.req)
			if test.wantCode != "" {
				var oidcErr goidc.Error
				if !errors.As(err, &oidcErr) || oidcErr.Code != test.wantCode {
					t.Fatalf("error = %v, want code %q", err, test.wantCode)
				}
				return
			}
			if err != nil {
				t.Fatalf("issue() error = %v", err)
			}
			test.check(t, ctx, resp)
		})
	}
}

// encryptRequest encrypts req to the credential issuer key jwk, as a wallet
// does when it sends an encrypted request.
func encryptRequest(t *testing.T, req any, jwk goidc.JSONWebKey, enc goidc.ContentEncryptionAlgorithm) string {
	t.Helper()

	payload, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}

	jwe, err := joseutil.Encrypt(string(payload), jwk.Public(), enc, nil)
	if err != nil {
		t.Fatal(err)
	}
	return jwe
}

func newCredentialIssueContext(t *testing.T, scope goidc.Scope) oidc.Context {
	t.Helper()

	ctx := oidctest.NewContext(t)
	ctx.OpaqueTokenEnabled = true
	ctx.OpaqueTokenManager = oidctest.Manager(t, ctx)
	ctx.Request.Header.Set("Authorization", "Bearer access_token")
	ctx.VCISelfHost = ctx.Host
	ctx.VCISelfConfigurations = map[goidc.VCConfigurationID]goidc.VCConfiguration{
		"identity": {
			Scope: scope,
			Issue: func(context.Context, *goidc.Grant, goidc.VCIssuanceOptions) (string, error) {
				return "credential", nil
			},
		},
	}
	now := timeutil.TimestampNow()
	grant := &goidc.Grant{
		ID:        "grant",
		ClientID:  "client",
		CreatedAt: now,
		Scopes:    scope.ID,
	}
	if err := ctx.SaveGrant(grant); err != nil {
		t.Fatalf("SaveGrant() error = %v", err)
	}
	if err := ctx.SaveOpaqueToken(&goidc.Token{
		ID:        "access_token",
		GrantID:   grant.ID,
		ClientID:  grant.ClientID,
		CreatedAt: now,
		ExpiresAt: now + 60,
		Format:    goidc.TokenFormatOpaque,
		Type:      goidc.TokenTypeBearer,
		Scopes:    scope.ID,
	}); err != nil {
		t.Fatalf("SaveOpaqueToken() error = %v", err)
	}

	return ctx
}

func newProofContext(t *testing.T, scope goidc.Scope) oidc.Context {
	t.Helper()

	ctx := newCredentialIssueContext(t, scope)
	ctx.VCISelfBatchSize = 1
	config := ctx.VCISelfConfigurations["identity"]
	config.ProofTypes = map[goidc.VCProofType]goidc.VCProofConfiguration{
		goidc.VCProofTypeJWT: {SigAlgs: []goidc.SignatureAlgorithm{goidc.SigAlgPS256}},
	}
	ctx.VCISelfConfigurations["identity"] = config
	return ctx
}

func newDeferredContext(t *testing.T, isDeferred goidc.VCIsDeferredFunc) oidc.Context {
	t.Helper()

	ctx := newCredentialIssueContext(t, goidc.NewScope("identity"))
	ctx.RefreshTokenManager = oidctest.Manager(t, ctx)
	ctx.VCISelfDeferredEnabled = true
	ctx.VCISelfDeferredManager = oidctest.Manager(t, ctx)
	ctx.VCISelfDeferredIDFunc = func(context.Context) string { return "txn_id" }
	ctx.VCISelfDeferredIntervalSecs = 5

	config := ctx.VCISelfConfigurations["identity"]
	config.IsDeferred = isDeferred
	ctx.VCISelfConfigurations["identity"] = config

	return ctx
}

func TestDeferredCredential_Errors(t *testing.T) {
	tests := []struct {
		name     string
		setup    func(t *testing.T, ctx oidc.Context) oidc.Context
		req      deferredRequest
		wantCode goidc.ErrorCode
	}{
		{
			name:     "missing transaction id",
			req:      deferredRequest{},
			wantCode: goidc.ErrorCodeInvalidCredentialRequest,
		},
		{
			name: "invalid token",
			setup: func(t *testing.T, ctx oidc.Context) oidc.Context {
				ctx.Request.Header.Set("Authorization", "Bearer not_the_access_token")
				return ctx
			},
			req:      deferredRequest{TransactionID: "txn_id"},
			wantCode: goidc.ErrorCodeInvalidToken,
		},
		{
			name:     "unknown transaction id",
			req:      deferredRequest{TransactionID: "does_not_exist"},
			wantCode: goidc.ErrorCodeInvalidTransactionID,
		},
		{
			name: "grant mismatch",
			setup: func(t *testing.T, ctx oidc.Context) oidc.Context {
				if err := ctx.VCSaveDeferral(&goidc.VCDeferral{
					ID:                        "txn_id",
					GrantID:                   "some_other_grant",
					CredentialConfigurationID: "identity",
				}); err != nil {
					t.Fatalf("VCSaveDeferral() error = %v", err)
				}
				return ctx
			},
			req:      deferredRequest{TransactionID: "txn_id"},
			wantCode: goidc.ErrorCodeInvalidTransactionID,
		},
		{
			name: "already consumed",
			setup: func(t *testing.T, ctx oidc.Context) oidc.Context {
				if err := ctx.VCSaveDeferral(&goidc.VCDeferral{
					ID:                        "txn_id",
					GrantID:                   "grant",
					CredentialConfigurationID: "identity",
					ConsumedAt:                timeutil.TimestampNow(),
				}); err != nil {
					t.Fatalf("VCSaveDeferral() error = %v", err)
				}
				return ctx
			},
			req:      deferredRequest{TransactionID: "txn_id"},
			wantCode: goidc.ErrorCodeInvalidTransactionID,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			ctx := newDeferredContext(t, nil)
			if test.setup != nil {
				ctx = test.setup(t, ctx)
			}

			_, err := deferredCredential(ctx, test.req)
			var oidcErr goidc.Error
			if !errors.As(err, &oidcErr) || oidcErr.Code != test.wantCode {
				t.Fatalf("error = %v, want code %q", err, test.wantCode)
			}
		})
	}
}

func TestDeferredCredential_Poll(t *testing.T) {
	tests := []struct {
		name        string
		isDeferred  goidc.VCIsDeferredFunc
		wantPending bool
		check       func(t *testing.T, ctx oidc.Context, resp response)
	}{
		{
			name: "still pending",
			isDeferred: func(_ context.Context, _ *goidc.Grant, deferral *goidc.VCDeferral) (goidc.VCDeferralResult, error) {
				deferral.Store = map[string]any{"review_id": "123"}
				return goidc.VCDeferralResult{Pending: true}, nil
			},
			wantPending: true,
			check: func(t *testing.T, ctx oidc.Context, resp response) {
				if resp.TransactionID != "txn_id" {
					t.Fatalf("transaction_id = %q, want %q", resp.TransactionID, "txn_id")
				}
				if resp.Interval != 5 {
					t.Fatalf("interval = %d, want 5", resp.Interval)
				}
				if len(resp.Credentials) != 0 {
					t.Fatal("credentials must be empty while pending")
				}

				deferral, err := ctx.VCDeferral("txn_id")
				if err != nil {
					t.Fatalf("VCDeferral() error = %v", err)
				}
				if deferral.ConsumedAt != 0 {
					t.Fatal("deferral must not be consumed while pending")
				}
				if deferral.Store["review_id"] != "123" {
					t.Fatalf("store = %+v, want review_id = 123", deferral.Store)
				}
			},
		},
		{
			name: "resolved",
			isDeferred: func(context.Context, *goidc.Grant, *goidc.VCDeferral) (goidc.VCDeferralResult, error) {
				return goidc.VCDeferralResult{Pending: false}, nil
			},
			check: func(t *testing.T, ctx oidc.Context, resp response) {
				if resp.TransactionID != "" {
					t.Fatalf("transaction_id = %q, want empty", resp.TransactionID)
				}
				if len(resp.Credentials) != 1 || resp.Credentials[0].Credential != "credential" {
					t.Fatalf("credentials = %+v, want one credential", resp.Credentials)
				}

				deferral, err := ctx.VCDeferral("txn_id")
				if err != nil {
					t.Fatalf("VCDeferral() error = %v", err)
				}
				if deferral.ConsumedAt == 0 {
					t.Fatal("deferral must be consumed once resolved")
				}

				// Polling again after resolution must fail, since the deferral was consumed.
				_, err = deferredCredential(ctx, deferredRequest{TransactionID: "txn_id"})
				var oidcErr goidc.Error
				if !errors.As(err, &oidcErr) || oidcErr.Code != goidc.ErrorCodeInvalidTransactionID {
					t.Fatalf("error = %v, want code %q", err, goidc.ErrorCodeInvalidTransactionID)
				}
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			ctx := newDeferredContext(t, test.isDeferred)
			if err := ctx.VCSaveDeferral(&goidc.VCDeferral{
				ID:                        "txn_id",
				GrantID:                   "grant",
				CredentialConfigurationID: "identity",
			}); err != nil {
				t.Fatalf("VCSaveDeferral() error = %v", err)
			}

			resp, err := deferredCredential(ctx, deferredRequest{TransactionID: "txn_id"})
			if err != nil {
				t.Fatalf("deferredCredential() error = %v", err)
			}
			if resp.Deferred != test.wantPending {
				t.Fatalf("resp.Deferred = %t, want %t", resp.Deferred, test.wantPending)
			}
			test.check(t, ctx, resp)
		})
	}
}

func TestDeferredCredential_ResponseEncryptionValidation(t *testing.T) {
	encJWK := oidctest.PrivateRSAOAEPJWK(t, "wallet_key")
	encJWKOAEP256 := oidctest.PrivateRSAOAEP256JWK(t, "wallet_key")
	issuerEncJWK := oidctest.PrivateRSAOAEPJWK(t, "issuer_key")
	issuerEncJWKSFunc := func(context.Context) (goidc.JSONWebKeySet, error) {
		return goidc.JSONWebKeySet{Keys: []goidc.JSONWebKey{issuerEncJWK}}, nil
	}

	tests := []struct {
		name  string
		setup func(oidc.Context) oidc.Context
		req   deferredRequest
	}{
		{
			name: "required encryption missing",
			setup: func(ctx oidc.Context) oidc.Context {
				ctx.VCISelfEncEnabled = true
				ctx.VCISelfEncRequired = true
				return ctx
			},
			req: deferredRequest{TransactionID: "txn_id"},
		},
		{
			name: "response encryption in unencrypted request",
			setup: func(ctx oidc.Context) oidc.Context {
				ctx.VCISelfEncEnabled = true
				ctx.VCISelfEncJWKSFunc = issuerEncJWKSFunc
				ctx.VCISelfEncKeyAlgs = []goidc.KeyEncryptionAlgorithm{goidc.KeyEncRSAOAEP}
				ctx.VCISelfEncContentAlgs = []goidc.ContentEncryptionAlgorithm{goidc.ContentEncAlgA128GCM}
				return ctx
			},
			req: deferredRequest{
				TransactionID: "txn_id",
				CredentialResponseEncryption: &credentialResponseEncryption{
					JWK:           encJWK.Public(),
					ContentEncAlg: goidc.ContentEncAlgA128GCM,
				},
			},
		},
		{
			name: "encrypted request with unknown key",
			setup: func(ctx oidc.Context) oidc.Context {
				ctx.VCISelfEncEnabled = true
				ctx.VCISelfEncJWKSFunc = issuerEncJWKSFunc
				ctx.VCISelfEncKeyAlgs = []goidc.KeyEncryptionAlgorithm{goidc.KeyEncRSAOAEP}
				ctx.VCISelfEncContentAlgs = []goidc.ContentEncryptionAlgorithm{goidc.ContentEncAlgA128GCM}
				return ctx
			},
			req: deferredRequest{
				JWE: encryptRequest(t, deferredRequest{TransactionID: "txn_id"}, oidctest.PrivateRSAOAEPJWK(t, "unknown_key"), goidc.ContentEncAlgA128GCM),
			},
		},
		{
			name: "private jwk",
			setup: func(ctx oidc.Context) oidc.Context {
				ctx.VCISelfEncEnabled = true
				ctx.VCISelfEncJWKSFunc = issuerEncJWKSFunc
				ctx.VCISelfEncKeyAlgs = []goidc.KeyEncryptionAlgorithm{goidc.KeyEncRSAOAEP}
				ctx.VCISelfEncContentAlgs = []goidc.ContentEncryptionAlgorithm{goidc.ContentEncAlgA128GCM}
				return ctx
			},
			req: deferredRequest{
				JWE: encryptRequest(t, deferredRequest{
					TransactionID: "txn_id",
					CredentialResponseEncryption: &credentialResponseEncryption{
						JWK:           encJWK,
						ContentEncAlg: goidc.ContentEncAlgA128GCM,
					},
				}, issuerEncJWK, goidc.ContentEncAlgA128GCM),
			},
		},
		{
			name: "unsupported key algorithm",
			setup: func(ctx oidc.Context) oidc.Context {
				ctx.VCISelfEncEnabled = true
				ctx.VCISelfEncJWKSFunc = issuerEncJWKSFunc
				ctx.VCISelfEncKeyAlgs = []goidc.KeyEncryptionAlgorithm{goidc.KeyEncRSAOAEP}
				ctx.VCISelfEncContentAlgs = []goidc.ContentEncryptionAlgorithm{goidc.ContentEncAlgA128GCM}
				return ctx
			},
			req: deferredRequest{
				JWE: encryptRequest(t, deferredRequest{
					TransactionID: "txn_id",
					CredentialResponseEncryption: &credentialResponseEncryption{
						JWK:           encJWKOAEP256.Public(),
						ContentEncAlg: goidc.ContentEncAlgA128GCM,
					},
				}, issuerEncJWK, goidc.ContentEncAlgA128GCM),
			},
		},
		{
			name: "unsupported content algorithm",
			setup: func(ctx oidc.Context) oidc.Context {
				ctx.VCISelfEncEnabled = true
				ctx.VCISelfEncJWKSFunc = issuerEncJWKSFunc
				ctx.VCISelfEncKeyAlgs = []goidc.KeyEncryptionAlgorithm{goidc.KeyEncRSAOAEP}
				ctx.VCISelfEncContentAlgs = []goidc.ContentEncryptionAlgorithm{goidc.ContentEncAlgA256GCM}
				return ctx
			},
			req: deferredRequest{
				JWE: encryptRequest(t, deferredRequest{
					TransactionID: "txn_id",
					CredentialResponseEncryption: &credentialResponseEncryption{
						JWK:           encJWK.Public(),
						ContentEncAlg: goidc.ContentEncAlgA128GCM,
					},
				}, issuerEncJWK, goidc.ContentEncAlgA256GCM),
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			ctx := newDeferredContext(t, func(context.Context, *goidc.Grant, *goidc.VCDeferral) (goidc.VCDeferralResult, error) {
				return goidc.VCDeferralResult{Pending: true}, nil
			})
			if test.setup != nil {
				ctx = test.setup(ctx)
			}
			if err := ctx.VCSaveDeferral(&goidc.VCDeferral{
				ID:                        "txn_id",
				GrantID:                   "grant",
				CredentialConfigurationID: "identity",
			}); err != nil {
				t.Fatalf("VCSaveDeferral() error = %v", err)
			}

			_, err := deferredCredential(ctx, test.req)
			var oidcErr goidc.Error
			if !errors.As(err, &oidcErr) || oidcErr.Code != goidc.ErrorCodeInvalidEncryptionParameters {
				t.Fatalf("error = %v, want code %q", err, goidc.ErrorCodeInvalidEncryptionParameters)
			}
		})
	}
}

func TestDeferredCredential_ResponseEncryption(t *testing.T) {
	encJWK := oidctest.PrivateRSAOAEPJWK(t, "wallet_key")
	issuerEncJWK := oidctest.PrivateRSAOAEPJWK(t, "issuer_key")

	tests := []struct {
		name        string
		isDeferred  goidc.VCIsDeferredFunc
		wantPending bool
	}{
		{
			name: "pending response is encrypted",
			isDeferred: func(context.Context, *goidc.Grant, *goidc.VCDeferral) (goidc.VCDeferralResult, error) {
				return goidc.VCDeferralResult{Pending: true}, nil
			},
			wantPending: true,
		},
		{
			name: "resolved response is encrypted",
			isDeferred: func(context.Context, *goidc.Grant, *goidc.VCDeferral) (goidc.VCDeferralResult, error) {
				return goidc.VCDeferralResult{Pending: false}, nil
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			ctx := newDeferredContext(t, test.isDeferred)
			ctx.VCISelfEncEnabled = true
			ctx.VCISelfEncJWKSFunc = func(context.Context) (goidc.JSONWebKeySet, error) {
				return goidc.JSONWebKeySet{Keys: []goidc.JSONWebKey{issuerEncJWK}}, nil
			}
			ctx.VCISelfEncKeyAlgs = []goidc.KeyEncryptionAlgorithm{goidc.KeyEncRSAOAEP}
			ctx.VCISelfEncContentAlgs = []goidc.ContentEncryptionAlgorithm{goidc.ContentEncAlgA128GCM}
			if err := ctx.VCSaveDeferral(&goidc.VCDeferral{
				ID:                        "txn_id",
				GrantID:                   "grant",
				CredentialConfigurationID: "identity",
			}); err != nil {
				t.Fatalf("VCSaveDeferral() error = %v", err)
			}

			resp, err := deferredCredential(ctx, deferredRequest{
				JWE: encryptRequest(t, deferredRequest{
					TransactionID: "txn_id",
					CredentialResponseEncryption: &credentialResponseEncryption{
						JWK:           encJWK.Public(),
						ContentEncAlg: goidc.ContentEncAlgA128GCM,
					},
				}, issuerEncJWK, goidc.ContentEncAlgA128GCM),
			})
			if err != nil {
				t.Fatalf("deferredCredential() error = %v", err)
			}
			if resp.Deferred != test.wantPending {
				t.Fatalf("resp.Deferred = %t, want %t", resp.Deferred, test.wantPending)
			}
			if resp.JWT == "" {
				t.Fatal("encrypted deferred credential response is empty")
			}

			jwe, err := jose.ParseEncryptedCompact(
				resp.JWT,
				[]goidc.KeyEncryptionAlgorithm{goidc.KeyEncRSAOAEP},
				[]goidc.ContentEncryptionAlgorithm{goidc.ContentEncAlgA128GCM},
			)
			if err != nil {
				t.Fatalf("ParseEncrypted() error = %v", err)
			}
			payload, err := jwe.Decrypt(encJWK.Key)
			if err != nil {
				t.Fatalf("Decrypt() error = %v", err)
			}

			var decrypted response
			if err := json.Unmarshal(payload, &decrypted); err != nil {
				t.Fatalf("Unmarshal() error = %v", err)
			}
			if test.wantPending {
				if decrypted.TransactionID != "txn_id" {
					t.Fatalf("transaction_id = %q, want %q", decrypted.TransactionID, "txn_id")
				}
			} else if len(decrypted.Credentials) != 1 || decrypted.Credentials[0].Credential != "credential" {
				t.Fatalf("credentials = %+v, want one credential", decrypted.Credentials)
			}
		})
	}
}

func TestResolve_AuthDetailsOnly_SingleIssuer(t *testing.T) {
	ctx := oidctest.NewContext(t)
	ctx.VCIEnabled = true
	ctx.RAREnabled = true
	ctx.VCIIssuers = []goidc.VCIssuer{
		{
			Issuer: "https://issuer1.example.com",
			Configurations: []goidc.VCConfiguration{
				{ID: "cred1"},
			},
		},
	}

	_, _, err := vcutil.Resolve(ctx, vcutil.Request{
		Details: []goidc.AuthDetail{
			{
				"type":                        string(goidc.AuthDetailTypeOpenIDCredential),
				"credential_configuration_id": "cred1",
			},
		},
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestResolve_AuthDetailsOnly_UnknownConfigID(t *testing.T) {
	ctx := oidctest.NewContext(t)
	ctx.VCIEnabled = true
	ctx.RAREnabled = true
	ctx.VCIIssuers = []goidc.VCIssuer{
		{
			Issuer:         "https://issuer1.example.com",
			Configurations: []goidc.VCConfiguration{},
		},
	}

	_, _, err := vcutil.Resolve(ctx, vcutil.Request{
		Details: []goidc.AuthDetail{
			{
				"type":                        string(goidc.AuthDetailTypeOpenIDCredential),
				"credential_configuration_id": "unknown_cred",
			},
		},
	})
	if err == nil {
		t.Fatal("expected error for unknown credential_configuration_id")
	}
}

func TestResolve_AuthDetailsOnly_MultipleIssuers_WithLocations(t *testing.T) {
	ctx := oidctest.NewContext(t)
	ctx.VCIEnabled = true
	ctx.RAREnabled = true
	ctx.VCIIssuers = []goidc.VCIssuer{
		{
			Issuer: "https://issuer1.example.com",
			Configurations: []goidc.VCConfiguration{
				{ID: "cred1"},
			},
		},
		{
			Issuer: "https://issuer2.example.com",
			Configurations: []goidc.VCConfiguration{
				{ID: "cred2"},
			},
		},
	}

	_, _, err := vcutil.Resolve(ctx, vcutil.Request{
		Details: []goidc.AuthDetail{
			{
				"type":                        string(goidc.AuthDetailTypeOpenIDCredential),
				"credential_configuration_id": "cred1",
				"locations":                   []any{"https://issuer1.example.com"},
			},
		},
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestResolve_AuthDetails_ConflictingLocations(t *testing.T) {
	ctx := oidctest.NewContext(t)
	ctx.VCIEnabled = true
	ctx.RAREnabled = true
	ctx.VCIIssuers = []goidc.VCIssuer{
		{
			Issuer: "https://issuer1.example.com",
			Configurations: []goidc.VCConfiguration{
				{ID: "cred1"},
			},
		},
		{
			Issuer: "https://issuer2.example.com",
			Configurations: []goidc.VCConfiguration{
				{ID: "cred2"},
			},
		},
	}

	_, _, err := vcutil.Resolve(ctx, vcutil.Request{
		Details: []goidc.AuthDetail{
			{
				"type":                        string(goidc.AuthDetailTypeOpenIDCredential),
				"credential_configuration_id": "cred1",
				"locations":                   []any{"https://issuer1.example.com"},
			},
			{
				"type":                        string(goidc.AuthDetailTypeOpenIDCredential),
				"credential_configuration_id": "cred2",
				"locations":                   []any{"https://issuer2.example.com"},
			},
		},
	})
	if err == nil {
		t.Fatal("expected error for conflicting locations")
	}
}

func TestResolve_ScopesOnly(t *testing.T) {
	ctx := oidctest.NewContext(t)
	ctx.VCIEnabled = true
	ctx.VCIIssuers = []goidc.VCIssuer{
		{
			Issuer: "https://issuer1.example.com",
			Configurations: []goidc.VCConfiguration{
				{ID: "cred1", Scope: goidc.NewScope("vc_scope1")},
			},
		},
	}

	_, _, err := vcutil.Resolve(ctx, vcutil.Request{Scopes: "vc_scope1"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestResolve_ScopesConflictIssuers(t *testing.T) {
	ctx := oidctest.NewContext(t)
	ctx.VCIEnabled = true
	ctx.VCIIssuers = []goidc.VCIssuer{
		{
			Issuer: "https://issuer1.example.com",
			Configurations: []goidc.VCConfiguration{
				{ID: "cred1", Scope: goidc.NewScope("vc_scope1")},
			},
		},
		{
			Issuer: "https://issuer2.example.com",
			Configurations: []goidc.VCConfiguration{
				{ID: "cred2", Scope: goidc.NewScope("vc_scope2")},
			},
		},
	}

	_, _, err := vcutil.Resolve(ctx, vcutil.Request{Scopes: "vc_scope1 vc_scope2"})
	if err == nil {
		t.Fatal("expected error for scopes referencing different issuers")
	}
	var oidcErr goidc.Error
	if !errors.As(err, &oidcErr) {
		t.Fatalf("expected goidc.Error, got %v", err)
	}
	if oidcErr.Code != goidc.ErrorCodeInvalidScope {
		t.Errorf("Code = %s, want %s", oidcErr.Code, goidc.ErrorCodeInvalidScope)
	}
}

func TestResolve_ResourcesOnly(t *testing.T) {
	ctx := oidctest.NewContext(t)
	ctx.VCIEnabled = true
	ctx.ResourceIndicatorsEnabled = true
	ctx.VCIIssuers = []goidc.VCIssuer{
		{
			Issuer: "https://issuer1.example.com",
			Configurations: []goidc.VCConfiguration{
				{ID: "cred1"},
			},
		},
	}

	_, _, err := vcutil.Resolve(ctx, vcutil.Request{
		Resources: goidc.Resources{"https://issuer1.example.com"},
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestResolve_CrossSignalConflict_AuthDetailsVsScopes(t *testing.T) {
	ctx := oidctest.NewContext(t)
	ctx.VCIEnabled = true
	ctx.RAREnabled = true
	ctx.VCIIssuers = []goidc.VCIssuer{
		{
			Issuer: "https://issuer1.example.com",
			Configurations: []goidc.VCConfiguration{
				{ID: "cred1"},
			},
		},
		{
			Issuer: "https://issuer2.example.com",
			Configurations: []goidc.VCConfiguration{
				{ID: "cred2", Scope: goidc.NewScope("vc_scope2")},
			},
		},
	}

	_, _, err := vcutil.Resolve(ctx, vcutil.Request{
		Scopes: "vc_scope2",
		Details: []goidc.AuthDetail{
			{
				"type":                        string(goidc.AuthDetailTypeOpenIDCredential),
				"credential_configuration_id": "cred1",
				"locations":                   []any{"https://issuer1.example.com"},
			},
		},
	})
	if err == nil {
		t.Fatal("expected error for cross-signal issuer conflict")
	}
}

func TestResolve_CrossSignalConflict_AuthDetailsVsResources(t *testing.T) {
	ctx := oidctest.NewContext(t)
	ctx.VCIEnabled = true
	ctx.RAREnabled = true
	ctx.ResourceIndicatorsEnabled = true
	ctx.VCIIssuers = []goidc.VCIssuer{
		{
			Issuer: "https://issuer1.example.com",
			Configurations: []goidc.VCConfiguration{
				{ID: "cred1"},
			},
		},
		{
			Issuer:         "https://issuer2.example.com",
			Configurations: []goidc.VCConfiguration{},
		},
	}

	_, _, err := vcutil.Resolve(ctx, vcutil.Request{
		Details: []goidc.AuthDetail{
			{
				"type":                        string(goidc.AuthDetailTypeOpenIDCredential),
				"credential_configuration_id": "cred1",
				"locations":                   []any{"https://issuer1.example.com"},
			},
		},
		Resources: goidc.Resources{"https://issuer2.example.com"},
	})
	if err == nil {
		t.Fatal("expected error for cross-signal issuer conflict between auth details and resources")
	}
}

func TestResolve_AllThreeSignals_Consistent(t *testing.T) {
	ctx := oidctest.NewContext(t)
	ctx.VCIEnabled = true
	ctx.RAREnabled = true
	ctx.ResourceIndicatorsEnabled = true
	ctx.VCIIssuers = []goidc.VCIssuer{
		{
			Issuer: "https://issuer1.example.com",
			Configurations: []goidc.VCConfiguration{
				{ID: "cred1", Scope: goidc.NewScope("vc_scope1")},
			},
		},
	}

	_, _, err := vcutil.Resolve(ctx, vcutil.Request{
		Scopes: "vc_scope1",
		Details: []goidc.AuthDetail{
			{
				"type":                        string(goidc.AuthDetailTypeOpenIDCredential),
				"credential_configuration_id": "cred1",
			},
		},
		Resources: goidc.Resources{"https://issuer1.example.com"},
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestResolve_MissingConfigID(t *testing.T) {
	ctx := oidctest.NewContext(t)
	ctx.VCIEnabled = true
	ctx.RAREnabled = true
	ctx.VCIIssuers = []goidc.VCIssuer{
		{
			Issuer:         "https://issuer1.example.com",
			Configurations: []goidc.VCConfiguration{},
		},
	}

	_, _, err := vcutil.Resolve(ctx, vcutil.Request{
		Details: []goidc.AuthDetail{
			{
				"type": string(goidc.AuthDetailTypeOpenIDCredential),
			},
		},
	})
	if err == nil {
		t.Fatal("expected error for missing credential_configuration_id")
	}
}

func TestResolve_WithResources(t *testing.T) {
	ctx := oidctest.NewContext(t)
	ctx.VCIEnabled = true
	ctx.ResourceIndicatorsEnabled = true
	ctx.VCIIssuers = []goidc.VCIssuer{
		{
			Issuer: "https://issuer1.example.com",
			Configurations: []goidc.VCConfiguration{
				{ID: "cred1", Scope: goidc.NewScope("vc_scope1")},
			},
		},
		{
			Issuer: "https://issuer2.example.com",
			Configurations: []goidc.VCConfiguration{
				{ID: "cred2", Scope: goidc.NewScope("vc_scope2")},
			},
		},
	}

	// Scopes resolve config but no issuer (multiple issuers); resources resolve issuer.
	issuer, configIDs, err := vcutil.Resolve(ctx, vcutil.Request{
		Scopes:    "vc_scope1",
		Resources: goidc.Resources{"https://issuer1.example.com"},
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if issuer.Issuer != "https://issuer1.example.com" {
		t.Errorf("issuer.ID = %s, want https://issuer1.example.com", issuer.Issuer)
	}
	if len(configIDs) != 1 {
		t.Fatalf("len(configIDs) = %d, want 1", len(configIDs))
	}
	if configIDs[0] != "cred1" {
		t.Errorf("configIDs[0] = %s, want cred1", configIDs[0])
	}
}
