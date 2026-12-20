package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"log"
	"maps"
	"net/http"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/google/uuid"
	"github.com/luikyv/go-oidc/examples/authutil"
	"github.com/luikyv/go-oidc/pkg/goidc"
	"github.com/luikyv/go-oidc/pkg/provider"
	"github.com/luikyv/go-sdjwt/sdjwt"
)

const (
	CredentialConfigurationIdentity goidc.VCConfigurationID = "identity_credential"
	//nolint:gosec
	CredentialIssuerJWKS string = `
		{
			"keys": [
				{
					"p": "-L-GimzlwDHu_1fOMdc_eeY2C9wFse5d36uZch8q8NOv1ZJcBGTqIHy6NI2xcWOPJIFRUCBbWQRtd8jc7eAsK5YdYUrgk5xSDiG_jvRi5NNblnV3pPtEYEtcbXx2n78lN8mjiMR3wvPwqPOLZBsCHUd5sWdcbIfJHSJTvSmhxXE",
					"kty": "RSA",
					"q": "spxderBmWnJfrwRfHMl5m6zG_0LitIzw9vaY-N1t5tzbKYgB3WKsxuFhBT-VqGBKXaMPQ6-RfEeD3Jyd5SC9n48MTTZqcO5Laz7TYIcCz1WvJ4anpQvnhO7ZkuGNr0wdIGMB65nfvugoISH2X9jqm3gnyCXYZqWUOpQbZlDdJc0",
					"d": "BGStCeEuC1zaMDMbyn53kM18Wot7dfQAg3aNzW77LFh8w8VtcFW4TEBNuq1BdxnGNITPNIUPNAa7tUb3blPnw8igIdK9QlW4e5JM_XUp80gCaxLVsQvqKTE-zElOpKjFKhgTCcXAsXwkwT51g0wbEckbWfQfPU10UEFlIkx2X1YgJQLKsVOkbrD9yZnSRysb4daoofqJ6xQMeAIsu1LLbTqEy4EQkVl-180_5YUd8p7tH3Slnhd0gcrnWiRjz89rXoIHDWaXaK2WKqr7Xe-rTOhMrOgdKIuKxLUHEwTCCp_KMFPnbaweij4nbcwnbvXmYoFwPP9q-L-46TZgWfSFwQ",
					"e": "AQAB",
					"use": "sig",
					"kid": "inskvmBn2eANKit1dw-OC_oJHlqQZblzkrT79iVvBAk",
					"qi": "ZxCYrM1bE7dFGnOBh6y5xnUozdo7VM7iEw3OjnsZ-vZzEdridbsncSh19JDQE8Lq-s2TtYoU_K1qhc7fKtP7pZ1Nql8JKJgQLUKLOKVeVBsHDqyYIPlpzSeXYDFLsECF8KSG_I8aUvObI0ZMrgII0dOocDp7yi0GdPWAHRecXR4",
					"dp": "J5hVEjPDXpSUNpEDgWuB7yV19O1Q-sG2r6PhCQltDGil1Jk3jHuDySgRe8wSMrpmTqlHCDoeUE0kH60ZfcPxQ_7hLlt85AI-DYHRvC-qjkIWkhygruJQQAO-8q6dM1B53Cd8oIilh6LM7BfYWFb0PzThahvJ2nzCxqBwM-wslAE",
					"alg": "RS256",
					"dq": "ixO0um8XFACRPv-hbBH57l1ICsWzL7G7hCIalVYeWLDKuvkbsp4-ORKP8H1FdHmeDnGE1kikeWhaZfNSA3NOFCtYAduIYG09LsIZ58TZTEbE_3sbmSm-2kT-CCA3qjMTTv-pJCKKFeZCMSJ37MREUlDqcS_-5Fa0KDThbPc0bFU",
					"n": "rY0bFwafo9xwf_f5dSk1vc8boE124sCmknNPd7YGYIuq3GJT6GpDRk3E5XTVnqreQFl1BIQL5SPpx-9xnhCuA3R9rWyllfxsN10irrPVequL0Uh9SAB-tHNsGVKy_oVL5kRhMQnLG8AnGaX_9l-6izb0lyRyaLqn2CShq2A9E19BXoEPx7T_YWb7TDkEGDfvTBbiyjfani1Ihec6nDwQUy1VhSChzhSKrFsQQcijhfOzlIZlBBfS3ayvIz213rEwg_hjk5nXN0mBcMynGRuEacpUn4D6Mnx-V1gR9zh5icRmFJaaauzpdR_9xTOQ5NqQ_8ve2JxcsWgXgnnfeqFwfQ"
				}
			]
		}
	`
	CredentialTypePath string       = "/credential-types/identity-credential"
	CredentialType     goidc.VCType = goidc.VCType(authutil.Issuer + CredentialTypePath)

	AttestationIssuer     string = "https://attestation-issuer.localhost"
	AttestationIssuerJWKS string = `
		{
			"keys": [
				{
					"alg": "ES256",
					"crv": "P-256",
					"d": "39fqjaeS5N7u51vpPl8Q5wb1KuGf0pADk7udW1W8JqE",
					"kid": "attestation_issuer",
					"kty": "EC",
					"use": "sig",
					"x": "KTAJ2cw41E-BNMgq9YoM9bl1Jssxr4hoZRWpD5TMZb4",
					"x5c": [
						"MIIBujCCAWCgAwIBAgIRANdzs+5w0XhYj1Y/iAph25AwCgYIKoZIzj0EAwIwJzElMCMGA1UEAxMcYXR0ZXN0YXRpb24taXNzdWVyLmxvY2FsaG9zdDAgFw0yNjEyMTgxMDM5MTFaGA8yMTI2MTIxODExMzkxMVowJzElMCMGA1UEAxMcYXR0ZXN0YXRpb24taXNzdWVyLmxvY2FsaG9zdDBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABCkwCdnMONRPgTTIKvWKDPW5dSbLMa+IaGUVqQ+UzGW+ienP79P6pOvImQaqVDeI8ZnFO+DMVptZsbOowQ2D+qyjazBpMA4GA1UdDwEB/wQEAwIChDAPBgNVHRMBAf8EBTADAQH/MB0GA1UdDgQWBBSy8hGZvk9KvpZ2YeWObaqooZ6JlTAnBgNVHREEIDAeghxhdHRlc3RhdGlvbi1pc3N1ZXIubG9jYWxob3N0MAoGCCqGSM49BAMCA0gAMEUCICYfWUeaB8iyL1DzIH2khRToru6sNswEb5o9KIlBVSPLAiEA6vC5D6jYHV+OOXZBaMyjbWA+97VhdzhpEHtNt5bPfUE="
					],
					"x5t#S256": "AMPl2pEZbcV8ZplDbBJiYycaxSdeO4qjdRdPQYyKBhE",
					"y": "ienP79P6pOvImQaqVDeI8ZnFO-DMVptZsbOowQ2D-qw"
				}
			]
		}
	`
)

var (
	ScopeIdentityCredential goidc.Scope = goidc.NewScope(string(CredentialConfigurationIdentity))
)

func main() {
	var credIssuerJWKS goidc.JSONWebKeySet
	_ = json.Unmarshal([]byte(CredentialIssuerJWKS), &credIssuerJWKS)
	credIssuerJWK := credIssuerJWKS.Keys[0]

	var attestationIssuerJWKS goidc.JSONWebKeySet
	_ = json.Unmarshal([]byte(AttestationIssuerJWKS), &attestationIssuerJWKS)

	clientOne, _ := authutil.Client("client_one", ScopeIdentityCredential)
	clientOne.TokenAuthnMethod = goidc.AuthnMethodAttestationJWT
	clientTwo, _ := authutil.Client("client_two", ScopeIdentityCredential)
	clientTwo.TokenAuthnMethod = goidc.AuthnMethodAttestationJWT
	op, err := provider.New(
		provider.Config{
			Issuer:      authutil.Issuer,
			JWKS:        authutil.PrivateJWKSFunc(),
			IDTokenAlgs: []goidc.SignatureAlgorithm{goidc.SigAlgRS256},
		},
		provider.WithStaticClients(clientOne, clientTwo),
		provider.WithScopes(goidc.ScopeOpenID, ScopeIdentityCredential),
		provider.WithAttestationJWTAuthn(func(_ context.Context, a goidc.ClientAttestation, _ *goidc.Client) (goidc.AttestationIssuer, error) {
			if a.Issuer != AttestationIssuer {
				return goidc.AttestationIssuer{}, goidc.ErrNotFound
			}
			return goidc.AttestationIssuer{
				Issuer: AttestationIssuer,
				JWKS: func(ctx context.Context) (goidc.JSONWebKeySet, error) {
					return attestationIssuerJWKS.Public(), nil
				},
			}, nil
		}),
		provider.WithAuthCodeGrant(
			provider.AuthCodeGrantConfig{ResponseTypes: []goidc.ResponseType{goidc.ResponseTypeCode}},
			provider.WithPAR(nil),
			provider.WithJAR([]goidc.SignatureAlgorithm{goidc.SigAlgPS256, goidc.SigAlgES256}),
			provider.WithPKCE([]goidc.CodeChallengeMethod{goidc.CodeChallengeMethodSHA256}),
			provider.WithIssuerResponseParameter(),
			provider.WithAuthPolicies(goidc.NewPolicy(
				"main",
				func(r *http.Request, as *goidc.AuthnSession, c *goidc.Client) bool { return true },
				func(w http.ResponseWriter, r *http.Request, as *goidc.AuthnSession, c *goidc.Client) (goidc.Status, error) {
					as.Subject = uuid.NewString()
					as.Store[goidc.ClaimEmail] = "random@gmail.com"
					as.Store[goidc.ClaimAddress] = map[string]any{
						"street_address": "123 Main St, Suite 500",
						"locality":       "Springfield",
						"region":         "IL",
						"postal_code":    "62701",
						"country":        "USA",
					}
					as.Store["nationalities"] = []string{"US"}
					as.GrantedScopes = as.Scopes
					for _, detail := range as.AuthDetails {
						detail = maps.Clone(detail)
						if detail.Type() == goidc.AuthDetailTypeOpenIDCredential && detail["credential_configuration_id"] == string(CredentialConfigurationIdentity) {
							detail["credential_identifiers"] = []string{string(CredentialConfigurationIdentity) + "." + as.Subject}
						}
						as.GrantedAuthDetails = append(as.GrantedAuthDetails, detail)
					}
					return goidc.StatusSuccess, nil
				},
			)),
		),
		provider.WithVCI(
			provider.WithVCISelf(
				[]goidc.VCConfiguration{{
					ID:             CredentialConfigurationIdentity,
					Format:         goidc.VCFormatDCSDJWT,
					Type:           CredentialType,
					Scope:          ScopeIdentityCredential,
					SigAlgs:        []goidc.SignatureAlgorithm{goidc.SignatureAlgorithm(credIssuerJWK.Algorithm)},
					BindingMethods: []goidc.VCBindingMethod{goidc.VCBindingMethodJWK},
					ProofTypes: map[goidc.VCProofType]goidc.VCProofConfiguration{
						goidc.VCProofTypeJWT: {
							SigAlgs: []goidc.SignatureAlgorithm{goidc.SigAlgRS256, goidc.SigAlgPS256, goidc.SigAlgES256},
						},
					},
					Issue: func(ctx context.Context, grant *goidc.Grant, opts goidc.VCIssuanceOptions) (string, error) {
						address, _ := grant.Store["address"].(map[string]any)
						nationalities, _ := grant.Store["nationalities"].([]string)
						claims := map[string]any{
							goidc.ClaimSubject: grant.Subject,
							goidc.ClaimEmail:   sdjwt.SD(grant.Store["email"]),
							goidc.ClaimAddress: map[string]any{
								"street_address": sdjwt.SD(address["street_address"]),
								"nationalities":  []any{sdjwt.SD(nationalities[0])},
								"locality":       address["locality"],
								"region":         address["region"],
								"postal_code":    address["postal_code"],
								"country":        address["country"],
							},
							goidc.ClaimVerifiableCredentilType: CredentialType,
						}
						if opts.ProofKey != nil {
							claims[goidc.ClaimConfirmation] = map[string]any{
								goidc.ClaimJWK: opts.ProofKey,
							}
						}
						signer, _ := jose.NewSigner(
							jose.SigningKey{Algorithm: jose.SignatureAlgorithm(credIssuerJWK.Algorithm), Key: credIssuerJWK},
							(&jose.SignerOptions{}).WithType(jose.ContentType(goidc.VCFormatDCSDJWT)),
						)
						return sdjwt.Signed(signer).Claims(
							jwt.Claims{
								Issuer:   authutil.Issuer,
								Subject:  grant.Subject,
								IssuedAt: jwt.NewNumericDate(time.Now()),
								Expiry:   jwt.NewNumericDate(time.Now().Add(time.Hour)),
							},
							claims,
						).Serialize()
					},
				}},
				provider.WithVCISelfJWTIssuer(
					provider.WithVCISelfJWTIssuerJWKS(func(ctx context.Context) (goidc.JSONWebKeySet, error) {
						return credIssuerJWKS.Public(), nil
					}),
				),
				provider.WithVCISelfPreAuthCodeGrant(nil),
			),
		),
		provider.WithRAR([]goidc.AuthDetailType{goidc.AuthDetailTypeOpenIDCredential}),
		provider.WithTokenOptions(authutil.TokenOptionsFunc(goidc.SigAlgRS256)),
		provider.WithHTTPClientFunc(authutil.HTTPClient),
		provider.WithErrorHandler(authutil.HandleError),
	)
	if err != nil {
		log.Fatal(err)
	}

	mux := http.NewServeMux()
	mux.Handle("/", op.Handler())
	// The SD-JWT VC Type Metadata must be retrievable from the vct URL. The
	// "sd" values must match how the credential is issued above.
	mux.HandleFunc("GET "+CredentialTypePath, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"vct":         CredentialType,
			"name":        "Identity Credential",
			"description": "Identity credential issued by the go-oidc VCI example",
			"claims": []map[string]any{
				{"path": []any{"email"}, "sd": "always", "mandatory": true},
				{"path": []any{"address"}, "sd": "never", "mandatory": true},
				{"path": []any{"address", "street_address"}, "sd": "always", "mandatory": true},
				{"path": []any{"address", "nationalities"}, "sd": "never", "mandatory": true},
				{"path": []any{"address", "nationalities", nil}, "sd": "always"},
				{"path": []any{"address", "locality"}, "sd": "never", "mandatory": true},
				{"path": []any{"address", "region"}, "sd": "never", "mandatory": true},
				{"path": []any{"address", "postal_code"}, "sd": "never", "mandatory": true},
				{"path": []any{"address", "country"}, "sd": "never", "mandatory": true},
			},
		})
	})

	// Set up the server.
	server := &http.Server{
		Addr:              authutil.Port,
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		TLSConfig: &tls.Config{
			Certificates: []tls.Certificate{authutil.ServerCert()},
			CipherSuites: []uint16{
				tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
				tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
			},
			MinVersion: tls.VersionTLS12,
		},
	}
	if err := server.ListenAndServeTLS("", ""); err != nil && err != http.ErrServerClosed {
		log.Fatal(err)
	}
}
