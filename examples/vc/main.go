package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"log"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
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
	// CredentialIssuerEncJWKS holds the keys wallets encrypt credential requests
	// with.
	//nolint:gosec
	CredentialIssuerEncJWKS string = `
		{
			"keys": [
				{
					"kty": "EC",
					"crv": "P-256",
					"kid": "credential_issuer_enc",
					"use": "enc",
					"alg": "ECDH-ES",
					"x": "hJPdDBIGF2F2vGgXzyJAysVO0Wo70U7nKF0-yHEhcDs",
					"y": "UfeNC0wE2dmz5eMwRW1dpyUpTyiyonnl9ty3WCPBqFY",
					"d": "XjjyRlghqascELXYL8Lo16UmoDw0TH7GJQRA_l1Ke88"
				}
			]
		}
	`
	CredentialTypePath string       = "/credential-types/identity-credential" //nolint:gosec
	CredentialType     goidc.VCType = goidc.VCType(authutil.Issuer + CredentialTypePath)

	WalletClientID string = "wallet"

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

	var credIssuerEncJWKS goidc.JSONWebKeySet
	_ = json.Unmarshal([]byte(CredentialIssuerEncJWKS), &credIssuerEncJWKS)

	var attesterJWKS goidc.JSONWebKeySet
	_ = json.Unmarshal([]byte(AttestationIssuerJWKS), &attesterJWKS)
	attesterJWK := attesterJWKS.Keys[0]

	clientOne, _ := authutil.Client("client_one", ScopeIdentityCredential)
	clientOne.TokenAuthnMethod = goidc.AuthnMethodAttestationJWT
	clientTwo, _ := authutil.Client("client_two", ScopeIdentityCredential)
	clientTwo.TokenAuthnMethod = goidc.AuthnMethodAttestationJWT
	walletClient := &goidc.Client{
		ID:               WalletClientID,
		ScopeIDs:         ScopeIdentityCredential.ID,
		TokenAuthnMethod: goidc.AuthnMethodAttestationJWT,
		GrantTypes:       []goidc.GrantType{goidc.GrantAuthorizationCode, goidc.GrantPreAuthorizedCode},
		ResponseTypes:    []goidc.ResponseType{goidc.ResponseTypeCode},
		RedirectURIs:     []string{"https://wallet.localhost/callback"},
	}
	op, err := provider.New(
		provider.Config{
			Issuer:      authutil.Issuer,
			JWKS:        authutil.PrivateJWKSFunc(),
			IDTokenAlgs: []goidc.SignatureAlgorithm{goidc.SigAlgRS256},
		},
		provider.WithStaticClients(clientOne, clientTwo, walletClient),
		provider.WithScopes(goidc.ScopeOpenID, ScopeIdentityCredential),
		provider.WithAttestationJWTAuthn(func(_ context.Context, a goidc.ClientAttestation, _ *goidc.Client) (goidc.AttestationIssuer, error) {
			if a.Issuer != AttestationIssuer {
				return goidc.AttestationIssuer{}, goidc.ErrNotFound
			}
			return goidc.AttestationIssuer{
				Issuer: AttestationIssuer,
				JWKS: func(ctx context.Context) (goidc.JSONWebKeySet, error) {
					return attesterJWKS.Public(), nil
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
					maps.Copy(as.Store, identityClaims())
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
				provider.WithVCISelfEncryption(
					func(ctx context.Context) (goidc.JSONWebKeySet, error) {
						return credIssuerEncJWKS, nil
					},
					[]goidc.KeyEncryptionAlgorithm{jose.ECDH_ES},
					[]goidc.ContentEncryptionAlgorithm{goidc.ContentEncAlgA256GCM},
				),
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
	// The issuer lets the user choose where to send the credential offer: to
	// a wallet it knows, through the wallet's offer endpoint, or to any wallet
	// app, through the openid-credential-offer scheme.
	mux.HandleFunc("GET /offers/pre-authorized", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = io.WriteString(w, `<!doctype html>
<title>Credential offer</title>
<h1>Your identity credential is ready</h1>
<form method="post">
  <button name="target" value="wallet">Offer credential to wallet</button>
  <button name="target" value="app">Open in my wallet app</button>
</form>`)
	})
	// Each click creates a new pre-authorized grant, so the offer the wallet
	// receives always carries an unused code.
	mux.HandleFunc("POST /offers/pre-authorized", func(w http.ResponseWriter, r *http.Request) {
		grant := &goidc.Grant{
			Subject: uuid.NewString(),
			Scopes:  ScopeIdentityCredential.ID,
			Store:   identityClaims(),
		}
		if err := op.CreatePreAuthCodeGrant(r.Context(), grant); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}

		offer, err := json.Marshal(map[string]any{
			"credential_issuer":            authutil.Issuer,
			"credential_configuration_ids": []goidc.VCConfigurationID{CredentialConfigurationIdentity},
			"grants": goidc.VCOfferGrants{
				PreAuthCode: &goidc.VCOfferGrantPreAuthCode{Code: grant.PreAuthCode},
			},
		})
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}

		target := "https://wallet.localhost/start"
		if r.FormValue("target") == "app" {
			target = "openid-credential-offer://"
		}
		http.Redirect(w, r, target+"?"+url.Values{"credential_offer": {string(offer)}}.Encode(), http.StatusSeeOther)
	})
	// The SD-JWT VC Type Metadata must be retrievable from the vct URL. The
	// "sd" values must match how the credential is issued above.
	mux.HandleFunc("GET "+CredentialTypePath, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{ //nolint:errchkjson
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

	httpClient := authutil.HTTPClient(context.Background())

	// send executes the request and decodes the JSON response into dest.
	send := func(req *http.Request, dest any) error {
		resp, err := httpClient.Do(req)
		if err != nil {
			return err
		}
		defer resp.Body.Close() //nolint:errcheck

		if resp.StatusCode < 200 || resp.StatusCode > 299 {
			body, _ := io.ReadAll(resp.Body)
			return fmt.Errorf("%s %s returned %d: %s", req.Method, req.URL, resp.StatusCode, body)
		}
		return json.NewDecoder(resp.Body).Decode(dest)
	}

	// wellKnown fetches the metadata document of an identifier. The
	// well-known segment goes between the host and the path, so
	// https://example.com/tenant becomes
	// https://example.com/.well-known/{name}/tenant.
	wellKnown := func(ctx context.Context, id, name string, dest any) error {
		u, err := url.Parse(id)
		if err != nil {
			return err
		}
		u.Path = "/.well-known/" + name + strings.TrimSuffix(u.Path, "/")

		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
		if err != nil {
			return err
		}
		return send(req, dest)
	}

	sdJWTAlgs := []jose.SignatureAlgorithm{jose.RS256, jose.PS256, jose.ES256}

	// verifyCredential verifies an SD-JWT VC with the keys its issuer publishes
	// in the SD-JWT VC issuer metadata, and resolves the disclosed claims into
	// dests. The iss is only read to find that metadata.
	verifyCredential := func(ctx context.Context, token *sdjwt.SDJWT, dests ...any) error {
		if typ := token.IssuerJWT().Headers[0].ExtraHeaders["typ"]; typ != string(goidc.VCFormatDCSDJWT) {
			return fmt.Errorf("the credential typ is %v, want %s", typ, goidc.VCFormatDCSDJWT)
		}
		var unverified struct {
			Issuer string `json:"iss"`
		}
		if err := token.IssuerJWT().UnsafeClaimsWithoutVerification(&unverified); err != nil {
			return err
		}
		var jwtIssuer struct {
			Issuer string              `json:"issuer"`
			JWKS   goidc.JSONWebKeySet `json:"jwks"`
		}
		if err := wellKnown(ctx, unverified.Issuer, "jwt-vc-issuer", &jwtIssuer); err != nil {
			return err
		}
		if jwtIssuer.Issuer != unverified.Issuer {
			return fmt.Errorf("the metadata is for issuer %q, want %q", jwtIssuer.Issuer, unverified.Issuer)
		}
		key, err := jwtIssuer.JWKS.Key(token.IssuerJWT().Headers[0].KeyID)
		if err != nil {
			return err
		}
		if err := token.Claims(key.Key, dests...); err != nil {
			return fmt.Errorf("could not verify the credential: %w", err)
		}
		return nil
	}

	// walletHandler emulates a wallet that gets the identity credential from this
	// issuer and presents it to verifiers.
	mux.Handle("wallet.localhost/", func() http.Handler {
		// The instance key identifies this wallet instance. The attestation binds
		// it in "cnf", and the wallet proves possession of it on each request.
		instanceKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		// The holder key is the key the credential is bound to. The wallet proves
		// possession of it in the credential request.
		holderKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)

		type issuerMetadata struct {
			CredentialIssuer     string   `json:"credential_issuer"`
			AuthorizationServers []string `json:"authorization_servers"`
			CredentialEndpoint   string   `json:"credential_endpoint"`
			NonceEndpoint        string   `json:"nonce_endpoint"`
		}
		type authServerMetadata struct {
			Issuer                string `json:"issuer"`
			AuthorizationEndpoint string `json:"authorization_endpoint"`
			TokenEndpoint         string `json:"token_endpoint"`
			PAREndpoint           string `json:"pushed_authorization_request_endpoint"`
		}

		sendWithAttestation := func(req *http.Request, dest any) error {
			now := time.Now()
			attestationSigner, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: attesterJWK}, (&jose.SignerOptions{}).WithType("oauth-client-attestation+jwt"))
			if err != nil {
				return err
			}
			attestation, err := jwt.Signed(attestationSigner).Claims(map[string]any{
				"iss": AttestationIssuer,
				"sub": WalletClientID,
				"iat": now.Unix(),
				"exp": now.Add(5 * time.Minute).Unix(),
				"cnf": map[string]any{"jwk": jose.JSONWebKey{Key: instanceKey.Public(), Algorithm: string(jose.ES256)}},
			}).Serialize()
			if err != nil {
				return err
			}

			popSigner, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: instanceKey}, (&jose.SignerOptions{}).WithType("oauth-client-attestation-pop+jwt"))
			if err != nil {
				return err
			}
			pop, err := jwt.Signed(popSigner).Claims(map[string]any{
				"iss": WalletClientID,
				// The authorization server's issuer is the origin of its endpoints.
				"aud": req.URL.Scheme + "://" + req.URL.Host,
				"iat": now.Unix(),
				"exp": now.Add(time.Minute).Unix(),
				"jti": uuid.NewString(),
			}).Serialize()
			if err != nil {
				return err
			}

			req.Header.Set("OAuth-Client-Attestation", attestation)
			req.Header.Set("OAuth-Client-Attestation-PoP", pop)
			return send(req, dest)
		}

		// discover fetches the credential issuer metadata and then the metadata
		// of the authorization server it relies on.
		discover := func(ctx context.Context, credentialIssuer string) (issuerMetadata, authServerMetadata, error) {
			var issuer issuerMetadata
			if err := wellKnown(ctx, credentialIssuer, "openid-credential-issuer", &issuer); err != nil {
				return issuerMetadata{}, authServerMetadata{}, err
			}
			if issuer.CredentialIssuer != credentialIssuer {
				return issuerMetadata{}, authServerMetadata{}, fmt.Errorf("the metadata is for credential issuer %q, want %q", issuer.CredentialIssuer, credentialIssuer)
			}

			// Without authorization_servers, the credential issuer is its own
			// authorization server.
			asID := issuer.CredentialIssuer
			if len(issuer.AuthorizationServers) != 0 {
				asID = issuer.AuthorizationServers[0]
			}
			var as authServerMetadata
			if err := wellKnown(ctx, asID, "oauth-authorization-server", &as); err != nil {
				return issuerMetadata{}, authServerMetadata{}, err
			}
			if as.Issuer != asID {
				return issuerMetadata{}, authServerMetadata{}, fmt.Errorf("the metadata is for authorization server %q, want %q", as.Issuer, asID)
			}

			return issuer, as, nil
		}

		// The wallet runs one flow at a time. The pending flow keeps what the
		// callback needs, and starting a new flow replaces it.
		type flow struct {
			issuer       issuerMetadata
			as           authServerMetadata
			configID     goidc.VCConfigurationID
			state        string
			codeVerifier string
		}
		var mu sync.Mutex
		var pending flow
		// Like issuance, the wallet answers one presentation request at a time,
		// and the pending one waits for the user's consent.
		type presentationRequest struct {
			clientID    string
			responseURI string
			nonce       string
			state       string
			queryID     string
			claimNames  []string
		}
		var pendingPresentation presentationRequest
		// The wallet keeps only the latest credential it received.
		var credential string
		var credentialClaims map[string]any

		// obtainCredential exchanges a grant for an access token, requests the
		// credential bound to the holder key, verifies it and keeps it.
		obtainCredential := func(ctx context.Context, f flow, tokenForm url.Values) error {
			var tokenResp struct {
				AccessToken string             `json:"access_token"`
				AuthDetails []goidc.AuthDetail `json:"authorization_details"`
			}
			tokenForm.Set("client_id", WalletClientID)
			req, err := http.NewRequestWithContext(ctx, http.MethodPost, f.as.TokenEndpoint, strings.NewReader(tokenForm.Encode()))
			if err != nil {
				return err
			}
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			if err := sendWithAttestation(req, &tokenResp); err != nil {
				return err
			}

			// When the token was granted authorization details, the credential is
			// requested by one of their identifiers. Otherwise, by its
			// configuration.
			credReq := map[string]any{"credential_configuration_id": f.configID}
			for _, detail := range tokenResp.AuthDetails {
				if ids := detail.CredentialIdentifiers(); len(ids) != 0 && detail["credential_configuration_id"] == string(f.configID) {
					credReq = map[string]any{"credential_identifier": ids[0]}
					break
				}
			}

			proofClaims := map[string]any{
				"iss": WalletClientID,
				"aud": f.issuer.CredentialIssuer,
				"iat": time.Now().Unix(),
			}
			if f.issuer.NonceEndpoint != "" {
				req, err := http.NewRequestWithContext(ctx, http.MethodPost, f.issuer.NonceEndpoint, nil)
				if err != nil {
					return err
				}
				var nonceResp struct {
					CNonce string `json:"c_nonce"`
				}
				if err := send(req, &nonceResp); err != nil {
					return err
				}
				proofClaims["nonce"] = nonceResp.CNonce
			}

			// The proof carries the holder public key in its header, and the
			// issuer binds the credential to it.
			proofSigner, err := jose.NewSigner(
				jose.SigningKey{Algorithm: jose.ES256, Key: holderKey},
				(&jose.SignerOptions{EmbedJWK: true}).WithType("openid4vci-proof+jwt"),
			)
			if err != nil {
				return err
			}
			proof, err := jwt.Signed(proofSigner).Claims(proofClaims).Serialize()
			if err != nil {
				return err
			}
			credReq["proofs"] = map[string]any{"jwt": []string{proof}}

			body, err := json.Marshal(credReq)
			if err != nil {
				return err
			}
			req, err = http.NewRequestWithContext(ctx, http.MethodPost, f.issuer.CredentialEndpoint, bytes.NewReader(body))
			if err != nil {
				return err
			}
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Authorization", "Bearer "+tokenResp.AccessToken)
			var credResp struct {
				Credentials []struct {
					Credential string `json:"credential"`
				} `json:"credentials"`
			}
			if err := send(req, &credResp); err != nil {
				return err
			}
			if len(credResp.Credentials) == 0 {
				return errors.New("the credential response has no credentials")
			}
			raw := credResp.Credentials[0].Credential

			parsed, err := sdjwt.ParseSigned(raw, sdJWTAlgs)
			if err != nil {
				return err
			}
			var claims map[string]any
			if err := verifyCredential(ctx, parsed, &claims); err != nil {
				return err
			}

			mu.Lock()
			credential = raw
			credentialClaims = claims
			mu.Unlock()
			return nil
		}

		mux := http.NewServeMux()

		mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			raw, claims := credential, credentialClaims
			mu.Unlock()

			held := "<p>No credential yet.</p>"
			if raw != "" {
				prettyClaims, _ := json.MarshalIndent(claims, "", "  ") //nolint:errchkjson
				held = "<h2>Disclosed claims</h2><pre>" + html.EscapeString(string(prettyClaims)) + "</pre>" +
					"<h2>Credential</h2><pre style=\"white-space: pre-wrap; word-break: break-all\">" + html.EscapeString(raw) + "</pre>"
			}

			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = io.WriteString(w, `<!doctype html>
<title>Wallet</title>
<h1>Wallet</h1>
<ul>
  <li><a href="/start">Get the identity credential</a></li>
  <li><a href="`+authutil.Issuer+`/offers/pre-authorized">Get a pre-authorized offer from the issuer</a></li>
</ul>
`+held)
		})

		// The start endpoint begins issuer initiated flows when it receives a
		// credential offer, by value or by reference, and wallet initiated flows
		// otherwise.
		mux.HandleFunc("GET /start", func(w http.ResponseWriter, r *http.Request) {
			credentialIssuer, configID, issuerState := authutil.Issuer, CredentialConfigurationIdentity, ""
			if query := r.URL.Query(); query.Has("credential_offer") || query.Has("credential_offer_uri") {
				var offer struct {
					CredentialIssuer string                    `json:"credential_issuer"`
					ConfigurationIDs []goidc.VCConfigurationID `json:"credential_configuration_ids"`
					Grants           goidc.VCOfferGrants       `json:"grants"`
				}
				if uri := query.Get("credential_offer_uri"); uri != "" {
					req, err := http.NewRequestWithContext(r.Context(), http.MethodGet, uri, nil)
					if err != nil {
						http.Error(w, err.Error(), http.StatusBadRequest)
						return
					}
					if err := send(req, &offer); err != nil {
						http.Error(w, err.Error(), http.StatusBadGateway)
						return
					}
				}

				if o := query.Get("credential_offer"); o != "" {
					if err := json.Unmarshal([]byte(o), &offer); err != nil {
						http.Error(w, "invalid credential offer: "+err.Error(), http.StatusBadRequest)
						return
					}
				}

				if len(offer.ConfigurationIDs) == 0 {
					http.Error(w, "the credential offer has no credential configurations", http.StatusBadRequest)
					return
				}
				credentialIssuer, configID = offer.CredentialIssuer, offer.ConfigurationIDs[0]

				if preAuth := offer.Grants.PreAuthCode; preAuth != nil {
					if preAuth.TxCode != nil {
						http.Error(w, "this wallet doesn't support transaction codes", http.StatusNotImplemented)
						return
					}

					issuer, as, err := discover(r.Context(), credentialIssuer)
					if err != nil {
						http.Error(w, err.Error(), http.StatusBadGateway)
						return
					}
					if err := obtainCredential(r.Context(), flow{issuer: issuer, as: as, configID: configID}, url.Values{
						"grant_type":          {string(goidc.GrantPreAuthorizedCode)},
						"pre-authorized_code": {preAuth.Code},
					}); err != nil {
						http.Error(w, err.Error(), http.StatusBadGateway)
						return
					}
					http.Redirect(w, r, "/", http.StatusFound)
					return
				}

				if offer.Grants.AuthCode != nil {
					issuerState = offer.Grants.AuthCode.IssuerState
				}
			}

			issuer, as, err := discover(r.Context(), credentialIssuer)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadGateway)
				return
			}

			verifier := make([]byte, 32)
			_, _ = rand.Read(verifier)
			codeVerifier := base64.RawURLEncoding.EncodeToString(verifier)
			codeChallenge := sha256.Sum256([]byte(codeVerifier))

			details, err := json.Marshal([]map[string]any{{
				"type":                        goidc.AuthDetailTypeOpenIDCredential,
				"credential_configuration_id": configID,
			}})
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}

			state := uuid.NewString()
			form := url.Values{
				"response_type":         {"code"},
				"redirect_uri":          {"https://wallet.localhost/callback"},
				"authorization_details": {string(details)},
				"code_challenge":        {base64.RawURLEncoding.EncodeToString(codeChallenge[:])},
				"code_challenge_method": {string(goidc.CodeChallengeMethodSHA256)},
				"state":                 {state},
				"client_id":             {WalletClientID},
			}
			if issuerState != "" {
				form.Set("issuer_state", issuerState)
			}

			req, err := http.NewRequestWithContext(r.Context(), http.MethodPost, as.PAREndpoint, strings.NewReader(form.Encode()))
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			var par struct {
				RequestURI string `json:"request_uri"`
			}
			if err := sendWithAttestation(req, &par); err != nil {
				http.Error(w, err.Error(), http.StatusBadGateway)
				return
			}

			mu.Lock()
			pending = flow{issuer: issuer, as: as, configID: configID, state: state, codeVerifier: codeVerifier}
			mu.Unlock()

			http.Redirect(w, r, as.AuthorizationEndpoint+"?"+url.Values{"client_id": {WalletClientID}, "request_uri": {par.RequestURI}}.Encode(), http.StatusFound)
		})

		mux.HandleFunc("GET /callback", func(w http.ResponseWriter, r *http.Request) {
			query := r.URL.Query()

			// The pending flow is consumed by the first callback, so a response
			// can't be replayed.
			mu.Lock()
			f := pending
			pending = flow{}
			mu.Unlock()
			if f.state == "" || query.Get("state") != f.state {
				http.Error(w, "the state doesn't match the pending flow", http.StatusBadRequest)
				return
			}

			// [RFC 9207] The response must come from the authorization server the
			// request was sent to.
			if query.Get("iss") != f.as.Issuer {
				http.Error(w, "the iss doesn't match the authorization server", http.StatusBadRequest)
				return
			}

			if code := query.Get("error"); code != "" {
				http.Error(w, code+": "+query.Get("error_description"), http.StatusBadRequest)
				return
			}

			if err := obtainCredential(r.Context(), f, url.Values{
				"grant_type":    {string(goidc.GrantAuthorizationCode)},
				"code":          {query.Get("code")},
				"redirect_uri":  {"https://wallet.localhost/callback"},
				"code_verifier": {f.codeVerifier},
			}); err != nil {
				http.Error(w, err.Error(), http.StatusBadGateway)
				return
			}

			http.Redirect(w, r, "/", http.StatusFound)
		})

		// The authorization endpoint receives OpenID4VP requests. With the
		// redirect_uri client identifier prefix, the request is unsigned and the
		// verifier is only identified by the URI the response is posted to.
		mux.HandleFunc("GET /authorize", func(w http.ResponseWriter, r *http.Request) {
			query := r.URL.Query()
			responseURI, ok := strings.CutPrefix(query.Get("client_id"), "redirect_uri:")
			if !ok || query.Get("response_type") != "vp_token" || query.Get("response_mode") != "direct_post" ||
				query.Get("response_uri") != responseURI || query.Get("nonce") == "" {
				http.Error(w, "this wallet only supports unsigned direct_post requests for a vp_token", http.StatusBadRequest)
				return
			}

			var dcql struct {
				Credentials []struct {
					ID     string `json:"id"`
					Format string `json:"format"`
					Meta   struct {
						VCTValues []string `json:"vct_values"`
					} `json:"meta"`
					Claims []struct {
						Path []any `json:"path"`
					} `json:"claims"`
				} `json:"credentials"`
			}
			if err := json.Unmarshal([]byte(query.Get("dcql_query")), &dcql); err != nil {
				http.Error(w, "invalid dcql_query: "+err.Error(), http.StatusBadRequest)
				return
			}
			if len(dcql.Credentials) != 1 {
				http.Error(w, "this wallet only answers queries for one credential", http.StatusBadRequest)
				return
			}
			credQuery := dcql.Credentials[0]

			mu.Lock()
			vct, _ := credentialClaims[goidc.ClaimVerifiableCredentilType].(string)
			mu.Unlock()
			if credQuery.Format != string(goidc.VCFormatDCSDJWT) || !slices.Contains(credQuery.Meta.VCTValues, vct) {
				http.Error(w, "the wallet has no credential matching the query", http.StatusBadRequest)
				return
			}

			// A disclosure is found by the last name in the claim path, which is
			// enough for this credential since its claim names are unique.
			var claimNames, claimPaths []string
			for _, claim := range credQuery.Claims {
				name, _ := claim.Path[len(claim.Path)-1].(string)
				if name == "" {
					http.Error(w, "this wallet only supports claim paths ending in a name", http.StatusBadRequest)
					return
				}
				var path []string
				for _, elem := range claim.Path {
					path = append(path, fmt.Sprint(elem))
				}
				claimNames = append(claimNames, name)
				claimPaths = append(claimPaths, "<li>"+html.EscapeString(strings.Join(path, "."))+"</li>")
			}

			mu.Lock()
			pendingPresentation = presentationRequest{
				clientID:    query.Get("client_id"),
				responseURI: responseURI,
				nonce:       query.Get("nonce"),
				state:       query.Get("state"),
				queryID:     credQuery.ID,
				claimNames:  claimNames,
			}
			mu.Unlock()

			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = io.WriteString(w, `<!doctype html>
<title>Share credential</title>
<h1>Share your identity credential?</h1>
<p>`+html.EscapeString(responseURI)+` asks for:</p>
<ul>`+strings.Join(claimPaths, "")+`</ul>
<p>The claims the credential always discloses are shared too.</p>
<form method="post" action="/present">
  <button name="decision" value="share">Share</button>
  <button name="decision" value="decline">Decline</button>
</form>`)
		})

		// The present endpoint posts the user's answer to the verifier and
		// follows the redirect the verifier returns.
		mux.HandleFunc("POST /present", func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			p := pendingPresentation
			pendingPresentation = presentationRequest{}
			raw := credential
			mu.Unlock()
			if p.nonce == "" {
				http.Error(w, "there is no pending presentation request", http.StatusBadRequest)
				return
			}

			form := url.Values{}
			if p.state != "" {
				form.Set("state", p.state)
			}
			if r.FormValue("decision") != "share" {
				form.Set("error", "access_denied")
			} else {
				token, err := sdjwt.ParseSigned(raw, sdJWTAlgs)
				if err != nil {
					http.Error(w, err.Error(), http.StatusInternalServerError)
					return
				}
				// The key binding JWT proves possession of the holder key, and ties
				// the presentation to this verifier, request and disclosures.
				presentation, err := token.Present(token.DisclosuresByNames(p.claimNames...), &sdjwt.PresentOptions{
					KeyBinding: &sdjwt.KeyBindingOptions{
						Key:      jose.SigningKey{Algorithm: jose.ES256, Key: holderKey},
						Audience: p.clientID,
						Nonce:    p.nonce,
					},
				})
				if err != nil {
					http.Error(w, err.Error(), http.StatusInternalServerError)
					return
				}
				vpToken, err := json.Marshal(map[string][]string{p.queryID: {presentation}})
				if err != nil {
					http.Error(w, err.Error(), http.StatusInternalServerError)
					return
				}
				form.Set("vp_token", string(vpToken))
			}

			req, err := http.NewRequestWithContext(r.Context(), http.MethodPost, p.responseURI, strings.NewReader(form.Encode()))
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			var resp struct {
				RedirectURI string `json:"redirect_uri"`
			}
			if err := send(req, &resp); err != nil {
				http.Error(w, err.Error(), http.StatusBadGateway)
				return
			}

			target := resp.RedirectURI
			if target == "" {
				target = "/"
			}
			http.Redirect(w, r, target, http.StatusSeeOther)
		})

		return mux
	}())

	// verifierHandler emulates a verifier that asks the wallet for the identity
	// credential with OpenID4VP.
	mux.Handle("verifier.localhost/", func() http.Handler {
		const responseURI = "https://verifier.localhost/response"
		const clientID = "redirect_uri:" + responseURI
		const queryID = "identity"

		type result struct {
			claims map[string]any
			err    string
		}
		var mu sync.Mutex
		// The nonce of each pending request, by state.
		nonces := map[string]string{}
		// The result of each response, by response code, until the browser
		// reads it.
		results := map[string]result{}

		// verify checks the presentation came from the holder of a valid
		// identity credential, for this verifier and request, and returns the
		// disclosed claims.
		verify := func(ctx context.Context, vpToken, nonce string) (map[string]any, error) {
			var presentations map[string][]string
			if err := json.Unmarshal([]byte(vpToken), &presentations); err != nil {
				return nil, fmt.Errorf("invalid vp_token: %w", err)
			}
			if len(presentations[queryID]) != 1 {
				return nil, errors.New("the vp_token must have one presentation for the identity query")
			}

			token, err := sdjwt.ParseSigned(presentations[queryID][0], sdJWTAlgs)
			if err != nil {
				return nil, err
			}
			var claims map[string]any
			var bound struct {
				VCT string `json:"vct"`
				Cnf struct {
					JWK jose.JSONWebKey `json:"jwk"`
				} `json:"cnf"`
			}
			if err := verifyCredential(ctx, token, &claims, &bound); err != nil {
				return nil, err
			}
			if bound.VCT != string(CredentialType) {
				return nil, fmt.Errorf("the credential vct is %q, want %q", bound.VCT, CredentialType)
			}

			if err := token.VerifyKeyBinding(bound.Cnf.JWK.Key, sdjwt.KeyBindingVerifyOptions{
				Audience: clientID,
				Nonce:    nonce,
				MaxAge:   5 * time.Minute,
				Leeway:   time.Minute,
			}); err != nil {
				return nil, err
			}

			return claims, nil
		}

		mux := http.NewServeMux()

		mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = io.WriteString(w, `<!doctype html>
<title>Verifier</title>
<h1>Verify your identity</h1>
<form method="post" action="/start">
  <button name="target" value="wallet">Present from wallet</button>
  <button name="target" value="app">Open in my wallet app</button>
</form>`)
		})

		// Like the issuer's offer, the request goes to a wallet the verifier
		// knows, or to any wallet app through the openid4vp scheme.
		mux.HandleFunc("POST /start", func(w http.ResponseWriter, r *http.Request) {
			dcql, err := json.Marshal(map[string]any{
				"credentials": []map[string]any{{
					"id":     queryID,
					"format": goidc.VCFormatDCSDJWT,
					"meta":   map[string]any{"vct_values": []goidc.VCType{CredentialType}},
					"claims": []map[string]any{
						{"path": []any{"email"}},
						{"path": []any{"address", "street_address"}},
					},
				}},
			})
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}

			state, nonce := uuid.NewString(), uuid.NewString()
			mu.Lock()
			nonces[state] = nonce
			mu.Unlock()

			target := "https://wallet.localhost/authorize"
			if r.FormValue("target") == "app" {
				target = "openid4vp://"
			}
			http.Redirect(w, r, target+"?"+url.Values{
				"client_id":     {clientID},
				"response_type": {"vp_token"},
				"response_mode": {"direct_post"},
				"response_uri":  {responseURI},
				"nonce":         {nonce},
				"state":         {state},
				"dcql_query":    {string(dcql)},
			}.Encode(), http.StatusSeeOther)
		})

		// The wallet posts the response here, and the verifier answers with a
		// redirect carrying a response code, so the result is only shown to the
		// browser the wallet sends back.
		mux.HandleFunc("POST /response", func(w http.ResponseWriter, r *http.Request) {
			state := r.FormValue("state")
			mu.Lock()
			nonce, ok := nonces[state]
			delete(nonces, state)
			mu.Unlock()
			if !ok {
				http.Error(w, "the state doesn't match a pending request", http.StatusBadRequest)
				return
			}

			var res result
			if code := r.FormValue("error"); code != "" {
				res.err = code
			} else if claims, err := verify(r.Context(), r.FormValue("vp_token"), nonce); err != nil {
				res.err = err.Error()
			} else {
				res.claims = claims
			}

			responseCode := uuid.NewString()
			mu.Lock()
			results[responseCode] = res
			mu.Unlock()

			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]string{ //nolint:errchkjson
				"redirect_uri": "https://verifier.localhost/result?" + url.Values{"response_code": {responseCode}}.Encode(),
			})
		})

		mux.HandleFunc("GET /result", func(w http.ResponseWriter, r *http.Request) {
			code := r.URL.Query().Get("response_code")
			mu.Lock()
			res, ok := results[code]
			delete(results, code)
			mu.Unlock()
			if !ok {
				http.Error(w, "the response code doesn't match a response", http.StatusBadRequest)
				return
			}

			body := "<p>Verification failed: " + html.EscapeString(res.err) + "</p>"
			if res.err == "" {
				prettyClaims, _ := json.MarshalIndent(res.claims, "", "  ") //nolint:errchkjson
				body = "<h2>Verified claims</h2><pre>" + html.EscapeString(string(prettyClaims)) + "</pre>"
			}

			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = io.WriteString(w, `<!doctype html>
<title>Verifier</title>
<h1>Verifier</h1>
`+body+`
<p><a href="/">Verify again</a></p>`)
		})

		return mux
	}())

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

// identityClaims returns the user data the identity credential is issued from.
func identityClaims() map[string]any {
	return map[string]any{
		goidc.ClaimEmail: "random@gmail.com",
		goidc.ClaimAddress: map[string]any{
			"street_address": "123 Main St, Suite 500",
			"locality":       "Springfield",
			"region":         "IL",
			"postal_code":    "62701",
			"country":        "USA",
		},
		"nationalities": []string{"US"},
	}
}
