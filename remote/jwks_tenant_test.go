package remote

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"testing"
	"time"

	identity "github.com/domainry/domainry-identity-sdk"
)

func TestRemoteVerifierRequiresTenant(t *testing.T) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	verifier, err := newJWKSVerifier(jwksVerifierConfig{Issuer: "issuer", Audience: "app", Now: func() time.Time { return now }, Fetch: func(context.Context, any) error { t.Fatal("unexpected JWKS refresh"); return nil }})
	if err != nil {
		t.Fatal(err)
	}
	verifier.keys["key"], verifier.expiresAt = public, now.Add(time.Hour)
	for _, tc := range []struct {
		name    string
		claims  map[string]any
		allowed bool
	}{
		{name: "canonical tenant", claims: map[string]any{"tenant_id": "tenant-a"}, allowed: true},
		{name: "missing tenant", claims: map[string]any{}, allowed: false},
		{name: "workspace is not a tenant", claims: map[string]any{"workspace_id": "workspace-a"}, allowed: false},
		{name: "legacy short claim is not accepted", claims: map[string]any{"wid": "tenant-a"}, allowed: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			claims := map[string]any{"iss": "issuer", "aud": "app", "sub": "user", "sid": "session", "authz_revision": "revision", "jti": "token", "iat": now.Unix(), "exp": now.Add(time.Hour).Unix()}
			for key, value := range tc.claims {
				claims[key] = value
			}
			payload, _ := json.Marshal(claims)
			header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"EdDSA","typ":"JWT","kid":"key"}`))
			signed := header + "." + base64.RawURLEncoding.EncodeToString(payload)
			token := signed + "." + base64.RawURLEncoding.EncodeToString(ed25519.Sign(private, []byte(signed)))
			_, err := verifier.Verify(t.Context(), identity.VerifyTokenRequest{AccessToken: token})
			if (err == nil) != tc.allowed {
				t.Fatalf("allowed=%v error=%v", tc.allowed, err)
			}
		})
	}
}
