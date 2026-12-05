package remote

import (
	"net/http"
	"net/http/httptest"
	"os"
	"testing"

	identitysdk "github.com/domainry/domainry-identity-sdk"
	identityprincipal "github.com/domainry/domainry-identity-sdk/authorization/principal"
	"github.com/domainry/domainry-identity-sdk/httpmiddleware"
)

func TestIdentityIntegrationPasswordSession(t *testing.T) {
	baseURL := os.Getenv("IDENTITY_SDK_INTEGRATION_URL")
	login := os.Getenv("IDENTITY_SDK_INTEGRATION_LOGIN")
	password := os.Getenv("IDENTITY_SDK_INTEGRATION_PASSWORD")
	tenantID := os.Getenv("IDENTITY_SDK_INTEGRATION_TENANT_ID")
	if baseURL == "" || login == "" || password == "" || tenantID == "" {
		t.Skip("Identity SDK integration environment is not configured")
	}
	issuer := os.Getenv("IDENTITY_SDK_INTEGRATION_ISSUER")
	if issuer == "" {
		issuer = baseURL
	}
	audience := os.Getenv("IDENTITY_SDK_INTEGRATION_AUDIENCE")
	if audience == "" {
		audience = "domainry-runtime"
	}
	binding, err := NewFactory(Config{Endpoint: baseURL, TenantID: tenantID, Issuer: issuer, Audience: audience}).Open(t.Context(), identitysdk.ApplicationRef{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = binding.Close(t.Context()) })
	session, err := binding.Authentication().LoginWithPassword(t.Context(), identitysdk.PasswordLoginRequest{TenantID: identitysdk.TenantID(tenantID), Login: login, Password: password})
	if err != nil {
		t.Fatal(err)
	}
	if session.AccessToken == "" || session.RefreshToken == "" {
		t.Fatal("Identity login returned incomplete credentials")
	}
	resolver, err := identityprincipal.NewResolver(binding, identityprincipal.Options{})
	if err != nil {
		t.Fatal(err)
	}
	principal, err := resolver.Authenticate(t.Context(), session.AccessToken)
	if err != nil {
		t.Fatal(err)
	}
	if !principal.Known || principal.UserID == "" || principal.TenantID != tenantID {
		t.Fatalf("principal identity mismatch: known=%v user=%q tenant=%q", principal.Known, principal.UserID, principal.TenantID)
	}
	security, err := httpmiddleware.New(resolver)
	if err != nil {
		t.Fatal(err)
	}
	protected := security.Authenticate(security.RequirePermission("tenant.admin", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		resolved, ok := identitysdk.PrincipalFromContext(r.Context())
		if !ok || resolved.UserID != principal.UserID {
			t.Fatalf("middleware principal mismatch: %#v ok=%v", resolved, ok)
		}
		w.WriteHeader(http.StatusNoContent)
	})))
	request := httptest.NewRequest(http.MethodGet, "/protected", nil)
	request.Header.Set("Authorization", "Bearer "+session.AccessToken)
	response := httptest.NewRecorder()
	protected.ServeHTTP(response, request)
	if response.Code != http.StatusNoContent {
		t.Fatalf("protected middleware status=%d body=%s", response.Code, response.Body.String())
	}
	if err := binding.Authentication().LogoutSession(t.Context(), identitysdk.LogoutRequest{TenantID: identitysdk.TenantID(tenantID), RefreshToken: session.RefreshToken}); err != nil {
		t.Fatal(err)
	}
}
