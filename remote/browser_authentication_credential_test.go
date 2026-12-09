package remote

import (
	"encoding/json"
	"net/http"
	"testing"

	identity "github.com/domainry/domainry-identity-sdk"
)

func TestGlobalBrowserAuthenticationUsesOnlyBrowserApplicationCredential(t *testing.T) {
	paths := []string{}
	client := newTestClient(t, http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		if request.Header.Get("Authorization") != "Bearer browser-credential" {
			t.Fatalf("authorization=%q", request.Header.Get("Authorization"))
		}
		paths = append(paths, request.URL.Path)
		response.Header().Set("Content-Type", "application/json")
		switch request.URL.Path {
		case "/identity/browser/providers":
			_ = json.NewEncoder(response).Encode([]identity.Provider{})
		case "/identity/browser/login":
			_ = json.NewEncoder(response).Encode(identity.AuthenticationOutcome{
				Status:  identity.AuthenticationStatusAuthenticated,
				Session: &identity.AuthSession{TenantID: "tenant-a", AccessToken: "access-a", RefreshToken: "refresh-a"},
			})
		case "/identity/browser/refresh":
			_ = json.NewEncoder(response).Encode(identity.AuthSession{
				TenantID: "tenant-a", AccessToken: "access-a", RefreshToken: "refresh-a",
			})
		case "/identity/browser/logout":
			response.WriteHeader(http.StatusNoContent)
		default:
			http.NotFound(response, request)
		}
	}))
	client.tenantID = ""
	client.serviceAccessToken = "must-not-be-used"
	client.browserApplicationCredential = "browser-credential"
	authentication := authentication{client: client}
	if _, err := authentication.Providers(t.Context(), identity.ProviderQuery{}); err != nil {
		t.Fatal(err)
	}
	if _, err := authentication.LoginWithPassword(t.Context(), identity.PasswordLoginRequest{ApplicationKey: "runtime-app", Login: "admin@example.com", Password: "secret"}); err != nil {
		t.Fatal(err)
	}
	if _, err := authentication.RefreshSession(t.Context(), identity.RefreshRequest{ApplicationKey: "runtime-app", RefreshToken: "refresh-a"}); err != nil {
		t.Fatal(err)
	}
	if err := authentication.LogoutSession(t.Context(), identity.LogoutRequest{ApplicationKey: "runtime-app", RefreshToken: "refresh-a"}); err != nil {
		t.Fatal(err)
	}
	if len(paths) != 4 {
		t.Fatalf("paths=%v", paths)
	}
}
