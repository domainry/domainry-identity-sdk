package remote

import (
	"encoding/json"
	"net/http"
	"testing"

	identity "github.com/domainry/domainry-identity-sdk"
)

func TestRemoteBindingDoesNotExposeBrowserSingleSignOnByDefault(t *testing.T) {
	var value identity.Binding = &binding{}
	if _, ok := value.(identity.BrowserSingleSignOn); ok {
		t.Fatal("resource binding exposed browser SSO without a browser application credential")
	}
}

func TestRemoteBrowserSingleSignOnUsesExactApplicationCredential(t *testing.T) {
	client := newTestClient(t, http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		if request.URL.Path != "/identity/browser/authorize" || request.Header.Get("Authorization") != "Bearer browser-credential" {
			t.Fatalf("path=%q authorization=%q", request.URL.Path, request.Header.Get("Authorization"))
		}
		var input browserAuthorizationWireRequest
		if err := json.NewDecoder(request.Body).Decode(&input); err != nil {
			t.Fatal(err)
		}
		if input.SourceApplicationKey != "runtime-app" || input.TargetApplicationKey != "praxis-control" || input.RefreshToken != "refresh-a" {
			t.Fatalf("input=%+v", input)
		}
		response.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(response).Encode(identity.BrowserAuthorizationResult{
			AuthorizationCode: "code-a", ReturnURL: input.ReturnURL, State: input.State,
		})
	}))
	client.browserApplicationCredential = "browser-credential"
	binding := &browserSingleSignOnBinding{binding: &binding{client: client}}
	request := identity.BrowserAuthorizationRequest{
		SourceApplicationKey: "runtime-app", TargetApplicationKey: "praxis-control", RefreshToken: "refresh-a",
		ReturnURL: "https://console.example.test/auth/callback", State: "state-a",
		CodeChallenge: "abcdefghijklmnopqrstuvwxyzABCDEFGH012345678", CodeChallengeMethod: "S256",
	}
	result, err := binding.AuthorizeBrowserApplication(t.Context(), request)
	if err != nil || result.AuthorizationCode != "code-a" {
		t.Fatalf("result=%+v err=%v", result, err)
	}
	request.SourceApplicationKey = "praxis-secret"
	if _, err := binding.AuthorizeBrowserApplication(t.Context(), request); err == nil {
		t.Fatal("wrong source application accepted")
	}
}
