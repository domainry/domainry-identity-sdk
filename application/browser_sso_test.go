package application

import (
	"context"
	"testing"

	identity "github.com/domainry/domainry-identity-sdk"
)

type browserSingleSignOnTestBinding struct {
	*applicationBindingTestBase
	request identity.BrowserAuthorizationRequest
}

func (stub *browserSingleSignOnTestBinding) AuthorizeBrowserApplication(_ context.Context, request identity.BrowserAuthorizationRequest) (identity.BrowserAuthorizationResult, error) {
	stub.request = request
	return identity.BrowserAuthorizationResult{AuthorizationCode: "code-a", ReturnURL: request.ReturnURL, State: request.State}, nil
}

func TestBindPreservesBrowserSingleSignOnAndPinsSourceApplication(t *testing.T) {
	delegate := &browserSingleSignOnTestBinding{applicationBindingTestBase: &applicationBindingTestBase{}}
	scoped, err := BindGlobal(delegate, "praxis-console")
	if err != nil {
		t.Fatal(err)
	}
	authority, ok := scoped.(identity.BrowserSingleSignOn)
	if !ok {
		t.Fatal("browser SSO capability was lost")
	}
	request := identity.BrowserAuthorizationRequest{
		SourceApplicationKey: "praxis-console", TargetApplicationKey: "praxis-control", RefreshToken: "refresh-a",
		ReturnURL: "https://console.example.test/auth/callback", State: "state-a",
		CodeChallenge: "abcdefghijklmnopqrstuvwxyzABCDEFGH012345678", CodeChallengeMethod: "S256",
	}
	result, err := authority.AuthorizeBrowserApplication(t.Context(), request)
	if err != nil || result.AuthorizationCode != "code-a" || delegate.request != request {
		t.Fatalf("result=%+v request=%+v err=%v", result, delegate.request, err)
	}
	request.SourceApplicationKey = "praxis-secret"
	if _, err := authority.AuthorizeBrowserApplication(t.Context(), request); err == nil {
		t.Fatal("another source application was accepted")
	}
}

var _ identity.BrowserSingleSignOn = (*browserSingleSignOnTestBinding)(nil)
