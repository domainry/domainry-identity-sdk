package remote

import (
	"context"
	"net/http"
	"strings"

	identity "github.com/domainry/domainry-identity-sdk"
)

type browserAuthorizationWireRequest struct {
	SourceApplicationKey identity.ApplicationKey `json:"source_application_key"`
	TargetApplicationKey identity.ApplicationKey `json:"target_application_key"`
	RefreshToken         string                  `json:"refresh_token"`
	ReturnURL            string                  `json:"return_url"`
	State                string                  `json:"state"`
	CodeChallenge        string                  `json:"code_challenge"`
	CodeChallengeMethod  string                  `json:"code_challenge_method"`
}

type browserSingleSignOnBinding struct {
	*binding
}

func (value *browserSingleSignOnBinding) AuthorizeBrowserApplication(ctx context.Context, request identity.BrowserAuthorizationRequest) (identity.BrowserAuthorizationResult, error) {
	if value == nil || value.binding == nil || value.client == nil || value.client.browserApplicationCredential == "" || request.SourceApplicationKey != identity.ApplicationKey(value.client.applicationKey) ||
		!request.TargetApplicationKey.Valid() || strings.TrimSpace(request.RefreshToken) == "" || strings.TrimSpace(request.ReturnURL) == "" ||
		strings.TrimSpace(request.State) == "" || strings.TrimSpace(request.CodeChallenge) == "" || request.CodeChallengeMethod != "S256" {
		return identity.BrowserAuthorizationResult{}, &identity.Error{Class: identity.ErrorClassBadRequest, Code: "auth.authorization_code_request_invalid"}
	}
	wire := browserAuthorizationWireRequest{
		SourceApplicationKey: request.SourceApplicationKey, TargetApplicationKey: request.TargetApplicationKey,
		RefreshToken: request.RefreshToken, ReturnURL: request.ReturnURL, State: request.State,
		CodeChallenge: request.CodeChallenge, CodeChallengeMethod: request.CodeChallengeMethod,
	}
	var result identity.BrowserAuthorizationResult
	if err := value.client.doJSON(ctx, http.MethodPost, "/identity/browser/authorize", value.client.browserApplicationCredential, wire, &result); err != nil {
		return identity.BrowserAuthorizationResult{}, err
	}
	if strings.TrimSpace(result.AuthorizationCode) == "" || result.ReturnURL != request.ReturnURL || result.State != request.State {
		return identity.BrowserAuthorizationResult{}, &identity.Error{Class: identity.ErrorClassUnavailable, Code: "identity.browser_sso_response_invalid"}
	}
	return result, nil
}

var _ identity.Binding = (*browserSingleSignOnBinding)(nil)
var _ identity.BrowserSingleSignOn = (*browserSingleSignOnBinding)(nil)
