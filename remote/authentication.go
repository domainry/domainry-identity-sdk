package remote

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"

	identity "github.com/domainry/domainry-identity-sdk"
)

type authentication struct{ client *client }

func (adapter authentication) Providers(ctx context.Context, query identity.ProviderQuery) ([]identity.Provider, error) {
	if err := adapter.requireTenant(query.TenantID); err != nil {
		return nil, err
	}
	var providers []identity.Provider
	if query.EnterpriseDomain != "" {
		if adapter.client.tenantID != "" || query.TenantID != "" {
			return nil, &identity.Error{Class: identity.ErrorClassBadRequest, Code: "identity.enterprise_login_request_invalid"}
		}
		payload := struct {
			EnterpriseDomain string `json:"enterprise_domain"`
		}{EnterpriseDomain: query.EnterpriseDomain}
		err := adapter.client.doJSON(ctx, http.MethodPost, "/identity/browser/providers/discover", adapter.client.browserApplicationCredential, payload, &providers)
		return providers, err
	}
	endpoint, credential := "/auth/providers", ""
	if adapter.client.tenantID == "" {
		endpoint, credential = "/identity/browser/providers", adapter.client.browserApplicationCredential
	}
	if err := adapter.client.doJSON(ctx, http.MethodGet, endpoint, credential, nil, &providers); err != nil {
		return nil, err
	}
	return providers, nil
}

func (adapter authentication) LoginWithPassword(ctx context.Context, request identity.PasswordLoginRequest) (identity.AuthSession, error) {
	outcome, err := adapter.LoginWithPasswordOutcome(ctx, request)
	return authenticatedSession(outcome, err)
}

func (adapter authentication) LoginWithPasswordOutcome(ctx context.Context, request identity.PasswordLoginRequest) (identity.AuthenticationOutcome, error) {
	if err := adapter.requireTenant(request.TenantID); err != nil {
		return identity.AuthenticationOutcome{}, err
	}
	request.TenantID = identity.TenantID(adapter.client.resolveTenant(string(request.TenantID)))
	applicationKey, err := adapter.client.resolveApplication(string(request.ApplicationKey))
	if err != nil {
		return identity.AuthenticationOutcome{}, err
	}
	request.ApplicationKey, request.Login = identity.ApplicationKey(applicationKey), strings.TrimSpace(request.Login)
	if request.Login == "" || request.Password == "" {
		return identity.AuthenticationOutcome{}, &identity.Error{Class: identity.ErrorClassBadRequest, Code: "auth.login_request_invalid"}
	}
	var raw json.RawMessage
	endpoint, credential := "/auth/login", ""
	if adapter.client.tenantID == "" {
		endpoint, credential = "/identity/browser/login", adapter.client.browserApplicationCredential
	}
	if err := adapter.client.doJSON(ctx, http.MethodPost, endpoint, credential, request, &raw); err != nil {
		return identity.AuthenticationOutcome{}, err
	}
	return decodeAuthenticationOutcome(raw)
}

func (adapter authentication) BeginFederatedLogin(ctx context.Context, request identity.BeginFederatedLoginRequest) (identity.ProviderChallenge, error) {
	if err := adapter.requireTenant(request.TenantID); err != nil {
		return identity.ProviderChallenge{}, err
	}
	request.Provider = strings.TrimSpace(request.Provider)
	request.TenantID = identity.TenantID(adapter.client.resolveTenant(string(request.TenantID)))
	applicationKey, err := adapter.client.resolveApplication(string(request.ApplicationKey))
	if err != nil {
		return identity.ProviderChallenge{}, err
	}
	if request.Provider == "" {
		return identity.ProviderChallenge{}, &identity.Error{Class: identity.ErrorClassBadRequest, Code: "auth.provider_request_invalid"}
	}
	var challenge identity.ProviderChallenge
	endpoint := "/auth/providers/" + url.PathEscape(request.Provider) + "/start"
	credential := ""
	if adapter.client.tenantID == "" {
		endpoint = "/identity/browser/providers/" + url.PathEscape(request.Provider) + "/start"
		credential = adapter.client.browserApplicationCredential
		request.TenantID = ""
	}
	payload := struct {
		TenantID         identity.TenantID       `json:"tenant_id,omitempty"`
		ApplicationKey   identity.ApplicationKey `json:"application_key"`
		EnterpriseDomain string                  `json:"enterprise_domain,omitempty"`
		ReturnURL        string                  `json:"return_url,omitempty"`
		Phone            string                  `json:"phone,omitempty"`
	}{TenantID: request.TenantID, ApplicationKey: identity.ApplicationKey(applicationKey), EnterpriseDomain: request.EnterpriseDomain, ReturnURL: request.ReturnURL, Phone: request.Phone}
	if err := adapter.client.doJSON(ctx, http.MethodPost, endpoint, credential, payload, &challenge); err != nil {
		return identity.ProviderChallenge{}, err
	}
	return challenge, nil
}

func (adapter authentication) CompleteFederatedLogin(ctx context.Context, request identity.CompleteFederatedLoginRequest) (identity.FederatedLoginCompletion, error) {
	request.Provider = strings.TrimSpace(request.Provider)
	if request.Provider == "" || len(request.Values) == 0 {
		return identity.FederatedLoginCompletion{}, &identity.Error{Class: identity.ErrorClassBadRequest, Code: "auth.provider_callback_request_invalid"}
	}
	values := url.Values{}
	for key, value := range request.Values {
		if key = strings.TrimSpace(key); key != "" {
			values.Set(key, value)
		}
	}
	return adapter.client.completeFederatedLogin(ctx, request.Provider, values)
}

func (adapter authentication) ExchangeAuthorizationCode(ctx context.Context, request identity.ExchangeAuthorizationCodeRequest) (identity.AuthSession, error) {
	if err := adapter.requireTenant(request.TenantID); err != nil {
		return identity.AuthSession{}, err
	}
	request.TenantID = identity.TenantID(adapter.client.resolveTenant(string(request.TenantID)))
	applicationKey, err := adapter.client.resolveApplication(string(request.ApplicationKey))
	if err != nil {
		return identity.AuthSession{}, err
	}
	request.ApplicationKey = identity.ApplicationKey(applicationKey)
	var session identity.AuthSession
	err = adapter.client.doJSON(ctx, http.MethodPost, "/identity/auth/code/exchange", "", request, &session)
	return session, err
}

func (adapter authentication) VerifyOTP(ctx context.Context, request identity.VerifyOTPRequest) (identity.AuthSession, error) {
	outcome, err := adapter.VerifyOTPOutcome(ctx, request)
	return authenticatedSession(outcome, err)
}

func (adapter authentication) VerifyOTPOutcome(ctx context.Context, request identity.VerifyOTPRequest) (identity.AuthenticationOutcome, error) {
	if err := adapter.requireTenant(request.TenantID); err != nil {
		return identity.AuthenticationOutcome{}, err
	}
	request.Provider, request.State, request.Code = strings.TrimSpace(request.Provider), strings.TrimSpace(request.State), strings.TrimSpace(request.Code)
	request.TenantID = identity.TenantID(adapter.client.resolveTenant(string(request.TenantID)))
	if request.Provider == "" || request.State == "" || request.Code == "" {
		return identity.AuthenticationOutcome{}, &identity.Error{Class: identity.ErrorClassBadRequest, Code: "auth.provider_verify_request_invalid"}
	}
	var raw json.RawMessage
	endpoint := "/auth/providers/" + url.PathEscape(request.Provider) + "/verify"
	if adapter.client.tenantID == "" {
		endpoint = "/identity/browser/providers/" + url.PathEscape(request.Provider) + "/verify"
		payload := struct {
			ApplicationKey identity.ApplicationKey `json:"application_key"`
			State          string                  `json:"state"`
			Code           string                  `json:"code"`
		}{ApplicationKey: identity.ApplicationKey(adapter.client.applicationKey), State: request.State, Code: request.Code}
		if err := adapter.client.doJSON(ctx, http.MethodPost, endpoint, adapter.client.browserApplicationCredential, payload, &raw); err != nil {
			return identity.AuthenticationOutcome{}, err
		}
		return decodeAuthenticationOutcome(raw)
	}
	payload := struct {
		TenantID identity.TenantID `json:"tenant_id,omitempty"`
		State    string            `json:"state"`
		Code     string            `json:"code"`
	}{TenantID: request.TenantID, State: request.State, Code: request.Code}
	if err := adapter.client.doJSON(ctx, http.MethodPost, endpoint, "", payload, &raw); err != nil {
		return identity.AuthenticationOutcome{}, err
	}
	return decodeAuthenticationOutcome(raw)
}

func decodeAuthenticationOutcome(raw []byte) (identity.AuthenticationOutcome, error) {
	var outcome identity.AuthenticationOutcome
	if err := json.Unmarshal(raw, &outcome); err != nil {
		return identity.AuthenticationOutcome{}, &identity.Error{Class: identity.ErrorClassUnavailable, Code: "identity.authentication_response_invalid", Cause: err}
	}
	if outcome.Status == identity.AuthenticationStatusAuthenticated && outcome.Session != nil && strings.TrimSpace(outcome.Session.AccessToken) != "" {
		return outcome, nil
	}
	if outcome.Status == identity.AuthenticationStatusChallengeRequired && outcome.Challenge != nil && strings.TrimSpace(outcome.Challenge.State) != "" {
		return outcome, nil
	}
	if outcome.Status == identity.AuthenticationStatusTenantSelectionRequired && outcome.TenantSelection != nil &&
		strings.TrimSpace(outcome.TenantSelection.Credential) != "" && len(outcome.TenantSelection.Memberships) > 0 && strings.TrimSpace(outcome.TenantSelection.ExpiresAt) != "" {
		return outcome, nil
	}
	return identity.AuthenticationOutcome{}, &identity.Error{Class: identity.ErrorClassUnavailable, Code: "identity.authentication_response_invalid"}
}

func authenticatedSession(outcome identity.AuthenticationOutcome, err error) (identity.AuthSession, error) {
	if err != nil {
		return identity.AuthSession{}, err
	}
	if outcome.Status == identity.AuthenticationStatusAuthenticated && outcome.Session != nil {
		return *outcome.Session, nil
	}
	if outcome.Status == identity.AuthenticationStatusChallengeRequired && outcome.Challenge != nil {
		return identity.AuthSession{}, &identity.Error{Class: identity.ErrorClassConflict, Code: "auth.challenge_required", Params: map[string]string{"provider": outcome.Challenge.Provider, "state": outcome.Challenge.State}}
	}
	if outcome.Status == identity.AuthenticationStatusTenantSelectionRequired && outcome.TenantSelection != nil {
		return identity.AuthSession{}, &identity.Error{Class: identity.ErrorClassConflict, Code: "auth.tenant_selection_required"}
	}
	return identity.AuthSession{}, &identity.Error{Class: identity.ErrorClassUnavailable, Code: "identity.authentication_response_invalid"}
}

func (adapter authentication) RefreshSession(ctx context.Context, request identity.RefreshRequest) (identity.AuthSession, error) {
	if err := adapter.requireTenant(request.TenantID); err != nil {
		return identity.AuthSession{}, err
	}
	request.TenantID = identity.TenantID(adapter.client.resolveTenant(string(request.TenantID)))
	applicationKey, err := adapter.client.resolveApplication(string(request.ApplicationKey))
	if err != nil {
		return identity.AuthSession{}, err
	}
	request.ApplicationKey = identity.ApplicationKey(applicationKey)
	payload := map[string]string{"tenant_id": string(request.TenantID), "application_key": applicationKey, "refresh_token": strings.TrimSpace(request.RefreshToken)}
	var session identity.AuthSession
	endpoint, credential := "/auth/refresh", ""
	if adapter.client.tenantID == "" {
		endpoint, credential = "/identity/browser/refresh", adapter.client.browserApplicationCredential
	}
	if err := adapter.client.doJSON(ctx, http.MethodPost, endpoint, credential, payload, &session); err != nil {
		return identity.AuthSession{}, err
	}
	return session, nil
}

func (adapter authentication) LogoutSession(ctx context.Context, request identity.LogoutRequest) error {
	if err := adapter.requireTenant(request.TenantID); err != nil {
		return err
	}
	request.TenantID = identity.TenantID(adapter.client.resolveTenant(string(request.TenantID)))
	applicationKey, err := adapter.client.resolveApplication(string(request.ApplicationKey))
	if err != nil {
		return err
	}
	endpoint, credential := "/auth/logout", ""
	if adapter.client.tenantID == "" {
		endpoint, credential = "/identity/browser/logout", adapter.client.browserApplicationCredential
	}
	return adapter.client.doJSON(ctx, http.MethodPost, endpoint, credential, map[string]string{"tenant_id": string(request.TenantID), "application_key": applicationKey, "refresh_token": strings.TrimSpace(request.RefreshToken)}, nil)
}

func (adapter authentication) CurrentSession(ctx context.Context, request identity.CurrentSessionRequest) (identity.SessionView, error) {
	if strings.TrimSpace(request.AccessToken) == "" {
		return identity.SessionView{}, &identity.Error{Class: identity.ErrorClassForbidden, Code: "auth.token_required"}
	}
	var session identity.SessionView
	if err := adapter.client.doJSON(ctx, http.MethodGet, "/auth/session", request.AccessToken, nil, &session); err != nil {
		return identity.SessionView{}, err
	}
	if !session.TenantID.Valid() || !session.SubjectID.Valid() || !session.SessionID.Valid() || !session.AuthorizationRevision.Valid() || strings.TrimSpace(session.User.UserID) == "" {
		return identity.SessionView{}, &identity.Error{Class: identity.ErrorClassUnavailable, Code: "identity.session_response_invalid"}
	}
	return session, nil
}

func (adapter authentication) CompleteTenantSelection(ctx context.Context, request identity.CompleteTenantSelectionRequest) (identity.AuthSession, error) {
	applicationKey, err := adapter.client.resolveApplication(string(request.ApplicationKey))
	if err != nil {
		return identity.AuthSession{}, err
	}
	request.ApplicationKey = identity.ApplicationKey(applicationKey)
	request.SelectionCredential = strings.TrimSpace(request.SelectionCredential)
	if !request.TenantID.Valid() || request.SelectionCredential == "" {
		return identity.AuthSession{}, &identity.Error{Class: identity.ErrorClassBadRequest, Code: "identity.session_tenant_switch_invalid"}
	}
	var session identity.AuthSession
	endpoint, credential := "/auth/session/tenant", ""
	if adapter.client.tenantID == "" {
		endpoint, credential = "/identity/browser/session/tenant", adapter.client.browserApplicationCredential
	}
	if err := adapter.client.doJSON(ctx, http.MethodPost, endpoint, credential, request, &session); err != nil {
		return identity.AuthSession{}, err
	}
	if session.TenantID != string(request.TenantID) {
		return identity.AuthSession{}, &identity.Error{Class: identity.ErrorClassUnavailable, Code: "identity.session_tenant_mismatch"}
	}
	return session, nil
}

func (adapter authentication) SwitchSessionTenant(ctx context.Context, request identity.SwitchTenantRequest) (identity.AuthSession, error) {
	applicationKey, err := adapter.client.resolveApplication(string(request.ApplicationKey))
	if err != nil {
		return identity.AuthSession{}, err
	}
	request.ApplicationKey = identity.ApplicationKey(applicationKey)
	request.AccessToken = strings.TrimSpace(request.AccessToken)
	request.RefreshToken = strings.TrimSpace(request.RefreshToken)
	if !request.TenantID.Valid() || request.AccessToken == "" || request.RefreshToken == "" {
		return identity.AuthSession{}, &identity.Error{Class: identity.ErrorClassBadRequest, Code: "identity.session_tenant_switch_invalid"}
	}
	payload := map[string]string{
		"tenant_id": string(request.TenantID), "application_key": applicationKey,
		"refresh_token": request.RefreshToken,
	}
	endpoint, credential := "/auth/session/tenant", request.AccessToken
	if adapter.client.tenantID == "" {
		endpoint, credential = "/identity/browser/session/tenant", adapter.client.browserApplicationCredential
		payload["access_token"] = request.AccessToken
	}
	var session identity.AuthSession
	if err := adapter.client.doJSON(ctx, http.MethodPost, endpoint, credential, payload, &session); err != nil {
		return identity.AuthSession{}, err
	}
	if session.TenantID != string(request.TenantID) {
		return identity.AuthSession{}, &identity.Error{Class: identity.ErrorClassUnavailable, Code: "identity.session_tenant_mismatch"}
	}
	return session, nil
}

var _ identity.SessionTenantAuthentication = authentication{}

func (adapter authentication) requireTenant(tenantID identity.TenantID) error {
	resolved := strings.TrimSpace(string(tenantID))
	if resolved == "" {
		resolved = adapter.client.resolveTenant("")
	}
	if resolved == "" && adapter.client.tenantID == "" {
		return nil
	}
	if resolved == "" || adapter.client.tenantID != "" && resolved != adapter.client.tenantID {
		return &identity.Error{Class: identity.ErrorClassForbidden, Code: "auth.tenant_mismatch"}
	}
	return nil
}
