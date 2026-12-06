package browsergateway

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	actioncontract "github.com/domainry/domainry-foundation/action"
	identity "github.com/domainry/domainry-identity-sdk"
)

func TestBrowserGatewayRoutesProjectOneFrozenActionManifest(t *testing.T) {
	definitions, err := ActionDefinitions("/browser")
	if err != nil {
		t.Fatal(err)
	}
	patterns, err := RoutePatterns("/browser")
	if err != nil {
		t.Fatal(err)
	}
	registry := actioncontract.NewRegistry()
	if err := registry.Register(definitions...); err != nil {
		t.Fatal(err)
	}
	if err := registry.Freeze(); err != nil {
		t.Fatal(err)
	}
	if len(definitions) != 21 || len(patterns) != len(definitions) {
		t.Fatalf("definitions=%d patterns=%d", len(definitions), len(patterns))
	}
	for index, definition := range definitions {
		if definition.Permission != nil || definition.HTTP == nil || patterns[index] != definition.HTTP.Method+" "+definition.HTTP.RouteTemplate {
			t.Fatalf("definition[%d]=%#v pattern=%q", index, definition, patterns[index])
		}
		if _, found := registry.ResolveHTTP(definition.HTTP.Method, definition.HTTP.RouteTemplate); !found {
			t.Fatalf("action %q did not resolve", definition.Key)
		}
	}
	for _, definition := range definitions {
		if definition.Key == "identity.browser.session.get" && definition.Authorization.Strategy != actioncontract.AuthorizationAnonymous {
			t.Fatalf("session validation boundary must authenticate its bearer inside the handler: %+v", definition)
		}
	}
}

type testBinding struct {
	auth        *testAuthentication
	credentials testCredentials
	external    *testExternalAccounts
	ssoRequest  *identity.BrowserAuthorizationRequest
}

type testChallengeBinding struct{ testBinding }

func (binding testChallengeBinding) ChallengeAuthentication() identity.ChallengeAuthentication {
	return binding.auth
}

func (binding testBinding) Descriptor() identity.Descriptor         { return identity.Descriptor{} }
func (binding testBinding) Authentication() identity.Authentication { return binding.auth }
func (testBinding) Tokens() identity.TokenVerifier                  { return nil }
func (testBinding) Authorization() identity.Authorization           { return nil }
func (testBinding) Principals() identity.PrincipalResolver          { return nil }
func (testBinding) Projection() identity.Projection                 { return nil }
func (testBinding) Applications() identity.ApplicationRegistry      { return nil }
func (testBinding) Permissions() identity.PermissionRegistry        { return nil }
func (binding testBinding) Credentials() identity.CredentialManager { return binding.credentials }
func (binding testBinding) ExternalAccounts() identity.ExternalAccountManager {
	return binding.external
}
func (binding testBinding) AuthorizeBrowserApplication(_ context.Context, request identity.BrowserAuthorizationRequest) (identity.BrowserAuthorizationResult, error) {
	if binding.ssoRequest != nil {
		*binding.ssoRequest = request
	}
	return identity.BrowserAuthorizationResult{AuthorizationCode: "one-time-code", ReturnURL: request.ReturnURL, State: request.State}, nil
}
func (testBinding) Close(context.Context) error { return nil }

type testExternalAccounts struct {
	startRequest identity.StartExternalAccountLinkRequest
}

func (*testExternalAccounts) ListExternalAccounts(context.Context, identity.ListExternalAccountsRequest) ([]identity.ExternalAccount, error) {
	return nil, nil
}
func (accounts *testExternalAccounts) StartExternalAccountLink(_ context.Context, request identity.StartExternalAccountLinkRequest) (identity.ProviderChallenge, error) {
	accounts.startRequest = request
	return identity.ProviderChallenge{Provider: request.Provider, State: "link-state"}, nil
}
func (*testExternalAccounts) UnbindExternalAccount(context.Context, identity.UnbindExternalAccountRequest) error {
	return nil
}

type testAuthentication struct {
	providerQuery           identity.ProviderQuery
	loginRequest            identity.PasswordLoginRequest
	loginSession            identity.AuthSession
	loginOutcome            identity.AuthenticationOutcome
	providerPasswordRequest identity.ProviderPasswordLoginRequest
	beginRequest            identity.BeginFederatedLoginRequest
	exchangeRequest         identity.ExchangeAuthorizationCodeRequest
	verifyRequest           identity.VerifyOTPRequest
	refreshRequest          identity.RefreshRequest
	refreshError            error
	logoutRequest           identity.LogoutRequest
	logoutError             error
	currentRequest          identity.CurrentSessionRequest
	currentSession          identity.SessionView
	switchRoleRequest       identity.SwitchRoleRequest
	switchRoleSession       identity.AuthSession
	switchRoleError         error
	completeTenantRequest   identity.CompleteTenantSelectionRequest
	switchTenantRequest     identity.SwitchTenantRequest
	switchTenantSession     identity.AuthSession
	switchTenantError       error
}

func (authentication *testAuthentication) Providers(_ context.Context, request identity.ProviderQuery) ([]identity.Provider, error) {
	authentication.providerQuery = request
	return []identity.Provider{{Key: "local", Type: "password", Enabled: true}}, nil
}
func (authentication *testAuthentication) LoginWithPassword(_ context.Context, request identity.PasswordLoginRequest) (identity.AuthSession, error) {
	authentication.loginRequest = request
	if authentication.loginSession.AccessToken != "" {
		return authentication.loginSession, nil
	}
	return fakeAuthSession("login-refresh"), nil
}
func (authentication *testAuthentication) LoginWithPasswordOutcome(_ context.Context, request identity.PasswordLoginRequest) (identity.AuthenticationOutcome, error) {
	authentication.loginRequest = request
	if authentication.loginOutcome.Status != "" {
		return authentication.loginOutcome, nil
	}
	session, err := authentication.LoginWithPassword(context.Background(), request)
	if err != nil {
		return identity.AuthenticationOutcome{}, err
	}
	return identity.AuthenticationOutcome{Status: identity.AuthenticationStatusAuthenticated, Session: &session}, nil
}
func (authentication *testAuthentication) VerifyOTPOutcome(ctx context.Context, request identity.VerifyOTPRequest) (identity.AuthenticationOutcome, error) {
	session, err := authentication.VerifyOTP(ctx, request)
	if err != nil {
		return identity.AuthenticationOutcome{}, err
	}
	return identity.AuthenticationOutcome{Status: identity.AuthenticationStatusAuthenticated, Session: &session}, nil
}
func (authentication *testAuthentication) LoginWithProviderPassword(_ context.Context, request identity.ProviderPasswordLoginRequest) (identity.AuthSession, error) {
	authentication.providerPasswordRequest = request
	return fakeAuthSession("provider-password-refresh"), nil
}
func (authentication *testAuthentication) BeginFederatedLogin(_ context.Context, request identity.BeginFederatedLoginRequest) (identity.ProviderChallenge, error) {
	authentication.beginRequest = request
	return identity.ProviderChallenge{}, nil
}
func (*testAuthentication) CompleteFederatedLogin(context.Context, identity.CompleteFederatedLoginRequest) (identity.FederatedLoginCompletion, error) {
	return identity.FederatedLoginCompletion{}, nil
}
func (authentication *testAuthentication) ExchangeAuthorizationCode(_ context.Context, request identity.ExchangeAuthorizationCodeRequest) (identity.AuthSession, error) {
	authentication.exchangeRequest = request
	return fakeAuthSession("code-refresh"), nil
}
func (authentication *testAuthentication) VerifyOTP(_ context.Context, request identity.VerifyOTPRequest) (identity.AuthSession, error) {
	authentication.verifyRequest = request
	return fakeAuthSession("otp-refresh"), nil
}
func (authentication *testAuthentication) RefreshSession(_ context.Context, request identity.RefreshRequest) (identity.AuthSession, error) {
	authentication.refreshRequest = request
	if authentication.refreshError != nil {
		return identity.AuthSession{}, authentication.refreshError
	}
	return fakeAuthSession("rotated-refresh"), nil
}
func (authentication *testAuthentication) LogoutSession(_ context.Context, request identity.LogoutRequest) error {
	authentication.logoutRequest = request
	return authentication.logoutError
}
func (authentication *testAuthentication) CurrentSession(_ context.Context, request identity.CurrentSessionRequest) (identity.SessionView, error) {
	authentication.currentRequest = request
	if authentication.currentSession.TenantID.Valid() {
		return authentication.currentSession, nil
	}
	return identity.SessionView{TenantID: "tenant-primary", SubjectID: "user-1"}, nil
}
func (authentication *testAuthentication) SwitchSessionRole(_ context.Context, request identity.SwitchRoleRequest) (identity.AuthSession, error) {
	authentication.switchRoleRequest = request
	if authentication.switchRoleError != nil {
		return identity.AuthSession{}, authentication.switchRoleError
	}
	if authentication.switchRoleSession.AccessToken != "" {
		return authentication.switchRoleSession, nil
	}
	session := fakeAuthSession("switched-refresh")
	session.ActiveRole = request.RoleKey
	return session, nil
}
func (authentication *testAuthentication) CompleteTenantSelection(_ context.Context, request identity.CompleteTenantSelectionRequest) (identity.AuthSession, error) {
	authentication.completeTenantRequest = request
	if authentication.switchTenantError != nil {
		return identity.AuthSession{}, authentication.switchTenantError
	}
	if authentication.switchTenantSession.AccessToken != "" {
		return authentication.switchTenantSession, nil
	}
	session := fakeAuthSession("selected-tenant-refresh")
	session.TenantID = string(request.TenantID)
	return session, nil
}
func (authentication *testAuthentication) SwitchSessionTenant(_ context.Context, request identity.SwitchTenantRequest) (identity.AuthSession, error) {
	authentication.switchTenantRequest = request
	if authentication.switchTenantError != nil {
		return identity.AuthSession{}, authentication.switchTenantError
	}
	if authentication.switchTenantSession.AccessToken != "" {
		return authentication.switchTenantSession, nil
	}
	session := fakeAuthSession("switched-tenant-refresh")
	session.TenantID = string(request.TenantID)
	return session, nil
}

type testCredentials struct{}

func (testCredentials) ChangePassword(context.Context, identity.ChangePasswordRequest) (identity.AuthSession, error) {
	return fakeAuthSession("password-refresh"), nil
}
func (testCredentials) ResetPassword(context.Context, identity.ResetPasswordRequest) error {
	return nil
}
func (testCredentials) RevokeSessions(context.Context, identity.RevokeSessionsRequest) error {
	return nil
}

func fakeAuthSession(refreshToken string) identity.AuthSession {
	return identity.AuthSession{TenantID: "tenant-primary", AccessToken: "access", RefreshToken: refreshToken, TokenType: "Bearer"}
}

func newTestGateway(t *testing.T, authentication *testAuthentication) *http.ServeMux {
	t.Helper()
	gateway, err := New(testBinding{auth: authentication, external: &testExternalAccounts{}}, Config{
		ApplicationKey:  "identity-admin",
		DefaultTenantID: "tenant-primary",
		Cookie:          CookieConfig{Path: "/browser/auth", Secure: true, SameSite: http.SameSiteLaxMode, MaxAge: time.Hour},
	})
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	if err := gateway.RegisterRoutes(mux, "/browser"); err != nil {
		t.Fatal(err)
	}
	return mux
}

func TestExternalAccountLinkUsesServerApplicationBinding(t *testing.T) {
	authentication := &testAuthentication{}
	external := &testExternalAccounts{}
	gateway, err := New(testBinding{auth: authentication, external: external}, Config{
		ApplicationKey: "identity-admin", DefaultTenantID: "tenant-primary",
	})
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	if err := gateway.RegisterRoutes(mux, ""); err != nil {
		t.Fatal(err)
	}

	request := httptest.NewRequest(http.MethodPost, "/auth/external-accounts/feishu/link/start", strings.NewReader(`{"return_url":"http://localhost:3000/sso/callback"}`))
	request.Header.Set("Authorization", "Bearer browser-access")
	response := httptest.NewRecorder()
	mux.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
	}
	if external.startRequest.ApplicationKey != "identity-admin" || external.startRequest.TenantID != "tenant-primary" || external.startRequest.AccessToken != "browser-access" || external.startRequest.Provider != "feishu" {
		t.Fatalf("start request=%#v", external.startRequest)
	}

	rejected := httptest.NewRecorder()
	mux.ServeHTTP(rejected, httptest.NewRequest(http.MethodPost, "/auth/external-accounts/feishu/link/start", strings.NewReader(`{"application_key":"attacker","return_url":"http://localhost:3000/sso/callback"}`)))
	if rejected.Code != http.StatusBadRequest || !strings.Contains(rejected.Body.String(), "backend.invalid_json") {
		t.Fatalf("application key status=%d body=%s", rejected.Code, rejected.Body.String())
	}
}

func TestGatewayRequiresAnInitializedTenant(t *testing.T) {
	for _, tenantID := range []identity.TenantID{"", "default"} {
		if _, err := New(testBinding{auth: &testAuthentication{}}, Config{ApplicationKey: "identity-admin", DefaultTenantID: tenantID}); err == nil {
			t.Fatalf("tenant %q was accepted", tenantID)
		}
	}
}

func TestGatewayResolvesOmittedPasswordLoginTenantWithoutExposingASelector(t *testing.T) {
	authentication := &testAuthentication{}
	gateway, err := New(testBinding{auth: authentication}, Config{
		ApplicationKey:        "identity-admin",
		RequireExplicitTenant: true,
		ResolvePasswordLoginTenant: func(_ context.Context, login string) (identity.TenantID, bool, error) {
			if login == "admin@example.test" {
				return "tenant-primary", true, nil
			}
			return "", false, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	if err := gateway.RegisterRoutes(mux, ""); err != nil {
		t.Fatal(err)
	}

	response := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodPost, "/auth/login", strings.NewReader(`{"login":"admin@example.test","password":"secret"}`))
	mux.ServeHTTP(response, request)
	if response.Code != http.StatusOK || authentication.loginRequest.TenantID != "tenant-primary" {
		t.Fatalf("status=%d request=%#v body=%s", response.Code, authentication.loginRequest, response.Body.String())
	}

	unknown := httptest.NewRecorder()
	request = httptest.NewRequest(http.MethodPost, "/auth/login", strings.NewReader(`{"login":"unknown@example.test","password":"secret"}`))
	mux.ServeHTTP(unknown, request)
	if unknown.Code != http.StatusForbidden || !strings.Contains(unknown.Body.String(), "auth.invalid_credentials") {
		t.Fatalf("status=%d body=%s", unknown.Code, unknown.Body.String())
	}
}

func TestGatewayKeepsRefreshCredentialInHTTPOnlyCookie(t *testing.T) {
	authentication := &testAuthentication{}
	mux := newTestGateway(t, authentication)
	response := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodPost, "/browser/auth/login", strings.NewReader(`{"tenant_id":"tenant-primary","login":"admin","password":"secret"}`))
	request.Header.Set("X-Tenant-ID", "tenant-primary")
	mux.ServeHTTP(response, request)

	if response.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
	}
	assertBrowserBodyOmitsLegacyCredentials(t, response.Body.Bytes())
	if response.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("cache control=%q", response.Header().Get("Cache-Control"))
	}
	cookies := response.Result().Cookies()
	if len(cookies) != 1 || cookies[0].Name != DefaultRefreshCookieName || cookies[0].Value != "login-refresh" || !cookies[0].HttpOnly || !cookies[0].Secure || cookies[0].Path != "/browser/auth" || cookies[0].SameSite != http.SameSiteLaxMode {
		if len(cookies) == 1 {
			t.Fatalf("cookie=%s name=%q value=%q httpOnly=%v path=%q sameSite=%v", cookies[0].String(), cookies[0].Name, cookies[0].Value, cookies[0].HttpOnly, cookies[0].Path, cookies[0].SameSite)
		}
		t.Fatalf("cookies=%#v", cookies)
	}
	if authentication.loginRequest.ApplicationKey != "identity-admin" || authentication.loginRequest.TenantID != "tenant-primary" {
		t.Fatalf("login request=%#v", authentication.loginRequest)
	}
}

func TestGatewayCreatesLDAPBrowserSessionWithoutExposingApplicationScope(t *testing.T) {
	authentication := &testAuthentication{}
	mux := newTestGateway(t, authentication)
	response := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodPost, "/browser/auth/providers/ldap/login", strings.NewReader(`{"tenant_id":"tenant-primary","login":"alice","password":"directory-secret"}`))
	request.Header.Set("X-Tenant-ID", "tenant-primary")
	mux.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
	}
	requestValue := authentication.providerPasswordRequest
	if requestValue.Provider != "ldap" || requestValue.Login != "alice" || requestValue.Password != "directory-secret" || requestValue.TenantID != "tenant-primary" || requestValue.ApplicationKey != "identity-admin" {
		t.Fatalf("provider password request=%#v", requestValue)
	}
	cookies := response.Result().Cookies()
	if len(cookies) != 1 || cookies[0].Value != "provider-password-refresh" || !cookies[0].HttpOnly {
		t.Fatalf("cookies=%#v", cookies)
	}
}

func TestGatewayAuthorizesRegisteredApplicationFromExistingCookie(t *testing.T) {
	var captured identity.BrowserAuthorizationRequest
	gateway, err := New(testBinding{auth: &testAuthentication{}, ssoRequest: &captured}, Config{
		ApplicationKey: "identity-admin", DefaultTenantID: "tenant-primary",
		Cookie: CookieConfig{Path: "/auth", Secure: true, SameSite: http.SameSiteLaxMode, MaxAge: time.Hour},
	})
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	if err := gateway.RegisterRoutes(mux, ""); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodGet, "/auth/authorize?client_id=verdent-knowledge&redirect_uri=http%3A%2F%2F127.0.0.1%3A8080%2Fauth%2Fcallback&state=state-1&code_challenge=abcdefghijklmnopqrstuvwxyzABCDEFGH012345678&code_challenge_method=S256", nil)
	request.AddCookie(&http.Cookie{Name: DefaultRefreshCookieName, Value: "enterprise-refresh"})
	response := httptest.NewRecorder()
	mux.ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther {
		t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
	}
	location, err := url.Parse(response.Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	if location.Query().Get("code") != "one-time-code" || location.Query().Get("state") != "state-1" {
		t.Fatalf("location=%q", location.String())
	}
	if captured.SourceApplicationKey != "identity-admin" || captured.TargetApplicationKey != "verdent-knowledge" || captured.RefreshToken != "enterprise-refresh" || captured.CodeChallengeMethod != "S256" {
		t.Fatalf("request=%#v", captured)
	}
}

func TestGatewayRejectsSessionWithoutRotatingRefreshCredential(t *testing.T) {
	authentication := &testAuthentication{loginSession: identity.AuthSession{
		TenantID: "tenant-primary", AccessToken: "new-access", TokenType: "Bearer",
	}}
	mux := newTestGateway(t, authentication)
	request := httptest.NewRequest(http.MethodPost, "/browser/auth/login", strings.NewReader(`{"tenant_id":"tenant-primary","login":"admin","password":"secret"}`))
	request.AddCookie(&http.Cookie{Name: DefaultRefreshCookieName, Value: "stale-refresh"})
	response := httptest.NewRecorder()
	mux.ServeHTTP(response, request)

	if response.Code != http.StatusBadGateway || strings.Contains(response.Body.String(), "new-access") || !strings.Contains(response.Body.String(), "identity.refresh_credential_missing") {
		t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
	}
	cookies := response.Result().Cookies()
	if len(cookies) != 1 || cookies[0].MaxAge >= 0 {
		t.Fatalf("stale refresh cookie was not cleared: %#v", cookies)
	}
}

func TestGatewayRefreshAcceptsOnlyCookieCredential(t *testing.T) {
	authentication := &testAuthentication{}
	mux := newTestGateway(t, authentication)

	unsafe := httptest.NewRecorder()
	mux.ServeHTTP(unsafe, httptest.NewRequest(http.MethodPost, "/browser/auth/refresh", strings.NewReader(`{"refresh_token":"javascript-secret"}`)))
	if unsafe.Code != http.StatusBadRequest || authentication.refreshRequest.RefreshToken != "" {
		t.Fatalf("unsafe status=%d request=%#v", unsafe.Code, authentication.refreshRequest)
	}

	request := httptest.NewRequest(http.MethodPost, "/browser/auth/refresh", strings.NewReader(`{}`))
	request.AddCookie(&http.Cookie{Name: DefaultRefreshCookieName, Value: "cookie-refresh"})
	response := httptest.NewRecorder()
	mux.ServeHTTP(response, request)
	if response.Code != http.StatusOK || authentication.refreshRequest.RefreshToken != "cookie-refresh" {
		t.Fatalf("status=%d request=%#v body=%s", response.Code, authentication.refreshRequest, response.Body.String())
	}
	assertBrowserBodyOmitsLegacyCredentials(t, response.Body.Bytes())
}

func TestGatewayResolvesOmittedRefreshTenantFromHTTPOnlyCredential(t *testing.T) {
	authentication := &testAuthentication{}
	gateway, err := New(testBinding{auth: authentication}, Config{
		ApplicationKey:        "identity-admin",
		RequireExplicitTenant: true,
		ResolveRefreshSessionTenant: func(_ context.Context, refreshToken string) (identity.TenantID, bool, error) {
			if refreshToken == "known-refresh" {
				return "tenant-primary", true, nil
			}
			return "", false, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	if err := gateway.RegisterRoutes(mux, ""); err != nil {
		t.Fatal(err)
	}

	request := httptest.NewRequest(http.MethodPost, "/auth/refresh", strings.NewReader(`{}`))
	request.AddCookie(&http.Cookie{Name: DefaultRefreshCookieName, Value: "known-refresh"})
	response := httptest.NewRecorder()
	mux.ServeHTTP(response, request)
	if response.Code != http.StatusOK || authentication.refreshRequest.TenantID != "tenant-primary" || authentication.refreshRequest.RefreshToken != "known-refresh" {
		t.Fatalf("status=%d request=%#v body=%s", response.Code, authentication.refreshRequest, response.Body.String())
	}

	unknownRequest := httptest.NewRequest(http.MethodPost, "/auth/refresh", strings.NewReader(`{}`))
	unknownRequest.AddCookie(&http.Cookie{Name: DefaultRefreshCookieName, Value: "unknown-refresh"})
	unknown := httptest.NewRecorder()
	mux.ServeHTTP(unknown, unknownRequest)
	cookies := unknown.Result().Cookies()
	if unknown.Code != http.StatusUnauthorized || !strings.Contains(unknown.Body.String(), "auth.session_expired") || len(cookies) != 1 || cookies[0].MaxAge >= 0 {
		t.Fatalf("status=%d cookies=%#v body=%s", unknown.Code, cookies, unknown.Body.String())
	}
}

func TestGatewaySessionDerivesTenantFromAccessTokenWhenSelectorIsOmitted(t *testing.T) {
	authentication := &testAuthentication{currentSession: identity.SessionView{TenantID: "tenant-primary", SubjectID: "user-1"}}
	gateway, err := New(testBinding{auth: authentication}, Config{ApplicationKey: "identity-admin", RequireExplicitTenant: true})
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	if err := gateway.RegisterRoutes(mux, ""); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodGet, "/auth/session", nil)
	request.Header.Set("Authorization", "Bearer access")
	response := httptest.NewRecorder()
	mux.ServeHTTP(response, request)
	if response.Code != http.StatusOK || authentication.currentRequest.AccessToken != "access" {
		t.Fatalf("status=%d request=%#v body=%s", response.Code, authentication.currentRequest, response.Body.String())
	}
}

func TestGatewaySwitchRoleUsesBearerAndHTTPOnlyRefreshCredential(t *testing.T) {
	authentication := &testAuthentication{}
	request := httptest.NewRequest(http.MethodPost, "/browser/auth/session/role", strings.NewReader(`{"role_key":"engineer"}`))
	request.Header.Set("Authorization", "Bearer access")
	request.AddCookie(&http.Cookie{Name: DefaultRefreshCookieName, Value: "cookie-refresh"})
	response := httptest.NewRecorder()
	newTestGateway(t, authentication).ServeHTTP(response, request)

	if response.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
	}
	if authentication.switchRoleRequest.AccessToken != "access" || authentication.switchRoleRequest.RefreshToken != "cookie-refresh" ||
		authentication.switchRoleRequest.TenantID != "tenant-primary" || authentication.switchRoleRequest.ApplicationKey != "identity-admin" ||
		authentication.switchRoleRequest.RoleKey != "engineer" {
		t.Fatalf("switch request=%#v", authentication.switchRoleRequest)
	}
	if !strings.Contains(response.Body.String(), `"active_role":"engineer"`) {
		t.Fatalf("active role missing: %s", response.Body.String())
	}
	cookies := response.Result().Cookies()
	if len(cookies) != 1 || cookies[0].Value != "switched-refresh" {
		t.Fatalf("rotated cookie=%#v", cookies)
	}
}

func TestGatewaySwitchRoleDoesNotClearValidSessionForUnavailableRole(t *testing.T) {
	authentication := &testAuthentication{switchRoleError: &identity.Error{Class: identity.ErrorClassForbidden, Code: "identity.session_role_unavailable"}}
	request := httptest.NewRequest(http.MethodPost, "/browser/auth/session/role", strings.NewReader(`{"role_key":"unassigned"}`))
	request.Header.Set("Authorization", "Bearer access")
	request.AddCookie(&http.Cookie{Name: DefaultRefreshCookieName, Value: "cookie-refresh"})
	response := httptest.NewRecorder()
	newTestGateway(t, authentication).ServeHTTP(response, request)

	if response.Code != http.StatusForbidden || len(response.Result().Cookies()) != 0 {
		t.Fatalf("status=%d cookies=%#v body=%s", response.Code, response.Result().Cookies(), response.Body.String())
	}
}

func TestGatewaySwitchRoleRejectsRefreshCredentialInJSON(t *testing.T) {
	authentication := &testAuthentication{}
	request := httptest.NewRequest(http.MethodPost, "/browser/auth/session/role", strings.NewReader(`{"role_key":"engineer","refresh_token":"javascript-secret"}`))
	request.Header.Set("Authorization", "Bearer access")
	request.AddCookie(&http.Cookie{Name: DefaultRefreshCookieName, Value: "cookie-refresh"})
	response := httptest.NewRecorder()
	newTestGateway(t, authentication).ServeHTTP(response, request)

	if response.Code != http.StatusBadRequest || authentication.switchRoleRequest.RoleKey != "" {
		t.Fatalf("status=%d request=%#v body=%s", response.Code, authentication.switchRoleRequest, response.Body.String())
	}
}

func TestGatewayKeepsTenantSelectionCredentialInHTTPOnlyCookie(t *testing.T) {
	expiresAt := time.Now().Add(5 * time.Minute).UTC().Format(time.RFC3339)
	authentication := &testAuthentication{loginOutcome: identity.AuthenticationOutcome{
		Status: identity.AuthenticationStatusTenantSelectionRequired,
		TenantSelection: &identity.TenantSelection{
			Credential: "selection-secret", ExpiresAt: expiresAt,
			Memberships: []identity.TenantMembership{
				{TenantID: "tenant-a", UserID: "user-a", Label: "Tenant A", RoleKeys: []string{"engineer"}},
				{TenantID: "tenant-b", UserID: "user-b", Label: "Tenant B", RoleKeys: []string{"admin"}},
			},
		},
	}}
	gateway, err := New(testChallengeBinding{testBinding: testBinding{auth: authentication}}, Config{
		ApplicationKey: "identity-admin", AllowGlobalApplication: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	if err := gateway.RegisterRoutes(mux, "/browser"); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/browser/auth/login", strings.NewReader(`{"login":"admin@example.test","password":"secret"}`))
	response := httptest.NewRecorder()
	mux.ServeHTTP(response, request)

	if response.Code != http.StatusOK || strings.Contains(response.Body.String(), "selection-secret") || !strings.Contains(response.Body.String(), `"tenant_id":"tenant-a"`) {
		t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
	}
	cookies := response.Result().Cookies()
	if len(cookies) != 1 || cookies[0].Name != DefaultTenantSelectionCookieName || cookies[0].Value != "selection-secret" || !cookies[0].HttpOnly {
		t.Fatalf("selection cookies=%#v", cookies)
	}
}

func TestGatewayConsumesTenantSelectionIntoTenantBoundSession(t *testing.T) {
	authentication := &testAuthentication{}
	request := httptest.NewRequest(http.MethodPost, "/browser/auth/session/tenant", strings.NewReader(`{"tenant_id":"tenant-b","role_key":"admin"}`))
	request.AddCookie(&http.Cookie{Name: DefaultTenantSelectionCookieName, Value: "selection-secret"})
	response := httptest.NewRecorder()
	newTestGateway(t, authentication).ServeHTTP(response, request)

	if response.Code != http.StatusOK || authentication.completeTenantRequest.TenantID != "tenant-b" ||
		authentication.completeTenantRequest.ApplicationKey != "identity-admin" || authentication.completeTenantRequest.SelectionCredential != "selection-secret" ||
		authentication.completeTenantRequest.RoleKey != "admin" {
		t.Fatalf("status=%d request=%#v body=%s", response.Code, authentication.completeTenantRequest, response.Body.String())
	}
	var clearedSelection, rotatedRefresh bool
	for _, cookie := range response.Result().Cookies() {
		if cookie.Name == DefaultTenantSelectionCookieName && cookie.MaxAge < 0 {
			clearedSelection = true
		}
		if cookie.Name == DefaultRefreshCookieName && cookie.Value == "selected-tenant-refresh" {
			rotatedRefresh = true
		}
	}
	if !clearedSelection || !rotatedRefresh {
		t.Fatalf("cookies=%#v", response.Result().Cookies())
	}
}

func TestGatewaySwitchTenantRequiresMatchingBearerAndRefreshCredential(t *testing.T) {
	authentication := &testAuthentication{}
	request := httptest.NewRequest(http.MethodPost, "/browser/auth/session/tenant", strings.NewReader(`{"tenant_id":"tenant-b"}`))
	request.Header.Set("Authorization", "Bearer access")
	request.AddCookie(&http.Cookie{Name: DefaultRefreshCookieName, Value: "cookie-refresh"})
	response := httptest.NewRecorder()
	newTestGateway(t, authentication).ServeHTTP(response, request)

	if response.Code != http.StatusOK || authentication.switchTenantRequest.TenantID != "tenant-b" ||
		authentication.switchTenantRequest.AccessToken != "access" || authentication.switchTenantRequest.RefreshToken != "cookie-refresh" ||
		authentication.switchTenantRequest.ApplicationKey != "identity-admin" {
		t.Fatalf("status=%d request=%#v body=%s", response.Code, authentication.switchTenantRequest, response.Body.String())
	}
}

func TestGatewayClearsInvalidRefreshButKeepsTransientCredential(t *testing.T) {
	for _, testCase := range []struct {
		name       string
		err        error
		wantCookie bool
	}{
		{name: "invalid", err: &identity.Error{Class: identity.ErrorClassForbidden, Code: "auth.session_expired"}, wantCookie: true},
		{name: "transient", err: &identity.Error{Class: identity.ErrorClassUnavailable, Code: "identity.remote_unavailable"}, wantCookie: false},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			authentication := &testAuthentication{refreshError: testCase.err}
			mux := newTestGateway(t, authentication)
			request := httptest.NewRequest(http.MethodPost, "/browser/auth/refresh", strings.NewReader(`{}`))
			request.AddCookie(&http.Cookie{Name: DefaultRefreshCookieName, Value: "cookie-refresh"})
			response := httptest.NewRecorder()
			mux.ServeHTTP(response, request)
			cookies := response.Result().Cookies()
			if got := len(cookies) == 1 && cookies[0].MaxAge < 0; got != testCase.wantCookie {
				t.Fatalf("cookies=%#v want cleared=%v", cookies, testCase.wantCookie)
			}
		})
	}
}

func TestGatewayAlwaysClearsBrowserCookieOnLogout(t *testing.T) {
	authentication := &testAuthentication{logoutError: &identity.Error{Class: identity.ErrorClassUnavailable, Code: "identity.remote_unavailable", Cause: errors.New("offline")}}
	mux := newTestGateway(t, authentication)
	request := httptest.NewRequest(http.MethodPost, "/browser/auth/logout", strings.NewReader(`{}`))
	request.AddCookie(&http.Cookie{Name: DefaultRefreshCookieName, Value: "cookie-refresh"})
	response := httptest.NewRecorder()
	mux.ServeHTTP(response, request)
	cookies := response.Result().Cookies()
	if response.Code != http.StatusServiceUnavailable || len(cookies) != 1 || cookies[0].MaxAge >= 0 {
		t.Fatalf("status=%d cookies=%#v body=%s", response.Code, cookies, response.Body.String())
	}
	if authentication.logoutRequest.RefreshToken != "cookie-refresh" || authentication.logoutRequest.TenantID != "tenant-primary" {
		t.Fatalf("logout request=%#v", authentication.logoutRequest)
	}
}

func TestGatewayRejectsWorkspaceJSONAtEveryBrowserSessionEntry(t *testing.T) {
	testCases := []struct {
		name string
		path string
		body string
	}{
		{name: "password login", path: "/browser/auth/login", body: `{"login":"admin","password":"secret","workspace_id":"business-workspace"}`},
		{name: "refresh", path: "/browser/auth/refresh", body: `{"workspace_id":"business-workspace"}`},
		{name: "logout", path: "/browser/auth/logout", body: `{"workspace_id":"business-workspace"}`},
		{name: "provider start", path: "/browser/auth/providers/sms/start", body: `{"phone":"+8613800000000","workspace_id":"business-workspace"}`},
		{name: "provider verify", path: "/browser/auth/providers/sms/verify", body: `{"state":"state-1","code":"123456","workspace_id":"business-workspace"}`},
		{name: "code exchange", path: "/browser/auth/code/exchange", body: `{"code":"code-1","return_url":"https://app.example.test/callback","workspace_id":"business-workspace"}`},
	}
	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			authentication := &testAuthentication{}
			request := httptest.NewRequest(http.MethodPost, testCase.path, strings.NewReader(testCase.body))
			request.AddCookie(&http.Cookie{Name: DefaultRefreshCookieName, Value: "browser-refresh"})
			response := httptest.NewRecorder()
			newTestGateway(t, authentication).ServeHTTP(response, request)

			if response.Code != http.StatusBadRequest || !strings.Contains(response.Body.String(), "backend.invalid_json") {
				t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
			}
			if authentication.loginRequest.Login != "" || authentication.refreshRequest.RefreshToken != "" || authentication.logoutRequest.RefreshToken != "" || authentication.beginRequest.Phone != "" || authentication.verifyRequest.Code != "" || authentication.exchangeRequest.Code != "" {
				t.Fatalf("workspace selector reached authentication binding: %#v", authentication)
			}
		})
	}
}

func TestGatewayRejectsJavaScriptRefreshCredentialAtEveryBrowserSessionMutation(t *testing.T) {
	testCases := []struct {
		name string
		path string
		body string
	}{
		{name: "password login", path: "/browser/auth/login", body: `{"login":"admin","password":"secret","refresh_token":"javascript-secret"}`},
		{name: "refresh", path: "/browser/auth/refresh", body: `{"refresh_token":"javascript-secret"}`},
		{name: "logout", path: "/browser/auth/logout", body: `{"refresh_token":"javascript-secret"}`},
		{name: "provider start", path: "/browser/auth/providers/sms/start", body: `{"phone":"+8613800000000","refresh_token":"javascript-secret"}`},
		{name: "provider verify", path: "/browser/auth/providers/sms/verify", body: `{"state":"state-1","code":"123456","refresh_token":"javascript-secret"}`},
		{name: "code exchange", path: "/browser/auth/code/exchange", body: `{"code":"code-1","return_url":"https://app.example.test/callback","refresh_token":"javascript-secret"}`},
	}
	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			authentication := &testAuthentication{}
			request := httptest.NewRequest(http.MethodPost, testCase.path, strings.NewReader(testCase.body))
			request.AddCookie(&http.Cookie{Name: DefaultRefreshCookieName, Value: "cookie-refresh"})
			response := httptest.NewRecorder()
			newTestGateway(t, authentication).ServeHTTP(response, request)

			if response.Code != http.StatusBadRequest || !strings.Contains(response.Body.String(), "backend.invalid_json") {
				t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
			}
		})
	}
}

func TestGatewayRejectsWorkspaceSelectorsOutsideJSON(t *testing.T) {
	for _, testCase := range []struct {
		name   string
		path   string
		header bool
	}{
		{name: "query", path: "/browser/auth/session?workspace_id=business-workspace"},
		{name: "header", path: "/browser/auth/session", header: true},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			authentication := &testAuthentication{}
			request := httptest.NewRequest(http.MethodGet, testCase.path, nil)
			request.Header.Set("Authorization", "Bearer access")
			if testCase.header {
				request.Header.Set("X-Workspace-ID", "business-workspace")
			}
			response := httptest.NewRecorder()
			newTestGateway(t, authentication).ServeHTTP(response, request)

			if response.Code != http.StatusBadRequest || !strings.Contains(response.Body.String(), "identity.tenant_scope_only") || authentication.currentRequest.AccessToken != "" {
				t.Fatalf("status=%d request=%#v body=%s", response.Code, authentication.currentRequest, response.Body.String())
			}
		})
	}
}

func TestGatewaySessionResponseIsTenantOnly(t *testing.T) {
	authentication := &testAuthentication{currentSession: identity.SessionView{
		SessionID: "session-1", TenantID: "tenant-primary", SubjectID: "user-1",
	}}
	request := httptest.NewRequest(http.MethodGet, "/browser/auth/session", nil)
	request.Header.Set("Authorization", "Bearer access")
	response := httptest.NewRecorder()
	newTestGateway(t, authentication).ServeHTTP(response, request)

	if response.Code != http.StatusOK || response.Header().Get("Cache-Control") != "no-store" || authentication.currentRequest.AccessToken != "access" {
		t.Fatalf("status=%d request=%#v body=%s", response.Code, authentication.currentRequest, response.Body.String())
	}
	assertBrowserBodyOmitsLegacyCredentials(t, response.Body.Bytes())
}

func TestGatewayFederatedRequestsUseTenantScope(t *testing.T) {
	authentication := &testAuthentication{}
	mux := newTestGateway(t, authentication)

	providers := httptest.NewRecorder()
	mux.ServeHTTP(providers, httptest.NewRequest(http.MethodGet, "/browser/auth/providers", nil))
	if providers.Code != http.StatusOK || authentication.providerQuery.TenantID != "tenant-primary" {
		t.Fatalf("providers status=%d query=%#v body=%s", providers.Code, authentication.providerQuery, providers.Body.String())
	}

	start := httptest.NewRecorder()
	mux.ServeHTTP(start, httptest.NewRequest(http.MethodPost, "/browser/auth/providers/sms/start", strings.NewReader(`{"phone":"+8613800000000"}`)))
	if start.Code != http.StatusOK || authentication.beginRequest.TenantID != "tenant-primary" || authentication.beginRequest.ApplicationKey != "identity-admin" {
		t.Fatalf("start status=%d request=%#v body=%s", start.Code, authentication.beginRequest, start.Body.String())
	}

	verify := httptest.NewRecorder()
	mux.ServeHTTP(verify, httptest.NewRequest(http.MethodPost, "/browser/auth/providers/sms/verify", strings.NewReader(`{"state":"state-1","code":"123456"}`)))
	if verify.Code != http.StatusOK || authentication.verifyRequest.TenantID != "tenant-primary" {
		t.Fatalf("verify status=%d request=%#v body=%s", verify.Code, authentication.verifyRequest, verify.Body.String())
	}
	assertBrowserBodyOmitsLegacyCredentials(t, verify.Body.Bytes())

	exchange := httptest.NewRecorder()
	mux.ServeHTTP(exchange, httptest.NewRequest(http.MethodPost, "/browser/auth/code/exchange", strings.NewReader(`{"code":"code-1","return_url":"https://app.example.test/callback","code_verifier":"browser-pkce-verifier"}`)))
	if exchange.Code != http.StatusOK || authentication.exchangeRequest.TenantID != "tenant-primary" || authentication.exchangeRequest.ApplicationKey != "identity-admin" || authentication.exchangeRequest.CodeVerifier != "browser-pkce-verifier" {
		t.Fatalf("exchange status=%d request=%#v body=%s", exchange.Code, authentication.exchangeRequest, exchange.Body.String())
	}
	assertBrowserBodyOmitsLegacyCredentials(t, exchange.Body.Bytes())
}

func TestGatewaySessionRejectsTenantMismatch(t *testing.T) {
	authentication := &testAuthentication{currentSession: identity.SessionView{TenantID: "tenant-secondary", SubjectID: "user-1"}}
	request := httptest.NewRequest(http.MethodGet, "/browser/auth/session", nil)
	request.Header.Set("Authorization", "Bearer access")
	request.Header.Set("X-Tenant-ID", "tenant-primary")
	response := httptest.NewRecorder()
	newTestGateway(t, authentication).ServeHTTP(response, request)
	if response.Code != http.StatusBadRequest || !strings.Contains(response.Body.String(), "identity.tenant_scope_mismatch") {
		t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
	}
}

func TestGatewayProviderCallbackRejectsWorkspaceSelector(t *testing.T) {
	authentication := &testAuthentication{}
	response := httptest.NewRecorder()
	newTestGateway(t, authentication).ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/browser/auth/providers/oidc/callback?workspace_id=business-workspace&code=provider-code", nil))
	if response.Code != http.StatusBadRequest || !strings.Contains(response.Body.String(), "identity.tenant_scope_only") {
		t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
	}
}

func assertBrowserBodyOmitsLegacyCredentials(t *testing.T, body []byte) {
	t.Helper()
	var payload map[string]any
	if err := json.Unmarshal(body, &payload); err != nil {
		t.Fatalf("decode browser response: %v body=%s", err, body)
	}
	if _, found := payload["workspace_id"]; found {
		t.Fatalf("browser response exposed workspace_id as an isolation boundary: %s", body)
	}
	if _, found := payload["refresh_token"]; found {
		t.Fatalf("browser response exposed refresh_token: %s", body)
	}
}

func TestGatewayRejectsTenantConfusion(t *testing.T) {
	authentication := &testAuthentication{}
	mux := newTestGateway(t, authentication)
	request := httptest.NewRequest(http.MethodPost, "/browser/auth/login", strings.NewReader(`{"tenant_id":"tenant-b","login":"admin","password":"secret"}`))
	request.Header.Set("X-Tenant-ID", "tenant-a")
	response := httptest.NewRecorder()
	mux.ServeHTTP(response, request)
	if response.Code != http.StatusBadRequest || authentication.loginRequest.Login != "" {
		t.Fatalf("status=%d request=%#v body=%s", response.Code, authentication.loginRequest, response.Body.String())
	}
}

var _ identity.Binding = testBinding{}
