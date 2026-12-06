package browsergateway

import (
	"errors"
	"net/http"
	"strings"

	identity "github.com/domainry/domainry-identity-sdk"
)

func (gateway *Gateway) Login(w http.ResponseWriter, r *http.Request) {
	var browserRequest browserPasswordLoginRequest
	if !gateway.decodeJSON(w, r, &browserRequest) {
		return
	}
	tenantID, ok := gateway.passwordLoginTenantID(w, r, browserRequest.TenantID, browserRequest.Login)
	if !ok {
		return
	}
	request := identity.PasswordLoginRequest{
		TenantID: tenantID, ApplicationKey: gateway.config.ApplicationKey,
		Login: browserRequest.Login, Password: browserRequest.Password,
	}
	if challengeBinding, ok := gateway.binding.(identity.ChallengeAuthenticationBinding); ok {
		outcome, err := challengeBinding.ChallengeAuthentication().LoginWithPasswordOutcome(r.Context(), request)
		if err != nil {
			gateway.writeError(w, r, err)
			return
		}
		gateway.writeBrowserAuthenticationOutcome(w, r, tenantID, outcome)
		return
	}
	session, err := gateway.binding.Authentication().LoginWithPassword(r.Context(), request)
	if err != nil {
		gateway.writeError(w, r, err)
		return
	}
	gateway.writeBrowserSession(w, r, session)
}

func (gateway *Gateway) LoginWithProviderPassword(w http.ResponseWriter, r *http.Request) {
	var browserRequest browserProviderPasswordLoginRequest
	if !gateway.decodeJSON(w, r, &browserRequest) {
		return
	}
	tenantID, ok := gateway.tenantID(w, r, browserRequest.TenantID)
	if !ok {
		return
	}
	authentication, ok := gateway.binding.Authentication().(identity.ProviderPasswordAuthentication)
	if !ok {
		gateway.writeCode(w, r, http.StatusServiceUnavailable, "auth.provider_password_login_unavailable")
		return
	}
	session, err := authentication.LoginWithProviderPassword(r.Context(), identity.ProviderPasswordLoginRequest{
		TenantID: tenantID, ApplicationKey: gateway.config.ApplicationKey, Provider: r.PathValue("provider"),
		Login: browserRequest.Login, Password: browserRequest.Password,
	})
	if err != nil {
		gateway.writeError(w, r, err)
		return
	}
	gateway.writeBrowserSession(w, r, session)
}

func (gateway *Gateway) writeBrowserAuthenticationOutcome(w http.ResponseWriter, r *http.Request, tenantID identity.TenantID, outcome identity.AuthenticationOutcome) {
	if outcome.Status == identity.AuthenticationStatusChallengeRequired && outcome.Challenge != nil {
		gateway.writeJSON(w, http.StatusOK, browserAuthenticationOutcome{Status: outcome.Status, TenantID: tenantID, Challenge: outcome.Challenge})
		return
	}
	if outcome.Status == identity.AuthenticationStatusAuthenticated && outcome.Session != nil {
		gateway.writeBrowserSession(w, r, *outcome.Session)
		return
	}
	if outcome.Status == identity.AuthenticationStatusTenantSelectionRequired && outcome.TenantSelection != nil {
		selection := outcome.TenantSelection
		if strings.TrimSpace(selection.Credential) == "" || len(selection.Memberships) == 0 || strings.TrimSpace(selection.ExpiresAt) == "" {
			gateway.writeCode(w, r, http.StatusBadGateway, "identity.authentication_response_invalid")
			return
		}
		gateway.setTenantSelectionCookie(w, selection.Credential)
		gateway.writeJSON(w, http.StatusOK, browserAuthenticationOutcome{
			Status: outcome.Status, TenantMemberships: selection.Memberships, ExpiresAt: selection.ExpiresAt,
		})
		return
	}
	gateway.writeCode(w, r, http.StatusBadGateway, "identity.authentication_response_invalid")
}

func (gateway *Gateway) Refresh(w http.ResponseWriter, r *http.Request) {
	var scope browserRequestScope
	if !gateway.decodeJSON(w, r, &scope) {
		return
	}
	refreshToken, ok := gateway.refreshToken(r)
	if !ok {
		gateway.writeCode(w, r, http.StatusUnauthorized, "auth.refresh_token_required")
		return
	}
	tenantID, ok := gateway.refreshSessionTenantID(w, r, scope.TenantID, refreshToken)
	if !ok {
		return
	}
	session, err := gateway.binding.Authentication().RefreshSession(r.Context(), identity.RefreshRequest{
		TenantID: tenantID, ApplicationKey: gateway.config.ApplicationKey, RefreshToken: refreshToken,
	})
	if err != nil {
		if invalidRefreshCredential(err) {
			gateway.clearRefreshCookie(w)
		}
		gateway.writeError(w, r, err)
		return
	}
	gateway.writeBrowserSession(w, r, session)
}

func (gateway *Gateway) Logout(w http.ResponseWriter, r *http.Request) {
	var scope browserRequestScope
	if !gateway.decodeJSON(w, r, &scope) {
		return
	}
	refreshToken, hasRefreshToken := gateway.refreshToken(r)
	var logoutErr error
	if hasRefreshToken {
		tenantID, ok := gateway.refreshSessionTenantID(w, r, scope.TenantID, refreshToken)
		if !ok {
			return
		}
		logoutErr = gateway.binding.Authentication().LogoutSession(r.Context(), identity.LogoutRequest{
			TenantID: tenantID, ApplicationKey: gateway.config.ApplicationKey, RefreshToken: refreshToken,
		})
	}
	gateway.clearRefreshCookie(w)
	if logoutErr != nil {
		gateway.writeError(w, r, logoutErr)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusNoContent)
}

func (gateway *Gateway) Session(w http.ResponseWriter, r *http.Request) {
	if gateway.rejectNonTenantBoundary(w, r) {
		return
	}
	token := bearerToken(r.Header.Get("Authorization"))
	if token == "" {
		gateway.writeCode(w, r, http.StatusUnauthorized, "auth.token_required")
		return
	}
	session, err := gateway.binding.Authentication().CurrentSession(r.Context(), identity.CurrentSessionRequest{AccessToken: token})
	if err != nil {
		gateway.writeError(w, r, err)
		return
	}
	if gateway.hasExplicitTenant(r, "") {
		tenantID, ok := gateway.tenantID(w, r, "")
		if !ok {
			return
		}
		if session.TenantID != tenantID {
			gateway.writeCode(w, r, http.StatusBadRequest, "identity.tenant_scope_mismatch")
			return
		}
	}
	gateway.writeJSON(w, http.StatusOK, newBrowserSessionView(session))
}

func (gateway *Gateway) SwitchSessionRole(w http.ResponseWriter, r *http.Request) {
	var browserRequest browserRoleSwitchRequest
	if !gateway.decodeJSON(w, r, &browserRequest) {
		return
	}
	roleKey := strings.TrimSpace(browserRequest.RoleKey)
	if roleKey == "" {
		gateway.writeCode(w, r, http.StatusBadRequest, "identity.session_role_required")
		return
	}
	accessToken := bearerToken(r.Header.Get("Authorization"))
	if accessToken == "" {
		gateway.writeCode(w, r, http.StatusUnauthorized, "auth.token_required")
		return
	}
	refreshToken, ok := gateway.refreshToken(r)
	if !ok {
		gateway.writeCode(w, r, http.StatusUnauthorized, "auth.refresh_token_required")
		return
	}
	tenantID, ok := gateway.refreshSessionTenantID(w, r, browserRequest.TenantID, refreshToken)
	if !ok {
		return
	}
	authentication, ok := gateway.binding.Authentication().(identity.SessionRoleAuthentication)
	if !ok {
		gateway.writeCode(w, r, http.StatusServiceUnavailable, "identity.session_role_switch_unavailable")
		return
	}
	session, err := authentication.SwitchSessionRole(r.Context(), identity.SwitchRoleRequest{
		TenantID: tenantID, ApplicationKey: gateway.config.ApplicationKey,
		AccessToken: accessToken, RefreshToken: refreshToken, RoleKey: roleKey,
	})
	if err != nil {
		if invalidRoleSwitchCredential(err) {
			gateway.clearRefreshCookie(w)
		}
		gateway.writeError(w, r, err)
		return
	}
	gateway.writeBrowserSession(w, r, session)
}

func (gateway *Gateway) SwitchSessionTenant(w http.ResponseWriter, r *http.Request) {
	var browserRequest browserTenantSwitchRequest
	if !gateway.decodeJSON(w, r, &browserRequest) {
		return
	}
	if !browserRequest.TenantID.Valid() {
		gateway.writeCode(w, r, http.StatusBadRequest, "backend.tenant_scope_required")
		return
	}
	authentication, ok := gateway.binding.Authentication().(identity.SessionTenantAuthentication)
	if !ok {
		gateway.writeCode(w, r, http.StatusServiceUnavailable, "identity.session_tenant_switch_unavailable")
		return
	}
	accessToken := bearerToken(r.Header.Get("Authorization"))
	refreshToken, hasRefresh := gateway.refreshToken(r)
	selectionCredential, hasSelection := gateway.tenantSelectionCredential(r)
	roleKey := strings.TrimSpace(browserRequest.RoleKey)

	var session identity.AuthSession
	var err error
	switch {
	case accessToken != "" || hasRefresh:
		if accessToken == "" || !hasRefresh || hasSelection {
			gateway.writeCode(w, r, http.StatusBadRequest, "identity.session_tenant_switch_invalid")
			return
		}
		session, err = authentication.SwitchSessionTenant(r.Context(), identity.SwitchTenantRequest{
			TenantID: browserRequest.TenantID, ApplicationKey: gateway.config.ApplicationKey,
			AccessToken: accessToken, RefreshToken: refreshToken, RoleKey: roleKey,
		})
	case hasSelection:
		session, err = authentication.CompleteTenantSelection(r.Context(), identity.CompleteTenantSelectionRequest{
			TenantID: browserRequest.TenantID, ApplicationKey: gateway.config.ApplicationKey,
			SelectionCredential: selectionCredential, RoleKey: roleKey,
		})
	default:
		gateway.writeCode(w, r, http.StatusUnauthorized, "auth.tenant_selection_required")
		return
	}
	if err != nil {
		if hasSelection && invalidTenantSelectionCredential(err) {
			gateway.clearTenantSelectionCookie(w)
		}
		if hasRefresh && invalidRoleSwitchCredential(err) {
			gateway.clearRefreshCookie(w)
		}
		gateway.writeError(w, r, err)
		return
	}
	if session.TenantID != string(browserRequest.TenantID) {
		gateway.writeCode(w, r, http.StatusBadGateway, "identity.session_tenant_mismatch")
		return
	}
	gateway.clearTenantSelectionCookieIfPresent(w, r)
	gateway.writeBrowserSession(w, r, session)
}

func (gateway *Gateway) writeBrowserSession(w http.ResponseWriter, r *http.Request, session identity.AuthSession) {
	refreshToken := strings.TrimSpace(session.RefreshToken)
	if refreshToken == "" {
		// A successful session mutation must rotate or issue the browser refresh
		// credential. Keeping a previous cookie would combine a new access token
		// with stale session state and can make logout/revocation unpredictable.
		gateway.clearRefreshCookie(w)
		gateway.writeCode(w, r, http.StatusBadGateway, "identity.refresh_credential_missing")
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name: gateway.config.Cookie.Name, Value: refreshToken, Domain: gateway.config.Cookie.Domain,
		Path: gateway.config.Cookie.Path, HttpOnly: true, Secure: gateway.config.Cookie.Secure,
		SameSite: gateway.config.Cookie.SameSite, MaxAge: int(gateway.config.Cookie.MaxAge.Seconds()),
	})
	gateway.writeJSON(w, http.StatusOK, newBrowserSession(session))
}

func (gateway *Gateway) setTenantSelectionCookie(w http.ResponseWriter, credential string) {
	config := gateway.config.TenantSelectionCookie
	http.SetCookie(w, &http.Cookie{
		Name: config.Name, Value: credential, Domain: config.Domain, Path: config.Path,
		HttpOnly: true, Secure: config.Secure, SameSite: config.SameSite,
		MaxAge: int(config.MaxAge.Seconds()),
	})
}

func (gateway *Gateway) tenantSelectionCredential(r *http.Request) (string, bool) {
	cookie, err := r.Cookie(gateway.config.TenantSelectionCookie.Name)
	if err != nil || strings.TrimSpace(cookie.Value) == "" {
		return "", false
	}
	return strings.TrimSpace(cookie.Value), true
}

func (gateway *Gateway) clearTenantSelectionCookieIfPresent(w http.ResponseWriter, r *http.Request) {
	if _, found := gateway.tenantSelectionCredential(r); found {
		gateway.clearTenantSelectionCookie(w)
	}
}

func (gateway *Gateway) clearTenantSelectionCookie(w http.ResponseWriter) {
	config := gateway.config.TenantSelectionCookie
	http.SetCookie(w, &http.Cookie{
		Name: config.Name, Value: "", Domain: config.Domain, Path: config.Path,
		HttpOnly: true, Secure: config.Secure, SameSite: config.SameSite, MaxAge: -1,
	})
}

func (gateway *Gateway) clearRefreshCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name: gateway.config.Cookie.Name, Value: "", Domain: gateway.config.Cookie.Domain,
		Path: gateway.config.Cookie.Path, HttpOnly: true, Secure: gateway.config.Cookie.Secure,
		SameSite: gateway.config.Cookie.SameSite, MaxAge: -1,
	})
}

func (gateway *Gateway) refreshToken(r *http.Request) (string, bool) {
	cookie, err := r.Cookie(gateway.config.Cookie.Name)
	if err != nil || strings.TrimSpace(cookie.Value) == "" {
		return "", false
	}
	return strings.TrimSpace(cookie.Value), true
}

func invalidRefreshCredential(err error) bool {
	var sdkError *identity.Error
	if !errors.As(err, &sdkError) {
		return false
	}
	return sdkError.Class == identity.ErrorClassBadRequest || sdkError.Class == identity.ErrorClassForbidden
}

func invalidRoleSwitchCredential(err error) bool {
	var sdkError *identity.Error
	if !errors.As(err, &sdkError) {
		return false
	}
	switch sdkError.Code {
	case "auth.session_expired", "auth.session_revoked", "auth.refresh_token_reused":
		return true
	default:
		return false
	}
}

func invalidTenantSelectionCredential(err error) bool {
	var sdkError *identity.Error
	if !errors.As(err, &sdkError) {
		return false
	}
	switch sdkError.Code {
	case "auth.tenant_selection_expired", "auth.tenant_selection_reused", "identity.tenant_membership_unavailable":
		return true
	default:
		return false
	}
}
