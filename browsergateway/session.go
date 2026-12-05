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
