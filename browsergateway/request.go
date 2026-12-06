package browsergateway

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"

	identity "github.com/domainry/domainry-identity-sdk"
)

type browserRequestScope struct {
	TenantID identity.TenantID `json:"tenant_id,omitempty"`
}

type browserRoleSwitchRequest struct {
	TenantID identity.TenantID `json:"tenant_id,omitempty"`
	RoleKey  string            `json:"role_key"`
}

type browserTenantSwitchRequest struct {
	TenantID identity.TenantID `json:"tenant_id"`
	RoleKey  string            `json:"role_key,omitempty"`
}

type browserPasswordLoginRequest struct {
	TenantID identity.TenantID `json:"tenant_id,omitempty"`
	Login    string            `json:"login"`
	Password string            `json:"password"`
}

type browserProviderPasswordLoginRequest struct {
	TenantID identity.TenantID `json:"tenant_id,omitempty"`
	Login    string            `json:"login"`
	Password string            `json:"password"`
}

type browserProviderStartRequest struct {
	TenantID  identity.TenantID `json:"tenant_id,omitempty"`
	ReturnURL string            `json:"return_url,omitempty"`
	Phone     string            `json:"phone,omitempty"`
}

type browserVerifyOTPRequest struct {
	TenantID identity.TenantID `json:"tenant_id,omitempty"`
	State    string            `json:"state"`
	Code     string            `json:"code"`
}

type browserAuthorizationCodeExchangeRequest struct {
	TenantID     identity.TenantID `json:"tenant_id,omitempty"`
	Code         string            `json:"code"`
	ReturnURL    string            `json:"return_url"`
	CodeVerifier string            `json:"code_verifier,omitempty"`
}

type browserExternalAccountLinkRequest struct {
	ReturnURL string `json:"return_url"`
}

func (gateway *Gateway) tenantID(w http.ResponseWriter, r *http.Request, body identity.TenantID) (identity.TenantID, bool) {
	if gateway.rejectNonTenantBoundary(w, r) {
		return "", false
	}
	values := []string{strings.TrimSpace(r.Header.Get("X-Tenant-ID")), strings.TrimSpace(r.URL.Query().Get("tenant_id")), strings.TrimSpace(string(body))}
	resolved := ""
	for _, value := range values {
		if value == "" {
			continue
		}
		if resolved != "" && resolved != value {
			gateway.writeCode(w, r, http.StatusBadRequest, "identity.tenant_scope_mismatch")
			return "", false
		}
		resolved = value
	}
	if resolved == "" && gateway.config.RequireExplicitTenant {
		gateway.writeCode(w, r, http.StatusForbidden, "auth.invalid_credentials")
		return "", false
	}
	if resolved == "" {
		resolved = string(gateway.config.DefaultTenantID)
	}
	if resolved == "" && gateway.config.AllowGlobalApplication {
		return "", true
	}
	tenantID := identity.TenantID(resolved)
	if !tenantID.Valid() {
		gateway.writeCode(w, r, http.StatusBadRequest, "backend.tenant_scope_required")
		return "", false
	}
	return tenantID, true
}

func (gateway *Gateway) passwordLoginTenantID(w http.ResponseWriter, r *http.Request, body identity.TenantID, login string) (identity.TenantID, bool) {
	if gateway.rejectNonTenantBoundary(w, r) {
		return "", false
	}
	if strings.TrimSpace(r.Header.Get("X-Tenant-ID")) != "" || strings.TrimSpace(r.URL.Query().Get("tenant_id")) != "" || strings.TrimSpace(string(body)) != "" {
		return gateway.tenantID(w, r, body)
	}
	if gateway.config.ResolvePasswordLoginTenant == nil {
		return gateway.tenantID(w, r, body)
	}
	tenantID, found, err := gateway.config.ResolvePasswordLoginTenant(r.Context(), strings.TrimSpace(login))
	if err != nil {
		gateway.writeError(w, r, err)
		return "", false
	}
	if !found || !tenantID.Valid() {
		gateway.writeCode(w, r, http.StatusForbidden, "auth.invalid_credentials")
		return "", false
	}
	return tenantID, true
}

func (gateway *Gateway) hasExplicitTenant(r *http.Request, body identity.TenantID) bool {
	return strings.TrimSpace(r.Header.Get("X-Tenant-ID")) != "" ||
		strings.TrimSpace(r.URL.Query().Get("tenant_id")) != "" ||
		strings.TrimSpace(string(body)) != ""
}

func (gateway *Gateway) refreshSessionTenantID(w http.ResponseWriter, r *http.Request, body identity.TenantID, refreshToken string) (identity.TenantID, bool) {
	if gateway.hasExplicitTenant(r, body) || gateway.config.ResolveRefreshSessionTenant == nil {
		return gateway.tenantID(w, r, body)
	}
	tenantID, found, err := gateway.config.ResolveRefreshSessionTenant(r.Context(), strings.TrimSpace(refreshToken))
	if err != nil {
		gateway.writeError(w, r, err)
		return "", false
	}
	if !found || !tenantID.Valid() {
		gateway.clearRefreshCookie(w)
		gateway.writeCode(w, r, http.StatusUnauthorized, "auth.session_expired")
		return "", false
	}
	return tenantID, true
}

func (gateway *Gateway) decodeJSON(w http.ResponseWriter, r *http.Request, target any) bool {
	if gateway.rejectNonTenantBoundary(w, r) {
		return false
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, gateway.config.MaxRequestBodySize))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		gateway.writeCode(w, r, http.StatusBadRequest, "backend.invalid_json")
		return false
	}
	if err := decoder.Decode(&struct{}{}); errors.Is(err, io.EOF) {
		return true
	}
	gateway.writeCode(w, r, http.StatusBadRequest, "backend.invalid_json")
	return false
}

// rejectNonTenantBoundary prevents workspace business-object selectors from
// being mistaken for the Tenant isolation boundary. JSON workspace_id is
// rejected separately by DisallowUnknownFields on the browser-specific DTOs.
func (gateway *Gateway) rejectNonTenantBoundary(w http.ResponseWriter, r *http.Request) bool {
	_, workspaceQueryPresent := r.URL.Query()["workspace_id"]
	workspaceHeaderPresent := false
	for name := range r.Header {
		if strings.EqualFold(name, "X-Workspace-ID") {
			workspaceHeaderPresent = true
			break
		}
	}
	if workspaceQueryPresent || workspaceHeaderPresent {
		gateway.writeCode(w, r, http.StatusBadRequest, "identity.tenant_scope_only")
		return true
	}
	return false
}

func bearerToken(value string) string {
	parts := strings.Fields(strings.TrimSpace(value))
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
		return ""
	}
	return strings.TrimSpace(parts[1])
}
