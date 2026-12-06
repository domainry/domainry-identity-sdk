package browsergateway

import (
	"errors"
	"net/http"
	"strings"

	"github.com/domainry/domainry-foundation/httpresponse"
	identity "github.com/domainry/domainry-identity-sdk"
)

// Browser response types omit refresh credentials; both browser and service
// authentication contracts use Tenant as their sole isolation boundary.
type browserAuthenticationOutcome struct {
	Status            identity.AuthenticationStatus `json:"status"`
	TenantID          identity.TenantID             `json:"tenant_id,omitempty"`
	Challenge         *identity.ProviderChallenge   `json:"challenge,omitempty"`
	TenantMemberships []identity.TenantMembership   `json:"tenant_memberships,omitempty"`
	ExpiresAt         string                        `json:"expires_at,omitempty"`
}

type browserSession struct {
	SessionID             identity.SessionID          `json:"session_id,omitempty"`
	TenantID              string                      `json:"tenant_id"`
	AccessToken           string                      `json:"access_token"`
	TokenType             string                      `json:"token_type"`
	ExpiresAt             string                      `json:"expires_at"`
	User                  identity.User               `json:"user"`
	Roles                 []identity.Role             `json:"roles"`
	DefaultRole           string                      `json:"default_role"`
	ActiveRole            string                      `json:"active_role"`
	Permissions           []string                    `json:"permissions"`
	MustChangePassword    bool                        `json:"must_change_password"`
	TenantMemberships     []identity.TenantMembership `json:"tenant_memberships,omitempty"`
	AuthenticationTime    int64                       `json:"auth_time,omitempty"`
	AuthenticationMethods []string                    `json:"amr,omitempty"`
	AssuranceLevel        string                      `json:"acr,omitempty"`
}

type browserSessionView struct {
	SessionID             identity.SessionID             `json:"session_id,omitempty"`
	TenantID              identity.TenantID              `json:"tenant_id"`
	SubjectID             identity.SubjectID             `json:"subject_id"`
	AuthorizationRevision identity.AuthorizationRevision `json:"authorization_revision,omitempty"`
	User                  identity.User                  `json:"user"`
	Roles                 []identity.Role                `json:"roles"`
	DefaultRole           string                         `json:"default_role,omitempty"`
	ActiveRole            string                         `json:"active_role,omitempty"`
	Permissions           []string                       `json:"permissions,omitempty"`
	MustChangePassword    bool                           `json:"must_change_password"`
	TenantMemberships     []identity.TenantMembership    `json:"tenant_memberships,omitempty"`
}

func newBrowserSession(session identity.AuthSession) browserSession {
	return browserSession{
		SessionID:             session.SessionID,
		TenantID:              session.TenantID,
		AccessToken:           session.AccessToken,
		TokenType:             session.TokenType,
		ExpiresAt:             session.ExpiresAt,
		User:                  session.User,
		Roles:                 session.Roles,
		DefaultRole:           session.DefaultRole,
		ActiveRole:            session.ActiveRole,
		Permissions:           session.Permissions,
		MustChangePassword:    session.MustChangePassword,
		TenantMemberships:     session.TenantMemberships,
		AuthenticationTime:    session.AuthenticationTime,
		AuthenticationMethods: session.AuthenticationMethods,
		AssuranceLevel:        session.AssuranceLevel,
	}
}

func newBrowserSessionView(session identity.SessionView) browserSessionView {
	return browserSessionView{
		SessionID:             session.SessionID,
		TenantID:              session.TenantID,
		SubjectID:             session.SubjectID,
		AuthorizationRevision: session.AuthorizationRevision,
		User:                  session.User,
		Roles:                 session.Roles,
		DefaultRole:           session.DefaultRole,
		ActiveRole:            session.ActiveRole,
		Permissions:           session.Permissions,
		MustChangePassword:    session.MustChangePassword,
		TenantMemberships:     session.TenantMemberships,
	}
}

func (gateway *Gateway) writeError(w http.ResponseWriter, r *http.Request, err error) {
	status, code, message := http.StatusInternalServerError, "identity.request_failed", ""
	params := map[string]string(nil)
	var sdkError *identity.Error
	if errors.As(err, &sdkError) {
		status = identityErrorHTTPStatus(sdkError.Class)
		if strings.TrimSpace(sdkError.Code) != "" {
			code = sdkError.Code
		}
		message, params = sdkError.Message, sdkError.Params
	}
	w.Header().Set("Cache-Control", "no-store")
	httpresponse.WriteError(w, r, httpresponse.Failure{Status: status, Code: code, Message: message, Params: params, Cause: err})
}

func identityErrorHTTPStatus(class identity.ErrorClass) int {
	switch class {
	case identity.ErrorClassBadRequest:
		return http.StatusBadRequest
	case identity.ErrorClassForbidden:
		return http.StatusForbidden
	case identity.ErrorClassNotFound:
		return http.StatusNotFound
	case identity.ErrorClassConflict:
		return http.StatusConflict
	case identity.ErrorClassRateLimited:
		return http.StatusTooManyRequests
	case identity.ErrorClassUnavailable:
		return http.StatusServiceUnavailable
	default:
		return http.StatusInternalServerError
	}
}

func (gateway *Gateway) writeCode(w http.ResponseWriter, r *http.Request, status int, code string) {
	w.Header().Set("Cache-Control", "no-store")
	httpresponse.WriteError(w, r, httpresponse.Failure{Status: status, Code: code})
}

func (gateway *Gateway) writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Cache-Control", "no-store")
	httpresponse.WriteJSON(w, status, value)
}
