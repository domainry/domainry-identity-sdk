package application

import (
	"context"

	identity "github.com/domainry/domainry-identity-sdk"
)

type authentication struct{ binding *binding }

func (value authentication) Providers(ctx context.Context, query identity.ProviderQuery) ([]identity.Provider, error) {
	tenantID, err := value.binding.resolveTenant(ctx, query.TenantID)
	if err != nil {
		return nil, err
	}
	query.TenantID = tenantID
	return value.binding.delegate.Authentication().Providers(ctx, query)
}

func (value authentication) LoginWithPassword(ctx context.Context, request identity.PasswordLoginRequest) (identity.AuthSession, error) {
	tenantID, err := value.binding.resolveTenant(ctx, request.TenantID)
	if err != nil {
		return identity.AuthSession{}, err
	}
	applicationKey, err := value.binding.applicationKey(request.ApplicationKey)
	if err != nil {
		return identity.AuthSession{}, err
	}
	request.TenantID, request.ApplicationKey = tenantID, applicationKey
	session, err := value.binding.delegate.Authentication().LoginWithPassword(ctx, request)
	if err == nil {
		err = value.binding.verifySession(ctx, session, tenantID)
	}
	return session, err
}

func (value authentication) LoginWithPasswordOutcome(ctx context.Context, request identity.PasswordLoginRequest) (identity.AuthenticationOutcome, error) {
	tenantID, err := value.binding.resolveTenant(ctx, request.TenantID)
	if err != nil {
		return identity.AuthenticationOutcome{}, err
	}
	applicationKey, err := value.binding.applicationKey(request.ApplicationKey)
	if err != nil {
		return identity.AuthenticationOutcome{}, err
	}
	request.TenantID, request.ApplicationKey = tenantID, applicationKey
	if challengeBinding, ok := value.binding.delegate.(identity.ChallengeAuthenticationBinding); ok {
		outcome, err := challengeBinding.ChallengeAuthentication().LoginWithPasswordOutcome(ctx, request)
		if err == nil {
			err = value.binding.verifyAuthenticationOutcome(ctx, outcome, tenantID)
		}
		return outcome, err
	}
	session, err := value.binding.delegate.Authentication().LoginWithPassword(ctx, request)
	if err != nil {
		return identity.AuthenticationOutcome{}, err
	}
	if err := value.binding.verifySession(ctx, session, tenantID); err != nil {
		return identity.AuthenticationOutcome{}, err
	}
	return identity.AuthenticationOutcome{Status: identity.AuthenticationStatusAuthenticated, Session: &session}, nil
}

func (value authentication) BeginFederatedLogin(ctx context.Context, request identity.BeginFederatedLoginRequest) (identity.ProviderChallenge, error) {
	tenantID, err := value.binding.resolveTenant(ctx, request.TenantID)
	if err != nil {
		return identity.ProviderChallenge{}, err
	}
	applicationKey, err := value.binding.applicationKey(request.ApplicationKey)
	if err != nil {
		return identity.ProviderChallenge{}, err
	}
	request.TenantID, request.ApplicationKey = tenantID, applicationKey
	return value.binding.delegate.Authentication().BeginFederatedLogin(ctx, request)
}

func (value authentication) CompleteFederatedLogin(ctx context.Context, request identity.CompleteFederatedLoginRequest) (identity.FederatedLoginCompletion, error) {
	return value.binding.delegate.Authentication().CompleteFederatedLogin(ctx, request)
}

func (value authentication) ExchangeAuthorizationCode(ctx context.Context, request identity.ExchangeAuthorizationCodeRequest) (identity.AuthSession, error) {
	tenantID, err := value.binding.tenant(ctx, request.TenantID)
	if err != nil {
		return identity.AuthSession{}, err
	}
	applicationKey, err := value.binding.applicationKey(request.ApplicationKey)
	if err != nil {
		return identity.AuthSession{}, err
	}
	request.TenantID, request.ApplicationKey = tenantID, applicationKey
	session, err := value.binding.delegate.Authentication().ExchangeAuthorizationCode(ctx, request)
	if err == nil {
		err = value.binding.verifySession(ctx, session, tenantID)
	}
	return session, err
}

func (value authentication) VerifyOTP(ctx context.Context, request identity.VerifyOTPRequest) (identity.AuthSession, error) {
	tenantID, err := value.binding.tenant(ctx, request.TenantID)
	if err != nil {
		return identity.AuthSession{}, err
	}
	request.TenantID = tenantID
	session, err := value.binding.delegate.Authentication().VerifyOTP(ctx, request)
	if err == nil {
		err = value.binding.verifySession(ctx, session, tenantID)
	}
	return session, err
}

func (value authentication) VerifyOTPOutcome(ctx context.Context, request identity.VerifyOTPRequest) (identity.AuthenticationOutcome, error) {
	tenantID, err := value.binding.tenant(ctx, request.TenantID)
	if err != nil {
		return identity.AuthenticationOutcome{}, err
	}
	request.TenantID = tenantID
	if challengeBinding, ok := value.binding.delegate.(identity.ChallengeAuthenticationBinding); ok {
		outcome, err := challengeBinding.ChallengeAuthentication().VerifyOTPOutcome(ctx, request)
		if err == nil {
			err = value.binding.verifyAuthenticationOutcome(ctx, outcome, tenantID)
		}
		return outcome, err
	}
	session, err := value.binding.delegate.Authentication().VerifyOTP(ctx, request)
	if err != nil {
		return identity.AuthenticationOutcome{}, err
	}
	if err := value.binding.verifySession(ctx, session, tenantID); err != nil {
		return identity.AuthenticationOutcome{}, err
	}
	return identity.AuthenticationOutcome{Status: identity.AuthenticationStatusAuthenticated, Session: &session}, nil
}

func (value authentication) RefreshSession(ctx context.Context, request identity.RefreshRequest) (identity.AuthSession, error) {
	tenantID, err := value.binding.tenant(ctx, request.TenantID)
	if err != nil {
		return identity.AuthSession{}, err
	}
	applicationKey, err := value.binding.applicationKey(request.ApplicationKey)
	if err != nil {
		return identity.AuthSession{}, err
	}
	request.TenantID, request.ApplicationKey = tenantID, applicationKey
	session, err := value.binding.delegate.Authentication().RefreshSession(ctx, request)
	if err == nil {
		err = value.binding.verifySession(ctx, session, tenantID)
	}
	return session, err
}

func (value authentication) LogoutSession(ctx context.Context, request identity.LogoutRequest) error {
	tenantID, err := value.binding.tenant(ctx, request.TenantID)
	if err != nil {
		return err
	}
	applicationKey, err := value.binding.applicationKey(request.ApplicationKey)
	if err != nil {
		return err
	}
	request.TenantID, request.ApplicationKey = tenantID, applicationKey
	return value.binding.delegate.Authentication().LogoutSession(ctx, request)
}

func (value authentication) CurrentSession(ctx context.Context, request identity.CurrentSessionRequest) (identity.SessionView, error) {
	verified, err := value.binding.verifyAccessToken(ctx, request.AccessToken)
	if err != nil {
		return identity.SessionView{}, err
	}
	session, err := value.binding.delegate.Authentication().CurrentSession(ctx, request)
	if err != nil {
		return identity.SessionView{}, err
	}
	if session.TenantID != verified.TenantID || session.SubjectID != verified.SubjectID || session.SessionID != verified.SessionID {
		return identity.SessionView{}, scopeError(identity.ErrorClassUnavailable, "identity.session_scope_invalid")
	}
	return session, nil
}

func (value authentication) SwitchSessionRole(ctx context.Context, request identity.SwitchRoleRequest) (identity.AuthSession, error) {
	tenantID, err := value.binding.tenant(ctx, request.TenantID)
	if err != nil {
		return identity.AuthSession{}, err
	}
	applicationKey, err := value.binding.applicationKey(request.ApplicationKey)
	if err != nil {
		return identity.AuthSession{}, err
	}
	delegate, ok := value.binding.delegate.Authentication().(identity.SessionRoleAuthentication)
	if !ok {
		return identity.AuthSession{}, scopeError(identity.ErrorClassUnavailable, "identity.session_role_switch_unavailable")
	}
	request.TenantID, request.ApplicationKey = tenantID, applicationKey
	session, err := delegate.SwitchSessionRole(ctx, request)
	if err == nil {
		err = value.binding.verifySession(ctx, session, tenantID)
	}
	return session, err
}

func (value authentication) CompleteTenantSelection(ctx context.Context, request identity.CompleteTenantSelectionRequest) (identity.AuthSession, error) {
	tenantID, err := value.binding.tenant(ctx, request.TenantID)
	if err != nil {
		return identity.AuthSession{}, err
	}
	applicationKey, err := value.binding.applicationKey(request.ApplicationKey)
	if err != nil {
		return identity.AuthSession{}, err
	}
	delegate, ok := value.binding.delegate.Authentication().(identity.SessionTenantAuthentication)
	if !ok {
		return identity.AuthSession{}, scopeError(identity.ErrorClassUnavailable, "identity.session_tenant_switch_unavailable")
	}
	request.TenantID, request.ApplicationKey = tenantID, applicationKey
	session, err := delegate.CompleteTenantSelection(ctx, request)
	if err == nil {
		err = value.binding.verifySession(ctx, session, tenantID)
	}
	return session, err
}

func (value authentication) SwitchSessionTenant(ctx context.Context, request identity.SwitchTenantRequest) (identity.AuthSession, error) {
	tenantID, err := value.binding.tenant(ctx, request.TenantID)
	if err != nil {
		return identity.AuthSession{}, err
	}
	applicationKey, err := value.binding.applicationKey(request.ApplicationKey)
	if err != nil {
		return identity.AuthSession{}, err
	}
	delegate, ok := value.binding.delegate.Authentication().(identity.SessionTenantAuthentication)
	if !ok {
		return identity.AuthSession{}, scopeError(identity.ErrorClassUnavailable, "identity.session_tenant_switch_unavailable")
	}
	request.TenantID, request.ApplicationKey = tenantID, applicationKey
	session, err := delegate.SwitchSessionTenant(ctx, request)
	if err == nil {
		err = value.binding.verifySession(ctx, session, tenantID)
	}
	return session, err
}

var _ identity.SessionTenantAuthentication = authentication{}
var _ identity.SessionRoleAuthentication = authentication{}
