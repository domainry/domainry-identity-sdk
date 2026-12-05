package application

import (
	"context"

	identity "github.com/domainry/domainry-identity-sdk"
)

type externalAccounts struct {
	binding  *binding
	delegate identity.ExternalAccountManager
}

func (value externalAccounts) ListExternalAccounts(ctx context.Context, request identity.ListExternalAccountsRequest) ([]identity.ExternalAccount, error) {
	tenantID, err := value.tenantForAccessToken(ctx, request.TenantID, request.AccessToken)
	if err != nil {
		return nil, err
	}
	request.TenantID = tenantID
	return value.delegate.ListExternalAccounts(ctx, request)
}

func (value externalAccounts) StartExternalAccountLink(ctx context.Context, request identity.StartExternalAccountLinkRequest) (identity.ProviderChallenge, error) {
	tenantID, err := value.tenantForAccessToken(ctx, request.TenantID, request.AccessToken)
	if err != nil {
		return identity.ProviderChallenge{}, err
	}
	applicationKey, err := value.binding.applicationKey(request.ApplicationKey)
	if err != nil {
		return identity.ProviderChallenge{}, err
	}
	request.TenantID, request.ApplicationKey = tenantID, applicationKey
	return value.delegate.StartExternalAccountLink(ctx, request)
}

func (value externalAccounts) UnbindExternalAccount(ctx context.Context, request identity.UnbindExternalAccountRequest) error {
	tenantID, err := value.tenantForAccessToken(ctx, request.TenantID, request.AccessToken)
	if err != nil {
		return err
	}
	request.TenantID = tenantID
	return value.delegate.UnbindExternalAccount(ctx, request)
}

func (value externalAccounts) tenantForAccessToken(ctx context.Context, requested identity.TenantID, accessToken string) (identity.TenantID, error) {
	tenantID, err := value.binding.tenant(ctx, requested)
	if err != nil {
		return "", err
	}
	verified, err := value.binding.verifyAccessToken(ctx, accessToken)
	if err != nil {
		return "", err
	}
	if verified.TenantID != tenantID {
		return "", scopeError(identity.ErrorClassForbidden, "auth.tenant_mismatch")
	}
	return tenantID, nil
}

var _ identity.ExternalAccountManager = externalAccounts{}
