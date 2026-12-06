// Package application binds a deployment-neutral Identity implementation to
// one Runtime application.
package application

import (
	"context"
	"strings"

	"github.com/domainry/domainry-foundation/requestcontext"
	identity "github.com/domainry/domainry-identity-sdk"
)

// Bind scopes delegate to exactly one tenant and application key. Both the
// in-process module factory and the remote SaaS factory use this wrapper.
func Bind(delegate identity.Binding, application identity.ApplicationRef) (identity.Binding, error) {
	return bind(delegate, application, nil)
}

// BindGlobal binds one SaaS application without pinning it to a tenant. The
// tenant is resolved from each authenticated request; installation-global
// catalog publication needs no Tenant at all.
func BindGlobal(delegate identity.Binding, applicationKey identity.ApplicationKey) (identity.Binding, error) {
	applicationKey = identity.ApplicationKey(strings.TrimSpace(string(applicationKey)))
	if delegate == nil || !applicationKey.Valid() {
		return nil, scopeError(identity.ErrorClassBadRequest, "identity.application_scope_invalid")
	}
	descriptor := delegate.Descriptor()
	if audience := strings.TrimSpace(descriptor.Audience); audience != "" && audience != string(applicationKey) {
		return nil, scopeError(identity.ErrorClassForbidden, "identity.application_scope_mismatch")
	}
	descriptor.Audience = string(applicationKey)
	scoped := &binding{
		delegate: delegate, application: identity.ApplicationRef{ApplicationKey: applicationKey},
		descriptor: descriptor, dynamicTenant: true,
	}
	return wrapBinding(scoped), nil
}

// BindWithTenantResolver enables host-authorized installation scopes.
// The ordinary Bind contract remains strictly single-tenant.
func BindWithTenantResolver(delegate identity.Binding, application identity.ApplicationRef, resolver identity.TenantResolver) (identity.Binding, error) {
	if resolver == nil {
		return nil, scopeError(identity.ErrorClassBadRequest, "identity.tenant_resolver_required")
	}
	return bind(delegate, application, resolver)
}

func bind(delegate identity.Binding, application identity.ApplicationRef, resolver identity.TenantResolver) (identity.Binding, error) {
	application.TenantID = identity.TenantID(strings.TrimSpace(string(application.TenantID)))
	application.ApplicationKey = identity.ApplicationKey(strings.TrimSpace(string(application.ApplicationKey)))
	if delegate == nil || !application.TenantID.Valid() || !application.ApplicationKey.Valid() {
		return nil, scopeError(identity.ErrorClassBadRequest, "identity.application_scope_invalid")
	}
	descriptor := delegate.Descriptor()
	if audience := strings.TrimSpace(descriptor.Audience); audience != "" && audience != string(application.ApplicationKey) {
		return nil, scopeError(identity.ErrorClassForbidden, "identity.application_scope_mismatch")
	}
	descriptor.Audience = string(application.ApplicationKey)
	scoped := &binding{delegate: delegate, application: application, descriptor: descriptor, resolver: resolver}
	return wrapBinding(scoped), nil
}

func wrapBinding(scoped *binding) identity.Binding {
	if services, ok := scoped.delegate.(identity.ApplicationServiceBinding); ok && services.ApplicationServices() != nil {
		return &applicationServiceBinding{Binding: scoped, binding: scoped}
	}
	if verifier, ok := scoped.delegate.(identity.ApplicationServiceVerificationBinding); ok && verifier.ApplicationServiceVerifier() != nil {
		return &applicationServiceVerificationBinding{Binding: scoped, binding: scoped}
	}
	return scoped
}

type binding struct {
	resolver      identity.TenantResolver
	delegate      identity.Binding
	application   identity.ApplicationRef
	descriptor    identity.Descriptor
	dynamicTenant bool
}

func (value *binding) Descriptor() identity.Descriptor { return value.descriptor }
func (value *binding) IsGlobalApplication() bool       { return value.dynamicTenant }
func (value *binding) Authentication() identity.Authentication {
	return authentication{binding: value}
}
func (value *binding) ChallengeAuthentication() identity.ChallengeAuthentication {
	return authentication{binding: value}
}
func (value *binding) ExternalAccounts() identity.ExternalAccountManager {
	delegate, ok := value.delegate.(identity.ExternalAccountBinding)
	if !ok || delegate.ExternalAccounts() == nil {
		return nil
	}
	return externalAccounts{binding: value, delegate: delegate.ExternalAccounts()}
}
func (value *binding) ActionAssurance() identity.ActionAssurance {
	return actionAssurance{binding: value}
}
func (value *binding) Tokens() identity.TokenVerifier { return tokens{binding: value} }
func (value *binding) Authorization() identity.Authorization {
	return authorization{binding: value}
}
func (value *binding) Principals() identity.PrincipalResolver { return principals{binding: value} }
func (value *binding) WorkflowWorkloads() identity.WorkflowWorkloadIdentity {
	return workflowWorkloads{binding: value}
}
func (value *binding) Projection() identity.Projection { return projection{binding: value} }
func (value *binding) Applications() identity.ApplicationRegistry {
	return applications{binding: value}
}
func (value *binding) Permissions() identity.PermissionRegistry {
	return permissions{binding: value}
}
func (value *binding) Credentials() identity.CredentialManager {
	return credentials{binding: value}
}
func (value *binding) Close(ctx context.Context) error { return value.delegate.Close(ctx) }

func (value *binding) tenant(ctx context.Context, input identity.TenantID) (identity.TenantID, error) {
	input = identity.TenantID(strings.TrimSpace(string(input)))
	if input == "" {
		input = identity.TenantID(requestcontext.TenantID(ctx))
	}
	if value.dynamicTenant {
		if input == "" || input.Valid() {
			return input, nil
		}
		return "", scopeError(identity.ErrorClassBadRequest, "identity.tenant_scope_invalid")
	}
	if value.resolver != nil {
		resolved, err := value.resolveTenant(ctx, input)
		if err != nil {
			return "", err
		}
		if resolved != input {
			return "", scopeError(identity.ErrorClassForbidden, "auth.tenant_mismatch")
		}
		return resolved, nil
	}
	if input == "" {
		return value.application.TenantID, nil
	}
	if input != value.application.TenantID {
		return "", scopeError(identity.ErrorClassForbidden, "auth.tenant_mismatch")
	}
	return input, nil
}

func (value *binding) applicationKey(input identity.ApplicationKey) (identity.ApplicationKey, error) {
	input = identity.ApplicationKey(strings.TrimSpace(string(input)))
	if input == "" {
		return value.application.ApplicationKey, nil
	}
	if input != value.application.ApplicationKey {
		return "", scopeError(identity.ErrorClassForbidden, "identity.application_mismatch")
	}
	return input, nil
}

func (value *binding) applicationScope(ctx context.Context, input identity.ApplicationScope) (identity.ApplicationScope, error) {
	tenantID, err := value.tenant(ctx, input.TenantID)
	if err != nil {
		return identity.ApplicationScope{}, err
	}
	applicationKey, err := value.applicationKey(input.ApplicationKey)
	if err != nil {
		return identity.ApplicationScope{}, err
	}
	input.TenantID, input.ApplicationKey = tenantID, applicationKey
	return input, nil
}

func (value *binding) resolveTenant(ctx context.Context, input identity.TenantID) (identity.TenantID, error) {
	if value.resolver == nil {
		return value.tenant(ctx, input)
	}
	if !input.Valid() {
		return "", scopeError(identity.ErrorClassForbidden, "auth.invalid_credentials")
	}
	resolved, err := value.scopedTenantResolution(ctx, input)
	if err != nil || !resolved.Valid() {
		return "", scopeError(identity.ErrorClassForbidden, "auth.invalid_credentials")
	}
	return resolved, nil
}

func (value *binding) verifyAccessToken(ctx context.Context, accessToken string) (identity.VerifiedToken, error) {
	return (tokens{binding: value}).Verify(ctx, identity.VerifyTokenRequest{
		AccessToken: accessToken, Issuer: value.descriptor.Issuer, Audience: value.application.ApplicationKey,
	})
}

func (value *binding) verifySession(ctx context.Context, session identity.AuthSession, expected identity.TenantID) error {
	if expected == "" {
		expected = identity.TenantID(session.TenantID)
	}
	if identity.TenantID(strings.TrimSpace(session.TenantID)) != expected || strings.TrimSpace(session.AccessToken) == "" {
		return scopeError(identity.ErrorClassUnavailable, "identity.session_scope_invalid")
	}
	verified, err := value.verifyAccessToken(ctx, session.AccessToken)
	if err != nil {
		return err
	}
	if verified.TenantID != expected || verified.Audience != value.application.ApplicationKey {
		return scopeError(identity.ErrorClassUnavailable, "identity.session_scope_invalid")
	}
	return nil
}

func (value *binding) verifyAuthenticationOutcome(ctx context.Context, outcome identity.AuthenticationOutcome, expected identity.TenantID) error {
	switch outcome.Status {
	case identity.AuthenticationStatusAuthenticated:
		if outcome.Session == nil {
			return scopeError(identity.ErrorClassUnavailable, "identity.authentication_response_invalid")
		}
		return value.verifySession(ctx, *outcome.Session, expected)
	case identity.AuthenticationStatusChallengeRequired:
		if outcome.Challenge == nil || strings.TrimSpace(outcome.Challenge.State) == "" {
			return scopeError(identity.ErrorClassUnavailable, "identity.authentication_response_invalid")
		}
		return nil
	case identity.AuthenticationStatusTenantSelectionRequired:
		selection := outcome.TenantSelection
		if selection == nil || strings.TrimSpace(selection.Credential) == "" || strings.TrimSpace(selection.ExpiresAt) == "" || len(selection.Memberships) == 0 {
			return scopeError(identity.ErrorClassUnavailable, "identity.authentication_response_invalid")
		}
		seen := map[identity.TenantID]struct{}{}
		for _, membership := range selection.Memberships {
			if !membership.TenantID.Valid() || strings.TrimSpace(membership.UserID) == "" {
				return scopeError(identity.ErrorClassUnavailable, "identity.authentication_response_invalid")
			}
			if expected != "" && membership.TenantID != expected {
				return scopeError(identity.ErrorClassUnavailable, "identity.authentication_response_invalid")
			}
			if _, duplicate := seen[membership.TenantID]; duplicate {
				return scopeError(identity.ErrorClassUnavailable, "identity.authentication_response_invalid")
			}
			seen[membership.TenantID] = struct{}{}
		}
		return nil
	default:
		return scopeError(identity.ErrorClassUnavailable, "identity.authentication_response_invalid")
	}
}

func scopeError(class identity.ErrorClass, code string) error {
	return &identity.Error{Class: class, Code: code}
}

var _ identity.Binding = (*binding)(nil)
var _ identity.GlobalApplicationBinding = (*binding)(nil)

type applicationServiceBinding struct {
	identity.Binding
	binding *binding
}

func (value *applicationServiceBinding) ApplicationServices() identity.ApplicationServiceAuthentication {
	return applicationServices{binding: value.binding}
}
func (value *applicationServiceBinding) ApplicationServiceVerifier() identity.ApplicationServiceTokenVerifier {
	return applicationServiceVerifier{binding: value.binding}
}
func (value *applicationServiceBinding) ChallengeAuthentication() identity.ChallengeAuthentication {
	return value.binding.ChallengeAuthentication()
}
func (value *applicationServiceBinding) ActionAssurance() identity.ActionAssurance {
	return value.binding.ActionAssurance()
}
func (value *applicationServiceBinding) ExternalAccounts() identity.ExternalAccountManager {
	return value.binding.ExternalAccounts()
}
func (value *applicationServiceBinding) WorkflowWorkloads() identity.WorkflowWorkloadIdentity {
	return value.binding.WorkflowWorkloads()
}
func (value *applicationServiceBinding) IsGlobalApplication() bool {
	return value.binding.IsGlobalApplication()
}

type applicationServiceVerificationBinding struct {
	identity.Binding
	binding *binding
}

func (value *applicationServiceVerificationBinding) ApplicationServiceVerifier() identity.ApplicationServiceTokenVerifier {
	return applicationServiceVerifier{binding: value.binding}
}
func (value *applicationServiceVerificationBinding) ExternalAccounts() identity.ExternalAccountManager {
	return value.binding.ExternalAccounts()
}
func (value *applicationServiceVerificationBinding) ChallengeAuthentication() identity.ChallengeAuthentication {
	return value.binding.ChallengeAuthentication()
}
func (value *applicationServiceVerificationBinding) ActionAssurance() identity.ActionAssurance {
	return value.binding.ActionAssurance()
}
func (value *applicationServiceVerificationBinding) WorkflowWorkloads() identity.WorkflowWorkloadIdentity {
	return value.binding.WorkflowWorkloads()
}
func (value *applicationServiceVerificationBinding) IsGlobalApplication() bool {
	return value.binding.IsGlobalApplication()
}

var _ identity.Binding = (*applicationServiceBinding)(nil)
var _ identity.ApplicationServiceBinding = (*applicationServiceBinding)(nil)
var _ identity.ApplicationServiceVerificationBinding = (*applicationServiceBinding)(nil)
var _ identity.Binding = (*applicationServiceVerificationBinding)(nil)
var _ identity.ApplicationServiceVerificationBinding = (*applicationServiceVerificationBinding)(nil)
var _ identity.WorkflowWorkloadIdentityBinding = (*applicationServiceBinding)(nil)
var _ identity.WorkflowWorkloadIdentityBinding = (*applicationServiceVerificationBinding)(nil)
var _ identity.GlobalApplicationBinding = (*applicationServiceBinding)(nil)
var _ identity.GlobalApplicationBinding = (*applicationServiceVerificationBinding)(nil)
var _ identity.ChallengeAuthenticationBinding = (*binding)(nil)
var _ identity.ChallengeAuthenticationBinding = (*applicationServiceBinding)(nil)
var _ identity.ChallengeAuthenticationBinding = (*applicationServiceVerificationBinding)(nil)
var _ identity.ActionAssuranceBinding = (*binding)(nil)
var _ identity.ActionAssuranceBinding = (*applicationServiceBinding)(nil)
var _ identity.ActionAssuranceBinding = (*applicationServiceVerificationBinding)(nil)
var _ identity.ProjectRoleCatalogPublisher = (*binding)(nil)
var _ identity.ProjectRoleCatalogPublisher = (*applicationServiceBinding)(nil)
var _ identity.ProjectRoleCatalogPublisher = (*applicationServiceVerificationBinding)(nil)
