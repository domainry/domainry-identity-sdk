package remote

import (
	"context"
	"net/http"
	"strings"

	identity "github.com/domainry/domainry-identity-sdk"
	identityapplication "github.com/domainry/domainry-identity-sdk/application"
)

type Factory struct{ config Config }

func NewFactory(config Config) *Factory { return &Factory{config: config} }

func (factory *Factory) GlobalApplicationBinding() bool {
	return factory != nil && strings.TrimSpace(factory.config.TenantID) == ""
}

func (factory *Factory) OpenExternalWithDatabase(ctx context.Context, application identity.ApplicationRef, _ identity.DatabaseHandle) (identity.Binding, error) {
	return factory.Open(ctx, application)
}

func (factory *Factory) Open(ctx context.Context, application identity.ApplicationRef) (identity.Binding, error) {
	if ctx == nil {
		return nil, &identity.Error{Class: identity.ErrorClassBadRequest, Code: "identity.context_required"}
	}
	if err := ctx.Err(); err != nil {
		return nil, &identity.Error{Class: identity.ErrorClassUnavailable, Code: "identity.context_unavailable", Cause: err}
	}
	config := factory.config
	config, application, err := remoteApplication(config, application)
	if err != nil {
		return nil, err
	}
	client, err := newClient(config)
	if err != nil {
		return nil, err
	}
	issuer, audience := strings.TrimSpace(config.Issuer), strings.TrimSpace(config.Audience)
	if issuer == "" || audience == "" {
		return nil, &identity.Error{Class: identity.ErrorClassBadRequest, Code: "identity.remote_trust_required", Message: "issuer and audience are required"}
	}
	var discovery identity.Descriptor
	if err := client.doJSON(ctx, http.MethodGet, "/identity/discovery", "", nil, &discovery); err != nil {
		return nil, err
	}
	if err := validateDiscovery(discovery, issuer); err != nil {
		return nil, err
	}
	verifier, err := newJWKSVerifier(jwksVerifierConfig{
		Issuer: issuer, Audience: audience,
		Fetch: func(ctx context.Context, output any) error {
			return client.doJSON(ctx, http.MethodGet, "/.well-known/jwks.json", "", nil, output)
		},
		Now: client.now,
	})
	if err != nil {
		return nil, err
	}
	delegate := &binding{client: client, tokens: verifier, descriptor: identity.Descriptor{
		ProtocolVersion: identity.CurrentProtocolVersion, BundleVersion: identity.CurrentPolicyBundleVersion,
		AuthorizationVersion: identity.CurrentAuthorizationContractVersion, Mode: identity.DeploymentModeSaaS, Issuer: issuer, Audience: audience,
		Capabilities: []string{"authentication", "challenge_authentication", "session_tenant_authentication", "action_assurance", "token_verification", "authorization", "principal_resolution", "workflow_workload_identity", "identity_projection", "application_registration", "permission_reconciliation", "project_role_catalog", "credentials", "oidc", "saml"},
	}}
	var applicationBinding identity.Binding = delegate
	if client.browserApplicationCredential != "" {
		applicationBinding = &browserSingleSignOnBinding{binding: delegate}
	}
	if application.TenantID == "" {
		return identityapplication.BindGlobal(applicationBinding, application.ApplicationKey)
	}
	return identityapplication.Bind(applicationBinding, application)
}

func remoteApplication(config Config, application identity.ApplicationRef) (Config, identity.ApplicationRef, error) {
	configured := identity.ApplicationRef{
		TenantID: identity.TenantID(strings.TrimSpace(config.TenantID)), ApplicationKey: identity.ApplicationKey(strings.TrimSpace(config.Audience)),
	}
	if strings.TrimSpace(string(application.TenantID)) != "" || application.ApplicationKey.Valid() {
		if strings.TrimSpace(string(application.TenantID)) != "" && !application.TenantID.Valid() || !application.ApplicationKey.Valid() {
			return Config{}, identity.ApplicationRef{}, &identity.Error{Class: identity.ErrorClassBadRequest, Code: "identity.application_scope_invalid"}
		}
		if configured.TenantID != "" && configured.TenantID != application.TenantID || configured.ApplicationKey != "" && configured.ApplicationKey != application.ApplicationKey {
			return Config{}, identity.ApplicationRef{}, &identity.Error{Class: identity.ErrorClassForbidden, Code: "identity.application_scope_mismatch"}
		}
	} else {
		application = configured
	}
	if strings.TrimSpace(string(application.TenantID)) != "" && !application.TenantID.Valid() || !application.ApplicationKey.Valid() {
		return Config{}, identity.ApplicationRef{}, &identity.Error{Class: identity.ErrorClassBadRequest, Code: "identity.application_scope_invalid"}
	}
	config.TenantID, config.Audience = string(application.TenantID), string(application.ApplicationKey)
	return config, application, nil
}

func validateDiscovery(descriptor identity.Descriptor, expectedIssuer string) error {
	if descriptor.ProtocolVersion != identity.CurrentProtocolVersion || descriptor.BundleVersion != identity.CurrentPolicyBundleVersion || descriptor.AuthorizationVersion != identity.CurrentAuthorizationContractVersion || descriptor.Mode != identity.DeploymentModeSaaS {
		return &identity.Error{Class: identity.ErrorClassUnavailable, Code: "identity.protocol_incompatible"}
	}
	if strings.TrimSpace(descriptor.Issuer) != strings.TrimSpace(expectedIssuer) {
		return &identity.Error{Class: identity.ErrorClassUnavailable, Code: "identity.issuer_mismatch"}
	}
	required := map[string]bool{"authentication": false, "challenge_authentication": false, "session_tenant_authentication": false, "action_assurance": false, "token_verification": false, "authorization": false, "principal_resolution": false, "workflow_workload_identity": false, "identity_projection": false, "application_registration": false, "permission_reconciliation": false, "project_role_catalog": false}
	for _, capability := range descriptor.Capabilities {
		if _, exists := required[capability]; exists {
			required[capability] = true
		}
	}
	for _, available := range required {
		if !available {
			return &identity.Error{Class: identity.ErrorClassUnavailable, Code: "identity.capability_incomplete"}
		}
	}
	return nil
}

type binding struct {
	client     *client
	tokens     identity.TokenVerifier
	descriptor identity.Descriptor
}

func (value *binding) Descriptor() identity.Descriptor { return value.descriptor }
func (value *binding) Authentication() identity.Authentication {
	return authentication{client: value.client}
}
func (value *binding) ChallengeAuthentication() identity.ChallengeAuthentication {
	return authentication{client: value.client}
}
func (value *binding) ActionAssurance() identity.ActionAssurance {
	return actionAssurance{client: value.client}
}
func (value *binding) Tokens() identity.TokenVerifier { return value.tokens }
func (value *binding) Authorization() identity.Authorization {
	return authorization{client: value.client}
}
func (value *binding) Principals() identity.PrincipalResolver {
	return principalResolver{client: value.client}
}
func (value *binding) WorkflowWorkloads() identity.WorkflowWorkloadIdentity {
	return workflowWorkloads{client: value.client}
}
func (value *binding) Projection() identity.Projection { return projectionClient{client: value.client} }
func (value *binding) Applications() identity.ApplicationRegistry {
	return applicationRegistry{client: value.client}
}
func (value *binding) Permissions() identity.PermissionRegistry {
	return permissionRegistry{client: value.client}
}
func (value *binding) Credentials() identity.CredentialManager {
	return credentialClient{client: value.client}
}
func (value *binding) ApplicationServices() identity.ApplicationServiceAuthentication {
	return applicationServices{client: value.client}
}
func (value *binding) ApplicationServiceVerifier() identity.ApplicationServiceTokenVerifier {
	return applicationServices{client: value.client}
}
func (value *binding) Close(context.Context) error { return nil }

var _ identity.Factory = (*Factory)(nil)
var _ identity.GlobalApplicationFactory = (*Factory)(nil)
var _ identity.ExternalDatabaseFactory = (*Factory)(nil)
var _ identity.Binding = (*binding)(nil)
var _ identity.ApplicationServiceBinding = (*binding)(nil)
var _ identity.ApplicationServiceVerificationBinding = (*binding)(nil)
var _ identity.WorkflowWorkloadIdentityBinding = (*binding)(nil)
var _ identity.ProjectRoleCatalogPublisher = (*binding)(nil)
