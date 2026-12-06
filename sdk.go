// Package identity is the cohesive SDK facade. Domain contracts are owned by
// the authentication, authorization, and identity subpackages; this root
// package composes them into one deployment-neutral Binding.
package identity

import (
	"context"
	"time"

	actioncontract "github.com/domainry/domainry-foundation/action"
	"github.com/domainry/domainry-identity-sdk/authentication"
	"github.com/domainry/domainry-identity-sdk/authorization"
	identitymodel "github.com/domainry/domainry-identity-sdk/identity"
	"github.com/domainry/domainry-identity-sdk/modulehost"
)

type DeploymentMode string

const (
	DeploymentModeModule   DeploymentMode = "module"
	DeploymentModeSaaS     DeploymentMode = "saas"
	DeploymentModeExternal DeploymentMode = "external"
)

type Descriptor struct {
	ProtocolVersion      string         `json:"protocol_version"`
	BundleVersion        string         `json:"bundle_version"`
	AuthorizationVersion string         `json:"authorization_version"`
	Mode                 DeploymentMode `json:"mode"`
	Issuer               string         `json:"issuer,omitempty"`
	Audience             string         `json:"audience,omitempty"`
	Capabilities         []string       `json:"capabilities"`
}

// Binding is the sole deployment-neutral Runtime dependency. An in-process
// module and the remote SaaS adapter expose the same cohesive capabilities.
type Binding interface {
	Descriptor() Descriptor
	Authentication() Authentication
	Tokens() TokenVerifier
	Authorization() Authorization
	Principals() PrincipalResolver
	Projection() Projection
	Applications() ApplicationRegistry
	Permissions() PermissionRegistry
	Credentials() CredentialManager
	Close(context.Context) error
}

type Factory interface {
	Open(context.Context, ApplicationRef) (Binding, error)
}

// GlobalApplicationFactory marks a SaaS factory whose application is shared
// across Tenants. Runtime must not replace that global scope with its local
// technical installation Tenant when opening the Binding.
type GlobalApplicationFactory interface {
	Factory
	GlobalApplicationBinding() bool
}

// GlobalApplicationBinding is a SaaS application Binding that is not pinned
// to one Tenant. It publishes installation-global catalogs and resolves
// tenant scope from authenticated requests.
type GlobalApplicationBinding interface {
	Binding
	IsGlobalApplication() bool
}

// PermissionUsageProviderBinder is implemented only by an embedded Identity
// module. The host binds its live Action registry projection after composing
// all Runtime and module Actions. Remote Identity queries the same contract
// over HTTP and therefore does not implement this in-process capability.
type PermissionUsageProviderBinder interface {
	BindPermissionUsageProvider(actioncontract.PermissionUsageProvider) error
}

// DatabaseHandle is a project-owned database pool borrowed by an in-process
// Identity module. The provider retains lifecycle ownership; consumers must
// never close DB.
// TenantResolver is injected only by an embedded host. It resolves a public
// reference or physical ID against the host's active installation catalog.
// Unknown, inactive, foreign, and empty references must fail closed.
// It is never supplied by HTTP or project metadata.
type TenantResolver interface {
	ResolveTenant(context.Context, TenantID) (TenantID, error)
}

type DatabaseHandle struct {
	TenantResolver          TenantResolver
	Pool                    any
	Driver                  string
	Schema                  string
	FilePath                string
	BusinessProfileResolver BusinessProfileResolver
	Migrations              EmbeddedMigrationRegistrar
	ModuleMigrations        modulehost.MigrationRegistrar
	// TenantIdentityUsageAuthority is a trusted infrastructure-only
	// installation authorization and active Tenant catalog provider. It is
	// never exposed through Binding or accepted from a handler request.
	TenantIdentityUsageAuthority modulehost.TenantIdentityUsageInstallationAuthority
	// TenantIdentityUsageCursorKey is a host-owned stable 32-byte AES key.
	// Identity uses it only for authenticated encryption of usage page cursors.
	// The host must persist it across restarts; deliberate rotation invalidates
	// outstanding cursors fail closed.
	TenantIdentityUsageCursorKey []byte
	// ExternalTenants exposes only Runtime-owned Tenant persistence to an
	// external identity module. The module supplies the same database transaction
	// used for its source-owned identity/ownership state.
	ExternalTenants ExternalTenantHost
}

// EmbeddedMigrationRegistrar lets an in-process Identity module execute its
// source-owned schema assembly under the embedding host's migration lock and
// sole _schema_migrations ledger.
type EmbeddedMigrationRegistrar interface {
	ApplyOwnedMigration(context.Context, string, uint, string, string, func(context.Context) error) error
}

// BusinessProfileBinding is an application-owned active profile fact. Identity
// uses it only to reconcile published system-managed business roles; it never
// reads application business tables directly.
type BusinessProfileBinding struct {
	BindingKey string `json:"binding_key"`
	ProfileID  string `json:"profile_id"`
}

// BusinessProfileResolver projects active application profiles for one
// Identity user. The embedding Runtime remains authoritative for profile
// status, cardinality, and the identity relation.
type BusinessProfileResolver func(context.Context, string, string) ([]BusinessProfileBinding, error)

type ProjectProfileExtension = identitymodel.ProjectProfileExtension
type ProjectBusinessIdentityBinding = identitymodel.ProjectBusinessIdentityBinding
type ProjectProfileClaimBinding = identitymodel.ProjectProfileClaimBinding
type ProjectProfileBindingLifecycle = identitymodel.ProjectProfileBindingLifecycle
type ProjectProfileClaimProof = identitymodel.ProjectProfileClaimProof
type ProjectProfileExtensionPublisher = identitymodel.ProjectProfileExtensionPublisher

// EmbeddedProjectProfileExtensionBinding is optional and implemented by an
// in-process Identity module. Runtime uses it to publish its authoritative
// profile-extension metadata without exposing Identity's metadata store.
type EmbeddedProjectProfileExtensionBinding interface {
	ProjectProfileExtensionPublisher() ProjectProfileExtensionPublisher
}

// DatabaseFactory is implemented by in-process factories that can join the
// embedding Runtime's project database pool. Remote factories intentionally
// implement only Factory.
type DatabaseFactory interface {
	OpenWithDatabase(context.Context, ApplicationRef, DatabaseHandle) (Binding, error)
}

// BootstrapBinding is the deliberately narrow in-process contract available
// before the first Tenant exists. It exposes the trusted bootstrap
// capability and an explicit hook for the host-owned Operations kernel, not
// the earlier role-selectable TenantProvisioner.
type BootstrapBinding interface {
	modulehost.TenantIdentityBootstrap
	BootstrapProjectRoleCatalogBinder
	OperationsPersistenceBinding
	Close(context.Context) error
}

// BootstrapProjectRoleCatalogBinder supplies the application-owned role
// directory before the first tenant exists. Implementations must keep the
// catalog in memory; tenant role rows are written only by the host-owned
// provisioning transaction.
type BootstrapProjectRoleCatalogBinder interface {
	BindBootstrapProjectRoleCatalog(context.Context, ProjectRoleCatalog) error
}

// BootstrapDatabaseFactory is implemented only by an embedded Identity
// module. A host uses it to create the first Tenant in its project database,
// then closes it and reopens the ordinary tenant-bound Binding.
type BootstrapDatabaseFactory interface {
	OpenBootstrapWithDatabase(context.Context, ApplicationKey, DatabaseHandle) (BootstrapBinding, error)
}

// EmbeddedInstallationAdministratorBootstrapBinding is implemented only by
// an in-process, initialized Identity module. Runtime may use it from explicit
// installation startup configuration; remote and browser bindings never gain
// this authority.
type EmbeddedInstallationAdministratorBootstrapBinding interface {
	InstallationAdministratorBootstrap() modulehost.InstallationAdministratorBootstrapV1
}

type Clock interface {
	Now() time.Time
}

const (
	ProtocolVersionV1                           = "domainry-identity-protocol-v1"
	ProtocolVersionV2                           = "domainry-identity-protocol-v2"
	ProtocolVersionV3                           = "domainry-identity-protocol-v3"
	ProtocolVersionV4                           = "domainry-identity-protocol-v4"
	CurrentProtocolVersion                      = ProtocolVersionV4
	PolicyBundleVersionV1                       = authorization.PolicyBundleVersionV1
	PolicyBundleVersionV2                       = authorization.PolicyBundleVersionV2
	PolicyBundleVersionV3                       = authorization.PolicyBundleVersionV3
	PolicyBundleVersionV4                       = authorization.PolicyBundleVersionV4
	PolicyBundleVersionV5                       = authorization.PolicyBundleVersionV5
	PolicyBundleVersionV6                       = authorization.PolicyBundleVersionV6
	CurrentPolicyBundleVersion                  = authorization.CurrentPolicyBundleVersion
	AuthorizationContractVersionV1              = authorization.AuthorizationContractVersionV1
	AuthorizationContractVersionV2              = authorization.AuthorizationContractVersionV2
	CurrentAuthorizationContractVersion         = authorization.CurrentAuthorizationContractVersion
	PrincipalContextContractVersion             = authorization.PrincipalContextContractVersion
	EffectAllow                                 = authorization.EffectAllow
	EffectDeny                                  = authorization.EffectDeny
	ExportModeDeny                              = authorization.ExportModeDeny
	ExportModeAllowList                         = authorization.ExportModeAllowList
	OperatorEqual                               = authorization.OperatorEqual
	OperatorNotEqual                            = authorization.OperatorNotEqual
	OperatorIn                                  = authorization.OperatorIn
	OperatorNotIn                               = authorization.OperatorNotIn
	OperatorExists                              = authorization.OperatorExists
	OperatorPrefix                              = authorization.OperatorPrefix
	FieldEffectAllow                            = authorization.FieldEffectAllow
	FieldEffectDeny                             = authorization.FieldEffectDeny
	FieldEffectHide                             = authorization.FieldEffectHide
	FieldEffectMask                             = authorization.FieldEffectMask
	MaskTypePhone                               = authorization.MaskTypePhone
	MaskTypeIDNumber                            = authorization.MaskTypeIDNumber
	MaskTypeEmail                               = authorization.MaskTypeEmail
	MaskTypeYearOnly                            = authorization.MaskTypeYearOnly
	MaskTypeLastN                               = authorization.MaskTypeLastN
	ChallengeStatusPendingDelivery              = authentication.ChallengeStatusPendingDelivery
	ChallengeStatusActive                       = authentication.ChallengeStatusActive
	ChallengeStatusFailed                       = authentication.ChallengeStatusFailed
	ChallengeStatusConsumed                     = authentication.ChallengeStatusConsumed
	ChallengeStatusExpired                      = authentication.ChallengeStatusExpired
	ChallengeStatusSuperseded                   = authentication.ChallengeStatusSuperseded
	AuthenticationStatusAuthenticated           = authentication.AuthenticationStatusAuthenticated
	AuthenticationStatusChallengeRequired       = authentication.AuthenticationStatusChallengeRequired
	AuthenticationStatusTenantSelectionRequired = authentication.AuthenticationStatusTenantSelectionRequired
	RelationForward                             = authorization.RelationForward
	RelationReverse                             = authorization.RelationReverse
)

type Error = identitymodel.Error
type ErrorClass = identitymodel.ErrorClass

const (
	ErrorClassBadRequest  = identitymodel.ErrorClassBadRequest
	ErrorClassForbidden   = identitymodel.ErrorClassForbidden
	ErrorClassNotFound    = identitymodel.ErrorClassNotFound
	ErrorClassConflict    = identitymodel.ErrorClassConflict
	ErrorClassRateLimited = identitymodel.ErrorClassRateLimited
	ErrorClassUnavailable = identitymodel.ErrorClassUnavailable
	ErrorClassInternal    = identitymodel.ErrorClassInternal
)

type TenantID = identitymodel.TenantID
type SubjectID = identitymodel.SubjectID
type SessionID = identitymodel.SessionID
type ApplicationKey = identitymodel.ApplicationKey
type ResourceType = identitymodel.ResourceType
type Action = identitymodel.Action
type AuthorizationRevision = identitymodel.AuthorizationRevision
type User = identitymodel.User
type OrganizationUnit = identitymodel.OrganizationUnit
type Role = identitymodel.Role
type UserRoleAssignment = identitymodel.UserRoleAssignment
type ApplicationScope = identitymodel.ApplicationScope
type ProjectionQuery = identitymodel.ProjectionQuery
type UserLookup = identitymodel.UserLookup
type OrganizationUnitLookup = identitymodel.OrganizationUnitLookup
type DisplayNameQuery = identitymodel.DisplayNameQuery
type DisplayName = identitymodel.DisplayName
type DisplayNameResult = identitymodel.DisplayNameResult
type UserRoleAssignmentQuery = identitymodel.UserRoleAssignmentQuery
type Projection = identitymodel.Projection
type DisplayNameProjection = identitymodel.DisplayNameProjection
type HandlerUserOperation = identitymodel.HandlerUserOperation
type HandlerLoginMode = identitymodel.HandlerLoginMode
type HandlerUserMutation = identitymodel.HandlerUserMutation
type HandlerProfileBindingMutation = identitymodel.HandlerProfileBindingMutation
type HandlerWorkloadAuthority = identitymodel.HandlerWorkloadAuthority
type HandlerDeliveryRequest = identitymodel.HandlerDeliveryRequest
type HandlerProfileBinding = identitymodel.HandlerProfileBinding
type HandlerProfileBindingSelector = identitymodel.HandlerProfileBindingSelector
type HandlerDeliveryResult = identitymodel.HandlerDeliveryResult
type HandlerInitialCredential = identitymodel.HandlerInitialCredential
type HandlerBoundIdentityRequest = identitymodel.HandlerBoundIdentityRequest
type HandlerBoundIdentity = identitymodel.HandlerBoundIdentity
type HandlerDelivery = identitymodel.HandlerDelivery
type TenantIdentityUsageRequest = identitymodel.TenantIdentityUsageRequest
type TenantIdentityUsageResolveRequest = identitymodel.TenantIdentityUsageResolveRequest
type TenantIdentityUsageAuthorizationRequest = identitymodel.TenantIdentityUsageAuthorizationRequest
type TenantIdentityUsageAuthorization = identitymodel.TenantIdentityUsageAuthorization
type TenantIdentityAccountCounts = identitymodel.TenantIdentityAccountCounts
type TenantIdentityUsage = identitymodel.TenantIdentityUsage
type TenantIdentityUsagePage = identitymodel.TenantIdentityUsagePage
type TenantIdentityUsageAggregate = identitymodel.TenantIdentityUsageAggregate

const (
	HandlerDeliveryContractVersionV2          = identitymodel.HandlerDeliveryContractVersionV2
	CurrentHandlerDeliveryContractVersion     = identitymodel.CurrentHandlerDeliveryContractVersion
	HandlerDeliveryCreatePermission           = identitymodel.HandlerDeliveryCreatePermission
	HandlerDeliveryUpdatePermission           = identitymodel.HandlerDeliveryUpdatePermission
	HandlerDeliveryDisablePermission          = identitymodel.HandlerDeliveryDisablePermission
	HandlerDeliveryResolvePermission          = identitymodel.HandlerDeliveryResolvePermission
	HandlerUserCreate                         = identitymodel.HandlerUserCreate
	HandlerUserUpdate                         = identitymodel.HandlerUserUpdate
	HandlerUserDisable                        = identitymodel.HandlerUserDisable
	HandlerLoginNone                          = identitymodel.HandlerLoginNone
	HandlerLoginPassword                      = identitymodel.HandlerLoginPassword
	TenantIdentityUsageContractVersionV1      = identitymodel.TenantIdentityUsageContractVersionV1
	TenantIdentityUsageContractVersionV2      = identitymodel.TenantIdentityUsageContractVersionV2
	TenantIdentityUsageContractVersionV3      = identitymodel.TenantIdentityUsageContractVersionV3
	CurrentTenantIdentityUsageContractVersion = identitymodel.CurrentTenantIdentityUsageContractVersion
	TenantIdentityUsageContractHashV2         = identitymodel.TenantIdentityUsageContractHashV2
	TenantIdentityUsageContractHashV3         = identitymodel.TenantIdentityUsageContractHashV3
	CurrentTenantIdentityUsageContractHash    = identitymodel.CurrentTenantIdentityUsageContractHash
	TenantIdentityUsageAggregatePermission    = identitymodel.TenantIdentityUsageAggregatePermission
	TenantIdentityUsageDefaultPageSize        = identitymodel.TenantIdentityUsageDefaultPageSize
	TenantIdentityUsageMaxPageSize            = identitymodel.TenantIdentityUsageMaxPageSize
)

// HandlerDeliveryBinding is optional so protocol-v3 providers that predate
// handler delivery remain source compatible and fail capability discovery
// explicitly instead of silently emulating a non-atomic workflow.
type HandlerDeliveryBinding interface {
	HandlerDelivery() HandlerDelivery
}

// HandlerDeliveryUnitOfWorkBinder is an infrastructure-only bridge. Runtime
// binds Identity to the Action transaction, then injects only the returned
// narrow HandlerDelivery into generated project code. A project handler never
// receives EmbeddedTransaction, its executor, or a database handle.
type HandlerDeliveryUnitOfWorkBinder interface {
	BindHandlerDeliveryUnitOfWork(EmbeddedTransaction) (HandlerDelivery, error)
}

type EmbeddedHandlerDeliveryBinding interface {
	HandlerDeliveryUnitOfWorkBinder() HandlerDeliveryUnitOfWorkBinder
}

// TenantIdentityUsageUnitOfWorkBinder is the only public discovery surface
// for this embedded capability. The unbound aggregate is never exposed.
type TenantIdentityUsageUnitOfWorkBinder interface {
	AuthorizeTenantIdentityUsage(context.Context, TenantIdentityUsageAuthorizationRequest) (TenantIdentityUsageAuthorization, error)
	BindTenantIdentityUsageUnitOfWork(EmbeddedTransaction) (TenantIdentityUsageAggregate, error)
}

type EmbeddedTenantIdentityUsageBinding interface {
	TenantIdentityUsageUnitOfWorkBinder() TenantIdentityUsageUnitOfWorkBinder
}

type AuthSession = authentication.AuthSession
type Provider = authentication.Provider
type ProviderChallenge = authentication.ProviderChallenge
type ChallengeStatus = authentication.ChallengeStatus
type AuthenticationStatus = authentication.AuthenticationStatus
type AuthenticationOutcome = authentication.AuthenticationOutcome
type TenantMembership = authentication.TenantMembership
type TenantSelection = authentication.TenantSelection
type ProviderQuery = authentication.ProviderQuery
type PasswordLoginRequest = authentication.PasswordLoginRequest
type ProviderPasswordLoginRequest = authentication.ProviderPasswordLoginRequest
type BeginFederatedLoginRequest = authentication.BeginFederatedLoginRequest
type CompleteFederatedLoginRequest = authentication.CompleteFederatedLoginRequest
type FederatedLoginCompletion = authentication.FederatedLoginCompletion
type VerifyOTPRequest = authentication.VerifyOTPRequest
type RefreshRequest = authentication.RefreshRequest
type LogoutRequest = authentication.LogoutRequest
type CurrentSessionRequest = authentication.CurrentSessionRequest
type SwitchRoleRequest = authentication.SwitchRoleRequest
type CompleteTenantSelectionRequest = authentication.CompleteTenantSelectionRequest
type SwitchTenantRequest = authentication.SwitchTenantRequest
type ExchangeAuthorizationCodeRequest = authentication.ExchangeAuthorizationCodeRequest
type BrowserAuthorizationRequest = authentication.BrowserAuthorizationRequest
type BrowserAuthorizationResult = authentication.BrowserAuthorizationResult
type BrowserSingleSignOn = authentication.BrowserSingleSignOn
type SessionView = authentication.SessionView
type ExternalAccount = authentication.ExternalAccount
type ListExternalAccountsRequest = authentication.ListExternalAccountsRequest
type StartExternalAccountLinkRequest = authentication.StartExternalAccountLinkRequest
type UnbindExternalAccountRequest = authentication.UnbindExternalAccountRequest
type ExternalAccountManager = authentication.ExternalAccountManager
type Authentication = authentication.Authentication
type SessionRoleAuthentication = authentication.SessionRoleAuthentication
type SessionTenantAuthentication = authentication.SessionTenantAuthentication
type ChallengeAuthentication = authentication.ChallengeAuthentication
type ProviderPasswordAuthentication = authentication.ProviderPasswordAuthentication
type ChangePasswordRequest = authentication.ChangePasswordRequest
type ResetPasswordRequest = authentication.ResetPasswordRequest
type RevokeSessionsRequest = authentication.RevokeSessionsRequest
type CredentialManager = authentication.CredentialManager
type BeginActionAssuranceRequest = authentication.BeginActionAssuranceRequest
type VerifyActionAssuranceRequest = authentication.VerifyActionAssuranceRequest
type ActionAssuranceReceipt = authentication.ActionAssuranceReceipt
type ValidateActionAssuranceReceiptRequest = authentication.ValidateActionAssuranceReceiptRequest
type ActionAssurance = authentication.ActionAssurance
type ApplicationServiceGrant = authentication.ApplicationServiceGrant
type ExchangeApplicationServiceTokenRequest = authentication.ExchangeApplicationServiceTokenRequest
type ApplicationServiceToken = authentication.ApplicationServiceToken
type VerifyApplicationServiceTokenRequest = authentication.VerifyApplicationServiceTokenRequest
type ApplicationServicePrincipal = authentication.ApplicationServicePrincipal
type ApplicationServiceTokenVerifier = authentication.ApplicationServiceTokenVerifier
type ApplicationServiceAuthentication = authentication.ApplicationServiceAuthentication

// ApplicationServiceVerificationBinding is the narrow resource-service
// capability for verifying already-issued short-lived service tokens.
type ApplicationServiceVerificationBinding interface {
	ApplicationServiceVerifier() ApplicationServiceTokenVerifier
}

// ChallengeAuthenticationBinding exposes protocol-v3 challenge-aware login
// without forcing legacy test/resource bindings to implement it.
type ChallengeAuthenticationBinding interface {
	ChallengeAuthentication() ChallengeAuthentication
}

// ExternalAccountBinding is optional so resource-only and remote bindings do
// not need to implement browser account-linking behavior.
type ExternalAccountBinding interface {
	ExternalAccounts() ExternalAccountManager
}

// SecurityChallengeDeliveryBinder is implemented by an embedded Identity
// module. Runtime binds the already-open Integration Operations capability;
// Identity never receives provider credentials.
type SecurityChallengeDeliveryBinder interface {
	BindSecurityChallengeDelivery(modulehost.SecurityChallengeDelivery) error
}

// ActionAssuranceBinding exposes Identity-owned OTP verification to Runtime.
// Runtime remains the owner of payload-bound, one-time Action grants.
type ActionAssuranceBinding interface {
	ActionAssurance() ActionAssurance
}

// ApplicationServiceBinding is the full Identity service-token capability.
// It is exposed only where both credential exchange and token verification are
// implemented.
type ApplicationServiceBinding interface {
	ApplicationServices() ApplicationServiceAuthentication
}
type VerifyTokenRequest = authentication.VerifyTokenRequest
type VerifiedToken = authentication.VerifiedToken
type TokenVerifier = authentication.TokenVerifier

type Authorization = authorization.Authorization
type AccessBundleRequest = authorization.AccessBundleRequest
type DecisionRequest = authorization.DecisionRequest
type AccessRequest = authorization.AccessRequest
type AccessDecision = authorization.AccessDecision
type AccessReason = authorization.AccessReason
type GrantSource = authorization.GrantSource
type AccessBundle = authorization.AccessBundle
type Subject = authorization.Subject
type FunctionGrant = authorization.FunctionGrant
type Effect = authorization.Effect
type DataPolicy = authorization.DataPolicy
type FieldPolicy = authorization.FieldPolicy
type FieldRule = authorization.FieldRule
type FieldEffect = authorization.FieldEffect
type MaskStrategy = authorization.MaskStrategy
type MaskType = authorization.MaskType
type ReferencePolicy = authorization.ReferencePolicy
type ExportMode = authorization.ExportMode
type ExportPolicy = authorization.ExportPolicy
type Guardrail = authorization.Guardrail
type ExecutionGrant = authorization.ExecutionGrant
type Predicate = authorization.Predicate
type RelationSegment = authorization.RelationSegment
type RelationDirection = authorization.RelationDirection
type Operator = authorization.Operator
type ResourceFacts = authorization.ResourceFacts
type ApplicationRef = authorization.ApplicationRef
type ApplicationRegistration = authorization.ApplicationRegistration
type ApplicationRegistrationReceipt = authorization.ApplicationRegistrationReceipt
type ApplicationRegistry = authorization.ApplicationRegistry
type PermissionDefinition = authorization.PermissionDefinition
type PermissionText = authorization.PermissionText
type PermissionLocalizedText = authorization.PermissionLocalizedText
type PermissionReconcileRequest = authorization.PermissionReconcileRequest
type PermissionReconcileReceipt = authorization.PermissionReconcileReceipt
type PermissionRegistry = authorization.PermissionRegistry
type PermissionSourceSnapshotRequest = authorization.PermissionSourceSnapshotRequest
type PermissionSourceSnapshot = authorization.PermissionSourceSnapshot
type PermissionSnapshotReader = authorization.PermissionSnapshotReader

func NewPermissionReconcileRequest(sourceOwner, previousSnapshotHash string, definitions []PermissionDefinition) (PermissionReconcileRequest, error) {
	return authorization.NewPermissionReconcileRequest(sourceOwner, previousSnapshotHash, definitions)
}

func PermissionSnapshotHash(sourceOwner string, definitions []PermissionDefinition) (string, error) {
	return authorization.PermissionSnapshotHash(sourceOwner, definitions)
}

type ProjectRoleDefinition = authorization.ProjectRoleDefinition
type ProjectRolePermission = authorization.ProjectRolePermission
type ProjectDataPolicy = authorization.ProjectDataPolicy
type ProjectDataPolicyRelationSegment = authorization.ProjectDataPolicyRelationSegment
type DataScope = authorization.DataScope
type ProjectRoleCatalog = authorization.ProjectRoleCatalog
type ProjectRoleCatalogReceipt = authorization.ProjectRoleCatalogReceipt
type ProjectRoleCatalogPublisher = authorization.ProjectRoleCatalogPublisher

// TenantBootstrapProjectRoleCatalogSHA256 is the shared canonical digest
// used by Runtime and Identity for the trusted Tenant bootstrap role policy.
func TenantBootstrapProjectRoleCatalogSHA256(catalog ProjectRoleCatalog) (string, error) {
	return authorization.TenantBootstrapProjectRoleCatalogSHA256(catalog)
}

func NormalizeProjectDataPolicy(policy ProjectDataPolicy) (ProjectDataPolicy, error) {
	return authorization.NormalizeProjectDataPolicy(policy)
}

const (
	ProjectDataPolicyAnd = authorization.ProjectDataPolicyAnd
	ProjectDataPolicyOr  = authorization.ProjectDataPolicyOr
	ProjectDataPolicyNot = authorization.ProjectDataPolicyNot
	ProjectDataPolicyEq  = authorization.ProjectDataPolicyEq
	ProjectDataPolicyIn  = authorization.ProjectDataPolicyIn

	ProjectSubjectClaimID                    = authorization.ProjectSubjectClaimID
	ProjectSubjectClaimTenantID              = authorization.ProjectSubjectClaimTenantID
	ProjectSubjectClaimOrgID                 = authorization.ProjectSubjectClaimOrgID
	ProjectSubjectClaimOrgScopeIDs           = authorization.ProjectSubjectClaimOrgScopeIDs
	ProjectSubjectClaimSupportOrgID          = authorization.ProjectSubjectClaimSupportOrgID
	ProjectSubjectClaimSupportOrgScopeIDs    = authorization.ProjectSubjectClaimSupportOrgScopeIDs
	ProjectSubjectClaimReportingScopeUserIDs = authorization.ProjectSubjectClaimReportingScopeUserIDs

	DataScopeAll       = authorization.DataScopeAll
	DataScopeOwner     = authorization.DataScopeOwner
	DataScopeOrg       = authorization.DataScopeOrg
	DataScopeOrgChild  = authorization.DataScopeOrgChild
	DataScopeTargetOrg = authorization.DataScopeTargetOrg
)

var DataScopeValues = authorization.DataScopeValues

type EmbeddedTransaction = modulehost.Transaction
type EmbeddedTransactionExecutor = modulehost.TransactionExecutor
type TenantProvisionFailureInjector = modulehost.TenantProvisionFailureInjector
type TenantIdentityProvisionRequest = modulehost.TenantIdentityProvisionRequest
type TenantAcceptanceOrganization = modulehost.TenantAcceptanceOrganization
type TenantAcceptanceActor = modulehost.TenantAcceptanceActor
type TenantIdentityProvisionResult = modulehost.TenantIdentityProvisionResult
type TenantIdentityBootstrapRequest = modulehost.TenantIdentityBootstrapRequest
type TenantIdentityBootstrapReceipt = modulehost.TenantIdentityBootstrapReceipt
type TenantIdentityBootstrap = modulehost.TenantIdentityBootstrap
type TenantIdentityBootstrapCredentialClaim = modulehost.TenantIdentityBootstrapCredentialClaim
type TenantIdentityBootstrapOneTimeCredential = modulehost.TenantIdentityBootstrapOneTimeCredential
type TenantIdentityBootstrapTransactionOutcome = modulehost.TenantIdentityBootstrapTransactionOutcome
type TenantIdentityBootstrapCompletion = modulehost.TenantIdentityBootstrapCompletion

const (
	TenantProvisionFailureAfterIdentityUser      = modulehost.TenantProvisionFailureAfterIdentityUser
	TenantProvisionFailureAfterIdentityRole      = modulehost.TenantProvisionFailureAfterIdentityRole
	TenantProvisionFailureAfterIdentityMenu      = modulehost.TenantProvisionFailureAfterIdentityMenu
	TenantProvisionFailureAfterRoleMenu          = modulehost.TenantProvisionFailureAfterRoleMenu
	TenantProvisionFailureAfterRoleAssignment    = modulehost.TenantProvisionFailureAfterRoleAssignment
	TenantProvisionFailureAfterCredential        = modulehost.TenantProvisionFailureAfterCredential
	TenantProvisionFailureAfterCompany           = modulehost.TenantProvisionFailureAfterCompany
	TenantProvisionFailureAfterBootstrapReceipt  = modulehost.TenantProvisionFailureAfterBootstrapReceipt
	TenantIdentityBootstrapContractVersion       = modulehost.TenantIdentityBootstrapContractVersion
	TenantIdentityBootstrapContractCanonical     = modulehost.TenantIdentityBootstrapContractCanonical
	TenantIdentityBootstrapContractHash          = modulehost.TenantIdentityBootstrapContractHash
	TenantIdentityBootstrapTransactionCommitted  = modulehost.TenantIdentityBootstrapTransactionCommitted
	TenantIdentityBootstrapTransactionRolledBack = modulehost.TenantIdentityBootstrapTransactionRolledBack
)

type TenantRoleReconcileRequest = modulehost.TenantRoleReconcileRequest
type TenantRoleReconcileResult = modulehost.TenantRoleReconcileResult
type EmbeddedTenantProvisioner = modulehost.TenantProvisioner
type TenantAcceptanceFixtureRequest = modulehost.TenantAcceptanceFixtureRequest
type EmbeddedTenantAcceptanceFixtureProvisioner = modulehost.TenantAcceptanceFixtureProvisioner
type EmbeddedTenantAcceptanceFixtureProvisionerBinding = modulehost.TenantAcceptanceFixtureProvisionerBinding
type Principal = authorization.Principal
type RequestIdentity = authorization.RequestIdentity
type PrincipalAuthenticator = authorization.PrincipalAuthenticator
type PrincipalResolver = authorization.PrincipalResolver
type PrincipalResolutionRequest = authorization.PrincipalResolutionRequest
type PrincipalResolution = authorization.PrincipalResolution
type WorkflowWorkloadResolution = authorization.WorkflowWorkloadResolution
type WorkflowWorkloadPrincipalContext = authorization.WorkflowWorkloadPrincipalContext
type WorkflowWorkloadBindingSpec = identitymodel.WorkflowWorkloadBindingSpec
type ApplyWorkflowWorkloadBindingsRequest = identitymodel.ApplyWorkflowWorkloadBindingsRequest
type ApplyWorkflowWorkloadBindingsResult = identitymodel.ApplyWorkflowWorkloadBindingsResult
type WorkflowWorkloadBinding = identitymodel.WorkflowWorkloadBinding
type GetWorkflowWorkloadBindingRequest = identitymodel.GetWorkflowWorkloadBindingRequest
type WorkflowWorkloadIdentity = identitymodel.WorkflowWorkloadIdentity
type WorkflowWorkloadIdentityBinding = identitymodel.WorkflowWorkloadIdentityBinding

var WorkflowWorkloadSubjectID = identitymodel.WorkflowWorkloadSubjectID
var WorkflowWorkloadReleaseDigest = identitymodel.WorkflowWorkloadReleaseDigest
var WorkflowWorkloadReleaseID = identitymodel.WorkflowWorkloadReleaseID

const (
	WorkflowWorkloadSubjectPrefix   = identitymodel.WorkflowWorkloadSubjectPrefix
	WorkflowWorkloadBindingActive   = identitymodel.WorkflowWorkloadBindingActive
	WorkflowWorkloadBindingInactive = identitymodel.WorkflowWorkloadBindingInactive
)

var ValidateIdentifier = identitymodel.ValidateIdentifier
var WithRequestIdentity = authorization.WithRequestIdentity
var RequestIdentityFromContext = authorization.RequestIdentityFromContext
var PrincipalFromContext = authorization.PrincipalFromContext
var DeriveExecutionAccess = authorization.DeriveExecutionAccess
var RestrictAccess = authorization.RestrictAccess

const (
	UserStatusActive = identitymodel.UserStatusActive
)

type TOTPManager = authentication.TOTPManager
type TOTPRequest = authentication.TOTPRequest
type TOTPResult = authentication.TOTPResult

// ExternalDatabaseFactory is selected explicitly by project composition. It
// provides the full read/authorization Binding while authentication and account
// lifecycle remain owned by an external authority.
type ExternalDatabaseFactory interface {
	Factory
	OpenExternalWithDatabase(context.Context, ApplicationRef, DatabaseHandle) (Binding, error)
}

// PrincipalAuthenticationBinding replaces the token/session resolver at the
// authentication edge without changing business authorization semantics.
type PrincipalAuthenticationBinding interface {
	PrincipalAuthenticator() PrincipalAuthenticator
}

type ExternalTenantCreate = modulehost.ExternalTenantCreate
type ExternalTenantHost = modulehost.ExternalTenantHost
type RequestCredentialBinding = authentication.RequestCredentialBinding

// Trusted source-owned subject lifecycle contracts.
type SystemSubjects = identitymodel.SystemSubjects
type SystemSubjectBinding = identitymodel.SystemSubjectBinding
type SubjectLifecyclePersistenceBinding = identitymodel.SubjectLifecyclePersistenceBinding
type OperationsPersistenceBinding = identitymodel.OperationsPersistenceBinding
type SubjectErasureRequest = identitymodel.SubjectErasureRequest
