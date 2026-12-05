// Package modulehost defines capabilities that exist only when Identity is
// embedded in the same process and database as its host application.
package modulehost

import (
	"context"

	"github.com/domainry/domainry-orm/sqlhost"
)

// TransactionExecutor is the smallest SQL surface shared by a host-owned
// transaction and Identity persistence. It deliberately omits begin, commit,
// rollback, close, and connection-pool access.
type TransactionExecutor = sqlhost.DBTX

// Transaction carries only the executor surface of a host-owned transaction
// across the module boundary. The host retains commit and rollback ownership;
// Identity binders accept *sql.Tx and domainry-orm driver.Transaction values,
// reject *sql.DB/plain connections, and never pass this value to handlers.
type Transaction struct {
	Executor TransactionExecutor
	// TenantProvisionFailures is an optional in-process acceptance seam.
	// The host selects it once at startup; public requests cannot set it.
	TenantProvisionFailures TenantProvisionFailureInjector
}

const (
	TenantProvisionFailureAfterIdentityUser     = "after_identity_user"
	TenantProvisionFailureAfterIdentityRole     = "after_identity_role"
	TenantProvisionFailureAfterIdentityMenu     = "after_identity_menu"
	TenantProvisionFailureAfterRoleMenu         = "after_role_menu"
	TenantProvisionFailureAfterRoleAssignment   = "after_role_assignment"
	TenantProvisionFailureAfterCredential       = "after_credential"
	TenantProvisionFailureAfterCompany          = "after_company"
	TenantProvisionFailureAfterBootstrapReceipt = "after_bootstrap_receipt"
)

// TenantProvisionFailureInjector lets an embedded host verify that each
// Identity-owned write remains inside the host transaction. Implementations
// must return a stable, non-sensitive error.
type TenantProvisionFailureInjector interface {
	InjectTenantProvisionFailure(point string) error
}

type TenantIdentityProvisionRequest struct {
	TenantID     string `json:"tenant_id"`
	AdminLoginID string `json:"admin_login_id"`
	AdminName    string `json:"admin_name"`
	// InitialPassword is accepted only across the in-process bootstrap
	// boundary. It is deliberately excluded from serialized contracts so a
	// remote or public tenant-provisioning request cannot select a password.
	InitialPassword         string                         `json:"-"`
	AcceptanceOrganizations []TenantAcceptanceOrganization `json:"-"`
	AcceptanceActors        []TenantAcceptanceActor        `json:"-"`
}

// TenantAcceptanceOrganization and TenantAcceptanceActor are available
// only on the embedded bootstrap boundary used by a host-owned verification
// child process. Credentials can never enter a public or serialized request.
type TenantAcceptanceOrganization struct {
	ID       string `json:"id"`
	Code     string `json:"code"`
	Name     string `json:"name"`
	NodeType string `json:"node_type"`
}

type TenantAcceptanceActor struct {
	ID              string `json:"id"`
	LoginID         string `json:"login_id"`
	Name            string `json:"name"`
	RoleKey         string `json:"role_key"`
	OrganizationID  string `json:"organization_id,omitempty"`
	ManagerUserID   string `json:"manager_user_id,omitempty"`
	InitialPassword string `json:"-"`
}

type TenantIdentityProvisionResult struct {
	AdminLoginID       string `json:"admin_login_id"`
	InitialPassword    string `json:"initial_password"`
	MustChangePassword bool   `json:"must_change_password"`
	ProvisionedRoles   int    `json:"provisioned_roles"`
}

type TenantRoleReconcileRequest struct {
	TenantID string `json:"tenant_id"`
}

type TenantRoleReconcileResult struct {
	ProvisionedRoles int `json:"provisioned_roles"`
}

// TenantProvisioner is an isolated earlier provisioning capability.
// BootstrapBinding does not expose it. New hosts must use
// TenantIdentityBootstrap so callers cannot choose roles or arbitrary
// organization relationships and credentials cannot escape before commit.
type TenantProvisioner interface {
	ProvisionTenantIdentity(context.Context, TenantIdentityProvisionRequest, Transaction) (TenantIdentityProvisionResult, error)
	ReconcileTenantRoles(context.Context, TenantRoleReconcileRequest, Transaction) (TenantRoleReconcileResult, error)
}

// TenantAcceptanceFixtureRequest is a startup-only verification seam. It
// can append managed fixtures after the trusted bootstrap graph inside the same host
// transaction, but cannot replace the initial administrator or its credential.
type TenantAcceptanceFixtureRequest struct {
	TenantID      string                         `json:"-"`
	Organizations []TenantAcceptanceOrganization `json:"-"`
	Actors        []TenantAcceptanceActor        `json:"-"`
}

type TenantAcceptanceFixtureProvisioner interface {
	ProvisionTenantAcceptanceFixtures(context.Context, TenantAcceptanceFixtureRequest, Transaction) error
}

type TenantAcceptanceFixtureProvisionerBinding interface {
	TenantAcceptanceFixtureProvisioner() TenantAcceptanceFixtureProvisioner
}

const (
	TenantIdentityBootstrapContractVersion   = "domainry-tenant-identity-bootstrap-v6"
	TenantIdentityBootstrapContractCanonical = "domainry-tenant-identity-bootstrap-v6|request:invocation_id,tenant_id,company_id,company_code,company_name,initial_admin_user_id,initial_admin_login_id,initial_admin_name,initial_admin_password|roles:trusted_bound_catalog(audience=any_or_user_or_business_profile,assignment_mode=manual_or_request_only),role_catalog_sha256|assignment:initial_admin=trusted_explicit_manual_any_or_user_role@company|result:receipt_with_role_policy_evidence|completion:committed,rolled_back|credential:trusted_request_password_post_commit_one_time_nonpersistent"
	TenantIdentityBootstrapContractHash      = "86dd70530da69f6885e43ca6ad2c5a08fb4486aa19a49cd92d57c98cf88fcb33"
)

// TenantIdentityBootstrapRequest is a trusted, in-process-only graph
// command. Every field is excluded from JSON deliberately: a browser or
// generated public handler cannot select the Tenant, graph identifiers,
// organization relationship, role, or initial credential. The initial
// administrator password comes from the compiler-owned Runtime manifest.
type TenantIdentityBootstrapRequest struct {
	ContractVersion      string `json:"-"`
	ContractHash         string `json:"-"`
	InvocationID         string `json:"-"`
	TenantID             string `json:"-"`
	CompanyID            string `json:"-"`
	CompanyCode          string `json:"-"`
	CompanyName          string `json:"-"`
	InitialAdminUserID   string `json:"-"`
	InitialAdminLoginID  string `json:"-"`
	InitialAdminName     string `json:"-"`
	InitialAdminPassword string `json:"-"`
}

// TenantIdentityBootstrapReceipt is the only transaction-phase result.
// It is safe to persist and replay because it never contains a credential.
type TenantIdentityBootstrapReceipt struct {
	ContractVersion                   string `json:"contract_version"`
	ContractHash                      string `json:"contract_hash"`
	ReceiptID                         string `json:"receipt_id"`
	InvocationID                      string `json:"invocation_id"`
	TenantID                          string `json:"tenant_id"`
	CompanyID                         string `json:"company_id"`
	InitialAdminUserID                string `json:"initial_admin_user_id"`
	InitialAdminLoginID               string `json:"initial_admin_login_id"`
	RoleCatalogSHA256                 string `json:"role_catalog_sha256"`
	InitialTenantAdministratorRoleKey string `json:"initial_tenant_administrator_role_key"`
	Replayed                          bool   `json:"replayed"`
}

// TenantIdentityBootstrapCredentialClaim is usable only after the host has
// committed the transaction that produced ReceiptID. It is not an HTTP DTO.
type TenantIdentityBootstrapCredentialClaim struct {
	TenantID  string `json:"-"`
	ReceiptID string `json:"-"`
}

type TenantIdentityBootstrapTransactionOutcome string

const (
	TenantIdentityBootstrapTransactionCommitted  TenantIdentityBootstrapTransactionOutcome = "committed"
	TenantIdentityBootstrapTransactionRolledBack TenantIdentityBootstrapTransactionOutcome = "rolled_back"
)

// TenantIdentityBootstrapCompletion is the host's mandatory transaction
// completion signal. A rollback destroys the volatile credential immediately;
// a commit is verified against the database before a later claim is allowed.
// The signal is excluded from HTTP serialization.
type TenantIdentityBootstrapCompletion struct {
	TenantID  string                                    `json:"-"`
	ReceiptID string                                    `json:"-"`
	Outcome   TenantIdentityBootstrapTransactionOutcome `json:"-"`
}

// TenantIdentityBootstrapOneTimeCredential is returned at most once and
// excluded from serialization. Identity persists only its password hash.
type TenantIdentityBootstrapOneTimeCredential struct {
	LoginID            string `json:"-"`
	InitialPassword    string `json:"-"`
	MustChangePassword bool   `json:"-"`
}

// TenantIdentityBootstrap is the in-process initialization capability.
// BootstrapTenantIdentity joins the host transaction and returns only a
// non-secret receipt. The host must report commit or rollback through
// CompleteTenantIdentityBootstrap. Only a verified commit permits the
// volatile credential to be claimed exactly once.
type TenantIdentityBootstrap interface {
	BootstrapTenantIdentity(context.Context, TenantIdentityBootstrapRequest, Transaction) (TenantIdentityBootstrapReceipt, error)
	CompleteTenantIdentityBootstrap(context.Context, TenantIdentityBootstrapCompletion) error
	ClaimTenantIdentityBootstrapCredential(context.Context, TenantIdentityBootstrapCredentialClaim) (TenantIdentityBootstrapOneTimeCredential, error)
}
