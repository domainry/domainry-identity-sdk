package identity

import "context"

const (
	TenantIdentityUsageContractVersionV1      = "domainry-identity-tenant-usage-v1"
	TenantIdentityUsageContractVersionV2      = "domainry-identity-tenant-usage-v2"
	TenantIdentityUsageContractVersionV3      = "domainry-identity-tenant-usage-v3"
	CurrentTenantIdentityUsageContractVersion = TenantIdentityUsageContractVersionV3
	// TenantIdentityUsageContractHashV2 is the SHA-256 of the canonical v2
	// request/result/paging descriptor documented by Identity. It changes when
	// any field or paging-security semantic changes.
	TenantIdentityUsageContractHashV2 = "0705cf964029a8ed6841c36a0a8300ca41ff8fbfe3c7d1aebab288189bf3916c"
	// TenantIdentityUsageContractHashV3 adds the infrastructure-only exact
	// Tenant resolve request used by transaction-bound billing handlers.
	TenantIdentityUsageContractHashV3      = "fe567154a860226e396662fdfb71e4a4cb27de45d06c61fa15854985273d8840"
	CurrentTenantIdentityUsageContractHash = TenantIdentityUsageContractHashV3
)

const tenantIdentityUsageCanonicalContractV2 = "domainry-identity-tenant-usage-v2\n" +
	"request:contract_version,contract_hash,page_size,cursor\n" +
	"accounts:active_human_accounts,active_human_accounts_with_active_role,disabled_human_accounts,service_accounts,automation_accounts\n" +
	"paging:aes-256-gcm;bind=version,contract_version,contract_hash,page_size,after_tenant_id,installation_id,application_key,subject_id,permission_key,authorization_revision,catalog_revision"

const tenantIdentityUsageCanonicalContractV3 = "domainry-identity-tenant-usage-v3\n" +
	"list_request:contract_version,contract_hash,authorization(infrastructure-only),page_size,cursor\n" +
	"resolve_request:contract_version,contract_hash,authorization(infrastructure-only),tenant_code(infrastructure-only)\n" +
	"authorization:pre-transaction;host-audited;application,subject,permission,authorization-revision-bound\n" +
	"accounts:active_human_accounts,active_human_accounts_with_active_role,disabled_human_accounts,service_accounts,automation_accounts\n" +
	"resolve:single-authority-selected-active-tenant;no-cursor\n" +
	"paging:aes-256-gcm;bind=version,contract_version,contract_hash,page_size,after_tenant_id,installation_id,application_key,subject_id,permission_key,authorization_revision,catalog_revision"

const (
	TenantIdentityUsageAggregatePermission = "identity.tenant_identity_usage.aggregate"
	TenantIdentityUsageDefaultPageSize     = 50
	TenantIdentityUsageMaxPageSize         = 100
)

// TenantIdentityUsageRequest deliberately carries no Tenant IDs. The
// embedded host's trusted installation authority selects the authorized,
// active Tenant page after validating the non-HTTP purpose permission.
type TenantIdentityUsageRequest struct {
	ContractVersion string                           `json:"contract_version"`
	ContractHash    string                           `json:"contract_hash"`
	Authorization   TenantIdentityUsageAuthorization `json:"-"`
	// AccessToken is retained for trusted non-Runtime callers. Runtime obtains
	// Authorization before opening its Action write transaction so the host's
	// durable authorization audit cannot deadlock that transaction.
	AccessToken string `json:"-"`
	PageSize    int    `json:"page_size,omitempty"`
	Cursor      string `json:"cursor,omitempty"`
}

// TenantIdentityUsageResolveRequest is infrastructure-only. Runtime
// supplies only the canonical Tenant code; the host authority selects the
// physical Tenant scope. The code is excluded from JSON because the public
// Handler request owns its typed copy.
type TenantIdentityUsageResolveRequest struct {
	ContractVersion string                           `json:"contract_version"`
	ContractHash    string                           `json:"contract_hash"`
	Authorization   TenantIdentityUsageAuthorization `json:"-"`
	AccessToken     string                           `json:"-"`
	TenantCode      string                           `json:"-"`
}

type TenantIdentityUsageAuthorizationRequest struct {
	AccessToken string `json:"-"`
}

// TenantIdentityUsageAuthorization is an opaque infrastructure receipt.
// Runtime may only pass it back to the transaction-bound aggregate; no field
// is serialized or exposed to generated project code.
type TenantIdentityUsageAuthorization struct {
	InstallationID        string `json:"-"`
	ApplicationKey        string `json:"-"`
	SubjectID             string `json:"-"`
	AuditTenantID         string `json:"-"`
	PermissionKey         string `json:"-"`
	AuthorizationRevision string `json:"-"`
	AuthorizationAuditID  string `json:"-"`
}

// TenantIdentityAccountCounts is a policy-neutral identity inventory.
// Callers apply their own explicitly versioned billing policy; Identity does
// not label any category as billable.
type TenantIdentityAccountCounts struct {
	ActiveHumanAccounts               int64 `json:"active_human_accounts"`
	ActiveHumanAccountsWithActiveRole int64 `json:"active_human_accounts_with_active_role"`
	DisabledHumanAccounts             int64 `json:"disabled_human_accounts"`
	// ServiceAccounts and AutomationAccounts each include active and disabled
	// accounts of that type. Deleted accounts are excluded from every count.
	ServiceAccounts    int64 `json:"service_accounts"`
	AutomationAccounts int64 `json:"automation_accounts"`
}

type TenantIdentityUsage struct {
	TenantID string                      `json:"tenant_id"`
	Accounts TenantIdentityAccountCounts `json:"accounts"`
}

// TenantIdentityUsagePage is ordered by TenantID with an authenticated,
// encrypted keyset cursor. It contains aggregate counts only and never returns
// users or any person-identifying fields.
type TenantIdentityUsagePage struct {
	Items      []TenantIdentityUsage `json:"items"`
	NextCursor string                `json:"next_cursor,omitempty"`
}

type TenantIdentityUsageAggregate interface {
	ListTenantIdentityUsage(context.Context, TenantIdentityUsageRequest) (TenantIdentityUsagePage, error)
	ResolveTenantIdentityUsage(context.Context, TenantIdentityUsageResolveRequest) (TenantIdentityUsage, error)
}
