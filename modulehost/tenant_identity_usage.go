package modulehost

import "context"

type TenantIdentityUsageCatalogStatus string

const (
	TenantIdentityUsageCatalogActive   TenantIdentityUsageCatalogStatus = "active"
	TenantIdentityUsageCatalogInactive TenantIdentityUsageCatalogStatus = "inactive"
)

// TenantIdentityUsageAuthorizationRequest is infrastructure-only. Identity
// supplies the exact source-owned purpose policy key; a public request cannot
// choose or weaken it.
type TenantIdentityUsageAuthorizationRequest struct {
	AccessToken   string `json:"-"`
	PermissionKey string `json:"-"`
}

// TenantIdentityUsageGrant is issued by the host's installation authority.
// AuditTenantID is a trusted active Tenant used only to partition the
// installation-level audit event in the host database.
type TenantIdentityUsageGrant struct {
	InstallationID        string `json:"-"`
	ApplicationKey        string `json:"-"`
	SubjectID             string `json:"-"`
	AuditTenantID         string `json:"-"`
	PermissionKey         string `json:"-"`
	AuthorizationRevision string `json:"-"`
	// AuthorizationAuditID is the durable host audit receipt for the allow
	// decision. Identity rejects an allow grant without this evidence.
	AuthorizationAuditID string `json:"-"`
}

type TenantIdentityUsageCatalogQuery struct {
	AfterTenantID           string `json:"-"`
	Limit                   int    `json:"-"`
	ExpectedCatalogRevision string `json:"-"`
}

// TenantIdentityUsageCatalogResolve is infrastructure-only. Runtime passes
// a canonical reference and the host selects the physical Tenant inside
// the same transaction; no physical ID crosses the request boundary.
type TenantIdentityUsageCatalogResolve struct {
	TenantCode string `json:"-"`
}

// TenantIdentityUsageCatalogEntry is selected only by the trusted host
// catalog. Known and Authorized must both be explicit so Identity fails closed
// if a provider accidentally returns an inactive, unknown, or out-of-scope
// Tenant. Pages must use strictly increasing bytewise TenantID order.
type TenantIdentityUsageCatalogEntry struct {
	TenantID   string                           `json:"-"`
	Status     TenantIdentityUsageCatalogStatus `json:"-"`
	Known      bool                             `json:"-"`
	Authorized bool                             `json:"-"`
}

type TenantIdentityUsageCatalogPage struct {
	CatalogRevision string                            `json:"-"`
	Tenants         []TenantIdentityUsageCatalogEntry `json:"-"`
}

// TenantIdentityUsageInstallationAuthority is supplied only through an
// embedded DatabaseHandle. Runtime owns installation authorization and the
// active Tenant catalog; Identity neither reconstructs nor persists them.
// AuthorizeTenantIdentityUsage is also the authoritative audit boundary
// for every authorization attempt reaching it: it must durably record allow
// and deny decisions, and fail closed when that audit cannot be recorded.
// Identity separately writes an aggregate-success audit in the host transaction
// only after a page is safe to release. Thus invalid cursors, catalog drift,
// and query failures retain the authority's access-attempt record but never
// produce a success event or any result.
type TenantIdentityUsageInstallationAuthority interface {
	AuthorizeTenantIdentityUsage(context.Context, TenantIdentityUsageAuthorizationRequest) (TenantIdentityUsageGrant, error)
	ListAuthorizedTenantIdentityUsage(context.Context, TenantIdentityUsageGrant, TenantIdentityUsageCatalogQuery) (TenantIdentityUsageCatalogPage, error)
	ResolveAuthorizedTenantIdentityUsage(context.Context, TenantIdentityUsageGrant, TenantIdentityUsageCatalogResolve) (TenantIdentityUsageCatalogEntry, error)
}
