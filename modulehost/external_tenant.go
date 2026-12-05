package modulehost

import "context"

type ExternalTenantCreate struct {
	TenantID             string
	Name                 string
	UserID               string
	ApplicationBootstrap map[string]any
}

// ExternalTenantHost is a trusted, transaction-bound host capability. It is
// never exposed as a browser API. The host owns _tenants and application
// bootstrap data; the module owns external identities and personal ownership.
// Transaction callbacks contain only database effects and may be retried.
type ExternalTenantHost interface {
	RunExternalTenantTransaction(context.Context, func(context.Context, Transaction) error) error
	CreateExternalTenant(context.Context, ExternalTenantCreate, Transaction) error
	InitializeExternalTenantApplication(context.Context, ExternalTenantCreate, Transaction) error
	ExternalTenantActive(context.Context, string) (bool, error)
}
