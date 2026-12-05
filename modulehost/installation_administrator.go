package modulehost

import "context"

const (
	InstallationAdministratorBootstrapContractVersionV1      = "domainry-installation-administrator-bootstrap-v1"
	InstallationAdministratorBootstrapContractCanonicalV1    = "domainry-installation-administrator-bootstrap-v1|request:invocation_id,tenant_id,login_id,name|authority:embedded_host_explicit_config|role:tenant_admin|scope:initial_tenant_company|cardinality:first_only|transaction:host_owned|audit:assignment_and_delivery|result:receipt_only|completion:committed,rolled_back|credential:post_commit_one_time_nonpersistent|delivery:acknowledged"
	InstallationAdministratorBootstrapContractHashV1         = "767cae2f586a217108716b0ceb14a346a3a3ff1f175409ee73df0e0159e6bcba"
	CurrentInstallationAdministratorBootstrapContractVersion = InstallationAdministratorBootstrapContractVersionV1
	CurrentInstallationAdministratorBootstrapContractHash    = InstallationAdministratorBootstrapContractHashV1
	InstallationAdministratorRoleKey                         = "tenant_admin"
)

// InstallationAdministratorBootstrapRequest is accepted only by the embedded
// module. The host derives TenantID from Runtime's installation authority;
// no browser, Handler, or serialized request can select it or the fixed role.
type InstallationAdministratorBootstrapRequest struct {
	ContractVersion string `json:"-"`
	ContractHash    string `json:"-"`
	InvocationID    string `json:"-"`
	TenantID        string `json:"-"`
	LoginID         string `json:"-"`
	Name            string `json:"-"`
}

type InstallationAdministratorBootstrapReceipt struct {
	ContractVersion     string `json:"-"`
	ContractHash        string `json:"-"`
	ReceiptID           string `json:"-"`
	InvocationID        string `json:"-"`
	TenantID            string `json:"-"`
	UserID              string `json:"-"`
	LoginID             string `json:"-"`
	RoleKey             string `json:"-"`
	Replayed            bool   `json:"-"`
	CredentialClaimed   bool   `json:"-"`
	CredentialDelivered bool   `json:"-"`
}

type InstallationAdministratorBootstrapCompletion struct {
	TenantID  string                                    `json:"-"`
	ReceiptID string                                    `json:"-"`
	Outcome   TenantIdentityBootstrapTransactionOutcome `json:"-"`
}

type InstallationAdministratorCredentialClaim struct {
	TenantID  string `json:"-"`
	ReceiptID string `json:"-"`
}

type InstallationAdministratorOneTimeCredential struct {
	LoginID            string `json:"-"`
	InitialPassword    string `json:"-"`
	MustChangePassword bool   `json:"-"`
}

type InstallationAdministratorCredentialDeliveryAcknowledgment struct {
	TenantID  string `json:"-"`
	ReceiptID string `json:"-"`
}

// InstallationAdministratorBootstrapV1 is a startup-only, fixed-purpose
// capability. It is absent from HTTP and the deployment-neutral Binding.
type InstallationAdministratorBootstrapV1 interface {
	BootstrapInstallationAdministratorV1(context.Context, InstallationAdministratorBootstrapRequest, Transaction) (InstallationAdministratorBootstrapReceipt, error)
	CompleteInstallationAdministratorBootstrapV1(context.Context, InstallationAdministratorBootstrapCompletion) error
	ClaimInstallationAdministratorCredentialV1(context.Context, InstallationAdministratorCredentialClaim) (InstallationAdministratorOneTimeCredential, error)
	AcknowledgeInstallationAdministratorCredentialDeliveryV1(context.Context, InstallationAdministratorCredentialDeliveryAcknowledgment) error
}
