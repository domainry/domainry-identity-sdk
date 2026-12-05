package modulehost

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
)

func TestTenantProvisioningPasswordNeverEntersSerializedContract(t *testing.T) {
	raw, err := json.Marshal(TenantIdentityProvisionRequest{
		TenantID: "tenant-primary", AdminLoginID: "admin@example.test", AdminName: "Admin", InitialPassword: "Secret1!Bootstrap",
	})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "Secret1!Bootstrap") || strings.Contains(string(raw), "initial_password") {
		t.Fatalf("bootstrap password escaped in serialized request: %s", raw)
	}
}

func TestTenantIdentityBootstrapIsNonHTTPAndCredentialNeverSerializes(t *testing.T) {
	requestJSON, err := json.Marshal(TenantIdentityBootstrapRequest{
		ContractVersion: TenantIdentityBootstrapContractVersion,
		ContractHash:    TenantIdentityBootstrapContractHash,
		InvocationID:    "invocation", TenantID: "tenant", CompanyID: "company",
		CompanyCode: "COMPANY", CompanyName: "Company", InitialAdminUserID: "user",
		InitialAdminLoginID: "admin@example.test", InitialAdminName: "Admin", InitialAdminPassword: "domainry!123",
	})
	if err != nil {
		t.Fatal(err)
	}
	if string(requestJSON) != "{}" {
		t.Fatalf("trusted bootstrap command became serializable: %s", requestJSON)
	}
	credentialJSON, err := json.Marshal(TenantIdentityBootstrapOneTimeCredential{
		LoginID: "admin@example.test", InitialPassword: "NeverPersist1!", MustChangePassword: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if string(credentialJSON) != "{}" || strings.Contains(string(credentialJSON), "NeverPersist1!") {
		t.Fatalf("one-time credential became serializable: %s", credentialJSON)
	}
	completionJSON, err := json.Marshal(TenantIdentityBootstrapCompletion{
		TenantID: "tenant", ReceiptID: "receipt", Outcome: TenantIdentityBootstrapTransactionRolledBack,
	})
	if err != nil {
		t.Fatal(err)
	}
	if string(completionJSON) != "{}" {
		t.Fatalf("trusted transaction completion became serializable: %s", completionJSON)
	}
}

func TestTenantIdentityBootstrapContractConstantsArePinned(t *testing.T) {
	if TenantIdentityBootstrapContractVersion != "domainry-tenant-identity-bootstrap-v6" {
		t.Fatalf("version=%q", TenantIdentityBootstrapContractVersion)
	}
	if TenantIdentityBootstrapContractHash != "86dd70530da69f6885e43ca6ad2c5a08fb4486aa19a49cd92d57c98cf88fcb33" {
		t.Fatalf("hash=%q", TenantIdentityBootstrapContractHash)
	}
	digest := sha256.Sum256([]byte(TenantIdentityBootstrapContractCanonical))
	if actual := hex.EncodeToString(digest[:]); actual != TenantIdentityBootstrapContractHash {
		t.Fatalf("canonical contract hash=%q", actual)
	}
}
