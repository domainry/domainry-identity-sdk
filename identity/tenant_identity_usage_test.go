package identity

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

func TestTenantIdentityUsageContractCarriesNoTenantSelectionOrPII(t *testing.T) {
	request := TenantIdentityUsageRequest{
		ContractVersion: CurrentTenantIdentityUsageContractVersion,
		ContractHash:    CurrentTenantIdentityUsageContractHash,
		AccessToken:     "installation-secret",
		PageSize:        TenantIdentityUsageMaxPageSize,
		Cursor:          "opaque-cursor",
	}
	payload, err := json.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	serialized := strings.ToLower(string(payload))
	for _, forbidden := range []string{"installation-secret", "tenant_id", "tenant_ids", "workspace", "email", "name", "phone", "user"} {
		if strings.Contains(serialized, forbidden) {
			t.Fatalf("serialized usage request contains %q: %s", forbidden, payload)
		}
	}
	if !strings.Contains(serialized, `"contract_hash":"`+CurrentTenantIdentityUsageContractHash+`"`) || !strings.Contains(serialized, `"page_size":100`) || !strings.Contains(serialized, `"cursor":"opaque-cursor"`) {
		t.Fatalf("serialized usage request lost bounded paging: %s", payload)
	}
	requestType := reflect.TypeOf(request)
	for index := 0; index < requestType.NumField(); index++ {
		name := strings.ToLower(requestType.Field(index).Name)
		if strings.Contains(name, "tenant") || strings.Contains(name, "workspace") {
			t.Fatalf("caller request exposes boundary selection field %q", requestType.Field(index).Name)
		}
	}
}

func TestTenantIdentityUsageExactResolveKeepsPhysicalTenantIDOffJSON(t *testing.T) {
	payload, err := json.Marshal(TenantIdentityUsageResolveRequest{
		ContractVersion: CurrentTenantIdentityUsageContractVersion,
		ContractHash:    CurrentTenantIdentityUsageContractHash,
		AccessToken:     "installation-secret",
		TenantCode:      "night-tokyo",
	})
	if err != nil {
		t.Fatal(err)
	}
	serialized := strings.ToLower(string(payload))
	for _, forbidden := range []string{"installation-secret", "night-tokyo", "tenant_code", "tenant_id", "workspace"} {
		if strings.Contains(serialized, forbidden) {
			t.Fatalf("serialized exact usage request contains %q: %s", forbidden, payload)
		}
	}
}

func TestTenantIdentityUsageProjectionContainsOnlyCounts(t *testing.T) {
	payload, err := json.Marshal(TenantIdentityUsagePage{Items: []TenantIdentityUsage{{
		TenantID: "tenant-1",
		Accounts: TenantIdentityAccountCounts{
			ActiveHumanAccounts: 2, ActiveHumanAccountsWithActiveRole: 1,
			DisabledHumanAccounts: 1, ServiceAccounts: 3, AutomationAccounts: 4,
		},
	}}})
	if err != nil {
		t.Fatal(err)
	}
	serialized := strings.ToLower(string(payload))
	for _, forbidden := range []string{"email", "phone", "display_name", "login", "worker", "profile", "billable", "workspace"} {
		if strings.Contains(serialized, forbidden) {
			t.Fatalf("usage projection contains %q: %s", forbidden, payload)
		}
	}
	if !strings.Contains(serialized, `"active_human_accounts_with_active_role":1`) {
		t.Fatalf("usage projection lost distinct active-human role fact: %s", payload)
	}
	if TenantIdentityUsageDefaultPageSize <= 0 || TenantIdentityUsageMaxPageSize < TenantIdentityUsageDefaultPageSize {
		t.Fatalf("invalid usage page bounds default=%d max=%d", TenantIdentityUsageDefaultPageSize, TenantIdentityUsageMaxPageSize)
	}
}

func TestTenantIdentityUsageContractV2HashMatchesCanonicalDescriptor(t *testing.T) {
	actual := fmt.Sprintf("%x", sha256.Sum256([]byte(tenantIdentityUsageCanonicalContractV2)))
	if actual != TenantIdentityUsageContractHashV2 {
		t.Fatalf("Tenant Identity usage contract hash=%q want=%q", TenantIdentityUsageContractHashV2, actual)
	}
}

func TestTenantIdentityUsageContractV3HashMatchesCanonicalDescriptor(t *testing.T) {
	actual := fmt.Sprintf("%x", sha256.Sum256([]byte(tenantIdentityUsageCanonicalContractV3)))
	if actual != TenantIdentityUsageContractHashV3 {
		t.Fatalf("Tenant Identity usage v3 contract hash=%q want=%q", TenantIdentityUsageContractHashV3, actual)
	}
}
