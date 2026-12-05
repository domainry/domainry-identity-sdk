package contracttest_test

import (
	"encoding/json"
	"strings"
	"testing"

	identity "github.com/domainry/domainry-identity-sdk"
)

func TestPublicIdentityScopesSerializeOnlyTenant(t *testing.T) {
	for _, value := range []any{
		identity.ApplicationRef{TenantID: "tenant-a", ApplicationKey: "app"},
		identity.ApplicationScope{TenantID: "tenant-a", ApplicationKey: "app"},
		identity.AuthSession{TenantID: "tenant-a"},
		identity.VerifiedToken{TenantID: "tenant-a"},
		identity.Subject{TenantID: "tenant-a"},
		identity.PasswordLoginRequest{TenantID: "tenant-a"},
	} {
		raw, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(raw), "workspace") || !strings.Contains(string(raw), `"tenant_id":"tenant-a"`) {
			t.Fatalf("scope JSON=%s", raw)
		}
	}
}
