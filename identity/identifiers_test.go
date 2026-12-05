package identity

import "testing"

func TestTenantBoundaryRejectsHistoricalDefaultPlaceholder(t *testing.T) {
	for _, value := range []string{"default", " DEFAULT ", "Default"} {
		if TenantID(value).Valid() {
			t.Fatalf("tenant placeholder %q is valid", value)
		}
	}
	if !TenantID("tenant-primary").Valid() {
		t.Fatal("explicit initialized tenant boundary are invalid")
	}
}
