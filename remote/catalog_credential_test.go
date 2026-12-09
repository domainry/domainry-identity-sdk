package remote

import "testing"

func TestCatalogCredentialSeparatesGlobalBrowserAndTenantServiceApplications(t *testing.T) {
	global := &client{browserApplicationCredential: "browser-credential", serviceAccessToken: "service-credential"}
	if credential := global.catalogCredential(); credential != "browser-credential" {
		t.Fatalf("global credential=%q", credential)
	}
	tenant := &client{tenantID: "tenant-a", browserApplicationCredential: "browser-credential", serviceAccessToken: "service-credential"}
	if credential := tenant.catalogCredential(); credential != "service-credential" {
		t.Fatalf("tenant credential=%q", credential)
	}
}
