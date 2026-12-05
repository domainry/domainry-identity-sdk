package application

import (
	"context"
	"errors"
	"sync"
	"testing"

	identity "github.com/domainry/domainry-identity-sdk"
)

type catalogResolver map[identity.TenantID]identity.TenantID

func (catalog catalogResolver) ResolveTenant(_ context.Context, ref identity.TenantID) (identity.TenantID, error) {
	if id := catalog[ref]; id != "" {
		return id, nil
	}
	return "", errors.New("not active in installation")
}

type tenantTestBinding struct {
	*applicationBindingTestBase
	login  identity.Authentication
	tokens identity.TokenVerifier
}

func (b tenantTestBinding) Authentication() identity.Authentication { return b.login }
func (b tenantTestBinding) Tokens() identity.TokenVerifier          { return b.tokens }

type tenantTestAuthentication struct {
	identity.Authentication
	wrongSession bool
	wrongToken   bool
}

func (a tenantTestAuthentication) LoginWithPassword(_ context.Context, request identity.PasswordLoginRequest) (identity.AuthSession, error) {
	id := request.TenantID
	if a.wrongSession {
		id = "physical-a"
	}
	token := string(id)
	if a.wrongToken {
		token = "physical-a"
	}
	return identity.AuthSession{TenantID: string(id), AccessToken: token}, nil
}

type tenantTestTokens struct{}

func (tenantTestTokens) Verify(_ context.Context, request identity.VerifyTokenRequest) (identity.VerifiedToken, error) {
	return identity.VerifiedToken{TenantID: identity.TenantID(request.AccessToken), Audience: "runtime"}, nil
}

func TestTrustedTenantResolverPreservesBindingAndChecksSessionAndToken(t *testing.T) {
	app := identity.ApplicationRef{TenantID: "physical-a", ApplicationKey: "runtime"}
	catalog := catalogResolver{"public-a": "physical-a", "public-b": "physical-b", "physical-a": "physical-a", "physical-b": "physical-b"}
	delegate := tenantTestBinding{&applicationBindingTestBase{}, tenantTestAuthentication{}, tenantTestTokens{}}
	single, err := Bind(delegate, app)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := single.Authentication().LoginWithPassword(t.Context(), identity.PasswordLoginRequest{TenantID: "physical-b"}); err == nil {
		t.Fatal("single binding accepted B")
	}
	if _, err := single.Authentication().LoginWithPassword(t.Context(), identity.PasswordLoginRequest{}); err != nil {
		t.Fatal("single binding lost default", err)
	}
	multi, err := BindWithTenantResolver(delegate, app, catalog)
	if err != nil {
		t.Fatal(err)
	}
	for _, ref := range []identity.TenantID{"", "unknown", "suspended", "foreign"} {
		_, err := multi.Authentication().LoginWithPassword(t.Context(), identity.PasswordLoginRequest{TenantID: ref})
		var failure *identity.Error
		if !errors.As(err, &failure) || failure.Code != "auth.invalid_credentials" {
			t.Fatalf("%q denial=%v", ref, err)
		}
	}
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Go(func() {
			for ref, expected := range catalog {
				session, err := multi.Authentication().LoginWithPassword(t.Context(), identity.PasswordLoginRequest{TenantID: ref})
				if err != nil || session.TenantID != string(expected) {
					t.Errorf("scope %q failed: %v", ref, err)
				}
			}
		})
	}
	wg.Wait()
	for _, auth := range []tenantTestAuthentication{{wrongSession: true}, {wrongToken: true}} {
		broken, err := BindWithTenantResolver(tenantTestBinding{&applicationBindingTestBase{}, auth, tenantTestTokens{}}, app, catalog)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := broken.Authentication().LoginWithPassword(t.Context(), identity.PasswordLoginRequest{TenantID: "public-b"}); err == nil {
			t.Fatal("accepted mismatched outcome")
		}
	}
	if _, err := multi.Authentication().LoginWithPassword(t.Context(), identity.PasswordLoginRequest{TenantID: "public-b", ApplicationKey: "other"}); err == nil {
		t.Fatal("accepted another application")
	}
	if _, err := multi.Tokens().Verify(t.Context(), identity.VerifyTokenRequest{AccessToken: "foreign"}); err == nil {
		t.Fatal("accepted foreign token")
	}
}
