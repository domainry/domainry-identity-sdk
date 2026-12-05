package application

import (
	"context"
	"errors"
	"testing"

	identity "github.com/domainry/domainry-identity-sdk"
)

type countedTenantResolver struct {
	calls  int
	denied bool
}

func (r *countedTenantResolver) ResolveTenant(_ context.Context, input identity.TenantID) (identity.TenantID, error) {
	r.calls++
	if r.denied {
		return "", errors.New("tenant unavailable")
	}
	return input, nil
}

func TestTenantResolutionScopeIsBoundedToBindingTenantAndLifetime(t *testing.T) {
	r := &countedTenantResolver{}
	b := &binding{resolver: r}
	ctx, end := BeginTenantResolutionScope(t.Context())
	for i := 0; i < 48; i++ {
		if _, err := b.resolveTenant(ctx, "tenant-1"); err != nil {
			t.Fatal(err)
		}
	}
	if r.calls != 1 {
		t.Fatal("repeated installation IO", r.calls)
	}
	if _, err := b.resolveTenant(ctx, "tenant-2"); err != nil || r.calls != 2 {
		t.Fatal("cache crossed tenants", err, r.calls)
	}
	other := &binding{resolver: r}
	if _, err := other.resolveTenant(ctx, "tenant-1"); err != nil || r.calls != 3 {
		t.Fatal("cache crossed bindings", err, r.calls)
	}
	end()
	r.denied = true
	for _, check := range []context.Context{ctx, t.Context()} {
		if _, err := b.resolveTenant(check, "tenant-1"); err == nil {
			t.Fatal("closed scope hid disabled installation")
		}
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := b.scopedTenantResolution(cancelled, "tenant-1"); !errors.Is(err, context.Canceled) {
		t.Fatal("scope hid cancellation", err)
	}
}

func TestTenantReadScopeRejectsInstallationDisabledDuringRead(t *testing.T) {
	for _, revoked := range []bool{false, true} {
		r := &countedTenantResolver{}
		b := &binding{resolver: r}
		ctx, finish := BeginTenantReadScope(t.Context())
		for i := 0; i < 48; i++ {
			if _, err := b.resolveTenant(ctx, "tenant-1"); err != nil {
				t.Fatal(err)
			}
		}
		r.denied = revoked
		if err := finish(); (err != nil) != revoked || r.calls != 2 {
			t.Fatal("installation was not freshly checked before release", revoked, r.calls, err)
		}
		_, _ = b.resolveTenant(ctx, "tenant-1")
		if r.calls != 3 {
			t.Fatal("read scope survived its finish boundary")
		}
	}
}
