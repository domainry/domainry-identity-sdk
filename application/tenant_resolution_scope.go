package application

import (
	"context"
	"sync"

	identity "github.com/domainry/domainry-identity-sdk"
)

type tenantResolutionScopeKey struct{}
type tenantResolutionKey struct {
	binding *binding
	input   identity.TenantID
}
type tenantResolutionScope struct {
	mu     sync.Mutex
	closed bool
	values map[tenantResolutionKey]identity.TenantID
}

// BeginTenantResolutionScope reuses successful installation/catalog reads
// only inside one synchronous host-owned evaluation. End before executing an
// operation or waiting on external IO. It never changes token/session checks.
func BeginTenantResolutionScope(ctx context.Context) (context.Context, func()) {
	memo := &tenantResolutionScope{values: map[tenantResolutionKey]identity.TenantID{}}
	return context.WithValue(ctx, tenantResolutionScopeKey{}, memo), func() {
		memo.mu.Lock()
		defer memo.mu.Unlock()
		memo.closed, memo.values = true, nil
	}
}

// BeginTenantReadScope also verifies each reused installation at the end of
// a read-only evaluation. No data may be released when finish reports a change.
func BeginTenantReadScope(ctx context.Context) (context.Context, func() error) {
	ctx, _ = BeginTenantResolutionScope(ctx)
	memo := ctx.Value(tenantResolutionScopeKey{}).(*tenantResolutionScope)
	return ctx, func() error {
		memo.mu.Lock()
		if memo.closed {
			memo.mu.Unlock()
			return nil
		}
		values := memo.values
		memo.closed, memo.values = true, nil
		memo.mu.Unlock()
		if err := ctx.Err(); err != nil {
			return err
		}
		for key, previous := range values {
			fresh, err := key.binding.resolver.ResolveTenant(ctx, key.input)
			if err != nil || !fresh.Valid() || fresh != previous {
				return scopeError(identity.ErrorClassForbidden, "auth.invalid_credentials")
			}
		}
		return ctx.Err()
	}
}

func (value *binding) scopedTenantResolution(ctx context.Context, input identity.TenantID) (identity.TenantID, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	memo, _ := ctx.Value(tenantResolutionScopeKey{}).(*tenantResolutionScope)
	if memo == nil {
		return value.resolver.ResolveTenant(ctx, input)
	}
	memo.mu.Lock()
	defer memo.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if memo.closed {
		return value.resolver.ResolveTenant(ctx, input)
	}
	key := tenantResolutionKey{binding: value, input: input}
	if resolved, found := memo.values[key]; found {
		return resolved, nil
	}
	resolved, err := value.resolver.ResolveTenant(ctx, input)
	if err == nil && resolved.Valid() && len(memo.values) < 128 {
		memo.values[key] = resolved
	}
	return resolved, err
}
