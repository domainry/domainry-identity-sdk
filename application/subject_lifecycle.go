package application

import (
	"context"
	"encoding/json"
	"github.com/domainry/domainry-foundation/requestcontext"
	identity "github.com/domainry/domainry-identity-sdk"
)

func (value *binding) SystemSubjects() identity.SystemSubjects { return systemSubjects{value} }
func (value *applicationServiceBinding) SystemSubjects() identity.SystemSubjects {
	return value.binding.SystemSubjects()
}
func (value *applicationServiceVerificationBinding) SystemSubjects() identity.SystemSubjects {
	return value.binding.SystemSubjects()
}

func (value *binding) BindSubjectLifecyclePersistence() error {
	binder, ok := value.delegate.(identity.SubjectLifecyclePersistenceBinding)
	if !ok {
		return scopeError(identity.ErrorClassUnavailable, "identity.subject_lifecycle_persistence_unavailable")
	}
	return binder.BindSubjectLifecyclePersistence()
}

func (value *applicationServiceBinding) BindSubjectLifecyclePersistence() error {
	return value.binding.BindSubjectLifecyclePersistence()
}

func (value *applicationServiceVerificationBinding) BindSubjectLifecyclePersistence() error {
	return value.binding.BindSubjectLifecyclePersistence()
}

type systemSubjects struct{ binding *binding }

func (value systemSubjects) delegate(ctx context.Context, tenantID string) (identity.SystemSubjects, error) {
	if !identity.TenantID(tenantID).Valid() {
		return nil, scopeError(identity.ErrorClassBadRequest, "identity.tenant_id_invalid")
	}
	if _, err := value.binding.tenant(ctx, identity.TenantID(tenantID)); err != nil {
		return nil, err
	}
	capability, ok := value.binding.delegate.(identity.SystemSubjectBinding)
	if !ok || capability.SystemSubjects() == nil {
		return nil, scopeError(identity.ErrorClassUnavailable, "identity.subject_lifecycle_unavailable")
	}
	return capability.SystemSubjects(), nil
}
func (value systemSubjects) PreviewSubject(ctx context.Context, tenantID, subjectID string) (json.RawMessage, error) {
	delegate, err := value.delegate(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	return delegate.PreviewSubject(requestcontext.WithTenantID(ctx, tenantID), tenantID, subjectID)
}
func (value systemSubjects) ExportSubject(ctx context.Context, tenantID, subjectID string) (json.RawMessage, error) {
	delegate, err := value.delegate(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	return delegate.ExportSubject(requestcontext.WithTenantID(ctx, tenantID), tenantID, subjectID)
}
func (value systemSubjects) EraseSubjectForRequest(ctx context.Context, request identity.SubjectErasureRequest) (json.RawMessage, error) {
	delegate, err := value.delegate(ctx, request.TenantID)
	if err != nil {
		return nil, err
	}
	return delegate.EraseSubjectForRequest(requestcontext.WithTenantID(ctx, request.TenantID), request)
}

var _ identity.SubjectLifecyclePersistenceBinding = (*binding)(nil)
var _ identity.SubjectLifecyclePersistenceBinding = (*applicationServiceBinding)(nil)
var _ identity.SubjectLifecyclePersistenceBinding = (*applicationServiceVerificationBinding)(nil)
