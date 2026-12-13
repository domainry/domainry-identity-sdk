package remote

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/domainry/domainry-foundation/telemetry"
	identity "github.com/domainry/domainry-identity-sdk"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/propagation"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
)

func TestRemoteClientRetriesOnlyReplaySafeRequests(t *testing.T) {
	var reads atomic.Int32
	var logins atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/health" {
			if reads.Add(1) == 1 {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			_, _ = w.Write([]byte(`{"status":"ok"}`))
			return
		}
		if r.URL.Path == "/auth/login" {
			logins.Add(1)
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(server.Close)
	client, err := newClient(Config{
		Endpoint: server.URL, TenantID: "tenant-a", Audience: "runtime-app", HTTPClient: server.Client(),
		Retry: RetryPolicy{MaxAttempts: 2, InitialBackoff: time.Nanosecond, MaxBackoff: time.Nanosecond},
	})
	if err != nil {
		t.Fatal(err)
	}
	var health map[string]string
	if err := client.doJSON(t.Context(), http.MethodGet, "/health", "", nil, &health); err != nil || health["status"] != "ok" || reads.Load() != 2 {
		t.Fatalf("health=%v reads=%d err=%v", health, reads.Load(), err)
	}
	before := reads.Load()
	_, err = (authentication{client: client}).LoginWithPassword(t.Context(), identity.PasswordLoginRequest{TenantID: "tenant-a", Login: "admin@example.com", Password: "password"})
	if err == nil || reads.Load() != before || logins.Load() != 1 {
		t.Fatalf("login err=%v logins=%d unrelated reads=%d", err, logins.Load(), reads.Load())
	}
}

func TestRemoteClientCircuitBreakerUsesOneRecoveryProbe(t *testing.T) {
	clock := &resilienceClock{now: time.Date(2026, 8, 27, 1, 0, 0, 0, time.UTC)}
	var calls atomic.Int32
	var available atomic.Bool
	transport := roundTripFunc(func(request *http.Request) (*http.Response, error) {
		calls.Add(1)
		if !available.Load() {
			return nil, errors.New("identity unavailable")
		}
		return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: http.NoBody, Request: request}, nil
	})
	client, err := newClient(Config{
		Endpoint: "https://identity.example.com", TenantID: "tenant-a", Audience: "runtime-app", HTTPClient: &http.Client{Transport: transport}, Clock: clock,
		Retry: RetryPolicy{MaxAttempts: 1}, CircuitBreaker: CircuitBreakerPolicy{FailureThreshold: 2, OpenDuration: time.Minute},
	})
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := client.doJSON(t.Context(), http.MethodGet, "/health", "", nil, nil); err == nil {
			t.Fatal("unavailable request succeeded")
		}
	}
	err = client.doJSON(t.Context(), http.MethodGet, "/health", "", nil, nil)
	var sdkError *identity.Error
	if !errors.As(err, &sdkError) || sdkError.Code != "identity.circuit_open" || calls.Load() != 2 {
		t.Fatalf("open circuit err=%#v calls=%d", err, calls.Load())
	}
	clock.Advance(time.Minute + time.Second)
	available.Store(true)
	if err := client.doJSON(t.Context(), http.MethodGet, "/health", "", nil, nil); err != nil || calls.Load() != 3 {
		t.Fatalf("recovery probe err=%v calls=%d", err, calls.Load())
	}
}

func TestRemoteProviderOutageKeepsSharedIdentityAvailable(t *testing.T) {
	var identityUnavailable atomic.Bool
	client := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/auth/providers/oidc/callback" {
			code := "auth.provider_unavailable"
			if identityUnavailable.Load() {
				code = "identity.service_unavailable"
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"code":"` + code + `"}`))
			return
		}
		if r.URL.Path != "/health" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	}))
	observeCallbackFailure := func(expected string) {
		t.Helper()
		_, err := client.completeFederatedLogin(t.Context(), "oidc", url.Values{"state": {"test-state"}})
		var failure *identity.Error
		if !errors.As(err, &failure) || failure.Class != identity.ErrorClassUnavailable || failure.Code != expected {
			t.Fatalf("callback failure did not preserve %s: %v", expected, err)
		}
	}
	for range 6 {
		observeCallbackFailure("auth.provider_unavailable")
	}
	var health map[string]string
	if err := client.doJSON(t.Context(), http.MethodGet, "/health", "", nil, &health); err != nil || health["status"] != "ok" {
		t.Fatal("provider outage blocked another Identity operation")
	}
	identityUnavailable.Store(true)
	for range 5 {
		observeCallbackFailure("identity.service_unavailable")
	}
	observeCallbackFailure("identity.circuit_open")
}

func TestRemoteClientPropagatesSafeContextHeaders(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get(telemetry.RequestIDHeader) != "4bf92f3577b34da6a3ce929d0e0e4736" || r.Header.Get("traceparent") == "" || r.Header.Get("X-Correlation-ID") != "" {
			t.Fatalf("trace headers=%v", r.Header)
		}
		if r.Header.Get("Authorization") != "Bearer access-token" || r.Header.Get("X-Tenant-ID") != "tenant-a" || r.Header.Get("Cookie") != "" {
			t.Fatalf("protected headers=%v", r.Header)
		}
		_, _ = w.Write([]byte(`{"session_id":"session-1","tenant_id":"tenant-a","subject_id":"user-1","authorization_revision":"revision-1","user":{"user_id":"user-1"}}`))
	}))
	t.Cleanup(server.Close)
	client, err := newClient(Config{Endpoint: server.URL, TenantID: "tenant-a", Audience: "runtime-app", HTTPClient: server.Client()})
	if err != nil {
		t.Fatal(err)
	}
	recorder := tracetest.NewSpanRecorder()
	provider := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(recorder))
	previousProvider := otel.GetTracerProvider()
	previousPropagator := otel.GetTextMapPropagator()
	otel.SetTracerProvider(provider)
	otel.SetTextMapPropagator(propagation.TraceContext{})
	t.Cleanup(func() {
		_ = provider.Shutdown(context.Background())
		otel.SetTracerProvider(previousProvider)
		otel.SetTextMapPropagator(previousPropagator)
	})
	headers := http.Header{}
	headers.Set("traceparent", "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
	parent := otel.GetTextMapPropagator().Extract(t.Context(), propagation.HeaderCarrier(headers))
	session, err := (authentication{client: client}).CurrentSession(parent, identity.CurrentSessionRequest{AccessToken: "access-token"})
	if err != nil || session.SubjectID != "user-1" {
		t.Fatalf("session=%+v err=%v", session, err)
	}
	spans := recorder.Ended()
	if len(spans) != 1 {
		t.Fatalf("remote spans=%d", len(spans))
	}
	attributes := map[string]any{}
	for _, pair := range spans[0].Attributes() {
		attributes[string(pair.Key)] = pair.Value.AsInterface()
	}
	if attributes["domainry.span.kind"] != "dependency" || attributes["domainry.dependency.kind"] != "remote_sdk" || attributes["domainry.operation.key"] != "identity.remote" {
		t.Fatalf("remote SDK classification=%v", attributes)
	}
}

func TestRemoteClientEnforcesTotalRequestTimeout(t *testing.T) {
	transport := roundTripFunc(func(request *http.Request) (*http.Response, error) {
		<-request.Context().Done()
		return nil, request.Context().Err()
	})
	client, err := newClient(Config{
		Endpoint: "https://identity.example.com", HTTPClient: &http.Client{Transport: transport}, RequestTimeout: 5 * time.Millisecond,
		Retry: RetryPolicy{MaxAttempts: 1},
	})
	if err != nil {
		t.Fatal(err)
	}
	started := time.Now()
	err = client.doJSON(t.Context(), http.MethodGet, "/health", "", nil, nil)
	if err == nil || time.Since(started) > time.Second {
		t.Fatalf("timeout err=%v elapsed=%s", err, time.Since(started))
	}
}

type resilienceClock struct {
	mu  sync.Mutex
	now time.Time
}

func (clock *resilienceClock) Now() time.Time {
	clock.mu.Lock()
	defer clock.mu.Unlock()
	return clock.now
}

func (clock *resilienceClock) Advance(duration time.Duration) {
	clock.mu.Lock()
	clock.now = clock.now.Add(duration)
	clock.mu.Unlock()
}
