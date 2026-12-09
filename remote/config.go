package remote

import (
	"net/http"
	"time"

	identity "github.com/domainry/domainry-identity-sdk"
)

type RetryPolicy struct {
	MaxAttempts    int
	InitialBackoff time.Duration
	MaxBackoff     time.Duration
}

type CircuitBreakerPolicy struct {
	FailureThreshold int
	OpenDuration     time.Duration
}

type Config struct {
	Endpoint string

	TenantID           string
	Issuer             string
	Audience           string
	ServiceAccessToken string
	// BrowserApplicationCredential authenticates server-side browser SSO
	// requests for exactly this registered application. It is deliberately
	// separate from ServiceAccessToken so resource services do not acquire an
	// authorization-server capability by configuring unrelated service APIs.
	BrowserApplicationCredential string
	// BrowserApplicationCredentialFile is the preferred production source for
	// the exact application credential. The file is read once during client
	// construction and must not be a symlink or be accessible to other users.
	BrowserApplicationCredentialFile string
	// ApplicationServiceVerifierAccessToken authenticates this application
	// when it verifies an incoming application-service token. Global SaaS
	// applications can use their global service credential here without
	// reusing the Tenant-scoped credential needed by other Identity APIs.
	ApplicationServiceVerifierAccessToken string
	HTTPClient                            *http.Client
	UserAgent                             string
	RequestTimeout                        time.Duration
	Retry                                 RetryPolicy
	CircuitBreaker                        CircuitBreakerPolicy
	Clock                                 identity.Clock
}

func normalizedConfig(config Config) Config {
	if config.RequestTimeout <= 0 {
		config.RequestTimeout = 10 * time.Second
	}
	if config.Retry.MaxAttempts <= 0 {
		config.Retry.MaxAttempts = 2
	}
	if config.Retry.InitialBackoff <= 0 {
		config.Retry.InitialBackoff = 50 * time.Millisecond
	}
	if config.Retry.MaxBackoff <= 0 {
		config.Retry.MaxBackoff = 500 * time.Millisecond
	}
	if config.Retry.MaxBackoff < config.Retry.InitialBackoff {
		config.Retry.MaxBackoff = config.Retry.InitialBackoff
	}
	if config.CircuitBreaker.FailureThreshold <= 0 {
		config.CircuitBreaker.FailureThreshold = 5
	}
	if config.CircuitBreaker.OpenDuration <= 0 {
		config.CircuitBreaker.OpenDuration = 5 * time.Second
	}
	if config.Clock == nil {
		config.Clock = remoteSystemClock{}
	}
	return config
}

type remoteSystemClock struct{}

func (remoteSystemClock) Now() time.Time { return time.Now().UTC() }
