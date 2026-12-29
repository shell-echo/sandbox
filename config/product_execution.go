package config

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

const (
	defaultProductExecRequestTimeoutSeconds = 6
	maxProductExecRequestTimeoutSeconds     = 10
	maxProductExecPostgresTimeoutSeconds    = 5
	defaultProductExecPollIntervalMillis    = 250
	minProductExecPollIntervalMillis        = 25
	maxProductExecPollIntervalMillis        = 5000
	defaultProductExecWorkerLeaseSeconds    = 45
	minProductExecWorkerLeaseSeconds        = 35
	maxProductExecWorkerLeaseSeconds        = 60
	defaultProductExecRetryBaseMillis       = 100
	minProductExecRetryBaseMillis           = 10
	maxProductExecRetryBaseMillis           = 5000
	defaultProductExecMaxAttempts           = 10
	maxProductExecMaxAttempts               = 50
	defaultProductExecBatchSize             = 1

	minProductCodingCPUMillis      int64 = 100
	maxProductCodingCPUMillis      int64 = 16_000
	minProductCodingMemoryBytes    int64 = 64 << 20
	maxProductCodingMemoryBytes    int64 = 32 << 30
	minProductCodingEphemeralBytes int64 = 64 << 20
	maxProductCodingEphemeralBytes int64 = 64 << 30
	minProductCodingPIDsLimit      int64 = 16
	maxProductCodingPIDsLimit      int64 = 4096
)

var (
	providerExecutionHex40Pattern    = regexp.MustCompile(`^[0-9a-f]{40}$`)
	providerExecutionAudiencePattern = regexp.MustCompile(`^urn:shell-echo:sandbox:provider-instance:[A-Za-z0-9._:-]{1,200}$`)
	providerExecutionKeyIDPattern    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)
	providerExecutionSubjectPattern  = regexp.MustCompile(`^[!-~]{1,200}$`)
)

// ProductProviderCodingProfileConfig defines the single pinned Coding Primary
// Slot Profile wired for opt-in production Product execution (Batch 5).
type ProductProviderCodingProfileConfig struct {
	ProductProfileID       string `mapstructure:"product_profile_id"`
	RuntimeProfileID       string `mapstructure:"runtime_profile_id"`
	ImageReference         string `mapstructure:"image_reference"`
	ImageDigest            string `mapstructure:"image_digest"`
	Architecture           string `mapstructure:"architecture"`
	CPUMillis              int64  `mapstructure:"cpu_millis"`
	MemoryBytes            int64  `mapstructure:"memory_bytes"`
	EphemeralBytes         int64  `mapstructure:"ephemeral_bytes"`
	PIDsLimit              int64  `mapstructure:"pids_limit"`
	BaseRevisionID         string `mapstructure:"base_revision_id"`
	BaseRevisionDigest     string `mapstructure:"base_revision_digest"`
	PolicyDigest           string `mapstructure:"policy_digest"`
	NetworkPolicyReference string `mapstructure:"network_policy_reference"`
}

func (c ProductProviderCodingProfileConfig) isZero() bool {
	return c == (ProductProviderCodingProfileConfig{})
}

func (c ProductProviderCodingProfileConfig) validate() error {
	if !providerProfileIDPattern.MatchString(c.ProductProfileID) {
		return errors.New("product_process.provider_execution.coding_profile.product_profile_id is invalid")
	}
	if c.RuntimeProfileID != ProviderCodingShellRuntimeProfileID {
		return fmt.Errorf("product_process.provider_execution.coding_profile.runtime_profile_id must be %q", ProviderCodingShellRuntimeProfileID)
	}
	if !providerSHA256Pattern.MatchString(c.ImageDigest) {
		return errors.New("product_process.provider_execution.coding_profile.image_digest must be a sha256 digest")
	}
	if strings.Count(c.ImageReference, "@") != 1 || !strings.HasSuffix(c.ImageReference, "@"+c.ImageDigest) ||
		!providerPinnedImagePattern.MatchString(c.ImageReference) {
		return errors.New("product_process.provider_execution.coding_profile.image_reference must be digest-pinned to image_digest")
	}
	if c.Architecture != "amd64" && c.Architecture != "arm64" {
		return errors.New("product_process.provider_execution.coding_profile.architecture must be amd64 or arm64")
	}
	if c.CPUMillis < minProductCodingCPUMillis || c.CPUMillis > maxProductCodingCPUMillis {
		return errors.New("product_process.provider_execution.coding_profile.cpu_millis is out of bounds")
	}
	if c.MemoryBytes < minProductCodingMemoryBytes || c.MemoryBytes > maxProductCodingMemoryBytes {
		return errors.New("product_process.provider_execution.coding_profile.memory_bytes is out of bounds")
	}
	if c.EphemeralBytes < minProductCodingEphemeralBytes || c.EphemeralBytes > maxProductCodingEphemeralBytes {
		return errors.New("product_process.provider_execution.coding_profile.ephemeral_bytes is out of bounds")
	}
	if c.PIDsLimit < minProductCodingPIDsLimit || c.PIDsLimit > maxProductCodingPIDsLimit {
		return errors.New("product_process.provider_execution.coding_profile.pids_limit is out of bounds")
	}
	if !providerProfileIDPattern.MatchString(c.BaseRevisionID) {
		return errors.New("product_process.provider_execution.coding_profile.base_revision_id is invalid")
	}
	if !providerSHA256Pattern.MatchString(c.BaseRevisionDigest) {
		return errors.New("product_process.provider_execution.coding_profile.base_revision_digest must be a sha256 digest")
	}
	if !providerSHA256Pattern.MatchString(c.PolicyDigest) {
		return errors.New("product_process.provider_execution.coding_profile.policy_digest must be a sha256 digest")
	}
	if c.NetworkPolicyReference != "" && !providerProfileIDPattern.MatchString(c.NetworkPolicyReference) {
		return errors.New("product_process.provider_execution.coding_profile.network_policy_reference is invalid")
	}
	return nil
}

// ProductProviderExecutionConfig configures opt-in production Product->Provider
// Coding Workspace execution on schema v2. Zero-valued by default so disabled
// configurations remain completely inert.
type ProductProviderExecutionConfig struct {
	Enabled               bool                               `mapstructure:"enabled"`
	Origin                string                             `mapstructure:"origin"`
	ExpectedServerName    string                             `mapstructure:"expected_server_name"`
	CABundleBindingID     string                             `mapstructure:"ca_bundle_binding_id"`
	ClientCertBindingID   string                             `mapstructure:"client_certificate_binding_id"`
	ClientKeyBindingID    string                             `mapstructure:"client_private_key_binding_id"`
	SigningKeyBindingID   string                             `mapstructure:"signing_key_binding_id"`
	ProviderResolutionID  string                             `mapstructure:"provider_resolution_id"`
	ExpectedRevisionID    string                             `mapstructure:"expected_revision_id"`
	ExpectedTree          string                             `mapstructure:"expected_tree"`
	Issuer                string                             `mapstructure:"issuer"`
	Subject               string                             `mapstructure:"subject"`
	Audience              string                             `mapstructure:"audience"`
	KeyID                 string                             `mapstructure:"key_id"`
	RequestTimeoutSeconds int                                `mapstructure:"request_timeout_seconds"`
	PollIntervalMillis    int                                `mapstructure:"poll_interval_millis"`
	WorkerLeaseSeconds    int                                `mapstructure:"worker_lease_seconds"`
	WorkerRetryBaseMillis int                                `mapstructure:"worker_retry_base_millis"`
	WorkerMaxAttempts     int                                `mapstructure:"worker_max_attempts"`
	WorkerBatchSize       int                                `mapstructure:"worker_batch_size"`
	CodingProfile         ProductProviderCodingProfileConfig `mapstructure:"coding_profile"`
}

func (c ProductProviderExecutionConfig) isZero() bool {
	return !c.Enabled && c.Origin == "" && c.ExpectedServerName == "" &&
		c.CABundleBindingID == "" && c.ClientCertBindingID == "" &&
		c.ClientKeyBindingID == "" && c.SigningKeyBindingID == "" &&
		c.ProviderResolutionID == "" && c.ExpectedRevisionID == "" && c.ExpectedTree == "" &&
		c.Issuer == "" && c.Subject == "" && c.Audience == "" && c.KeyID == "" &&
		c.RequestTimeoutSeconds == 0 && c.PollIntervalMillis == 0 &&
		c.WorkerLeaseSeconds == 0 && c.WorkerRetryBaseMillis == 0 &&
		c.WorkerMaxAttempts == 0 && c.WorkerBatchSize == 0 && c.CodingProfile.isZero()
}

func (c ProductProviderExecutionConfig) EffectiveRequestTimeoutSeconds() int {
	if c.RequestTimeoutSeconds == 0 {
		return defaultProductExecRequestTimeoutSeconds
	}
	return c.RequestTimeoutSeconds
}

func (c ProductProviderExecutionConfig) EffectivePollIntervalMillis() int {
	if c.PollIntervalMillis == 0 {
		return defaultProductExecPollIntervalMillis
	}
	return c.PollIntervalMillis
}

func (c ProductProviderExecutionConfig) EffectiveWorkerLeaseSeconds() int {
	if c.WorkerLeaseSeconds == 0 {
		return defaultProductExecWorkerLeaseSeconds
	}
	return c.WorkerLeaseSeconds
}

func (c ProductProviderExecutionConfig) EffectiveWorkerRetryBaseMillis() int {
	if c.WorkerRetryBaseMillis == 0 {
		return defaultProductExecRetryBaseMillis
	}
	return c.WorkerRetryBaseMillis
}

func (c ProductProviderExecutionConfig) EffectiveWorkerMaxAttempts() int {
	if c.WorkerMaxAttempts == 0 {
		return defaultProductExecMaxAttempts
	}
	return c.WorkerMaxAttempts
}

func (c ProductProviderExecutionConfig) EffectiveWorkerBatchSize() int {
	if c.WorkerBatchSize == 0 {
		return defaultProductExecBatchSize
	}
	return c.WorkerBatchSize
}

func (c ProductProviderExecutionConfig) validate(postgresOpTimeoutSeconds int) error {
	if !c.Enabled {
		if !c.isZero() {
			return errors.New("product_process.provider_execution fields require provider_execution.enabled=true")
		}
		return nil
	}
	if !validCanonicalHTTPSOrigin(c.Origin) {
		return errors.New("product_process.provider_execution.origin must be a canonical https origin without path, query, fragment, or userinfo")
	}
	if !validProductServerName(c.ExpectedServerName) {
		return errors.New("product_process.provider_execution.expected_server_name is invalid")
	}
	if !providerProfileIDPattern.MatchString(c.ProviderResolutionID) {
		return errors.New("product_process.provider_execution.provider_resolution_id is invalid")
	}
	if !providerExecutionHex40Pattern.MatchString(c.ExpectedRevisionID) || !providerExecutionHex40Pattern.MatchString(c.ExpectedTree) {
		return errors.New("product_process.provider_execution.expected_revision_id and expected_tree must be 40-character lowercase hex digests")
	}
	if !validProductIdentityIssuer(c.Issuer) || len(c.Issuer) > 200 {
		return errors.New("product_process.provider_execution.issuer must be a canonical https URI up to 200 characters")
	}
	if !providerExecutionSubjectPattern.MatchString(c.Subject) || !validProductIdentityURI(c.Subject) {
		return errors.New("product_process.provider_execution.subject must be a canonical URI up to 200 characters")
	}
	if !providerExecutionAudiencePattern.MatchString(c.Audience) {
		return errors.New("product_process.provider_execution.audience must match Provider instance URN format")
	}
	if !providerExecutionKeyIDPattern.MatchString(c.KeyID) {
		return errors.New("product_process.provider_execution.key_id is invalid")
	}
	if c.CABundleBindingID == "" || c.ClientCertBindingID == "" || c.ClientKeyBindingID == "" || c.SigningKeyBindingID == "" {
		return errors.New("product_process.provider_execution requires explicit CA, client certificate, client key, and signing key binding IDs")
	}
	if postgresOpTimeoutSeconds < 1 || postgresOpTimeoutSeconds > maxProductExecPostgresTimeoutSeconds {
		return errors.New("product_process.postgres.operation_timeout_seconds must be between 1 and 5 when provider_execution is enabled")
	}
	reqTimeout := c.EffectiveRequestTimeoutSeconds()
	if reqTimeout < 1 || reqTimeout > maxProductExecRequestTimeoutSeconds {
		return errors.New("product_process.provider_execution.request_timeout_seconds must be between 1 and 10")
	}
	pollMs := c.EffectivePollIntervalMillis()
	if pollMs < minProductExecPollIntervalMillis || pollMs > maxProductExecPollIntervalMillis {
		return errors.New("product_process.provider_execution.poll_interval_millis must be between 25 and 5000")
	}
	leaseSec := c.EffectiveWorkerLeaseSeconds()
	if leaseSec < minProductExecWorkerLeaseSeconds || leaseSec > maxProductExecWorkerLeaseSeconds {
		return errors.New("product_process.provider_execution.worker_lease_seconds must be between 35 and 60")
	}
	minRequiredLease := 4*reqTimeout + 2*postgresOpTimeoutSeconds + 5
	if leaseSec < minRequiredLease {
		return fmt.Errorf("product_process.provider_execution.worker_lease_seconds (%d) must be at least 4*request_timeout + 2*postgres.operation_timeout + 5 (%d)", leaseSec, minRequiredLease)
	}
	retryBaseMs := c.EffectiveWorkerRetryBaseMillis()
	if retryBaseMs < minProductExecRetryBaseMillis || retryBaseMs > maxProductExecRetryBaseMillis {
		return errors.New("product_process.provider_execution.worker_retry_base_millis must be between 10 and 5000")
	}
	maxAttempts := c.EffectiveWorkerMaxAttempts()
	if maxAttempts < 1 || maxAttempts > maxProductExecMaxAttempts {
		return errors.New("product_process.provider_execution.worker_max_attempts must be between 1 and 50")
	}
	batchSize := c.EffectiveWorkerBatchSize()
	if batchSize != 1 {
		return errors.New("product_process.provider_execution.worker_batch_size must be 1")
	}
	return c.CodingProfile.validate()
}

func validCanonicalHTTPSOrigin(value string) bool {
	if value == "" || strings.TrimSpace(value) != value || len(value) > 2048 ||
		strings.ContainsAny(value, "?#\x00\r\n\t ") {
		return false
	}
	parsed, err := url.Parse(value)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" ||
		parsed.User != nil || parsed.Path != "" || parsed.RawPath != "" ||
		parsed.RawQuery != "" || parsed.Fragment != "" || parsed.String() != value {
		return false
	}
	host, portText, err := net.SplitHostPort(parsed.Host)
	if err != nil || host == "" || portText == "" {
		return false
	}
	port, err := strconv.Atoi(portText)
	return err == nil && port >= 1 && port <= 65535 && strconv.Itoa(port) == portText
}
