// Package s3client implements a hardened, domain-independent HTTPS S3 protocol
// client supporting path-style and virtual-hosted-style addressing, AWS SigV4
// authentication, TLS 1.3 enforcement, bounded streaming I/O, and conditional
// writes. It intentionally has no dependency on product, provider, or instance
// packages, and never leaks credentials, endpoints, or raw backend diagnostics
// across its error boundary.
package s3client

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// AddressingStyle selects how bucket names are encoded in S3 request URLs.
type AddressingStyle string

const (
	// AddressingPath encodes the bucket in the URL path:
	//   https://<endpoint>/<bucket>/<key>
	AddressingPath AddressingStyle = "path"

	// AddressingVirtualHosted encodes the bucket as a DNS subdomain label:
	//   https://<bucket>.<endpoint>/<key>
	AddressingVirtualHosted AddressingStyle = "virtual-hosted"
)

const (
	defaultRequestTimeout = 30 * time.Second
	emptySHA256Hex        = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
)

var (
	pathBucketPattern          = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$`)
	virtualHostedBucketPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$`)
	regionPattern              = regexp.MustCompile(`^[a-z0-9-]{2,32}$`)
	prefixPattern              = regexp.MustCompile(`^[A-Za-z0-9._/-]{0,128}$`)
)

// Credentials holds SigV4 signing credentials for an S3 client.
type Credentials struct {
	AccessKeyID  string
	SecretKey    string
	SessionToken string
}

// Config configures an S3 protocol client.
type Config struct {
	Endpoint        string
	Bucket          string
	Region          string
	AddressingStyle AddressingStyle
	KeyPrefix       string
	Credentials     Credentials
	TLSConfig       *tls.Config
	RequestTimeout  time.Duration
	// AllowedHosts optionally restricts the final request hostname (lowercase,
	// without port) or exact suffix (".example.com"). When non-empty, requests to
	// any host outside the allowlist fail closed at construction time.
	AllowedHosts []string
	// DialContext optionally overrides transport dialing (for example, to enforce
	// egress IP policies or bind virtual-hosted tests to a local TLS server).
	DialContext func(ctx context.Context, network, addr string) (net.Conn, error)
	Now         func() time.Time
}

// Client is a concurrency-safe S3 HTTPS protocol client.
type Client struct {
	endpoint        *url.URL
	bucket          string
	region          string
	addressingStyle AddressingStyle
	keyPrefix       string
	creds           Credentials
	httpClient      *http.Client
	now             func() time.Time
}

// NormalizeAddressingStyle validates style and defaults empty to AddressingPath.
func NormalizeAddressingStyle(style AddressingStyle) (AddressingStyle, error) {
	switch AddressingStyle(strings.TrimSpace(string(style))) {
	case "", AddressingPath:
		return AddressingPath, nil
	case AddressingVirtualHosted:
		return AddressingVirtualHosted, nil
	default:
		return "", fmt.Errorf("%w: unsupported addressing style %q", ErrInvalidConfig, style)
	}
}

// ValidateBucket checks bucket syntax for the chosen addressing style.
func ValidateBucket(bucket string, style AddressingStyle) error {
	normalized, err := NormalizeAddressingStyle(style)
	if err != nil {
		return err
	}
	if len(bucket) < 3 || len(bucket) > 63 {
		return fmt.Errorf("%w: bucket length must be 3-63 characters", ErrInvalidConfig)
	}
	if net.ParseIP(bucket) != nil {
		return fmt.Errorf("%w: bucket must not be an IP address", ErrInvalidConfig)
	}
	switch normalized {
	case AddressingVirtualHosted:
		if !virtualHostedBucketPattern.MatchString(bucket) {
			return fmt.Errorf("%w: virtual-hosted bucket must be a single lowercase DNS label", ErrInvalidConfig)
		}
	case AddressingPath:
		if !pathBucketPattern.MatchString(bucket) ||
			strings.Contains(bucket, "..") ||
			strings.Contains(bucket, ".-") ||
			strings.Contains(bucket, "-.") {
			return fmt.Errorf("%w: invalid bucket name", ErrInvalidConfig)
		}
	}
	return nil
}

// ValidateRegion checks the S3 signing region syntax.
func ValidateRegion(region string) error {
	if !regionPattern.MatchString(region) {
		return fmt.Errorf("%w: invalid region", ErrInvalidConfig)
	}
	return nil
}

// ValidateKeyPrefix normalizes and validates an optional key prefix.
func ValidateKeyPrefix(prefix string) (string, error) {
	trimmed := strings.Trim(prefix, "/")
	if !prefixPattern.MatchString(trimmed) || strings.Contains(trimmed, "..") || strings.Contains(trimmed, "//") {
		return "", fmt.Errorf("%w: invalid key prefix", ErrInvalidConfig)
	}
	if trimmed != "" {
		for _, seg := range strings.Split(trimmed, "/") {
			if seg == "" || seg == "." || seg == ".." {
				return "", fmt.Errorf("%w: invalid key prefix segment", ErrInvalidConfig)
			}
		}
	}
	return trimmed, nil
}

// ValidateEndpoint parses and validates an HTTPS S3 endpoint for the given
// addressing style and bucket.
func ValidateEndpoint(rawEndpoint, bucket string, style AddressingStyle) (*url.URL, error) {
	normalized, err := NormalizeAddressingStyle(style)
	if err != nil {
		return nil, err
	}
	if err := ValidateBucket(bucket, normalized); err != nil {
		return nil, err
	}
	trimmed := strings.TrimSpace(rawEndpoint)
	parsed, err := url.Parse(trimmed)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
		return nil, fmt.Errorf("%w: endpoint must be a clean https URL", ErrInvalidConfig)
	}
	hostname := parsed.Hostname()
	if hostname == "" || strings.ContainsAny(hostname, " \t\r\n") {
		return nil, fmt.Errorf("%w: endpoint host is invalid", ErrInvalidConfig)
	}
	if normalized == AddressingVirtualHosted {
		if net.ParseIP(hostname) != nil {
			return nil, fmt.Errorf("%w: virtual-hosted addressing requires a DNS hostname, not an IP address", ErrInvalidConfig)
		}
		if parsed.Path != "" && parsed.Path != "/" {
			return nil, fmt.Errorf("%w: virtual-hosted endpoint must not include a path prefix", ErrInvalidConfig)
		}
		parsed.Path = ""
	}
	return parsed, nil
}

// New validates cfg and constructs a hardened TLS 1.3 S3 Client.
func New(cfg Config) (*Client, error) {
	style, err := NormalizeAddressingStyle(cfg.AddressingStyle)
	if err != nil {
		return nil, err
	}
	endpoint, err := ValidateEndpoint(cfg.Endpoint, cfg.Bucket, style)
	if err != nil {
		return nil, err
	}
	if err := ValidateRegion(cfg.Region); err != nil {
		return nil, err
	}
	prefix, err := ValidateKeyPrefix(cfg.KeyPrefix)
	if err != nil {
		return nil, err
	}
	if err := validateCredentials(cfg.Credentials); err != nil {
		return nil, err
	}

	targetHost := effectiveHostname(endpoint, cfg.Bucket, style)
	if len(cfg.AllowedHosts) > 0 && !hostAllowed(targetHost, cfg.AllowedHosts) {
		return nil, fmt.Errorf("%w: endpoint host is not in allowed_hosts", ErrInvalidConfig)
	}

	var tlsCfg *tls.Config
	if cfg.TLSConfig != nil {
		tlsCfg = cfg.TLSConfig.Clone()
	} else {
		tlsCfg = &tls.Config{}
	}
	if tlsCfg.InsecureSkipVerify {
		return nil, fmt.Errorf("%w: InsecureSkipVerify is forbidden", ErrInvalidConfig)
	}
	if tlsCfg.ServerName != "" && !strings.EqualFold(tlsCfg.ServerName, targetHost) {
		return nil, fmt.Errorf("%w: TLS ServerName must be empty or match the final S3 authority host", ErrInvalidConfig)
	}
	tlsCfg.ServerName = targetHost
	tlsCfg.MinVersion = tls.VersionTLS13

	timeout := cfg.RequestTimeout
	if timeout <= 0 {
		timeout = defaultRequestTimeout
	}

	transport := &http.Transport{
		TLSClientConfig:     tlsCfg,
		MaxIdleConns:        16,
		MaxIdleConnsPerHost: 8,
		IdleConnTimeout:     60 * time.Second,
		ForceAttemptHTTP2:   true,
	}
	if cfg.DialContext != nil {
		transport.DialContext = cfg.DialContext
	} else {
		transport.DialContext = (&net.Dialer{
			Timeout:   15 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext
	}

	httpClient := &http.Client{
		Transport: transport,
		Timeout:   timeout,
		// Never follow redirects so SigV4 credentials cannot leak off-origin.
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	return &Client{
		endpoint:        endpoint,
		bucket:          cfg.Bucket,
		region:          cfg.Region,
		addressingStyle: style,
		keyPrefix:       prefix,
		creds:           cfg.Credentials,
		httpClient:      httpClient,
		now:             nowFn,
	}, nil
}

// AddressingStyle returns the client's active addressing style.
func (c *Client) AddressingStyle() AddressingStyle {
	return c.addressingStyle
}

// ProfileComponents returns non-sensitive canonical storage target components
// (endpoint, bucket, region, addressing style, key prefix) for binding profile
// fingerprinting. Credentials are never included.
func (c *Client) ProfileComponents() []string {
	return []string{
		c.endpoint.String(),
		c.bucket,
		c.region,
		string(c.addressingStyle),
		c.keyPrefix,
	}
}

// KeyPrefix returns the client's normalized key prefix (without leading/trailing '/').
func (c *Client) KeyPrefix() string {
	return c.keyPrefix
}

// WithPrefix joins rel onto the client's configured KeyPrefix.
func (c *Client) WithPrefix(rel string) string {
	rel = strings.TrimLeft(rel, "/")
	if c.keyPrefix == "" {
		return rel
	}
	if rel == "" {
		return c.keyPrefix
	}
	return c.keyPrefix + "/" + rel
}

// ObjectURL constructs the final request URL for key. The returned URL's Host
// is the single source of truth for HTTP Host, TLS SNI, and SigV4 canonical host.
func (c *Client) ObjectURL(key string) (*url.URL, error) {
	if err := validateObjectKey(key); err != nil {
		return nil, err
	}
	u := *c.endpoint
	u.RawQuery = ""
	u.Fragment = ""
	switch c.addressingStyle {
	case AddressingVirtualHosted:
		hostname := u.Hostname()
		port := u.Port()
		host := c.bucket + "." + hostname
		if port != "" {
			host += ":" + port
		}
		u.Host = host
		u.Path = "/" + key
		u.RawPath = ""
	default:
		basePath := strings.TrimRight(u.Path, "/")
		u.Path = basePath + "/" + c.bucket + "/" + key
		u.RawPath = ""
	}
	return &u, nil
}

func validateObjectKey(key string) error {
	if key == "" || strings.HasPrefix(key, "/") || strings.ContainsAny(key, "\x00\r\n\\") {
		return ErrInvalidKey
	}
	for _, seg := range strings.Split(key, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return ErrInvalidKey
		}
	}
	return nil
}

func validateCredentials(creds Credentials) error {
	if strings.TrimSpace(creds.AccessKeyID) == "" || strings.TrimSpace(creds.SecretKey) == "" {
		return fmt.Errorf("%w: access_key_id and secret_key are required", ErrInvalidConfig)
	}
	if strings.ContainsAny(creds.AccessKeyID, "\r\n\x00") ||
		strings.ContainsAny(creds.SecretKey, "\r\n\x00") ||
		strings.ContainsAny(creds.SessionToken, "\r\n\x00") {
		return fmt.Errorf("%w: credentials contain forbidden control characters", ErrInvalidConfig)
	}
	return nil
}

func effectiveHostname(endpoint *url.URL, bucket string, style AddressingStyle) string {
	host := strings.ToLower(endpoint.Hostname())
	if style == AddressingVirtualHosted {
		return strings.ToLower(bucket) + "." + host
	}
	return host
}

func hostAllowed(hostname string, allowlist []string) bool {
	hostname = strings.ToLower(hostname)
	for _, raw := range allowlist {
		entry := strings.ToLower(strings.TrimSpace(raw))
		if entry == "" {
			continue
		}
		if strings.HasPrefix(entry, ".") {
			if strings.HasSuffix(hostname, entry) && len(hostname) > len(entry) {
				return true
			}
			continue
		}
		if hostname == entry {
			return true
		}
	}
	return false
}
