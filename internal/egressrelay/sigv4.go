package egressrelay

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
)

var (
	// ErrSessionPolicyDenied indicates an outbound cloud request violates the
	// per-task SigV4 session policy intersection (host, method, or prefix).
	ErrSessionPolicyDenied = errors.New("request denied by cloud session policy intersection")
)

// CloudSTSCredentials holds a short-lived cloud signing key pair (optionally
// accompanied by an STS session token) kept strictly outside the sandbox.
type CloudSTSCredentials struct {
	AccessKeyID     string
	SecretAccessKey string
	SessionToken    string
}

// CloudCredentialProvider loads short-lived signing credentials for one request.
type CloudCredentialProvider interface {
	ID() string
	LoadCredentials(ctx context.Context) (CloudSTSCredentials, error)
}

// StaticCloudCredentials is a simple in-memory CloudCredentialProvider.
type StaticCloudCredentials struct {
	SourceID string
	Creds    CloudSTSCredentials
}

func (s *StaticCloudCredentials) ID() string { return s.SourceID }
func (s *StaticCloudCredentials) LoadCredentials(_ context.Context) (CloudSTSCredentials, error) {
	if s == nil || strings.TrimSpace(s.Creds.AccessKeyID) == "" || strings.TrimSpace(s.Creds.SecretAccessKey) == "" {
		return CloudSTSCredentials{}, fmt.Errorf("%w: incomplete cloud credentials", ErrSecretUnavailable)
	}
	return s.Creds, nil
}

// SigV4SessionPolicy narrows a reusable base cloud role to a single sandbox
// task's exact host, HTTP methods, and object/path prefixes (ADR 0058).
type SigV4SessionPolicy struct {
	AllowedHost         string
	Region              string
	Service             string
	AllowedMethods      []string
	AllowedPathPrefixes []string
}

// Validate checks that the session policy is fail-closed and non-empty.
func (p SigV4SessionPolicy) Validate() error {
	if strings.TrimSpace(p.AllowedHost) == "" || strings.TrimSpace(p.Region) == "" || strings.TrimSpace(p.Service) == "" {
		return fmt.Errorf("%w: sigv4 policy requires allowed_host, region, and service", ErrInvalidRelaySpec)
	}
	if len(p.AllowedMethods) == 0 || len(p.AllowedPathPrefixes) == 0 {
		return fmt.Errorf("%w: sigv4 policy requires non-empty allowed_methods and allowed_path_prefixes", ErrInvalidRelaySpec)
	}
	for _, pref := range p.AllowedPathPrefixes {
		if !strings.HasPrefix(pref, "/") || strings.Contains(pref, "..") {
			return fmt.Errorf("%w: invalid sigv4 allowed_path_prefix %q", ErrInvalidRelaySpec, pref)
		}
	}
	return nil
}

// Permits reports whether req satisfies the narrowed task session policy.
func (p SigV4SessionPolicy) Permits(req *http.Request) error {
	if req == nil || req.URL == nil {
		return fmt.Errorf("%w: nil request", ErrSessionPolicyDenied)
	}
	reqHost := strings.ToLower(strings.TrimSpace(req.Host))
	if reqHost == "" {
		reqHost = strings.ToLower(strings.TrimSpace(req.URL.Host))
	}
	if reqHost != strings.ToLower(strings.TrimSpace(p.AllowedHost)) {
		return fmt.Errorf("%w: host %q outside allowed host %q", ErrSessionPolicyDenied, reqHost, p.AllowedHost)
	}
	method := strings.ToUpper(strings.TrimSpace(req.Method))
	methodOK := false
	for _, m := range p.AllowedMethods {
		if strings.ToUpper(strings.TrimSpace(m)) == method {
			methodOK = true
			break
		}
	}
	if !methodOK {
		return fmt.Errorf("%w: method %q denied by session policy", ErrSessionPolicyDenied, method)
	}
	cleanPath := req.URL.Path
	if cleanPath == "" {
		cleanPath = "/"
	}
	if strings.Contains(cleanPath, "..") {
		return fmt.Errorf("%w: path traversal rejected", ErrSessionPolicyDenied)
	}
	prefixOK := false
	for _, pref := range p.AllowedPathPrefixes {
		switch {
		case pref == "/":
			prefixOK = true
		case strings.HasSuffix(pref, "/"):
			prefixOK = strings.HasPrefix(cleanPath, pref)
		default:
			prefixOK = cleanPath == pref || strings.HasPrefix(cleanPath, pref+"/")
		}
		if prefixOK {
			break
		}
	}
	if !prefixOK {
		return fmt.Errorf("%w: path %q outside allowed session prefixes", ErrSessionPolicyDenied, cleanPath)
	}
	return nil
}

// SigV4RequestSigner enforces SigV4SessionPolicy and cryptographically re-signs
// outbound requests (stripping dummy sandbox Authorization/X-Amz-* headers)
// using AWS4-HMAC-SHA256.
type SigV4RequestSigner struct {
	policy SigV4SessionPolicy
	creds  CloudCredentialProvider
	now    func() time.Time
}

// NewSigV4RequestSigner validates policy and creds and returns a signer.
func NewSigV4RequestSigner(policy SigV4SessionPolicy, creds CloudCredentialProvider, now func() time.Time) (*SigV4RequestSigner, error) {
	if err := policy.Validate(); err != nil {
		return nil, err
	}
	if creds == nil {
		return nil, fmt.Errorf("%w: cloud credential provider is required", ErrInvalidRelaySpec)
	}
	if now == nil {
		now = time.Now
	}
	return &SigV4RequestSigner{policy: policy, creds: creds, now: now}, nil
}

// ReSignRequest validates req against the task session policy, strips any
// placeholder auth headers sent by the sandbox, and signs req in-place with
// real AWS4-HMAC-SHA256 headers.
func (s *SigV4RequestSigner) ReSignRequest(ctx context.Context, req *http.Request, payload []byte) error {
	if err := s.policy.Permits(req); err != nil {
		return err
	}
	creds, err := s.creds.LoadCredentials(ctx)
	if err != nil {
		return err
	}

	// Strip any placeholder signature headers supplied by sandbox SDKs.
	req.Header.Del("Authorization")
	req.Header.Del("X-Amz-Date")
	req.Header.Del("X-Amz-Security-Token")
	req.Header.Del("X-Amz-Content-Sha256")

	ts := s.now().UTC()
	amzDate := ts.Format("20060102T150405Z")
	dateStamp := ts.Format("20060102")

	payloadHashBytes := sha256.Sum256(payload)
	payloadHash := hex.EncodeToString(payloadHashBytes[:])

	host := req.Host
	if host == "" {
		host = req.URL.Host
	}
	req.Header.Set("X-Amz-Date", amzDate)
	req.Header.Set("X-Amz-Content-Sha256", payloadHash)
	if creds.SessionToken != "" {
		req.Header.Set("X-Amz-Security-Token", creds.SessionToken)
	}

	headerMap := map[string]string{
		"host":                 strings.ToLower(strings.TrimSpace(host)),
		"x-amz-content-sha256": payloadHash,
		"x-amz-date":           amzDate,
	}
	if creds.SessionToken != "" {
		headerMap["x-amz-security-token"] = creds.SessionToken
	}
	keys := make([]string, 0, len(headerMap))
	for k := range headerMap {
		keys = append(keys, k)
	}
	slices.Sort(keys)

	var canonHeaders strings.Builder
	for _, k := range keys {
		canonHeaders.WriteString(k)
		canonHeaders.WriteByte(':')
		canonHeaders.WriteString(headerMap[k])
		canonHeaders.WriteByte('\n')
	}
	signedHeaders := strings.Join(keys, ";")

	canonURI := req.URL.EscapedPath()
	if canonURI == "" {
		canonURI = "/"
	}
	canonQuery := canonicalQueryString(req.URL.Query())
	canonRequest := strings.Join([]string{
		strings.ToUpper(req.Method),
		canonURI,
		canonQuery,
		canonHeaders.String(),
		signedHeaders,
		payloadHash,
	}, "\n")

	crSum := sha256.Sum256([]byte(canonRequest))
	scope := fmt.Sprintf("%s/%s/%s/aws4_request", dateStamp, s.policy.Region, s.policy.Service)
	stringToSign := strings.Join([]string{
		"AWS4-HMAC-SHA256",
		amzDate,
		scope,
		hex.EncodeToString(crSum[:]),
	}, "\n")

	kDate := hmacSHA256([]byte("AWS4"+creds.SecretAccessKey), dateStamp)
	kRegion := hmacSHA256(kDate, s.policy.Region)
	kService := hmacSHA256(kRegion, s.policy.Service)
	kSigning := hmacSHA256(kService, "aws4_request")
	signature := hex.EncodeToString(hmacSHA256(kSigning, stringToSign))

	authHeader := fmt.Sprintf("AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s",
		creds.AccessKeyID, scope, signedHeaders, signature)
	req.Header.Set("Authorization", authHeader)
	return nil
}

func hmacSHA256(key []byte, data string) []byte {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte(data))
	return mac.Sum(nil)
}

func canonicalQueryString(q url.Values) string {
	if len(q) == 0 {
		return ""
	}
	var pairs []string
	for k, vals := range q {
		ek := awsQueryEscape(k)
		for _, v := range vals {
			pairs = append(pairs, ek+"="+awsQueryEscape(v))
		}
	}
	slices.Sort(pairs)
	return strings.Join(pairs, "&")
}

func awsQueryEscape(s string) string {
	escaped := url.QueryEscape(s)
	escaped = strings.ReplaceAll(escaped, "+", "%20")
	escaped = strings.ReplaceAll(escaped, "%7E", "~")
	return escaped
}
