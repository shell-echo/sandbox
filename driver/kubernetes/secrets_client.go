package kubernetes

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
)

const (
	maxSecretDataKeys  = 32
	maxSecretDataBytes = 1 << 20 // 1 MiB Kubernetes Secret safety ceiling
)

var (
	ErrSecretNotFound      = errors.New("kubernetes secret not found")
	ErrSecretAlreadyExists = errors.New("kubernetes secret already exists")
	ErrInvalidSecret       = errors.New("invalid kubernetes secret specification")
)

// SecretSpec describes a Kubernetes Core v1 Secret. Callers and error paths
// must never log or echo Data values.
type SecretSpec struct {
	Name      string
	Namespace string
	Type      string // defaults to "Opaque"
	Labels    map[string]string
	Data      map[string][]byte // raw secret material (base64-encoded on wire)
	Immutable bool
}

// SecretClient is the narrow port for Kubernetes Core v1 Secret CRUD.
type SecretClient interface {
	CreateSecret(ctx context.Context, spec SecretSpec) error
	GetSecret(ctx context.Context, namespace, name string) (SecretSpec, error)
	DeleteSecret(ctx context.Context, namespace, name string) error
}

var _ SecretClient = (*RESTClient)(nil)

func isValidK8sDNSSubdomain(s string) bool {
	if len(s) == 0 || len(s) > 253 {
		return false
	}
	for _, lbl := range strings.Split(s, ".") {
		if !isRFC1123Label(lbl) {
			return false
		}
	}
	return true
}

func isValidSecretDataKey(key string) bool {
	if key == "" || len(key) > 253 || key == "." || key == ".." {
		return false
	}
	for i := 0; i < len(key); i++ {
		c := key[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
			c == '-' || c == '_' || c == '.'
		if !ok {
			return false
		}
	}
	return true
}

// CreateSecret creates a Kubernetes Core v1 Secret in spec.Namespace.
// Returned errors are strictly sanitized and never include secret payloads or
// raw Kubernetes API response bodies.
func (c *RESTClient) CreateSecret(ctx context.Context, spec SecretSpec) error {
	ns := strings.TrimSpace(spec.Namespace)
	name := strings.TrimSpace(spec.Name)
	if !isRFC1123Label(ns) {
		return fmt.Errorf("%w: invalid namespace", ErrInvalidSecret)
	}
	if !isValidK8sDNSSubdomain(name) {
		return fmt.Errorf("%w: invalid secret name", ErrInvalidSecret)
	}
	if len(spec.Data) == 0 || len(spec.Data) > maxSecretDataKeys {
		return fmt.Errorf("%w: secret data must contain between 1 and %d keys", ErrInvalidSecret, maxSecretDataKeys)
	}
	if len(spec.Labels) > 0 {
		if err := validatePodLabels(spec.Labels); err != nil {
			return fmt.Errorf("%w: invalid secret labels", ErrInvalidSecret)
		}
	}
	secType := strings.TrimSpace(spec.Type)
	if secType == "" {
		secType = "Opaque"
	}

	encodedData := make(map[string]string, len(spec.Data))
	var totalBytes int64
	for k, v := range spec.Data {
		if !isValidSecretDataKey(k) {
			return fmt.Errorf("%w: invalid secret data key %q", ErrInvalidSecret, k)
		}
		totalBytes += int64(len(v))
		if totalBytes > maxSecretDataBytes {
			return fmt.Errorf("%w: secret data exceeds %d byte ceiling", ErrInvalidSecret, maxSecretDataBytes)
		}
		encodedData[k] = base64.StdEncoding.EncodeToString(v)
	}

	meta := map[string]any{
		"name":      name,
		"namespace": ns,
	}
	if len(spec.Labels) > 0 {
		meta["labels"] = spec.Labels
	}
	payload := map[string]any{
		"apiVersion": "v1",
		"kind":       "Secret",
		"metadata":   meta,
		"type":       secType,
		"data":       encodedData,
	}
	if spec.Immutable {
		payload["immutable"] = true
	}

	code, _, err := c.do(ctx, http.MethodPost, fmt.Sprintf("/api/v1/namespaces/%s/secrets", url.PathEscape(ns)), payload)
	if err != nil {
		return sanitizeSecretTransportErr("create", err)
	}
	switch {
	case code == http.StatusConflict:
		return ErrSecretAlreadyExists
	case code == http.StatusUnauthorized || code == http.StatusForbidden:
		return fmt.Errorf("%w: kubernetes create secret returned HTTP %d", ErrAPIAuthDenied, code)
	case code < 200 || code >= 300:
		return fmt.Errorf("kubernetes create secret returned HTTP %d", code)
	default:
		return nil
	}
}

// GetSecret fetches a Kubernetes Core v1 Secret and base64-decodes its data
// entries. Returned errors are strictly sanitized and never include secret
// values or raw Kubernetes API response bodies.
func (c *RESTClient) GetSecret(ctx context.Context, namespace, name string) (SecretSpec, error) {
	ns := strings.TrimSpace(namespace)
	secName := strings.TrimSpace(name)
	if !isRFC1123Label(ns) {
		return SecretSpec{}, fmt.Errorf("%w: invalid namespace", ErrInvalidSecret)
	}
	if !isValidK8sDNSSubdomain(secName) {
		return SecretSpec{}, fmt.Errorf("%w: invalid secret name", ErrInvalidSecret)
	}

	path := fmt.Sprintf("/api/v1/namespaces/%s/secrets/%s", url.PathEscape(ns), url.PathEscape(secName))
	code, body, err := c.do(ctx, http.MethodGet, path, nil)
	if err != nil {
		return SecretSpec{}, sanitizeSecretTransportErr("get", err)
	}
	switch {
	case code == http.StatusNotFound:
		return SecretSpec{}, ErrSecretNotFound
	case code == http.StatusUnauthorized || code == http.StatusForbidden:
		return SecretSpec{}, fmt.Errorf("%w: kubernetes get secret returned HTTP %d", ErrAPIAuthDenied, code)
	case code < 200 || code >= 300:
		return SecretSpec{}, fmt.Errorf("kubernetes get secret returned HTTP %d", code)
	}

	var wire struct {
		Metadata struct {
			Name      string            `json:"name"`
			Namespace string            `json:"namespace"`
			Labels    map[string]string `json:"labels"`
		} `json:"metadata"`
		Type      string            `json:"type"`
		Immutable bool              `json:"immutable"`
		Data      map[string]string `json:"data"`
	}
	if err := json.Unmarshal(body, &wire); err != nil {
		return SecretSpec{}, errors.New("kubernetes get secret returned malformed JSON response")
	}
	if len(wire.Data) > maxSecretDataKeys {
		return SecretSpec{}, fmt.Errorf("%w: secret exceeds %d key ceiling", ErrInvalidSecret, maxSecretDataKeys)
	}

	decoded := make(map[string][]byte, len(wire.Data))
	var totalBytes int64
	for k, b64Val := range wire.Data {
		if !isValidSecretDataKey(k) {
			return SecretSpec{}, fmt.Errorf("%w: response contains invalid secret key", ErrInvalidSecret)
		}
		raw, dErr := base64.StdEncoding.DecodeString(b64Val)
		if dErr != nil {
			return SecretSpec{}, fmt.Errorf("kubernetes get secret failed base64 decode for key %q", k)
		}
		totalBytes += int64(len(raw))
		if totalBytes > maxSecretDataBytes {
			return SecretSpec{}, fmt.Errorf("%w: secret data exceeds %d byte ceiling", ErrInvalidSecret, maxSecretDataBytes)
		}
		decoded[k] = raw
	}
	labels := make(map[string]string, len(wire.Metadata.Labels))
	for k, v := range wire.Metadata.Labels {
		labels[k] = v
	}
	return SecretSpec{
		Name:      wire.Metadata.Name,
		Namespace: wire.Metadata.Namespace,
		Type:      wire.Type,
		Labels:    labels,
		Data:      decoded,
		Immutable: wire.Immutable,
	}, nil
}

// DeleteSecret removes a Kubernetes Core v1 Secret from namespace.
func (c *RESTClient) DeleteSecret(ctx context.Context, namespace, name string) error {
	ns := strings.TrimSpace(namespace)
	secName := strings.TrimSpace(name)
	if !isRFC1123Label(ns) {
		return fmt.Errorf("%w: invalid namespace", ErrInvalidSecret)
	}
	if !isValidK8sDNSSubdomain(secName) {
		return fmt.Errorf("%w: invalid secret name", ErrInvalidSecret)
	}

	path := fmt.Sprintf("/api/v1/namespaces/%s/secrets/%s", url.PathEscape(ns), url.PathEscape(secName))
	code, _, err := c.do(ctx, http.MethodDelete, path, nil)
	if err != nil {
		return sanitizeSecretTransportErr("delete", err)
	}
	switch {
	case code == http.StatusNotFound:
		return ErrSecretNotFound
	case code == http.StatusUnauthorized || code == http.StatusForbidden:
		return fmt.Errorf("%w: kubernetes delete secret returned HTTP %d", ErrAPIAuthDenied, code)
	case code < 200 || code >= 300:
		return fmt.Errorf("kubernetes delete secret returned HTTP %d", code)
	default:
		return nil
	}
}

func sanitizeSecretTransportErr(op string, err error) error {
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, ErrResponseTooLarge) {
		return err
	}
	return fmt.Errorf("kubernetes %s secret request failed", op)
}
