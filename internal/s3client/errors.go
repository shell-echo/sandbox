package s3client

import "errors"

var (
	// ErrInvalidConfig indicates rejected client endpoint, bucket, addressing,
	// credential, or TLS configuration.
	ErrInvalidConfig = errors.New("invalid s3 client configuration")

	// ErrInvalidKey indicates a malformed or unsafe object key.
	ErrInvalidKey = errors.New("invalid s3 object key")

	// ErrNotFound indicates the target object does not exist (HTTP 404).
	ErrNotFound = errors.New("s3 object not found")

	// ErrPreconditionFailed indicates a conditional write conflict (HTTP 412 or 409).
	ErrPreconditionFailed = errors.New("s3 conditional precondition failed")

	// ErrQuotaExceeded indicates an object exceeded the configured byte bound.
	ErrQuotaExceeded = errors.New("s3 object exceeds byte limit")

	// ErrUnauthorized indicates authentication or authorization rejection (HTTP 401/403).
	ErrUnauthorized = errors.New("s3 request unauthorized")

	// ErrUnavailable indicates a transport, TLS, redirect, or backend failure.
	// It intentionally omits raw endpoints, headers, credentials, and response bodies.
	ErrUnavailable = errors.New("s3 backend unavailable")
)
