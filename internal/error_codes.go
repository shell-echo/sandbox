package internal

import "net/http"

// System-level errors. Add domain-specific errors below as the API grows,
// grouped by area and using dotted codes (e.g. "sandbox.not_found").
var (
	ErrSystem               = def("system.error", http.StatusInternalServerError, "internal server error")
	ErrBadRequest           = defBadRequest("system.bad_request", "bad request")
	ErrUnauthorized         = defUnauthorized("system.unauthorized", "unauthorized")
	ErrPayloadTooLarge      = def("system.payload_too_large", http.StatusRequestEntityTooLarge, "request body too large")
	ErrUnsupportedMediaType = def("system.unsupported_media_type", http.StatusUnsupportedMediaType, "unsupported media type")

	ErrInstanceInvalidSpec        = defBadRequest("instance.invalid_spec", "invalid instance spec")
	ErrInstanceNotFound           = def("instance.not_found", http.StatusNotFound, "instance not found")
	ErrInstanceAlreadyExists      = def("instance.already_exists", http.StatusConflict, "instance already exists")
	ErrInstanceInvalidState       = def("instance.invalid_state", http.StatusConflict, "invalid instance state")
	ErrInstanceLimitExceeded      = def("instance.limit_exceeded", http.StatusTooManyRequests, "instance limit exceeded")
	ErrInstanceWorkspaceBusy      = def("instance.workspace_busy", http.StatusConflict, "workspace is attached to another instance")
	ErrInstanceWorkspaceProtected = def("instance.workspace_protected", http.StatusConflict, "workspace has uncommitted or quarantined data and cannot be automatically removed")
	ErrInstanceUnsupported        = def("instance.unsupported", http.StatusNotImplemented, "operation not supported by runtime driver")

	ErrFileNotFound         = def("instance.file_not_found", http.StatusNotFound, "file not found")
	ErrFileIsDirectory      = def("instance.file_is_directory", http.StatusConflict, "path is a directory")
	ErrFilePermissionDenied = def("instance.file_permission_denied", http.StatusForbidden, "file permission denied")
	ErrFileSymlinkBlocked   = def("instance.file_symlink_blocked", http.StatusForbidden, "symlink traversal blocked")
)
