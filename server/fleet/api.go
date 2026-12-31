package fleet

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	fleetcore "github.com/shell-echo/sandbox/internal/fleet"
)

func (s *Server) handleAPI(w http.ResponseWriter, r *http.Request, sess SessionRecord) {
	path := r.URL.Path

	// Dispatch Phase 2 optional capability endpoints first when path matches.
	if s.dispatchCapabilityAPI(w, r, sess) {
		return
	}

	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		s.observeOutcome("method_not_allowed")
		writeJSONErrorForMethod(w, r.Method, http.StatusMethodNotAllowed, "FLEET_METHOD_NOT_ALLOWED", "this Fleet Console endpoint is strictly read-only (GET/HEAD only)")
		return
	}

	switch {
	case path == "/api/v1/capabilities":
		if r.URL.RawQuery != "" {
			s.observeOutcome("bad_request")
			writeJSONErrorForMethod(w, r.Method, http.StatusBadRequest, "FLEET_INVALID_QUERY", "capabilities accepts no query parameters")
			return
		}
		s.observeOutcome("ok")
		writeJSONOrHead(w, r.Method, http.StatusOK, s.capabilitiesFor(sess.Principal))

	case path == "/api/v1/operations":
		q, err := parseStrictRawQuery(r.URL.RawQuery)
		if err != nil || !onlyQueryParams(q, "limit") {
			s.observeOutcome("bad_request")
			writeJSONErrorForMethod(w, r.Method, http.StatusBadRequest, "FLEET_INVALID_QUERY", "operations accepts only optional limit query parameter")
			return
		}
		limit := 50
		if q.Has("limit") {
			n, convErr := strconv.Atoi(q.Get("limit"))
			if q.Get("limit") == "" || convErr != nil || n < 1 || n > fleetcore.MaxPageLimit {
				s.observeOutcome("bad_request")
				writeJSONErrorForMethod(w, r.Method, http.StatusBadRequest, "FLEET_INVALID_QUERY", "invalid operations limit")
				return
			}
			limit = n
		}
		s.observeOutcome("ok")
		writeJSONOrHead(w, r.Method, http.StatusOK, s.audit.List(limit))

	case path == "/api/v1/overview":
		if r.URL.RawQuery != "" {
			s.observeOutcome("bad_request")
			writeJSONErrorForMethod(w, r.Method, http.StatusBadRequest, "FLEET_INVALID_QUERY", "overview accepts no query parameters")
			return
		}
		resp := s.projection.Overview()
		s.observeOutcome("ok")
		writeJSONOrHead(w, r.Method, http.StatusOK, resp)

	case r.URL.Path == "/api/v1/workspaces":
		q, err := parseStrictRawQuery(r.URL.RawQuery)
		if err != nil {
			s.observeOutcome("bad_request")
			writeJSONErrorForMethod(w, r.Method, http.StatusBadRequest, "FLEET_INVALID_QUERY", "malformed query string")
			return
		}
		filter, err := parseWorkspaceFilter(q)
		if err != nil {
			s.observeOutcome("bad_request")
			writeJSONErrorForMethod(w, r.Method, http.StatusBadRequest, "FLEET_INVALID_QUERY", "invalid workspace query parameter")
			return
		}
		resp, err := s.projection.ListWorkspaces(filter)
		if err != nil {
			s.observeOutcome("bad_request")
			writeJSONErrorForMethod(w, r.Method, http.StatusBadRequest, "FLEET_INVALID_QUERY", "invalid workspace filter or cursor")
			return
		}
		s.observeOutcome("ok")
		writeJSONOrHead(w, r.Method, http.StatusOK, resp)

	case strings.HasPrefix(r.URL.Path, "/api/v1/workspaces/"):
		if r.URL.RawQuery != "" {
			s.observeOutcome("bad_request")
			writeJSONErrorForMethod(w, r.Method, http.StatusBadRequest, "FLEET_INVALID_QUERY", "workspace detail accepts no query parameters")
			return
		}
		ref := strings.TrimPrefix(r.URL.Path, "/api/v1/workspaces/")
		if strings.Contains(ref, "/") || !fleetcore.IsValidWorkspaceRef(ref) {
			s.observeOutcome("bad_request")
			writeJSONErrorForMethod(w, r.Method, http.StatusBadRequest, "FLEET_INVALID_REF", "invalid opaque workspace resource_ref")
			return
		}
		resp, err := s.projection.GetWorkspace(ref)
		if err != nil {
			if errors.Is(err, fleetcore.ErrNotFound) {
				s.observeOutcome("not_found")
				writeJSONErrorForMethod(w, r.Method, http.StatusNotFound, "FLEET_NOT_FOUND", "workspace not found in current projection")
				return
			}
			s.observeOutcome("bad_request")
			writeJSONErrorForMethod(w, r.Method, http.StatusBadRequest, "FLEET_INVALID_REF", "invalid workspace request")
			return
		}
		s.observeOutcome("ok")
		writeJSONOrHead(w, r.Method, http.StatusOK, resp)

	case path == "/api/v1/runtimes":
		if r.URL.RawQuery != "" {
			s.observeOutcome("bad_request")
			writeJSONErrorForMethod(w, r.Method, http.StatusBadRequest, "FLEET_INVALID_QUERY", "runtimes accepts no query parameters")
			return
		}
		var resp fleetcore.RuntimesResponse
		if ext, ok := s.projection.(ExtendedInventoryReader); ok {
			resp = ext.Runtimes()
		} else {
			ov := s.projection.Overview()
			resp = fleetcore.RuntimesResponse{
				Projection: ov.Projection,
				Runtimes:   ov.Runtimes,
				Catalog:    ov.Catalog,
			}
			if resp.Runtimes == nil {
				resp.Runtimes = []fleetcore.RuntimeSummary{}
			}
		}
		s.observeOutcome("ok")
		writeJSONOrHead(w, r.Method, http.StatusOK, resp)

	case path == "/api/v1/instances":
		q, err := parseStrictRawQuery(r.URL.RawQuery)
		if err != nil {
			s.observeOutcome("bad_request")
			writeJSONErrorForMethod(w, r.Method, http.StatusBadRequest, "FLEET_INVALID_QUERY", "malformed query string")
			return
		}
		filter, err := parseInstanceFilter(q)
		if err != nil {
			s.observeOutcome("bad_request")
			writeJSONErrorForMethod(w, r.Method, http.StatusBadRequest, "FLEET_INVALID_QUERY", "invalid instance query parameter")
			return
		}
		var resp fleetcore.InstanceListResponse
		if ext, ok := s.projection.(ExtendedInventoryReader); ok {
			resp, err = ext.ListInstances(filter)
			if err != nil {
				s.observeOutcome("bad_request")
				writeJSONErrorForMethod(w, r.Method, http.StatusBadRequest, "FLEET_INVALID_QUERY", "invalid instance filter or cursor")
				return
			}
		} else {
			ov := s.projection.Overview()
			resp = fleetcore.InstanceListResponse{
				Projection: ov.Projection,
				Items:      []fleetcore.InstanceSummary{},
			}
		}
		s.observeOutcome("ok")
		writeJSONOrHead(w, r.Method, http.StatusOK, resp)

	case strings.HasPrefix(path, "/api/v1/instances/"):
		if r.URL.RawQuery != "" {
			s.observeOutcome("bad_request")
			writeJSONErrorForMethod(w, r.Method, http.StatusBadRequest, "FLEET_INVALID_QUERY", "instance detail accepts no query parameters")
			return
		}
		ref := strings.TrimPrefix(path, "/api/v1/instances/")
		if strings.Contains(ref, "/") || !fleetcore.IsValidInstanceRef(ref) {
			s.observeOutcome("bad_request")
			writeJSONErrorForMethod(w, r.Method, http.StatusBadRequest, "FLEET_INVALID_REF", "invalid opaque instance_ref")
			return
		}
		ext, ok := s.projection.(ExtendedInventoryReader)
		if !ok {
			s.observeOutcome("not_found")
			writeJSONErrorForMethod(w, r.Method, http.StatusNotFound, "FLEET_NOT_FOUND", "instance not found in current projection")
			return
		}
		resp, err := ext.GetInstance(ref)
		if err != nil {
			if errors.Is(err, fleetcore.ErrNotFound) {
				s.observeOutcome("not_found")
				writeJSONErrorForMethod(w, r.Method, http.StatusNotFound, "FLEET_NOT_FOUND", "instance not found in current projection")
				return
			}
			s.observeOutcome("bad_request")
			writeJSONErrorForMethod(w, r.Method, http.StatusBadRequest, "FLEET_INVALID_REF", "invalid instance request")
			return
		}
		s.observeOutcome("ok")
		writeJSONOrHead(w, r.Method, http.StatusOK, resp)

	default:
		s.observeOutcome("not_found")
		writeJSONErrorForMethod(w, r.Method, http.StatusNotFound, "FLEET_NOT_FOUND", "resource not found")
	}
}

func parseStrictRawQuery(raw string) (url.Values, error) {
	if raw == "" {
		return url.Values{}, nil
	}
	if strings.Contains(raw, ";") {
		return nil, errors.New("semicolon query separator is forbidden")
	}
	for _, seg := range strings.Split(raw, "&") {
		if seg == "" {
			return nil, errors.New("empty query parameter segment")
		}
	}
	return url.ParseQuery(raw)
}

func parseWorkspaceFilter(q url.Values) (fleetcore.WorkspaceFilter, error) {
	if !onlyQueryParams(q, "state", "isolation_profile", "runtime_kind", "storage_backend", "cluster_alias", "capability", "quarantined", "anomaly", "limit", "cursor") {
		return fleetcore.WorkspaceFilter{}, fleetcore.ErrInvalidFilter
	}
	var f fleetcore.WorkspaceFilter
	if q.Has("state") {
		raw := q.Get("state")
		st := fleetcore.WorkspaceState(raw)
		if raw == "" || !fleetcore.IsValidWorkspaceState(st) {
			return fleetcore.WorkspaceFilter{}, fleetcore.ErrInvalidFilter
		}
		f.State = st
	}
	if q.Has("isolation_profile") {
		raw := q.Get("isolation_profile")
		iso := fleetcore.IsolationProfile(raw)
		if raw == "" || !fleetcore.IsValidIsolationProfile(iso) {
			return fleetcore.WorkspaceFilter{}, fleetcore.ErrInvalidFilter
		}
		f.IsolationProfile = iso
	}
	if q.Has("runtime_kind") {
		raw := q.Get("runtime_kind")
		rk := fleetcore.RuntimeKind(raw)
		if raw == "" || !fleetcore.IsValidRuntimeKind(rk) {
			return fleetcore.WorkspaceFilter{}, fleetcore.ErrInvalidFilter
		}
		f.RuntimeKind = rk
	}
	if q.Has("storage_backend") {
		raw := q.Get("storage_backend")
		sb := fleetcore.StorageBackend(raw)
		if raw == "" || !fleetcore.IsValidStorageBackend(sb) {
			return fleetcore.WorkspaceFilter{}, fleetcore.ErrInvalidFilter
		}
		f.StorageBackend = sb
	}
	if q.Has("cluster_alias") {
		raw := q.Get("cluster_alias")
		if !fleetcore.IsValidClusterAlias(raw) {
			return fleetcore.WorkspaceFilter{}, fleetcore.ErrInvalidFilter
		}
		f.ClusterAlias = raw
	}
	if q.Has("capability") {
		raw := q.Get("capability")
		if raw == "" {
			return fleetcore.WorkspaceFilter{}, fleetcore.ErrInvalidFilter
		}
		f.Capability = raw
	}
	if q.Has("quarantined") {
		b, err := parseStrictBool(q.Get("quarantined"))
		if err != nil {
			return fleetcore.WorkspaceFilter{}, fleetcore.ErrInvalidFilter
		}
		f.Quarantined = &b
	}
	if q.Has("anomaly") {
		b, err := parseStrictBool(q.Get("anomaly"))
		if err != nil {
			return fleetcore.WorkspaceFilter{}, fleetcore.ErrInvalidFilter
		}
		f.Anomaly = &b
	}
	if q.Has("limit") {
		raw := q.Get("limit")
		n, err := strconv.Atoi(raw)
		if raw == "" || err != nil || n < 1 || n > fleetcore.MaxPageLimit {
			return fleetcore.WorkspaceFilter{}, fleetcore.ErrInvalidFilter
		}
		f.Limit = n
	}
	if q.Has("cursor") {
		raw := q.Get("cursor")
		if raw == "" {
			return fleetcore.WorkspaceFilter{}, fleetcore.ErrInvalidFilter
		}
		f.Cursor = raw
	}
	return f, nil
}

func parseInstanceFilter(q url.Values) (fleetcore.InstanceFilter, error) {
	if !onlyQueryParams(q, "cluster_alias", "runtime_kind", "state", "isolation_profile", "storage_backend", "limit", "cursor") {
		return fleetcore.InstanceFilter{}, fleetcore.ErrInvalidFilter
	}
	var f fleetcore.InstanceFilter
	if q.Has("cluster_alias") {
		raw := q.Get("cluster_alias")
		if !fleetcore.IsValidClusterAlias(raw) {
			return fleetcore.InstanceFilter{}, fleetcore.ErrInvalidFilter
		}
		f.ClusterAlias = raw
	}
	if q.Has("runtime_kind") {
		raw := q.Get("runtime_kind")
		rk := fleetcore.RuntimeKind(raw)
		if raw == "" || !fleetcore.IsValidRuntimeKind(rk) {
			return fleetcore.InstanceFilter{}, fleetcore.ErrInvalidFilter
		}
		f.RuntimeKind = rk
	}
	if q.Has("state") {
		raw := q.Get("state")
		st := fleetcore.InstanceState(raw)
		if raw == "" || !fleetcore.IsValidInstanceState(st) {
			return fleetcore.InstanceFilter{}, fleetcore.ErrInvalidFilter
		}
		f.State = st
	}
	if q.Has("isolation_profile") {
		raw := q.Get("isolation_profile")
		iso := fleetcore.IsolationProfile(raw)
		if raw == "" || !fleetcore.IsValidIsolationProfile(iso) {
			return fleetcore.InstanceFilter{}, fleetcore.ErrInvalidFilter
		}
		f.IsolationProfile = iso
	}
	if q.Has("storage_backend") {
		raw := q.Get("storage_backend")
		sb := fleetcore.StorageBackend(raw)
		if raw == "" || !fleetcore.IsValidStorageBackend(sb) {
			return fleetcore.InstanceFilter{}, fleetcore.ErrInvalidFilter
		}
		f.StorageBackend = sb
	}
	if q.Has("limit") {
		raw := q.Get("limit")
		n, err := strconv.Atoi(raw)
		if raw == "" || err != nil || n < 1 || n > fleetcore.MaxPageLimit {
			return fleetcore.InstanceFilter{}, fleetcore.ErrInvalidFilter
		}
		f.Limit = n
	}
	if q.Has("cursor") {
		raw := q.Get("cursor")
		if raw == "" {
			return fleetcore.InstanceFilter{}, fleetcore.ErrInvalidFilter
		}
		f.Cursor = raw
	}
	return f, nil
}

func parseStrictBool(raw string) (bool, error) {
	switch raw {
	case "true":
		return true, nil
	case "false":
		return false, nil
	default:
		return false, errors.New("invalid boolean")
	}
}

func onlyQueryParams(q url.Values, allowed ...string) bool {
	set := make(map[string]struct{}, len(allowed))
	for _, k := range allowed {
		set[k] = struct{}{}
	}
	for k, vals := range q {
		if _, ok := set[k]; !ok || len(vals) != 1 {
			return false
		}
	}
	return true
}

func acceptsHTML(accept string) bool {
	if accept == "" {
		return false
	}
	for _, part := range strings.Split(accept, ",") {
		media := strings.TrimSpace(strings.Split(part, ";")[0])
		if strings.EqualFold(media, "text/html") || strings.EqualFold(media, "application/xhtml+xml") {
			return true
		}
	}
	return false
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	writeJSONOrHead(w, http.MethodGet, status, payload)
}

func writeJSONOrHead(w http.ResponseWriter, method string, status int, payload any) {
	raw, err := json.Marshal(payload)
	if err != nil {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusInternalServerError)
		if method != http.MethodHead {
			_, _ = w.Write([]byte(`{"code":"FLEET_ENCODE_ERROR","message":"failed to encode response"}`))
		}
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	if method != http.MethodHead {
		_, _ = w.Write(raw)
	}
}

func writeJSONError(w http.ResponseWriter, status int, code, message string) {
	writeJSONErrorForMethod(w, http.MethodGet, status, code, message)
}

func writeJSONErrorForMethod(w http.ResponseWriter, method string, status int, code, message string) {
	writeJSONOrHead(w, method, status, map[string]string{
		"code":    code,
		"message": message,
	})
}
