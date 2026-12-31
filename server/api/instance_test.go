package api

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/shell-echo/sandbox/driver/fake"
	"github.com/shell-echo/sandbox/instance"
	"github.com/shell-echo/sandbox/instance/memory"
	"github.com/shell-echo/sandbox/option"
)

type testEnvelope struct {
	Code    string          `json:"code"`
	Success bool            `json:"success"`
	Data    json.RawMessage `json:"data"`
}

func TestInstanceLifecycleAPI(t *testing.T) {
	srv := newTestServer(t)

	created := requestInstance(t, srv, http.MethodPost, "/instances", `{"name":"terminal","workload":"shell"}`, http.StatusOK)
	if created.ID == "" || created.State != instance.StateStopped {
		t.Fatalf("created instance = %+v", created)
	}

	got := requestInstance(t, srv, http.MethodGet, "/instances/"+created.ID, "", http.StatusOK)
	if got.ID != created.ID || got.Name != "terminal" {
		t.Fatalf("inspected instance = %+v", got)
	}
	listed := requestInstances(t, srv, "/instances", http.StatusOK)
	if len(listed) != 1 || listed[0].ID != created.ID {
		t.Fatalf("listed instances = %+v", listed)
	}

	running := requestInstance(t, srv, http.MethodPost, "/instances/"+created.ID+"/start", "", http.StatusOK)
	if running.State != instance.StateRunning {
		t.Fatalf("started state = %s, want running", running.State)
	}

	stopped := requestInstance(t, srv, http.MethodPost, "/instances/"+created.ID+"/stop", "", http.StatusOK)
	if stopped.State != instance.StateStopped {
		t.Fatalf("stopped state = %s, want stopped", stopped.State)
	}

	envelope := request(t, srv, http.MethodDelete, "/instances/"+created.ID, "", http.StatusOK)
	if !envelope.Success || envelope.Code != "ok" {
		t.Fatalf("delete envelope = %+v", envelope)
	}
	requestCode(t, srv, http.MethodGet, "/instances/"+created.ID, "", http.StatusNotFound, "instance.not_found")
}

func TestInstanceAPIErrors(t *testing.T) {
	srv := newTestServer(t)

	requestCode(t, srv, http.MethodPost, "/instances", `{"name":"terminal","workload":"desktop"}`, http.StatusBadRequest, "instance.invalid_spec")
	requestCode(t, srv, http.MethodPost, "/instances", `{"name":"`+strings.Repeat("x", instance.MaxNameLength+1)+`","workload":"shell"}`, http.StatusBadRequest, "instance.invalid_spec")
	requestCode(t, srv, http.MethodPost, "/instances", `{`, http.StatusBadRequest, "instance.invalid_spec")
	requestCode(t, srv, http.MethodPost, "/instances", `{"id":"client-id","name":"terminal","workload":"shell"}`, http.StatusBadRequest, "instance.invalid_spec")
	requestCode(t, srv, http.MethodPost, "/instances", `{"name":"terminal","workload":"shell"} {}`, http.StatusBadRequest, "instance.invalid_spec")

	created := requestInstance(t, srv, http.MethodPost, "/instances", `{"name":"terminal","workload":"shell"}`, http.StatusOK)
	requestCode(t, srv, http.MethodPost, "/instances/"+created.ID+"/stop", "", http.StatusConflict, "instance.invalid_state")
	requestCode(t, srv, http.MethodGet, "/instances/missing", "", http.StatusNotFound, "instance.not_found")
}

func TestInstanceRequestBodyLimit(t *testing.T) {
	srv := newTestServer(t)
	body := `{"name":"` + strings.Repeat("x", maxRequestBodyBytes) + `","workload":"shell"}`
	requestCode(t, srv, http.MethodPost, "/instances", body, http.StatusRequestEntityTooLarge, "system.payload_too_large")
}

func TestInstanceNativeFileAndArchiveTransferAPI(t *testing.T) {
	drv := fake.NewDriver()
	svc, err := instance.NewService(memory.NewRepository(), drv)
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	srv, err := NewServer(false, option.HTTP{Host: "127.0.0.1", Port: 8080}, svc)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	created := requestInstance(t, srv, http.MethodPost, "/instances", `{"name":"files","workload":"shell"}`, http.StatusOK)
	requestInstance(t, srv, http.MethodPost, "/instances/"+created.ID+"/start", "", http.StatusOK)

	// 1. PUT > 64 KiB (128 KiB binary with NUL/high bytes) succeeds on PUT /instances/:id/files
	// while JSON routes remain capped at 64 KiB.
	bigBin := bytes.Repeat([]byte{0x00, 0xff, 'A', '\n'}, 32<<10) // 128 KiB
	putReq := httptest.NewRequest(http.MethodPut, "/instances/"+created.ID+"/files?path=/mnt/user-data/big.bin&mode=0600", bytes.NewReader(bigBin))
	putReq.Header.Set("Content-Type", "application/octet-stream")
	putRec := httptest.NewRecorder()
	srv.http.Handler.ServeHTTP(putRec, putReq)
	if putRec.Code != http.StatusOK {
		t.Fatalf("PUT 128KiB file = %d body=%s", putRec.Code, putRec.Body.String())
	}
	var putEnv testEnvelope
	if err := json.Unmarshal(putRec.Body.Bytes(), &putEnv); err != nil || !putEnv.Success {
		t.Fatalf("PUT envelope = (%+v, %v)", putEnv, err)
	}
	var putRes instance.FileWriteResult
	if err := json.Unmarshal(putEnv.Data, &putRes); err != nil || putRes.SizeBytes != int64(len(bigBin)) || putRes.SHA256 == "" || putRes.Appended {
		t.Fatalf("PUT data = (%+v, %v)", putRes, err)
	}

	// Reject multipart/* with 400 and unsupported CT with 415.
	mpReq := httptest.NewRequest(http.MethodPut, "/instances/"+created.ID+"/files?path=/mnt/user-data/mp.bin", strings.NewReader("x"))
	mpReq.Header.Set("Content-Type", "multipart/form-data; boundary=abc")
	mpRec := httptest.NewRecorder()
	srv.http.Handler.ServeHTTP(mpRec, mpReq)
	if mpRec.Code != http.StatusBadRequest {
		t.Fatalf("multipart PUT = %d, want 400 body=%s", mpRec.Code, mpRec.Body.String())
	}

	badCTReq := httptest.NewRequest(http.MethodPut, "/instances/"+created.ID+"/files?path=/mnt/user-data/x.bin", strings.NewReader("x"))
	badCTReq.Header.Set("Content-Type", "text/plain")
	badCTRec := httptest.NewRecorder()
	srv.http.Handler.ServeHTTP(badCTRec, badCTReq)
	if badCTRec.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("text/plain PUT = %d, want 415 body=%s", badCTRec.Code, badCTRec.Body.String())
	}

	// 2. GET returns raw binary + exact headers.
	getRec := httptest.NewRecorder()
	srv.http.Handler.ServeHTTP(getRec, httptest.NewRequest(http.MethodGet, "/instances/"+created.ID+"/files?path=/mnt/user-data/big.bin", nil))
	if getRec.Code != http.StatusOK {
		t.Fatalf("GET file = %d body=%s", getRec.Code, getRec.Body.String())
	}
	if getRec.Header().Get("Content-Type") != "application/octet-stream" ||
		getRec.Header().Get("Cache-Control") != "no-store" ||
		getRec.Header().Get("X-Sandbox-File-Sha256") != putRes.SHA256 ||
		getRec.Header().Get("X-Sandbox-File-Size") != "131072" {
		t.Fatalf("unexpected GET headers: %+v", getRec.Header())
	}
	if !bytes.Equal(getRec.Body.Bytes(), bigBin) {
		t.Fatal("GET file bytes mismatch")
	}

	// GET with max_bytes too small -> 413 JSON envelope.
	requestCode(t, srv, http.MethodGet, "/instances/"+created.ID+"/files?path=/mnt/user-data/big.bin&max_bytes=16", "", http.StatusRequestEntityTooLarge, "system.payload_too_large")

	// Missing file -> 404 instance.file_not_found; symlink -> 403 instance.file_symlink_blocked.
	requestCode(t, srv, http.MethodGet, "/instances/"+created.ID+"/files?path=/mnt/user-data/missing.txt", "", http.StatusNotFound, "instance.file_not_found")
	if err := drv.InjectSymlink(created.ID, "/mnt/user-data/sym", "/etc/passwd"); err != nil {
		t.Fatal(err)
	}
	requestCode(t, srv, http.MethodGet, "/instances/"+created.ID+"/files?path=/mnt/user-data/sym", "", http.StatusForbidden, "instance.file_symlink_blocked")

	// Path traversal / outside root -> 400 instance.invalid_spec.
	requestCode(t, srv, http.MethodGet, "/instances/"+created.ID+"/files?path=/etc/passwd", "", http.StatusBadRequest, "instance.invalid_spec")
	requestCode(t, srv, http.MethodGet, "/instances/"+created.ID+"/files?path=/mnt/user-data/../etc/passwd", "", http.StatusBadRequest, "instance.invalid_spec")

	// 3. DELETE file & ignore_missing.
	delEnv := request(t, srv, http.MethodDelete, "/instances/"+created.ID+"/files?path=/mnt/user-data/big.bin", "", http.StatusOK)
	if !strings.Contains(string(delEnv.Data), `"deleted":true`) {
		t.Fatalf("DELETE data = %s", delEnv.Data)
	}
	delMiss := request(t, srv, http.MethodDelete, "/instances/"+created.ID+"/files?path=/mnt/user-data/big.bin&ignore_missing=true", "", http.StatusOK)
	if !strings.Contains(string(delMiss.Data), `"deleted":false`) {
		t.Fatalf("DELETE ignore_missing data = %s", delMiss.Data)
	}

	// 4. PUT /files/archive (gzipped) with replace + read_only=true, RO /mnt/projected -> 403, then GET /files/archive.
	var tarBuf bytes.Buffer
	tw := tar.NewWriter(&tarBuf)
	body := []byte("# bundle doc\n")
	_ = tw.WriteHeader(&tar.Header{Typeflag: tar.TypeReg, Name: "public/BUNDLE.md", Mode: 0o644, Size: int64(len(body))})
	_, _ = tw.Write(body)
	_ = tw.Close()
	var gzBuf bytes.Buffer
	gw := gzip.NewWriter(&gzBuf)
	_, _ = gw.Write(tarBuf.Bytes())
	_ = gw.Close()

	drv.SetProjectedWritable(false)
	roReq := httptest.NewRequest(http.MethodPut, "/instances/"+created.ID+"/files/archive?dest=/mnt/projected&replace=public,custom,legacy,integrations&read_only=true", bytes.NewReader(gzBuf.Bytes()))
	roReq.Header.Set("Content-Type", "application/gzip")
	roRec := httptest.NewRecorder()
	srv.http.Handler.ServeHTTP(roRec, roReq)
	if roRec.Code != http.StatusForbidden || !strings.Contains(roRec.Body.String(), "instance.file_permission_denied") {
		t.Fatalf("RO /mnt/projected archive = %d %s", roRec.Code, roRec.Body.String())
	}

	drv.SetProjectedWritable(true)
	arcReq := httptest.NewRequest(http.MethodPut, "/instances/"+created.ID+"/files/archive?dest=/mnt/projected&replace=public,custom,legacy,integrations&read_only=true", bytes.NewReader(gzBuf.Bytes()))
	arcReq.Header.Set("Content-Type", "application/gzip")
	arcRec := httptest.NewRecorder()
	srv.http.Handler.ServeHTTP(arcRec, arcReq)
	if arcRec.Code != http.StatusOK {
		t.Fatalf("PUT archive = %d %s", arcRec.Code, arcRec.Body.String())
	}
	var arcEnv testEnvelope
	if err := json.Unmarshal(arcRec.Body.Bytes(), &arcEnv); err != nil || !arcEnv.Success {
		t.Fatalf("PUT archive envelope = (%+v, %v)", arcEnv, err)
	}
	var arcRes instance.ArchiveExtractResult
	if err := json.Unmarshal(arcEnv.Data, &arcRes); err != nil || arcRes.FilesExtracted != 1 || len(arcRes.Replaced) != 4 {
		t.Fatalf("PUT archive data = (%+v, %v)", arcRes, err)
	}

	// GET /files/archive streams valid tar back.
	packRec := httptest.NewRecorder()
	srv.http.Handler.ServeHTTP(packRec, httptest.NewRequest(http.MethodGet, "/instances/"+created.ID+"/files/archive?path=/mnt/projected", nil))
	if packRec.Code != http.StatusOK || packRec.Header().Get("Content-Type") != "application/x-tar" || packRec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("GET archive = %d headers=%+v body=%s", packRec.Code, packRec.Header(), packRec.Body.String())
	}
	tr := tar.NewReader(bytes.NewReader(packRec.Body.Bytes()))
	foundBundle := false
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("read packed tar: %v", err)
		}
		if hdr.Name == "public/BUNDLE.md" {
			gotBody, _ := io.ReadAll(tr)
			if string(gotBody) == string(body) {
				foundBundle = true
			}
		}
	}
	if !foundBundle {
		t.Fatal("expected public/BUNDLE.md in GET /files/archive response")
	}
}

func TestInstanceLimit(t *testing.T) {
	service, err := instance.NewService(memory.NewRepository(), fake.NewDriver(), instance.WithMaxInstances(1))
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	srv, err := NewServer(false, option.HTTP{Host: "127.0.0.1", Port: 8080}, service)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	requestInstance(t, srv, http.MethodPost, "/instances", `{"name":"one","workload":"shell"}`, http.StatusOK)
	requestCode(t, srv, http.MethodPost, "/instances", `{"name":"two","workload":"shell"}`, http.StatusTooManyRequests, "instance.limit_exceeded")
}

func requestInstances(t *testing.T, srv *Server, path string, wantStatus int) []instance.Instance {
	t.Helper()
	envelope := request(t, srv, http.MethodGet, path, "", wantStatus)
	if !envelope.Success || envelope.Code != "ok" {
		t.Fatalf("GET %s envelope = %+v", path, envelope)
	}
	var instances []instance.Instance
	if err := json.Unmarshal(envelope.Data, &instances); err != nil {
		t.Fatalf("decode instances: %v", err)
	}
	return instances
}

func TestNewServerRequiresInstanceService(t *testing.T) {
	if _, err := NewServer(false, option.HTTP{Host: "127.0.0.1", Port: 8080}, nil); err == nil {
		t.Fatal("NewServer with nil instance service should fail")
	}
}

func newTestServer(t *testing.T) *Server {
	t.Helper()
	srv, err := NewServer(false, option.HTTP{Host: "127.0.0.1", Port: 8080}, newInstanceService(t))
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	return srv
}

func newInstanceService(t *testing.T) instance.Service {
	t.Helper()
	service, err := instance.NewService(memory.NewRepository(), fake.NewDriver())
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	return service
}

func requestInstance(t *testing.T, srv *Server, method, path, body string, wantStatus int) instance.Instance {
	t.Helper()
	envelope := request(t, srv, method, path, body, wantStatus)
	if !envelope.Success || envelope.Code != "ok" {
		t.Fatalf("%s %s envelope = %+v", method, path, envelope)
	}
	var inst instance.Instance
	if err := json.Unmarshal(envelope.Data, &inst); err != nil {
		t.Fatalf("decode instance: %v", err)
	}
	return inst
}

func requestCode(t *testing.T, srv *Server, method, path, body string, wantStatus int, wantCode string) {
	t.Helper()
	envelope := request(t, srv, method, path, body, wantStatus)
	if envelope.Success || envelope.Code != wantCode {
		t.Fatalf("%s %s envelope = %+v, want code %q", method, path, envelope, wantCode)
	}
}

func request(t *testing.T, srv *Server, method, path, body string, wantStatus int) testEnvelope {
	t.Helper()
	req := httptest.NewRequest(method, path, bytes.NewBufferString(body))
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	rec := httptest.NewRecorder()
	srv.http.Handler.ServeHTTP(rec, req)
	if rec.Code != wantStatus {
		t.Fatalf("%s %s status = %d, want %d; body=%s", method, path, rec.Code, wantStatus, rec.Body.String())
	}
	var envelope testEnvelope
	if err := json.Unmarshal(rec.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode envelope: %v; body=%s", err, rec.Body.String())
	}
	return envelope
}
