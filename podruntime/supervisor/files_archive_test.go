package supervisor

import (
	"archive/tar"
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	podboot "github.com/shell-echo/sandbox/podruntime/bootstrap"
	podfiles "github.com/shell-echo/sandbox/podruntime/files"
)

func buildSupervisorTestTar(t *testing.T, files map[string][]byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for name, body := range files {
		hdr := &tar.Header{
			Name:     name,
			Typeflag: tar.TypeReg,
			Mode:     0o644,
			Size:     int64(len(body)),
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatalf("WriteHeader(%s): %v", name, err)
		}
		if _, err := tw.Write(body); err != nil {
			t.Fatalf("Write(%s): %v", name, err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatalf("tw.Close: %v", err)
	}
	return buf.Bytes()
}

func TestSupervisorFilesArchiveRootsAndChunkedSignedStaging(t *testing.T) {
	callerPub, callerPriv, _ := ed25519.GenerateKey(rand.Reader)
	serverPub, serverPriv, _ := ed25519.GenerateKey(rand.Reader)

	dir := t.TempDir()
	wsDir := filepath.Join(dir, "workspace")
	projectedDir := filepath.Join(dir, "projected")

	sup, err := NewServer(Config{
		InstanceID:     "inst-fa",
		PodUID:         "uid-fa",
		BootGeneration: "boot-fa",
		CallerPubKey:   callerPub,
		ServerPrivKey:  serverPriv,
		WorkspaceDir:   wsDir,
		ProjectedDir:   projectedDir,
		StagingDir:     filepath.Join(dir, "staging"),
		StateDir:       filepath.Join(dir, "state"),
		InitialReady:   false,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	defer func() {
		_ = filepath.Walk(projectedDir, func(p string, info os.FileInfo, err error) error {
			if err == nil && info.IsDir() {
				_ = os.Chmod(p, 0o700)
			}
			return nil
		})
		_ = sup.Close()
	}()
	sup.Probes().SetState(podboot.StateRestoreReady)

	sendSigned := func(method, target string, body []byte, extra map[string]string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, target, bytes.NewReader(body))
		req.Header.Set(podboot.HeaderPodUID, "uid-fa")
		for k, v := range extra {
			req.Header.Set(k, v)
		}
		nonce, err := podboot.SignRequest(req, body, "inst-fa", "boot-fa", callerPriv, time.Now().UTC())
		if err != nil {
			t.Fatalf("SignRequest: %v", err)
		}
		rec := httptest.NewRecorder()
		sup.Handler().ServeHTTP(rec, req)
		resp := rec.Result()
		if err := podboot.VerifyResponse(resp, rec.Body.Bytes(), nonce, "inst-fa", "boot-fa", serverPub); err != nil {
			t.Fatalf("VerifyResponse(%s %s status=%d): %v", method, target, rec.Code, err)
		}
		return rec
	}

	// 1. In StateRestoreReady, workspace write MUST fail (409), while root=projected
	//    archive extract DOES NOT require workspace lease and succeeds!
	wsArchive := buildSupervisorTestTar(t, map[string][]byte{"a.txt": []byte("hello")})
	if rec := sendSigned(http.MethodPut, "/v1/files/archive?root=workspace", wsArchive, nil); rec.Code != http.StatusConflict {
		t.Fatalf("expected 409 for workspace archive in restore_ready, got %d %s", rec.Code, rec.Body.String())
	}

	projectedTar := buildSupervisorTestTar(t, map[string][]byte{"public/demo/BUNDLE.md": []byte("# Bundle")})
	if rec := sendSigned(http.MethodPut, "/v1/files/archive?root=projected&replace=public&read_only=true", projectedTar, nil); rec.Code != http.StatusOK {
		t.Fatalf("projected archive extract in restore_ready failed: %d %s", rec.Code, rec.Body.String())
	}

	// Stream from root=projected returns exact file bytes.
	if rec := sendSigned(http.MethodGet, "/v1/files/stream?root=projected&path=public/demo/BUNDLE.md", nil, nil); rec.Code != http.StatusOK || rec.Body.String() != "# Bundle" {
		t.Fatalf("stream projected file = (%d, %q)", rec.Code, rec.Body.String())
	}

	// 2. Promote to StateReady -> workspace mutations open.
	if rec := sendSigned(http.MethodPost, "/v1/state", []byte(`{"state":"ready"}`), nil); rec.Code != http.StatusOK {
		t.Fatalf("set ready: %d %s", rec.Code, rec.Body.String())
	}

	// Regular-only delete enforces EISDIR parity on directories & ignore_missing.
	if rec := sendSigned(http.MethodPut, "/v1/files/write?path=sub/file.txt", []byte("abc"), nil); rec.Code != http.StatusOK {
		t.Fatalf("write sub/file.txt: %d %s", rec.Code, rec.Body.String())
	}
	if rec := sendSigned(http.MethodDelete, "/v1/files/delete?path=sub&regular_only=true", nil, nil); rec.Code != http.StatusConflict {
		t.Fatalf("expected 409 is_directory on regular_only dir delete, got %d %s", rec.Code, rec.Body.String())
	}
	if rec := sendSigned(http.MethodDelete, "/v1/files/delete?path=missing.txt&regular_only=true&ignore_missing=true", nil, nil); rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on ignore_missing, got %d %s", rec.Code, rec.Body.String())
	}

	// 3. Chunked signed staging upload > 4 MiB (5 MiB regular file in 2 chunks).
	bigPayload := bytes.Repeat([]byte("K8S-PARITY-DATA-"), (5<<20)/16)
	bigSum := sha256.Sum256(bigPayload)
	bigSHA := hex.EncodeToString(bigSum[:])

	chunk1 := bigPayload[:3<<20]
	chunk2 := bigPayload[3<<20:]
	c1Sum := sha256.Sum256(chunk1)
	c2Sum := sha256.Sum256(chunk2)

	if rec := sendSigned(http.MethodPut, "/v1/files/stage/chunk?stage_id=up-big-1&offset=0", chunk1, map[string]string{
		"X-Chunk-SHA256": hex.EncodeToString(c1Sum[:]),
	}); rec.Code != http.StatusOK {
		t.Fatalf("stage chunk 1: %d %s", rec.Code, rec.Body.String())
	}
	if rec := sendSigned(http.MethodPut, "/v1/files/stage/chunk?stage_id=up-big-1&offset="+strconv.Itoa(len(chunk1)), chunk2, map[string]string{
		"X-Chunk-SHA256": hex.EncodeToString(c2Sum[:]),
	}); rec.Code != http.StatusOK {
		t.Fatalf("stage chunk 2: %d %s", rec.Code, rec.Body.String())
	}

	commitWriteBody, _ := json.Marshal(map[string]any{
		"stage_id":        "up-big-1",
		"root":            "workspace",
		"path":            "large/blob.bin",
		"mode":            "0640",
		"expected_size":   len(bigPayload),
		"expected_sha256": bigSHA,
	})
	if rec := sendSigned(http.MethodPost, "/v1/files/stage/commit-write", commitWriteBody, nil); rec.Code != http.StatusOK {
		t.Fatalf("commit-write: %d %s", rec.Code, rec.Body.String())
	}
	gotOnDisk, err := os.ReadFile(filepath.Join(wsDir, "large/blob.bin"))
	if err != nil || !bytes.Equal(gotOnDisk, bigPayload) {
		t.Fatalf("committed 5 MiB file mismatch: err=%v len=%d", err, len(gotOnDisk))
	}

	// 4. Packing > 4 MiB workspace archive returns 202 Accepted + stage_id, then
	//    GET /v1/files/stage/pack-chunk streams signed chunks and cleans up!
	packRec := sendSigned(http.MethodGet, "/v1/files/archive?root=workspace&path=large", nil, nil)
	if packRec.Code != http.StatusAccepted {
		t.Fatalf("expected 202 staged pack for >4MiB archive, got %d %s", packRec.Code, packRec.Body.String())
	}
	var packMeta struct {
		Staged      bool   `json:"staged"`
		StageID     string `json:"stage_id"`
		TotalBytes  int64  `json:"total_bytes"`
		FilesPacked int    `json:"files_packed"`
		SHA256      string `json:"sha256"`
	}
	if err := json.Unmarshal(packRec.Body.Bytes(), &packMeta); err != nil || !packMeta.Staged || packMeta.StageID == "" || packMeta.FilesPacked != 1 {
		t.Fatalf("unexpected staged pack metadata: %+v err=%v", packMeta, err)
	}

	var reassembled bytes.Buffer
	var off int64
	for off < packMeta.TotalBytes {
		target := "/v1/files/stage/pack-chunk?stage_id=" + packMeta.StageID + "&offset=" + strconv.FormatInt(off, 10) + "&length=" + strconv.FormatInt(2<<20, 10)
		chRec := sendSigned(http.MethodGet, target, nil, nil)
		if chRec.Code != http.StatusPartialContent && chRec.Code != http.StatusOK {
			t.Fatalf("pack-chunk at %d failed: %d %s", off, chRec.Code, chRec.Body.String())
		}
		reassembled.Write(chRec.Body.Bytes())
		off += int64(chRec.Body.Len())
	}
	gotPackSum := sha256.Sum256(reassembled.Bytes())
	if hex.EncodeToString(gotPackSum[:]) != packMeta.SHA256 {
		t.Fatalf("reassembled pack archive sha mismatch")
	}

	// Verify stage session was cleaned up after final chunk read.
	if rec := sendSigned(http.MethodGet, "/v1/files/stage/pack-chunk?stage_id="+packMeta.StageID+"&offset=0&length=1024", nil, nil); rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 after final pack-chunk cleanup, got %d", rec.Code)
	}

	// 5. Commit-extract via staged archive > 4 MiB into a new dest subdir.
	rawTar := reassembled.Bytes()
	tSum := sha256.Sum256(rawTar)
	for o := 0; o < len(rawTar); o += 2 << 20 {
		end := min(o+(2<<20), len(rawTar))
		part := rawTar[o:end]
		pSum := sha256.Sum256(part)
		rec := sendSigned(http.MethodPut, "/v1/files/stage/chunk?stage_id=up-tar-1&offset="+strconv.Itoa(o), part, map[string]string{
			"X-Chunk-SHA256": hex.EncodeToString(pSum[:]),
		})
		if rec.Code != http.StatusOK {
			t.Fatalf("stage tar chunk at %d: %d %s", o, rec.Code, rec.Body.String())
		}
	}
	commitExtBody, _ := json.Marshal(map[string]any{
		"stage_id":        "up-tar-1",
		"root":            "workspace",
		"dest":            "restored",
		"expected_size":   len(rawTar),
		"expected_sha256": hex.EncodeToString(tSum[:]),
	})
	extRec := sendSigned(http.MethodPost, "/v1/files/stage/commit-extract", commitExtBody, nil)
	if extRec.Code != http.StatusOK {
		t.Fatalf("commit-extract: %d %s", extRec.Code, extRec.Body.String())
	}
	var extRes podfiles.ArchiveExtractResult
	if err := json.Unmarshal(extRec.Body.Bytes(), &extRes); err != nil || extRes.FilesExtracted != 1 {
		t.Fatalf("unexpected commit-extract result: %+v err=%v", extRes, err)
	}
	restoredBytes, err := os.ReadFile(filepath.Join(wsDir, "restored/blob.bin"))
	if err != nil || !bytes.Equal(restoredBytes, bigPayload) {
		t.Fatalf("restored 5 MiB tar file mismatch: err=%v len=%d", err, len(restoredBytes))
	}

	// Stream max_bytes guard rejects oversized file before sending body.
	if rec := sendSigned(http.MethodGet, "/v1/files/stream?path=large/blob.bin&max_bytes=1024", nil, nil); rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 on max_bytes exceeded, got %d %s", rec.Code, rec.Body.String())
	}

	// Unread io.EOF helper sanity check.
	_ = io.EOF
}
