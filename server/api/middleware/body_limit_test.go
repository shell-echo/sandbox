package middleware

import (
	"bytes"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
)

func TestBodyLimitWithOverrides(t *testing.T) {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.Use(BodyLimitWithOverrides(
		64,
		RouteBodyLimit{Method: http.MethodPut, FullPath: "/instances/:id/files", MaxBytes: 512},
	))

	readHandler := func(c *gin.Context) {
		n, err := io.Copy(io.Discard, c.Request.Body)
		if err != nil {
			var tooLarge *http.MaxBytesError
			if errors.As(err, &tooLarge) {
				c.Status(http.StatusRequestEntityTooLarge)
				return
			}
			c.Status(http.StatusBadRequest)
			return
		}
		c.JSON(http.StatusOK, gin.H{"bytes": n})
	}

	r.POST("/instances", readHandler)
	r.PUT("/instances/:id/files", readHandler)
	r.POST("/instances/:id/files", readHandler)

	// 1. Default JSON route rejects > 64 bytes with 413.
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/instances", bytes.NewReader(bytes.Repeat([]byte("a"), 65))))
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("POST /instances 65B = %d, want 413", rec.Code)
	}

	// 2. Exact matching (PUT, /instances/:id/files) accepts 256B and 512B, rejects 513B.
	rec = httptest.NewRecorder()
	r.ServeHTTP(rec, httptest.NewRequest(http.MethodPut, "/instances/inst-1/files", bytes.NewReader(bytes.Repeat([]byte("b"), 512))))
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT /instances/inst-1/files 512B = %d, want 200", rec.Code)
	}

	rec = httptest.NewRecorder()
	r.ServeHTTP(rec, httptest.NewRequest(http.MethodPut, "/instances/inst-1/files", bytes.NewReader(bytes.Repeat([]byte("b"), 513))))
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("PUT /instances/inst-1/files 513B = %d, want 413", rec.Code)
	}

	// 3. Different method on same path stays capped at default 64B.
	rec = httptest.NewRecorder()
	r.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/instances/inst-1/files", bytes.NewReader(bytes.Repeat([]byte("c"), 100))))
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("POST /instances/inst-1/files 100B = %d, want 413", rec.Code)
	}
}
