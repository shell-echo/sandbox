package middleware

import (
	"net/http"

	"github.com/gin-gonic/gin"
)

// RouteBodyLimit overrides the default request body cap for one exact
// (Method, FullPath) Gin route pattern.
type RouteBodyLimit struct {
	Method   string
	FullPath string
	MaxBytes int64
}

// BodyLimit caps bytes read from every request body. Handlers receive
// *http.MaxBytesError when the limit is exceeded and can render a 413 response.
func BodyLimit(maxBytes int64) gin.HandlerFunc {
	return BodyLimitWithOverrides(maxBytes)
}

// BodyLimitWithOverrides caps bytes read from every request body using
// defaultMaxBytes unless the matched route's (Method, FullPath) matches an
// explicit override.
func BodyLimitWithOverrides(defaultMaxBytes int64, overrides ...RouteBodyLimit) gin.HandlerFunc {
	type routeKey struct {
		method   string
		fullPath string
	}
	table := make(map[routeKey]int64, len(overrides))
	for _, ov := range overrides {
		if ov.Method == "" || ov.FullPath == "" || ov.MaxBytes <= 0 {
			continue
		}
		table[routeKey{method: ov.Method, fullPath: ov.FullPath}] = ov.MaxBytes
	}
	return func(c *gin.Context) {
		if c.Request.Body != nil {
			limit := defaultMaxBytes
			if len(table) > 0 {
				if ov, ok := table[routeKey{method: c.Request.Method, fullPath: c.FullPath()}]; ok {
					limit = ov
				}
			}
			c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, limit)
		}
		c.Next()
	}
}
