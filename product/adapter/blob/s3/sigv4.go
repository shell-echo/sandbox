// Package s3 provides a bounded, TLS-authenticated, content-addressed
// S3-compatible object storage adapter implementing product.BlobStore and
// product.WorkspaceContentSource. No credentials, raw endpoints, or backend
// diagnostics cross the adapter error boundary.
package s3

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
)

const (
	sigV4Algorithm = "AWS4-HMAC-SHA256"
	sigV4Service   = "s3"
)

func signRequestV4(req *http.Request, accessKey, secretKey, region, payloadSHA256 string, now time.Time) {
	ts := now.UTC()
	amzDate := ts.Format("20060102T150405Z")
	dateStamp := ts.Format("20060102")

	req.Header.Set("Host", req.URL.Host)
	req.Header.Set("X-Amz-Date", amzDate)
	req.Header.Set("X-Amz-Content-Sha256", payloadSHA256)

	canonicalHeaders, signedHeaders := buildCanonicalHeaders(req)
	canonicalURI := canonicalizePath(req.URL.EscapedPath())
	canonicalQuery := canonicalizeQuery(req.URL.Query())

	canonicalRequest := strings.Join([]string{
		req.Method,
		canonicalURI,
		canonicalQuery,
		canonicalHeaders,
		signedHeaders,
		payloadSHA256,
	}, "\n")

	reqHash := sha256Hex([]byte(canonicalRequest))
	credentialScope := dateStamp + "/" + region + "/" + sigV4Service + "/aws4_request"
	stringToSign := strings.Join([]string{
		sigV4Algorithm,
		amzDate,
		credentialScope,
		reqHash,
	}, "\n")

	signingKey := deriveSigningKey(secretKey, dateStamp, region, sigV4Service)
	signature := hex.EncodeToString(hmacSHA256(signingKey, stringToSign))

	authHeader := sigV4Algorithm +
		" Credential=" + accessKey + "/" + credentialScope +
		", SignedHeaders=" + signedHeaders +
		", Signature=" + signature
	req.Header.Set("Authorization", authHeader)
}

func buildCanonicalHeaders(req *http.Request) (string, string) {
	type kv struct {
		k string
		v string
	}
	headers := make([]kv, 0, len(req.Header)+1)
	hasHost := false
	for k, vals := range req.Header {
		lk := strings.ToLower(strings.TrimSpace(k))
		if lk == "authorization" {
			continue
		}
		if lk == "host" {
			hasHost = true
		}
		trimmed := make([]string, len(vals))
		for i, v := range vals {
			trimmed[i] = collapseSpaces(strings.TrimSpace(v))
		}
		headers = append(headers, kv{k: lk, v: strings.Join(trimmed, ",")})
	}
	if !hasHost {
		headers = append(headers, kv{k: "host", v: req.URL.Host})
	}
	sort.Slice(headers, func(i, j int) bool { return headers[i].k < headers[j].k })

	var canon strings.Builder
	names := make([]string, 0, len(headers))
	for _, h := range headers {
		canon.WriteString(h.k)
		canon.WriteByte(':')
		canon.WriteString(h.v)
		canon.WriteByte('\n')
		names = append(names, h.k)
	}
	return canon.String(), strings.Join(names, ";")
}

func canonicalizePath(escapedPath string) string {
	if escapedPath == "" {
		return "/"
	}
	return escapedPath
}

func canonicalizeQuery(q url.Values) string {
	if len(q) == 0 {
		return ""
	}
	keys := make([]string, 0, len(q))
	for k := range q {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		vals := append([]string(nil), q[k]...)
		sort.Strings(vals)
		for _, v := range vals {
			parts = append(parts, awsURLEncode(k)+"="+awsURLEncode(v))
		}
	}
	return strings.Join(parts, "&")
}

func awsURLEncode(s string) string {
	escaped := url.QueryEscape(s)
	escaped = strings.ReplaceAll(escaped, "+", "%20")
	escaped = strings.ReplaceAll(escaped, "*", "%2A")
	escaped = strings.ReplaceAll(escaped, "%7E", "~")
	return escaped
}

func collapseSpaces(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

func deriveSigningKey(secretKey, dateStamp, region, service string) []byte {
	kDate := hmacSHA256([]byte("AWS4"+secretKey), dateStamp)
	kRegion := hmacSHA256(kDate, region)
	kService := hmacSHA256(kRegion, service)
	return hmacSHA256(kService, "aws4_request")
}

func hmacSHA256(key []byte, data string) []byte {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte(data))
	return mac.Sum(nil)
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}
