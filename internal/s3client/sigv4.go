package s3client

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

// SignRequestV4 signs req using AWS Signature Version 4.
// All business headers (such as Content-Type, If-Match, If-None-Match) must be
// populated before calling SignRequestV4. The canonical host is derived solely
// from req.URL.Host and mirrored to req.Host so the wire Host header, TLS SNI
// hostname, and signed canonical host can never diverge.
func SignRequestV4(req *http.Request, creds Credentials, region, payloadSHA256 string, now time.Time) {
	ts := now.UTC()
	amzDate := ts.Format("20060102T150405Z")
	dateStamp := ts.Format("20060102")

	// Enforce single authority source from req.URL.Host.
	authority := req.URL.Host
	req.Host = authority
	req.Header.Del("Host")

	req.Header.Set("X-Amz-Date", amzDate)
	req.Header.Set("X-Amz-Content-Sha256", payloadSHA256)
	if creds.SessionToken != "" {
		req.Header.Set("X-Amz-Security-Token", creds.SessionToken)
	}

	canonicalHeaders, signedHeaders := buildCanonicalHeaders(req, authority)
	canonicalURI := CanonicalizeURI(req.URL.Path)
	canonicalQuery := CanonicalizeQuery(req.URL.Query())

	canonicalRequest := strings.Join([]string{
		req.Method,
		canonicalURI,
		canonicalQuery,
		canonicalHeaders,
		signedHeaders,
		payloadSHA256,
	}, "\n")

	reqHash := SHA256Hex([]byte(canonicalRequest))
	credentialScope := dateStamp + "/" + region + "/" + sigV4Service + "/aws4_request"
	stringToSign := strings.Join([]string{
		sigV4Algorithm,
		amzDate,
		credentialScope,
		reqHash,
	}, "\n")

	signingKey := deriveSigningKey(creds.SecretKey, dateStamp, region, sigV4Service)
	signature := hex.EncodeToString(hmacSHA256(signingKey, stringToSign))

	authHeader := sigV4Algorithm +
		" Credential=" + creds.AccessKeyID + "/" + credentialScope +
		", SignedHeaders=" + signedHeaders +
		", Signature=" + signature
	req.Header.Set("Authorization", authHeader)
}

func buildCanonicalHeaders(req *http.Request, authority string) (string, string) {
	type kv struct {
		k string
		v string
	}
	headers := make([]kv, 0, len(req.Header)+1)
	headers = append(headers, kv{k: "host", v: authority})

	for k, vals := range req.Header {
		lk := strings.ToLower(strings.TrimSpace(k))
		if lk == "authorization" || lk == "host" {
			continue
		}
		trimmed := make([]string, len(vals))
		for i, v := range vals {
			trimmed[i] = collapseSpaces(strings.TrimSpace(v))
		}
		headers = append(headers, kv{k: lk, v: strings.Join(trimmed, ",")})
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

// CanonicalizeURI encodes an S3 request path according to AWS SigV4 rules
// without path.Clean rewriting, preserving '/' boundaries and percent-encoding
// all non-unreserved bytes as uppercase %XX.
func CanonicalizeURI(rawPath string) string {
	if rawPath == "" {
		return "/"
	}
	var b strings.Builder
	if !strings.HasPrefix(rawPath, "/") {
		b.WriteByte('/')
	}
	for i := 0; i < len(rawPath); i++ {
		c := rawPath[i]
		if c == '/' || isSigV4Unreserved(c) {
			b.WriteByte(c)
		} else {
			writePercentEncoded(&b, c)
		}
	}
	return b.String()
}

// CanonicalizeQuery encodes and sorts query parameters according to AWS SigV4.
func CanonicalizeQuery(q url.Values) string {
	if len(q) == 0 {
		return ""
	}
	type pair struct {
		k string
		v string
	}
	pairs := make([]pair, 0, len(q))
	for k, vals := range q {
		ek := AWSEncodeComponent(k)
		if len(vals) == 0 {
			pairs = append(pairs, pair{k: ek, v: ""})
			continue
		}
		for _, v := range vals {
			pairs = append(pairs, pair{k: ek, v: AWSEncodeComponent(v)})
		}
	}
	sort.Slice(pairs, func(i, j int) bool {
		if pairs[i].k != pairs[j].k {
			return pairs[i].k < pairs[j].k
		}
		return pairs[i].v < pairs[j].v
	})
	parts := make([]string, len(pairs))
	for i, p := range pairs {
		parts[i] = p.k + "=" + p.v
	}
	return strings.Join(parts, "&")
}

// AWSEncodeComponent percent-encodes a single SigV4 URI/query component.
func AWSEncodeComponent(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if isSigV4Unreserved(c) {
			b.WriteByte(c)
		} else {
			writePercentEncoded(&b, c)
		}
	}
	return b.String()
}

func isSigV4Unreserved(c byte) bool {
	return (c >= 'A' && c <= 'Z') ||
		(c >= 'a' && c <= 'z') ||
		(c >= '0' && c <= '9') ||
		c == '-' || c == '_' || c == '.' || c == '~'
}

func writePercentEncoded(b *strings.Builder, c byte) {
	const hexDigits = "0123456789ABCDEF"
	b.WriteByte('%')
	b.WriteByte(hexDigits[c>>4])
	b.WriteByte(hexDigits[c&0x0F])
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

// SHA256Hex returns the lowercase hexadecimal SHA-256 digest of data.
func SHA256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}
