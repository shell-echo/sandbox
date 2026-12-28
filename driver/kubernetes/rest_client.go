package kubernetes

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	defaultServiceAccountTokenFile = "/var/run/secrets/kubernetes.io/serviceaccount/token"
	defaultServiceAccountCAFile    = "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt"
	defaultTokenRefreshInterval    = 30 * time.Second
	maxServiceAccountTokenBytes    = 64 << 10
	maxCACertBundleBytes           = 1 << 20
	maxK8sAPIResponseBytes         = 8 << 20
)

// RESTClientConfig configures a dependency-free Kubernetes REST API client
// implementing PodClient, RuntimePodClient, PreconditionedPodDeleter,
// PVCVerifier, and ClusterCapabilitiesDiscoverer.
type RESTClientConfig struct {
	BaseURL              string // e.g. https://kubernetes.default.svc
	BearerToken          string
	BearerTokenFile      string // optional projected ServiceAccount token file with automatic refresh
	TokenRefreshInterval time.Duration
	CACertPEM            []byte
	CACertFile           string // optional clean absolute path to CA PEM bundle (non-empty fail-closed, H-09)
	HTTPClient           *http.Client
	Clock                func() time.Time // optional deterministic clock for tests (L-03)
}

// InClusterRESTClientConfig builds a fail-closed RESTClientConfig from standard
// Kubernetes in-cluster environment variables and ServiceAccount mounts.
func InClusterRESTClientConfig() (RESTClientConfig, error) {
	host := strings.TrimSpace(os.Getenv("KUBERNETES_SERVICE_HOST"))
	port := strings.TrimSpace(os.Getenv("KUBERNETES_SERVICE_PORT"))
	if host == "" || port == "" {
		return RESTClientConfig{}, errors.New("in-cluster kubernetes environment missing KUBERNETES_SERVICE_HOST or KUBERNETES_SERVICE_PORT")
	}
	if err := validateK8sAPIHost(host); err != nil {
		return RESTClientConfig{}, fmt.Errorf("invalid KUBERNETES_SERVICE_HOST: %w", err)
	}
	pNum, err := strconv.Atoi(port)
	if err != nil || pNum < 1 || pNum > 65535 {
		return RESTClientConfig{}, errors.New("invalid KUBERNETES_SERVICE_PORT")
	}
	caPEM, err := readBoundedRegularFile(defaultServiceAccountCAFile, maxCACertBundleBytes)
	if err != nil {
		return RESTClientConfig{}, fmt.Errorf("read in-cluster kubernetes CA cert: %w", err)
	}
	if len(bytes.TrimSpace(caPEM)) == 0 {
		return RESTClientConfig{}, errors.New("in-cluster kubernetes CA cert file is empty")
	}
	return RESTClientConfig{
		BaseURL:              "https://" + net.JoinHostPort(host, port),
		BearerTokenFile:      defaultServiceAccountTokenFile,
		TokenRefreshInterval: defaultTokenRefreshInterval,
		CACertPEM:            caPEM,
	}, nil
}

func validateK8sAPIHost(host string) error {
	if host == "" || strings.ContainsAny(host, " \t\r\n/\\:@?#") {
		return errors.New("malformed host")
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return nil
	}
	if len(host) > 253 {
		return errors.New("hostname too long")
	}
	for _, lbl := range strings.Split(strings.TrimSuffix(host, "."), ".") {
		if !isRFC1123Label(strings.ToLower(lbl)) {
			return fmt.Errorf("invalid hostname label %q", lbl)
		}
	}
	return nil
}

// RESTClient communicates directly with the Kubernetes Core v1 Pod/PVC and
// node.k8s.io/v1 RuntimeClass APIs using standard net/http, supporting atomic
// preconditions.uid deletes, projected ServiceAccount token rotation, and
// paginated list operations.
type RESTClient struct {
	baseURL              string
	bearerToken          string
	bearerTokenFile      string
	tokenRefreshInterval time.Duration
	httpClient           *http.Client
	clock                func() time.Time

	tokenMu     sync.Mutex
	cachedToken string
	tokenLoaded time.Time
	refreshing  chan struct{}
}

var (
	_ PodClient                     = (*RESTClient)(nil)
	_ RuntimePodClient              = (*RESTClient)(nil)
	_ PreconditionedPodDeleter      = (*RESTClient)(nil)
	_ PVCVerifier                   = (*RESTClient)(nil)
	_ ClusterCapabilitiesDiscoverer = (*RESTClient)(nil)
)

// readBoundedRegularFile opens the target file FIRST and validates fstat on the
// opened descriptor so Stat/Open races cannot swap the validated file (M-03).
func readBoundedRegularFile(path string, maxBytes int64) ([]byte, error) {
	clean := strings.TrimSpace(path)
	if clean == "" || clean != path || !filepath.IsAbs(clean) || filepath.Clean(clean) != clean || clean == "/" {
		return nil, errors.New("path must be a clean non-root absolute path")
	}
	// Note: Kubernetes projected ServiceAccount mounts use atomic symlink swaps
	// (..data -> ..timestamp), so we open and immediately fstat the open fd.
	f, err := os.Open(clean)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("file must be a regular file")
	}
	if info.Size() > maxBytes {
		return nil, fmt.Errorf("file exceeds %d byte ceiling", maxBytes)
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > maxBytes {
		return nil, fmt.Errorf("file exceeds %d byte ceiling", maxBytes)
	}
	return raw, nil
}

func NewRESTClient(cfg RESTClientConfig) (*RESTClient, error) {
	base := strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/")
	if base == "" {
		return nil, errors.New("kubernetes api base_url is required")
	}
	u, err := url.Parse(base)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("kubernetes api base_url must be a clean http or https URL")
	}
	if err := validateK8sAPIHost(u.Hostname()); err != nil {
		return nil, fmt.Errorf("invalid kubernetes api host: %w", err)
	}
	if pStr := u.Port(); pStr != "" {
		pNum, pErr := strconv.Atoi(pStr)
		if pErr != nil || pNum < 1 || pNum > 65535 {
			return nil, errors.New("invalid kubernetes api port")
		}
	}
	token := strings.TrimSpace(cfg.BearerToken)
	tokenFile := strings.TrimSpace(cfg.BearerTokenFile)
	if token != "" && tokenFile != "" {
		return nil, errors.New("specify either bearer_token or bearer_token_file, not both")
	}
	if strings.ContainsAny(token, "\r\n\x00") {
		return nil, errors.New("invalid bearer token characters")
	}
	if tokenFile != "" {
		raw, rErr := readBoundedRegularFile(tokenFile, maxServiceAccountTokenBytes)
		if rErr != nil {
			return nil, fmt.Errorf("read kubernetes bearer_token_file: %w", rErr)
		}
		loaded := strings.TrimSpace(string(raw))
		if loaded == "" || strings.ContainsAny(loaded, "\r\n\x00") {
			return nil, errors.New("kubernetes bearer_token_file is empty or contains invalid characters")
		}
		token = loaded
	}
	// Refuse sending Bearer credentials over plaintext HTTP to non-loopback hosts.
	if u.Scheme == "http" && (token != "" || tokenFile != "") {
		host := strings.ToLower(u.Hostname())
		ip, ipErr := netip.ParseAddr(host)
		if host != "localhost" && (ipErr != nil || !ip.IsLoopback()) {
			return nil, errors.New("refusing to send kubernetes bearer token over plaintext http")
		}
	}

	// H-09: Distinguish unset CA from configured-but-empty/invalid CA (fail closed).
	caPEM := cfg.CACertPEM
	if caFile := strings.TrimSpace(cfg.CACertFile); caFile != "" {
		if len(caPEM) > 0 {
			return nil, errors.New("specify either ca_cert_pem or ca_cert_file, not both")
		}
		loadedCA, caErr := readBoundedRegularFile(caFile, maxCACertBundleBytes)
		if caErr != nil {
			return nil, fmt.Errorf("read kubernetes ca_cert_file: %w", caErr)
		}
		if len(bytes.TrimSpace(loadedCA)) == 0 {
			return nil, errors.New("kubernetes ca_cert_file is empty")
		}
		caPEM = loadedCA
	} else if cfg.CACertPEM != nil && len(bytes.TrimSpace(cfg.CACertPEM)) == 0 {
		return nil, errors.New("kubernetes ca_cert_pem is empty")
	}

	hc := cfg.HTTPClient
	if hc == nil {
		tr := &http.Transport{
			Proxy:           nil,
			TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12},
		}
		if len(caPEM) > 0 {
			pool := x509.NewCertPool()
			if !pool.AppendCertsFromPEM(caPEM) {
				return nil, errors.New("invalid kubernetes CA PEM bundle")
			}
			tr.TLSClientConfig.RootCAs = pool
		}
		hc = &http.Client{
			Timeout:   30 * time.Second,
			Transport: tr,
			CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}
	refresh := cfg.TokenRefreshInterval
	if refresh <= 0 {
		refresh = defaultTokenRefreshInterval
	}
	clk := cfg.Clock
	if clk == nil {
		clk = time.Now
	}
	c := &RESTClient{
		baseURL:              base,
		bearerToken:          cfg.BearerToken,
		bearerTokenFile:      tokenFile,
		tokenRefreshInterval: refresh,
		httpClient:           hc,
		clock:                clk,
	}
	if tokenFile != "" {
		c.cachedToken = token
		c.tokenLoaded = clk()
	} else {
		c.bearerToken = token
	}
	return c, nil
}

// currentBearerToken refreshes projected ServiceAccount tokens outside tokenMu
// with context-cancellable single-flight waiting (M-03).
func (c *RESTClient) currentBearerToken(ctx context.Context) (string, error) {
	if c.bearerTokenFile == "" {
		return c.bearerToken, nil
	}
	for {
		c.tokenMu.Lock()
		now := c.clock()
		if c.cachedToken != "" && now.Sub(c.tokenLoaded) < c.tokenRefreshInterval {
			tok := c.cachedToken
			c.tokenMu.Unlock()
			return tok, nil
		}
		if waitCh := c.refreshing; waitCh != nil {
			c.tokenMu.Unlock()
			select {
			case <-ctx.Done():
				return "", ctx.Err()
			case <-waitCh:
				continue
			}
		}
		doneCh := make(chan struct{})
		c.refreshing = doneCh
		c.tokenMu.Unlock()

		raw, err := readBoundedRegularFile(c.bearerTokenFile, maxServiceAccountTokenBytes)
		var tok string
		if err == nil {
			tok = strings.TrimSpace(string(raw))
			if tok == "" || strings.ContainsAny(tok, "\r\n\x00") {
				err = errors.New("reloaded kubernetes bearer token is invalid")
			}
		}

		c.tokenMu.Lock()
		if err == nil {
			c.cachedToken = tok
			c.tokenLoaded = c.clock()
		}
		c.refreshing = nil
		close(doneCh)
		c.tokenMu.Unlock()

		if err != nil {
			return "", fmt.Errorf("reload kubernetes bearer_token_file: %w", err)
		}
		return tok, nil
	}
}

func (c *RESTClient) do(ctx context.Context, method, path string, body any) (int, []byte, error) {
	if err := ctx.Err(); err != nil {
		return 0, nil, err
	}
	var r io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return 0, nil, err
		}
		r = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, r)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	tok, err := c.currentBearerToken(ctx)
	if err != nil {
		return 0, nil, err
	}
	if tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	respBody, err := io.ReadAll(io.LimitReader(resp.Body, maxK8sAPIResponseBytes+1))
	if err != nil {
		return resp.StatusCode, nil, err
	}
	// L-02: Explicitly detect response body ceiling overflow instead of JSON decode error.
	if int64(len(respBody)) > maxK8sAPIResponseBytes {
		return resp.StatusCode, nil, ErrResponseTooLarge
	}
	return resp.StatusCode, respBody, nil
}

func (c *RESTClient) CreatePod(ctx context.Context, spec PodSpec) error {
	var (
		vols   []map[string]any
		mounts []map[string]any
	)
	if spec.TmpfsSizeBytes > 0 {
		vols = append(vols, map[string]any{
			"name": "tmpfs",
			"emptyDir": map[string]any{
				"medium":    "Memory",
				"sizeLimit": fmt.Sprintf("%d", spec.TmpfsSizeBytes),
			},
		})
		mounts = append(mounts, map[string]any{
			"name":      "tmpfs",
			"mountPath": "/tmp",
		})
	}
	if spec.WorkspacePVCName != "" {
		vols = append(vols, map[string]any{
			"name": "workspace",
			"persistentVolumeClaim": map[string]any{
				"claimName": spec.WorkspacePVCName,
				"readOnly":  spec.WorkspaceReadOnly,
			},
		})
		mountPath := spec.WorkspaceMountPath
		if mountPath == "" {
			mountPath = "/workspace"
		}
		mounts = append(mounts, map[string]any{
			"name":      "workspace",
			"mountPath": mountPath,
			"readOnly":  spec.WorkspaceReadOnly,
		})
	}

	payload := map[string]any{
		"apiVersion": "v1",
		"kind":       "Pod",
		"metadata": map[string]any{
			"name":      spec.Name,
			"namespace": spec.Namespace,
			"labels":    spec.Labels,
		},
		"spec": map[string]any{
			"restartPolicy":                spec.RestartPolicy,
			"shareProcessNamespace":        spec.ShareProcessNamespace,
			"automountServiceAccountToken": spec.AutomountServiceAccountToken,
			"hostNetwork":                  spec.HostNetwork,
			"hostPID":                      spec.HostPID,
			"hostIPC":                      spec.HostIPC,
			"runtimeClassName":             optionalString(spec.RuntimeClassName),
			"securityContext": map[string]any{
				"runAsNonRoot": spec.SecurityContext.RunAsNonRoot,
				"runAsUser":    spec.SecurityContext.RunAsUser,
				"runAsGroup":   spec.SecurityContext.RunAsGroup,
				"fsGroup":      spec.SecurityContext.FSGroup,
			},
			"nodeSelector": spec.NodeSelector,
			"tolerations":  k8sTolerations(spec.Tolerations),
			"volumes":      vols,
			"containers": []map[string]any{
				{
					"name":            "sandbox",
					"image":           spec.Image,
					"command":         spec.Command,
					"workingDir":      spec.WorkingDir,
					"env":             k8sEnv(spec.Env),
					"volumeMounts":    mounts,
					"securityContext": k8sContainerSecurityContext(spec.SecurityContext),
					"resources":       k8sResources(spec.NanoCPUs, spec.MemoryBytes, spec.EphemeralStorageRequestBytes, spec.EphemeralStorageLimitBytes),
				},
			},
		},
	}
	code, _, err := c.do(ctx, http.MethodPost, fmt.Sprintf("/api/v1/namespaces/%s/pods", url.PathEscape(spec.Namespace)), payload)
	if err != nil {
		return err
	}
	if code == http.StatusConflict {
		return ErrPodAlreadyExists
	}
	if code < 200 || code >= 300 {
		return fmt.Errorf("kubernetes create pod returned HTTP %d", code)
	}
	return nil
}

// CreateRuntimePod submits a hardened multi-container RuntimePodSpec to the
// Kubernetes API server and returns the server-assigned Pod UID (H-04).
func (c *RESTClient) CreateRuntimePod(ctx context.Context, spec RuntimePodSpec) error {
	_, err := c.CreateRuntimePodWithUID(ctx, spec)
	return err
}

// CreateRuntimePodWithUID submits RuntimePodSpec and returns the Kubernetes
// API-assigned metadata.uid so callers can anchor Pod identity at creation time (H-04).
func (c *RESTClient) CreateRuntimePodWithUID(ctx context.Context, spec RuntimePodSpec) (string, error) {
	vols := make([]map[string]any, 0, len(spec.Volumes)+len(spec.SecretVolumes))
	for _, v := range spec.Volumes {
		ed := map[string]any{
			"sizeLimit": fmt.Sprintf("%d", v.SizeLimitBytes),
		}
		if v.Medium != "" {
			ed["medium"] = v.Medium
		}
		vols = append(vols, map[string]any{
			"name":     v.Name,
			"emptyDir": ed,
		})
	}
	for _, sv := range spec.SecretVolumes {
		secObj := map[string]any{
			"secretName":  sv.SecretName,
			"defaultMode": sv.DefaultMode,
		}
		if len(sv.Items) > 0 {
			items := make([]map[string]string, 0, len(sv.Items))
			for _, it := range sv.Items {
				items = append(items, map[string]string{"key": it.Key, "path": it.Path})
			}
			secObj["items"] = items
		}
		vols = append(vols, map[string]any{
			"name":   sv.Name,
			"secret": secObj,
		})
	}
	containers := make([]map[string]any, 0, len(spec.Containers))
	for _, ctr := range spec.Containers {
		mounts := make([]map[string]any, 0, len(ctr.VolumeMounts))
		for _, m := range ctr.VolumeMounts {
			mounts = append(mounts, map[string]any{
				"name":      m.Name,
				"mountPath": m.MountPath,
				"readOnly":  m.ReadOnly,
			})
		}
		envList := k8sEnvAny(ctr.Env)
		if ctr.Name == "supervisor" {
			// Inject Kubernetes Pod UID via Downward API so supervisor binds auth to real Pod UID (P1-N19).
			envList = append(envList, map[string]any{
				"name": "SANDBOX_POD_UID",
				"valueFrom": map[string]any{
					"fieldRef": map[string]string{"fieldPath": "metadata.uid"},
				},
			})
		}
		item := map[string]any{
			"name":            ctr.Name,
			"image":           ctr.Image,
			"command":         ctr.Command,
			"args":            ctr.Args,
			"env":             envList,
			"workingDir":      ctr.WorkingDir,
			"volumeMounts":    mounts,
			"securityContext": k8sContainerSecurityContext(ctr.SecurityContext),
			"resources":       k8sResources(ctr.NanoCPUs, ctr.MemoryBytes, ctr.EphemeralStorageRequestBytes, ctr.EphemeralStorageLimitBytes),
		}
		if len(ctr.Ports) > 0 {
			ports := make([]map[string]any, 0, len(ctr.Ports))
			for _, cp := range ctr.Ports {
				pm := map[string]any{
					"containerPort": cp.ContainerPort,
				}
				if cp.Name != "" {
					pm["name"] = cp.Name
				}
				if cp.Protocol != "" {
					pm["protocol"] = cp.Protocol
				}
				ports = append(ports, pm)
			}
			item["ports"] = ports
		}
		if ctr.LivenessProbe != nil {
			item["livenessProbe"] = k8sProbe(ctr.LivenessProbe)
		}
		if ctr.ReadinessProbe != nil {
			item["readinessProbe"] = k8sProbe(ctr.ReadinessProbe)
		}
		containers = append(containers, item)
	}
	spread := make([]map[string]any, 0, len(spec.TopologySpreadConstraints))
	for _, ts := range spec.TopologySpreadConstraints {
		spread = append(spread, map[string]any{
			"maxSkew":           ts.MaxSkew,
			"topologyKey":       ts.TopologyKey,
			"whenUnsatisfiable": ts.WhenUnsatisfiable,
			"labelSelector": map[string]any{
				"matchLabels": ts.MatchLabels,
			},
		})
	}
	payload := map[string]any{
		"apiVersion": "v1",
		"kind":       "Pod",
		"metadata": map[string]any{
			"name":      spec.Name,
			"namespace": spec.Namespace,
			"labels":    spec.Labels,
		},
		"spec": map[string]any{
			"restartPolicy":                spec.RestartPolicy,
			"shareProcessNamespace":        spec.ShareProcessNamespace,
			"enableServiceLinks":           spec.EnableServiceLinks,
			"automountServiceAccountToken": spec.AutomountServiceAccountToken,
			"hostNetwork":                  spec.HostNetwork,
			"hostPID":                      spec.HostPID,
			"hostIPC":                      spec.HostIPC,
			"runtimeClassName":             optionalString(spec.RuntimeClassName),
			"nodeSelector":                 spec.NodeSelector,
			"tolerations":                  k8sTolerations(spec.Tolerations),
			"topologySpreadConstraints":    spread,
			"securityContext": map[string]any{
				"runAsNonRoot": true,
				"runAsUser":    1000,
				"runAsGroup":   1000,
				"fsGroup":      1000,
			},
			"volumes":    vols,
			"containers": containers,
		},
	}
	code, body, err := c.do(ctx, http.MethodPost, fmt.Sprintf("/api/v1/namespaces/%s/pods", url.PathEscape(spec.Namespace)), payload)
	if err != nil {
		return "", err
	}
	if code == http.StatusConflict {
		return "", ErrPodAlreadyExists
	}
	if code == http.StatusUnauthorized || code == http.StatusForbidden {
		return "", fmt.Errorf("%w: kubernetes create runtime pod returned HTTP %d", ErrAPIAuthDenied, code)
	}
	if code < 200 || code >= 300 {
		return "", fmt.Errorf("kubernetes create runtime pod returned HTTP %d", code)
	}
	var created struct {
		Metadata struct {
			UID string `json:"uid"`
		} `json:"metadata"`
	}
	_ = json.Unmarshal(body, &created)
	return strings.TrimSpace(created.Metadata.UID), nil
}

type k8sIntOrStringPort struct {
	IntVal int
	StrVal string
}

func (p *k8sIntOrStringPort) UnmarshalJSON(data []byte) error {
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" || trimmed == "null" {
		return nil
	}
	if strings.HasPrefix(trimmed, `"`) {
		var s string
		if err := json.Unmarshal(data, &s); err != nil {
			return err
		}
		p.StrVal = s
		return nil
	}
	var n int
	if err := json.Unmarshal(data, &n); err != nil {
		return err
	}
	p.IntVal = n
	return nil
}

type k8sPodWire struct {
	Metadata struct {
		UID               string            `json:"uid"`
		Name              string            `json:"name"`
		Namespace         string            `json:"namespace"`
		Labels            map[string]string `json:"labels"`
		CreationTimestamp string            `json:"creationTimestamp,omitempty"`
		DeletionTimestamp string            `json:"deletionTimestamp,omitempty"`
	} `json:"metadata"`
	Spec struct {
		NodeName         string `json:"nodeName"`
		RuntimeClassName string `json:"runtimeClassName,omitempty"`
		Containers       []struct {
			Name  string   `json:"name"`
			Args  []string `json:"args"`
			Ports []struct {
				Name          string `json:"name"`
				ContainerPort int    `json:"containerPort"`
			} `json:"ports"`
			Resources struct {
				Limits map[string]string `json:"limits"`
			} `json:"resources"`
			ReadinessProbe *struct {
				HTTPGet *struct {
					Port k8sIntOrStringPort `json:"port"`
				} `json:"httpGet"`
			} `json:"readinessProbe"`
		} `json:"containers"`
	} `json:"spec"`
	Status struct {
		Phase      string `json:"phase"`
		PodIP      string `json:"podIP"`
		StartTime  string `json:"startTime,omitempty"`
		Conditions []struct {
			Type               string `json:"type"`
			Status             string `json:"status"`
			LastTransitionTime string `json:"lastTransitionTime,omitempty"`
		} `json:"conditions"`
		ContainerStatuses []struct {
			RestartCount int32 `json:"restartCount"`
			State        struct {
				Waiting *struct {
					Reason string `json:"reason"`
				} `json:"waiting,omitempty"`
				Terminated *struct {
					Reason string `json:"reason"`
				} `json:"terminated,omitempty"`
			} `json:"state"`
		} `json:"containerStatuses"`
	} `json:"status"`
}

func (p k8sPodWire) toPodStatus() PodStatus {
	var (
		maxRestarts   int32
		termReason    string
		waitingReason string
	)
	for _, cs := range p.Status.ContainerStatuses {
		if cs.RestartCount > maxRestarts {
			maxRestarts = cs.RestartCount
		}
		if cs.State.Waiting != nil && cs.State.Waiting.Reason != "" {
			if k8sReasonPriority(cs.State.Waiting.Reason) > k8sReasonPriority(waitingReason) {
				waitingReason = cs.State.Waiting.Reason
			}
		}
		if cs.State.Terminated != nil && cs.State.Terminated.Reason != "" {
			if k8sReasonPriority(cs.State.Terminated.Reason) > k8sReasonPriority(termReason) {
				termReason = cs.State.Terminated.Reason
			}
		}
	}
	// Require explicit Ready=True when Pod is Running (P1-N20), and capture
	// Ready condition's lastTransitionTime for accurate NotReady duration (M-04).
	readyTrue := false
	var readyTransitionAt time.Time
	for _, cond := range p.Status.Conditions {
		if cond.Type == "Ready" {
			if cond.Status == "True" {
				readyTrue = true
			}
			if cond.LastTransitionTime != "" {
				if ts, err := time.Parse(time.RFC3339, cond.LastTransitionTime); err == nil {
					readyTransitionAt = ts.UTC()
				}
			}
		}
	}
	notReady := p.Status.Phase == "Running" && !readyTrue

	var totalMemBytes int64
	supPort := 0
	for _, ctr := range p.Spec.Containers {
		if rawMem, ok := ctr.Resources.Limits["memory"]; ok {
			if b, err := parseK8sQuantityBytes(rawMem); err == nil && b > 0 {
				if totalMemBytes > math.MaxInt64-b {
					totalMemBytes = math.MaxInt64
				} else {
					totalMemBytes += b
				}
			}
		}
		if ctr.Name == "supervisor" {
			// Prefer explicit named "rpc" containerPort, then --listen arg port,
			// and only fall back to readinessProbe.httpGet.port for legacy specs
			// so dedicated mTLS HTTP probe ports never hijack RPC discovery.
			for _, cp := range ctr.Ports {
				if cp.Name == "rpc" && cp.ContainerPort > 0 {
					supPort = cp.ContainerPort
					break
				}
			}
			if supPort == 0 {
				supPort = parseListenArgPort(ctr.Args)
			}
			if supPort == 0 && ctr.ReadinessProbe != nil && ctr.ReadinessProbe.HTTPGet != nil {
				rp := ctr.ReadinessProbe.HTTPGet.Port
				if rp.IntVal > 0 {
					supPort = rp.IntVal
				} else if rp.StrVal != "" {
					for _, cp := range ctr.Ports {
						if cp.Name == rp.StrVal && cp.ContainerPort > 0 {
							supPort = cp.ContainerPort
							break
						}
					}
				}
			}
		}
	}
	var createdAt, startedAt time.Time
	if p.Metadata.CreationTimestamp != "" {
		if ts, err := time.Parse(time.RFC3339, p.Metadata.CreationTimestamp); err == nil {
			createdAt = ts.UTC()
		}
	}
	if p.Status.StartTime != "" {
		if ts, err := time.Parse(time.RFC3339, p.Status.StartTime); err == nil {
			startedAt = ts.UTC()
		}
	}
	return PodStatus{
		UID:                   p.Metadata.UID,
		Name:                  p.Metadata.Name,
		Namespace:             p.Metadata.Namespace,
		Labels:                p.Metadata.Labels,
		Phase:                 p.Status.Phase,
		PodIP:                 p.Status.PodIP,
		NodeName:              p.Spec.NodeName,
		RuntimeClassName:      p.Spec.RuntimeClassName,
		SupervisorPort:        supPort,
		MemoryLimitBytes:      totalMemBytes,
		CreatedAt:             createdAt,
		StartedAt:             startedAt,
		ReadyTransitionAt:     readyTransitionAt,
		DeletionTimestamp:     p.Metadata.DeletionTimestamp,
		NotReady:              notReady,
		ContainerRestartCount: maxRestarts,
		WaitingReason:         waitingReason,
		TerminatedReason:      termReason,
	}
}

func (c *RESTClient) GetPod(ctx context.Context, namespace, name string) (PodStatus, error) {
	code, body, err := c.do(ctx, http.MethodGet, fmt.Sprintf("/api/v1/namespaces/%s/pods/%s", url.PathEscape(namespace), url.PathEscape(name)), nil)
	if err != nil {
		return PodStatus{}, err
	}
	if code == http.StatusNotFound {
		return PodStatus{}, ErrPodNotFound
	}
	if code == http.StatusUnauthorized || code == http.StatusForbidden {
		return PodStatus{}, fmt.Errorf("%w: kubernetes get pod returned HTTP %d", ErrAPIAuthDenied, code)
	}
	if code < 200 || code >= 300 {
		return PodStatus{}, fmt.Errorf("kubernetes get pod returned HTTP %d", code)
	}
	var wire k8sPodWire
	if err := json.Unmarshal(body, &wire); err != nil {
		return PodStatus{}, err
	}
	return wire.toPodStatus(), nil
}

func (c *RESTClient) DeletePod(ctx context.Context, namespace, name string) error {
	code, _, err := c.do(ctx, http.MethodDelete, fmt.Sprintf("/api/v1/namespaces/%s/pods/%s", url.PathEscape(namespace), url.PathEscape(name)), nil)
	if err != nil {
		return err
	}
	if code == http.StatusNotFound {
		return ErrPodNotFound
	}
	if code < 200 || code >= 300 {
		return fmt.Errorf("kubernetes delete pod returned HTTP %d", code)
	}
	return nil
}

// DeletePodWithPreconditions issues a Kubernetes API DELETE with
// preconditions.uid so a stale cleanup can never delete a recreated Pod.
func (c *RESTClient) DeletePodWithPreconditions(ctx context.Context, namespace, name, expectedUID string) error {
	if strings.TrimSpace(expectedUID) == "" {
		return ErrPodUIDMismatch
	}
	delOpts := map[string]any{
		"apiVersion": "v1",
		"kind":       "DeleteOptions",
		"preconditions": map[string]string{
			"uid": expectedUID,
		},
	}
	code, _, err := c.do(ctx, http.MethodDelete, fmt.Sprintf("/api/v1/namespaces/%s/pods/%s", url.PathEscape(namespace), url.PathEscape(name)), delOpts)
	if err != nil {
		return err
	}
	if code == http.StatusNotFound {
		return ErrPodNotFound
	}
	if code == http.StatusConflict {
		return ErrPodUIDMismatch
	}
	if code < 200 || code >= 300 {
		return fmt.Errorf("kubernetes preconditioned delete returned HTTP %d", code)
	}
	return nil
}

// ListManagedPods paginates through Kubernetes LIST responses via limit/continue
// so large clusters never truncate results.
func (c *RESTClient) ListManagedPods(ctx context.Context, namespace, controllerID string) ([]PodStatus, error) {
	selector := fmt.Sprintf("%s=true,%s=%s", LabelManaged, LabelControllerID, controllerID)
	var (
		out     []PodStatus
		contTok string
		pageNum int
	)
	for pageNum < 100 {
		pageNum++
		q := url.Values{}
		q.Set("labelSelector", selector)
		q.Set("limit", "250")
		if contTok != "" {
			q.Set("continue", contTok)
		}
		path := fmt.Sprintf("/api/v1/namespaces/%s/pods?%s", url.PathEscape(namespace), q.Encode())
		code, body, err := c.do(ctx, http.MethodGet, path, nil)
		if err != nil {
			return nil, err
		}
		if code < 200 || code >= 300 {
			return nil, fmt.Errorf("kubernetes list pods returned HTTP %d", code)
		}
		var list struct {
			Metadata struct {
				Continue string `json:"continue"`
			} `json:"metadata"`
			Items []k8sPodWire `json:"items"`
		}
		if err := json.Unmarshal(body, &list); err != nil {
			return nil, err
		}
		for _, item := range list.Items {
			out = append(out, item.toPodStatus())
		}
		if list.Metadata.Continue == "" {
			return out, nil
		}
		contTok = list.Metadata.Continue
	}
	return out, ErrPodListTruncated
}

// CheckAPIHealth probes the Kubernetes API server /readyz endpoint fail-closed.
func (c *RESTClient) CheckAPIHealth(ctx context.Context) error {
	code, _, err := c.do(ctx, http.MethodGet, "/readyz", nil)
	if err != nil {
		return err
	}
	if code != http.StatusOK {
		return fmt.Errorf("%w: kubernetes /readyz returned HTTP %d", ErrClusterUnhealthy, code)
	}
	return nil
}

// ListRuntimeClasses queries node.k8s.io/v1 RuntimeClasses across all pages so
// isolation profile verification reflects live cluster capabilities (ADR 0063).
func (c *RESTClient) ListRuntimeClasses(ctx context.Context) ([]string, error) {
	infos, err := c.ListRuntimeClassInfos(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(infos))
	for _, info := range infos {
		out = append(out, info.Name)
	}
	return out, nil
}

// ListRuntimeClassInfos queries node.k8s.io/v1 RuntimeClasses including their
// handler fields so controllers can verify isolation classes are not backed by
// untrusted default handlers (H-02).
func (c *RESTClient) ListRuntimeClassInfos(ctx context.Context) ([]RuntimeClassInfo, error) {
	var (
		out     []RuntimeClassInfo
		contTok string
		pageNum int
	)
	for pageNum < 100 {
		pageNum++
		q := url.Values{}
		q.Set("limit", "250")
		if contTok != "" {
			q.Set("continue", contTok)
		}
		code, body, err := c.do(ctx, http.MethodGet, "/apis/node.k8s.io/v1/runtimeclasses?"+q.Encode(), nil)
		if err != nil {
			return nil, err
		}
		if code == http.StatusUnauthorized || code == http.StatusForbidden {
			return nil, fmt.Errorf("%w: kubernetes list runtimeclasses returned HTTP %d", ErrAPIAuthDenied, code)
		}
		if code < 200 || code >= 300 {
			return nil, fmt.Errorf("kubernetes list runtimeclasses returned HTTP %d", code)
		}
		var list struct {
			Metadata struct {
				Continue string `json:"continue"`
			} `json:"metadata"`
			Items []struct {
				Metadata struct {
					Name string `json:"name"`
				} `json:"metadata"`
				Handler string `json:"handler"`
			} `json:"items"`
		}
		if err := json.Unmarshal(body, &list); err != nil {
			return nil, err
		}
		for _, item := range list.Items {
			if name := strings.TrimSpace(item.Metadata.Name); name != "" {
				out = append(out, RuntimeClassInfo{
					Name:    name,
					Handler: strings.TrimSpace(item.Handler),
				})
			}
		}
		if list.Metadata.Continue == "" {
			sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
			return out, nil
		}
		contTok = list.Metadata.Continue
	}
	return out, ErrRuntimeClassListTruncated
}

// VerifyWorkspacePVC verifies that pvcName exists in namespace, is Bound (not
// Pending/Lost/Terminating, H-08), carries exact managed/tenant/workspace
// ownership labels, and stays within maxCapacityBytes (ADR 0063).
func (c *RESTClient) VerifyWorkspacePVC(ctx context.Context, namespace, pvcName, tenantHash, workspaceHash string, maxCapacityBytes int64) error {
	if maxCapacityBytes <= 0 {
		return fmt.Errorf("%w: maxCapacityBytes must be positive", ErrPVCOwnership)
	}
	path := fmt.Sprintf("/api/v1/namespaces/%s/persistentvolumeclaims/%s", url.PathEscape(namespace), url.PathEscape(pvcName))
	code, body, err := c.do(ctx, http.MethodGet, path, nil)
	if err != nil {
		return err
	}
	if code == http.StatusNotFound {
		return fmt.Errorf("%w: pvc %q not found", ErrPVCOwnership, pvcName)
	}
	if code == http.StatusUnauthorized || code == http.StatusForbidden {
		return fmt.Errorf("%w: kubernetes get pvc returned HTTP %d", ErrAPIAuthDenied, code)
	}
	if code < 200 || code >= 300 {
		return fmt.Errorf("%w: kubernetes get pvc returned HTTP %d", ErrPVCOwnership, code)
	}
	var pvc struct {
		Metadata struct {
			Labels            map[string]string `json:"labels"`
			DeletionTimestamp string            `json:"deletionTimestamp,omitempty"`
		} `json:"metadata"`
		Spec struct {
			Resources struct {
				Requests map[string]string `json:"requests"`
			} `json:"resources"`
		} `json:"spec"`
		Status struct {
			Phase    string            `json:"phase"`
			Capacity map[string]string `json:"capacity"`
		} `json:"status"`
	}
	if err := json.Unmarshal(body, &pvc); err != nil {
		return fmt.Errorf("%w: decode pvc: %v", ErrPVCOwnership, err)
	}
	if strings.TrimSpace(pvc.Metadata.DeletionTimestamp) != "" {
		return fmt.Errorf("%w: pvc %q is terminating", ErrPVCOwnership, pvcName)
	}
	// H-08: Require Bound phase and verified actual bound capacity (reject Pending/Lost).
	if pvc.Status.Phase != "Bound" {
		return fmt.Errorf("%w: pvc %q must be Bound (got phase %q)", ErrPVCOwnership, pvcName, pvc.Status.Phase)
	}
	if pvc.Metadata.Labels[LabelManaged] != "true" ||
		pvc.Metadata.Labels[LabelTenantHash] != tenantHash ||
		pvc.Metadata.Labels[LabelWorkspaceHash] != workspaceHash {
		return fmt.Errorf("%w: pvc %q ownership labels mismatch", ErrPVCOwnership, pvcName)
	}
	reqStr := strings.TrimSpace(pvc.Spec.Resources.Requests["storage"])
	reqBytes, err := parseK8sQuantityBytes(reqStr)
	if err != nil || reqBytes <= 0 || reqBytes > maxCapacityBytes {
		return fmt.Errorf("%w: pvc %q requested storage %q exceeds ceiling %d", ErrPVCOwnership, pvcName, reqStr, maxCapacityBytes)
	}
	capStr := strings.TrimSpace(pvc.Status.Capacity["storage"])
	capBytes, cErr := parseK8sQuantityBytes(capStr)
	if cErr != nil || capBytes <= 0 || capBytes > maxCapacityBytes {
		return fmt.Errorf("%w: pvc %q bound capacity %q exceeds ceiling %d", ErrPVCOwnership, pvcName, capStr, maxCapacityBytes)
	}
	return nil
}

func k8sReasonPriority(reason string) int {
	r := strings.ToLower(strings.TrimSpace(reason))
	switch {
	case r == "":
		return 0
	case strings.Contains(r, "oom"):
		return 5
	case strings.Contains(r, "crashloop"):
		return 4
	case strings.Contains(r, "imagepull") || strings.Contains(r, "errimagepull"):
		return 3
	case strings.Contains(r, "createcontainer") || strings.Contains(r, "runcontainer") || strings.Contains(r, "evict") || strings.Contains(r, "error"):
		return 2
	default:
		return 1
	}
}

// parseK8sQuantityBytes parses positive Kubernetes resource byte quantities
// with exact rational arithmetic (big.Rat) supporting decimal fractions (1.5Gi),
// scientific notation (1e9), milli-units (1500m), decimal SI (k/M/G/T/P/E), and
// binary SI (Ki/Mi/Gi/Ti/Pi/Ei), rounding fractional bytes UP fail-closed and
// checking int64 overflow strictly (M-05).
func parseK8sQuantityBytes(raw string) (int64, error) {
	s := strings.TrimSpace(raw)
	if s == "" || strings.HasPrefix(s, "-") {
		return 0, fmt.Errorf("invalid quantity %q", raw)
	}
	suffixes := []struct {
		sfx string
		num *big.Int
		den *big.Int
	}{
		{"Ei", new(big.Int).Lsh(big.NewInt(1), 60), big.NewInt(1)},
		{"Pi", new(big.Int).Lsh(big.NewInt(1), 50), big.NewInt(1)},
		{"Ti", new(big.Int).Lsh(big.NewInt(1), 40), big.NewInt(1)},
		{"Gi", new(big.Int).Lsh(big.NewInt(1), 30), big.NewInt(1)},
		{"Mi", new(big.Int).Lsh(big.NewInt(1), 20), big.NewInt(1)},
		{"Ki", new(big.Int).Lsh(big.NewInt(1), 10), big.NewInt(1)},
		{"E", big.NewInt(1_000_000_000_000_000_000), big.NewInt(1)},
		{"P", big.NewInt(1_000_000_000_000_000), big.NewInt(1)},
		{"T", big.NewInt(1_000_000_000_000), big.NewInt(1)},
		{"G", big.NewInt(1_000_000_000), big.NewInt(1)},
		{"M", big.NewInt(1_000_000), big.NewInt(1)},
		{"k", big.NewInt(1_000), big.NewInt(1)},
		{"m", big.NewInt(1), big.NewInt(1_000)},
		{"u", big.NewInt(1), big.NewInt(1_000_000)},
		{"n", big.NewInt(1), big.NewInt(1_000_000_000)},
	}
	mult := big.NewRat(1, 1)
	numPart := s
	for _, entry := range suffixes {
		if strings.HasSuffix(s, entry.sfx) {
			mult = new(big.Rat).SetFrac(entry.num, entry.den)
			numPart = strings.TrimSuffix(s, entry.sfx)
			break
		}
	}
	// M-06 + L-06: Enforce strict Kubernetes decimal/scientific lexical grammar
	// (rejecting Go hex/octal/binary/underscore/rational-slash literals accepted by big.Rat).
	if !isValidK8sDecimalLiteral(numPart) {
		return 0, fmt.Errorf("invalid quantity %q", raw)
	}
	base, ok := new(big.Rat).SetString(numPart)
	if !ok || base.Sign() < 0 {
		return 0, fmt.Errorf("invalid quantity %q", raw)
	}
	prod := new(big.Rat).Mul(base, mult)
	// Ceiling division to integer bytes (fail-closed for capacity checks).
	num := prod.Num()
	den := prod.Denom()
	q, rem := new(big.Int).QuoRem(num, den, new(big.Int))
	if rem.Sign() > 0 {
		q.Add(q, big.NewInt(1))
	}
	if !q.IsInt64() {
		return 0, fmt.Errorf("quantity %q overflows int64", raw)
	}
	return q.Int64(), nil
}

func isValidK8sDecimalLiteral(s string) bool {
	if s == "" {
		return false
	}
	i := 0
	if s[i] == '+' {
		i++
		if i >= len(s) {
			return false
		}
	}
	intDigits := 0
	for i < len(s) && s[i] >= '0' && s[i] <= '9' {
		intDigits++
		i++
	}
	fracDigits := 0
	if i < len(s) && s[i] == '.' {
		i++
		for i < len(s) && s[i] >= '0' && s[i] <= '9' {
			fracDigits++
			i++
		}
	}
	if intDigits == 0 && fracDigits == 0 {
		return false
	}
	if i < len(s) {
		if s[i] != 'e' && s[i] != 'E' {
			return false
		}
		i++
		if i < len(s) && (s[i] == '+' || s[i] == '-') {
			i++
		}
		expDigits := 0
		for i < len(s) && s[i] >= '0' && s[i] <= '9' {
			expDigits++
			i++
		}
		if expDigits == 0 {
			return false
		}
	}
	return i == len(s)
}

func parseListenArgPort(args []string) int {
	for i := 0; i < len(args); i++ {
		var addr string
		switch {
		case args[i] == "--listen" && i+1 < len(args):
			addr = args[i+1]
		case strings.HasPrefix(args[i], "--listen="):
			addr = strings.TrimPrefix(args[i], "--listen=")
		default:
			continue
		}
		_, portStr, err := net.SplitHostPort(strings.TrimSpace(addr))
		if err != nil {
			continue
		}
		if port, err := strconv.Atoi(portStr); err == nil && port > 0 && port <= 65535 {
			return port
		}
	}
	return 0
}

func optionalString(s string) any {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	return s
}

func k8sTolerations(in []Toleration) []map[string]any {
	out := make([]map[string]any, 0, len(in))
	for _, t := range in {
		item := map[string]any{
			"key":      t.Key,
			"operator": t.Operator,
			"effect":   t.Effect,
		}
		if t.Value != "" {
			item["value"] = t.Value
		}
		out = append(out, item)
	}
	return out
}

func k8sEnv(in map[string]string) []map[string]string {
	keys := make([]string, 0, len(in))
	for k := range in {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]map[string]string, 0, len(keys))
	for _, k := range keys {
		out = append(out, map[string]string{"name": k, "value": in[k]})
	}
	return out
}

func k8sEnvAny(in map[string]string) []map[string]any {
	keys := make([]string, 0, len(in))
	for k := range in {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]map[string]any, 0, len(keys)+1)
	for _, k := range keys {
		out = append(out, map[string]any{"name": k, "value": in[k]})
	}
	return out
}

func k8sContainerSecurityContext(sc PodSecurityContext) map[string]any {
	seccomp := map[string]any{"type": sc.SeccompProfileType}
	if sc.SeccompLocalhostProfile != "" {
		seccomp["localhostProfile"] = sc.SeccompLocalhostProfile
	}
	return map[string]any{
		"runAsNonRoot":             sc.RunAsNonRoot,
		"runAsUser":                sc.RunAsUser,
		"runAsGroup":               sc.RunAsGroup,
		"readOnlyRootFilesystem":   sc.ReadOnlyRootFilesystem,
		"allowPrivilegeEscalation": sc.AllowPrivilegeEscalation,
		"capabilities": map[string]any{
			"drop": sc.CapabilitiesDrop,
		},
		"seccompProfile": seccomp,
	}
}

func k8sResources(nanoCPUs, memBytes, ephReq, ephLim int64) map[string]any {
	// M-07: Overflow-safe ceiling division to millicores (minimum 1m).
	milliCPU := nanoCPUs / 1_000_000
	if nanoCPUs%1_000_000 > 0 {
		milliCPU++
	}
	if milliCPU < 1 {
		milliCPU = 1
	}
	return map[string]any{
		"requests": map[string]string{
			"cpu":               fmt.Sprintf("%dm", milliCPU),
			"memory":            fmt.Sprintf("%d", memBytes),
			"ephemeral-storage": fmt.Sprintf("%d", ephReq),
		},
		"limits": map[string]string{
			"cpu":               fmt.Sprintf("%dm", milliCPU),
			"memory":            fmt.Sprintf("%d", memBytes),
			"ephemeral-storage": fmt.Sprintf("%d", ephLim),
		},
	}
}

func k8sProbe(p *ProbeSpec) map[string]any {
	httpGet := map[string]any{
		"path": p.Path,
		"port": p.Port,
	}
	if s := strings.TrimSpace(p.Scheme); s != "" {
		httpGet["scheme"] = s
	}
	return map[string]any{
		"httpGet":             httpGet,
		"initialDelaySeconds": p.InitialDelaySeconds,
		"periodSeconds":       p.PeriodSeconds,
		"failureThreshold":    p.FailureThreshold,
	}
}
