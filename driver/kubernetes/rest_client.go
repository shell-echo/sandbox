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
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
)

// RESTClientConfig configures a dependency-free Kubernetes REST API client
// implementing PodClient and PreconditionedPodDeleter.
type RESTClientConfig struct {
	BaseURL     string // e.g. https://kubernetes.default.svc
	BearerToken string
	CACertPEM   []byte
	HTTPClient  *http.Client
}

// RESTClient communicates directly with the Kubernetes Core v1 Pod API using
// standard net/http, supporting atomic preconditions.uid deletes and paginated
// list operations.
type RESTClient struct {
	baseURL     string
	bearerToken string
	httpClient  *http.Client
}

var (
	_ PodClient                = (*RESTClient)(nil)
	_ PreconditionedPodDeleter = (*RESTClient)(nil)
)

func NewRESTClient(cfg RESTClientConfig) (*RESTClient, error) {
	base := strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/")
	if base == "" {
		return nil, errors.New("kubernetes api base_url is required")
	}
	u, err := url.Parse(base)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") {
		return nil, errors.New("kubernetes api base_url must be http or https")
	}
	token := strings.TrimSpace(cfg.BearerToken)
	// Refuse sending Bearer credentials over plaintext HTTP to non-loopback hosts.
	if u.Scheme == "http" && token != "" {
		host := strings.ToLower(u.Hostname())
		if host != "127.0.0.1" && host != "localhost" && host != "::1" {
			return nil, errors.New("refusing to send kubernetes bearer token over plaintext http")
		}
	}
	hc := cfg.HTTPClient
	if hc == nil {
		tr := &http.Transport{
			TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12},
		}
		if len(cfg.CACertPEM) > 0 {
			pool := x509.NewCertPool()
			if !pool.AppendCertsFromPEM(cfg.CACertPEM) {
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
	return &RESTClient{
		baseURL:     base,
		bearerToken: token,
		httpClient:  hc,
	}, nil
}

func (c *RESTClient) do(ctx context.Context, method, path string, body any) (int, []byte, error) {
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
	if c.bearerToken != "" {
		req.Header.Set("Authorization", "Bearer "+c.bearerToken)
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	respBody, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return resp.StatusCode, nil, err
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
			"nodeSelector":                 spec.NodeSelector,
			"tolerations":                  k8sTolerations(spec.Tolerations),
			"volumes":                      vols,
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
	if code < 200 || code >= 300 {
		return fmt.Errorf("kubernetes create pod returned HTTP %d", code)
	}
	return nil
}

// CreateRuntimePod submits a hardened multi-container RuntimePodSpec to the
// Kubernetes API server including split emptyDir and read-only Secret volumes.
func (c *RESTClient) CreateRuntimePod(ctx context.Context, spec RuntimePodSpec) error {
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
	code, _, err := c.do(ctx, http.MethodPost, fmt.Sprintf("/api/v1/namespaces/%s/pods", url.PathEscape(spec.Namespace)), payload)
	if err != nil {
		return err
	}
	if code < 200 || code >= 300 {
		return fmt.Errorf("kubernetes create runtime pod returned HTTP %d", code)
	}
	return nil
}

type k8sPodWire struct {
	Metadata struct {
		UID               string            `json:"uid"`
		Name              string            `json:"name"`
		Namespace         string            `json:"namespace"`
		Labels            map[string]string `json:"labels"`
		DeletionTimestamp string            `json:"deletionTimestamp,omitempty"`
	} `json:"metadata"`
	Spec struct {
		NodeName string `json:"nodeName"`
	} `json:"spec"`
	Status struct {
		Phase      string `json:"phase"`
		PodIP      string `json:"podIP"`
		Conditions []struct {
			Type   string `json:"type"`
			Status string `json:"status"`
		} `json:"conditions"`
		ContainerStatuses []struct {
			RestartCount int32 `json:"restartCount"`
			State        struct {
				Terminated *struct {
					Reason string `json:"reason"`
				} `json:"terminated,omitempty"`
			} `json:"state"`
		} `json:"containerStatuses"`
	} `json:"status"`
}

func (p k8sPodWire) toPodStatus() PodStatus {
	var maxRestarts int32
	var termReason string
	for _, cs := range p.Status.ContainerStatuses {
		if cs.RestartCount > maxRestarts {
			maxRestarts = cs.RestartCount
		}
		if cs.State.Terminated != nil && cs.State.Terminated.Reason != "" && termReason == "" {
			termReason = cs.State.Terminated.Reason
		}
	}
	// Require explicit Ready=True when Pod is Running (P1-N20).
	readyTrue := false
	for _, cond := range p.Status.Conditions {
		if cond.Type == "Ready" && cond.Status == "True" {
			readyTrue = true
		}
	}
	notReady := p.Status.Phase == "Running" && !readyTrue
	return PodStatus{
		UID:                   p.Metadata.UID,
		Name:                  p.Metadata.Name,
		Namespace:             p.Metadata.Namespace,
		Labels:                p.Metadata.Labels,
		Phase:                 p.Status.Phase,
		PodIP:                 p.Status.PodIP,
		NodeName:              p.Spec.NodeName,
		DeletionTimestamp:     p.Metadata.DeletionTimestamp,
		NotReady:              notReady,
		ContainerRestartCount: maxRestarts,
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
			break
		}
		contTok = list.Metadata.Continue
	}
	return out, nil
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
	// Ceiling division to millicores (minimum 1m), never silently inflating to 100m.
	milliCPU := (nanoCPUs + 999_999) / 1_000_000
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
	return map[string]any{
		"httpGet": map[string]any{
			"path": p.Path,
			"port": p.Port,
		},
		"initialDelaySeconds": p.InitialDelaySeconds,
		"periodSeconds":       p.PeriodSeconds,
		"failureThreshold":    p.FailureThreshold,
	}
}
