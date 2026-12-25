package config

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

const (
	defaultRuntimeK8sNamespace               = "default"
	defaultRuntimeK8sSupervisorPort          = 8443
	defaultRuntimeK8sHardenedRuntimeClass    = "gvisor"
	defaultRuntimeK8sMicroVMRuntimeClass     = "kata-clh"
	defaultRuntimeK8sIsolationProfile        = "hardened"
	defaultRuntimeK8sOperationTimeoutSeconds = 30
	minRuntimeK8sOperationTimeoutSeconds     = 5
	maxRuntimeK8sOperationTimeoutSeconds     = 300
)

var (
	validK8sDNSLabelPattern   = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	validK8sLabelValuePattern = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9_.-]{0,61}[A-Za-z0-9])?$`)
)

// RuntimeKubernetesConfig configures the Enterprise Kubernetes single execution
// model (multi-container RuntimePod + live RuntimeClass verification, ADR 0063).
type RuntimeKubernetesConfig struct {
	InCluster               bool   `toml:"in_cluster" mapstructure:"in_cluster"`
	APIBaseURL              string `toml:"api_base_url" mapstructure:"api_base_url"`
	Namespace               string `toml:"namespace" mapstructure:"namespace"`
	ControllerID            string `toml:"controller_id" mapstructure:"controller_id"`
	BearerTokenFile         string `toml:"bearer_token_file" mapstructure:"bearer_token_file"`
	CACertFile              string `toml:"ca_cert_file" mapstructure:"ca_cert_file"`
	RuntimeImage            string `toml:"runtime_image" mapstructure:"runtime_image"`
	BrowserImage            string `toml:"browser_image" mapstructure:"browser_image"`
	SupervisorAuthSecret    string `toml:"supervisor_auth_secret" mapstructure:"supervisor_auth_secret"`
	BootstrapTokenSecret    string `toml:"bootstrap_token_secret" mapstructure:"bootstrap_token_secret"`
	SupervisorPort          int    `toml:"supervisor_port" mapstructure:"supervisor_port"`
	HardenedRuntimeClass    string `toml:"hardened_runtime_class" mapstructure:"hardened_runtime_class"`
	MicroVMRuntimeClass     string `toml:"microvm_runtime_class" mapstructure:"microvm_runtime_class"`
	DefaultIsolationProfile string `toml:"default_isolation_profile" mapstructure:"default_isolation_profile"`
	WorkerSeccompProfile    string `toml:"worker_seccomp_profile" mapstructure:"worker_seccomp_profile"`
	BrowserSeccompProfile   string `toml:"browser_seccomp_profile" mapstructure:"browser_seccomp_profile"`
	OperationTimeoutSeconds int    `toml:"operation_timeout_seconds" mapstructure:"operation_timeout_seconds"`
	VerifyRuntimeClasses    bool   `toml:"verify_runtime_classes" mapstructure:"verify_runtime_classes"`
}

func defaultRuntimeKubernetesConfig() RuntimeKubernetesConfig {
	return RuntimeKubernetesConfig{
		InCluster:               false,
		Namespace:               defaultRuntimeK8sNamespace,
		SupervisorPort:          defaultRuntimeK8sSupervisorPort,
		HardenedRuntimeClass:    defaultRuntimeK8sHardenedRuntimeClass,
		MicroVMRuntimeClass:     defaultRuntimeK8sMicroVMRuntimeClass,
		DefaultIsolationProfile: defaultRuntimeK8sIsolationProfile,
		OperationTimeoutSeconds: defaultRuntimeK8sOperationTimeoutSeconds,
		VerifyRuntimeClasses:    true,
	}
}

func validateCleanOptionalAbsPath(field, raw string) error {
	if raw == "" {
		return nil
	}
	trimmed := strings.TrimSpace(raw)
	if trimmed != raw || !filepath.IsAbs(trimmed) || filepath.Clean(trimmed) != trimmed || trimmed == "/" {
		return fmt.Errorf("%s must be a clean non-root absolute path without surrounding whitespace", field)
	}
	return nil
}

func validateCleanOptionalRelSeccompPath(field, raw string) error {
	if raw == "" {
		return nil
	}
	trimmed := strings.TrimSpace(raw)
	if trimmed != raw || len(trimmed) > 256 || strings.HasPrefix(trimmed, "/") ||
		strings.Contains(trimmed, "\\") || strings.ContainsAny(trimmed, " \t\r\n\x00") {
		return fmt.Errorf("%s must be a clean relative POSIX path", field)
	}
	cleaned := path.Clean(trimmed)
	if cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "../") || cleaned != trimmed {
		return fmt.Errorf("%s must be a clean relative POSIX path without traversal", field)
	}
	return nil
}

func (k RuntimeKubernetesConfig) validate(active bool) error {
	if err := validateCleanOptionalAbsPath("runtime.kubernetes.bearer_token_file", k.BearerTokenFile); err != nil {
		return err
	}
	if err := validateCleanOptionalAbsPath("runtime.kubernetes.ca_cert_file", k.CACertFile); err != nil {
		return err
	}
	if err := validateCleanOptionalRelSeccompPath("runtime.kubernetes.worker_seccomp_profile", k.WorkerSeccompProfile); err != nil {
		return err
	}
	if err := validateCleanOptionalRelSeccompPath("runtime.kubernetes.browser_seccomp_profile", k.BrowserSeccompProfile); err != nil {
		return err
	}
	if !active {
		return nil
	}
	if k.InCluster {
		if strings.TrimSpace(k.APIBaseURL) != "" || k.BearerTokenFile != "" || k.CACertFile != "" {
			return errors.New("runtime.kubernetes.in_cluster=true cannot be combined with explicit api_base_url, bearer_token_file, or ca_cert_file")
		}
	} else {
		base := strings.TrimSpace(k.APIBaseURL)
		if base == "" || base != k.APIBaseURL {
			return errors.New("runtime.kubernetes.api_base_url is required when in_cluster=false")
		}
		u, err := url.Parse(base)
		if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
			return errors.New("runtime.kubernetes.api_base_url must be a clean http or https URL without embedded credentials")
		}
		if p := u.Port(); p != "" {
			n, pErr := strconv.Atoi(p)
			if pErr != nil || n < 1 || n > 65535 {
				return errors.New("runtime.kubernetes.api_base_url port must be between 1 and 65535")
			}
		}
		if u.Scheme == "http" {
			host := strings.ToLower(u.Hostname())
			ip := net.ParseIP(host)
			if host != "localhost" && (ip == nil || !ip.IsLoopback()) {
				return errors.New("runtime.kubernetes.api_base_url plaintext http is allowed only for loopback addresses")
			}
		}
	}

	if !validK8sDNSLabelPattern.MatchString(k.Namespace) {
		return fmt.Errorf("runtime.kubernetes.namespace %q must be a valid RFC 1123 DNS label", k.Namespace)
	}
	if !validK8sLabelValuePattern.MatchString(k.ControllerID) {
		return errors.New("runtime.kubernetes.controller_id must be a valid Kubernetes label value (1-63 alphanumeric/._- chars starting and ending alphanumeric)")
	}
	if strings.TrimSpace(k.RuntimeImage) == "" {
		return errors.New("runtime.kubernetes.runtime_image is required")
	}
	if !validK8sDNSLabelPattern.MatchString(k.SupervisorAuthSecret) {
		return errors.New("runtime.kubernetes.supervisor_auth_secret must be a valid Kubernetes secret name")
	}
	if !validK8sDNSLabelPattern.MatchString(k.BootstrapTokenSecret) {
		return errors.New("runtime.kubernetes.bootstrap_token_secret must be a valid Kubernetes secret name")
	}
	if k.SupervisorAuthSecret == k.BootstrapTokenSecret {
		return errors.New("runtime.kubernetes.supervisor_auth_secret and bootstrap_token_secret must be distinct secrets")
	}
	if k.SupervisorPort < 1 || k.SupervisorPort > 65535 {
		return errors.New("runtime.kubernetes.supervisor_port must be between 1 and 65535")
	}
	switch strings.ToLower(strings.TrimSpace(k.DefaultIsolationProfile)) {
	case "standard", "hardened", "microvm":
	default:
		return fmt.Errorf("runtime.kubernetes.default_isolation_profile %q invalid (standard|hardened|microvm)", k.DefaultIsolationProfile)
	}
	if k.HardenedRuntimeClass != "" && !validK8sDNSLabelPattern.MatchString(k.HardenedRuntimeClass) {
		return fmt.Errorf("runtime.kubernetes.hardened_runtime_class %q must be a valid RFC 1123 DNS label", k.HardenedRuntimeClass)
	}
	if k.MicroVMRuntimeClass != "" && !validK8sDNSLabelPattern.MatchString(k.MicroVMRuntimeClass) {
		return fmt.Errorf("runtime.kubernetes.microvm_runtime_class %q must be a valid RFC 1123 DNS label", k.MicroVMRuntimeClass)
	}
	effectiveHardened := k.HardenedRuntimeClass
	if effectiveHardened == "" {
		effectiveHardened = defaultRuntimeK8sHardenedRuntimeClass
	}
	effectiveMicroVM := k.MicroVMRuntimeClass
	if effectiveMicroVM == "" {
		effectiveMicroVM = defaultRuntimeK8sMicroVMRuntimeClass
	}
	if effectiveHardened == effectiveMicroVM {
		return fmt.Errorf("runtime.kubernetes.hardened_runtime_class and microvm_runtime_class must be distinct (%q)", effectiveHardened)
	}
	if k.OperationTimeoutSeconds < minRuntimeK8sOperationTimeoutSeconds || k.OperationTimeoutSeconds > maxRuntimeK8sOperationTimeoutSeconds {
		return fmt.Errorf("runtime.kubernetes.operation_timeout_seconds must be between %d and %d",
			minRuntimeK8sOperationTimeoutSeconds, maxRuntimeK8sOperationTimeoutSeconds)
	}
	return nil
}
