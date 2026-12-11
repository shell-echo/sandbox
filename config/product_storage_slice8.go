package config

import (
	"errors"
	"net/url"
	"regexp"
	"strings"
)

var (
	objectStorageBucketPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$`)
	objectStorageRegionPattern = regexp.MustCompile(`^[a-z0-9-]{2,32}$`)
	objectStoragePrefixPattern = regexp.MustCompile(`^[A-Za-z0-9._/-]{0,128}$`)
)

const maxProductObjectStorageBytes int64 = 16 << 20

// ProductObjectStorageConfig declares external S3-compatible object storage for
// Slice 8+ production Product deployments. Credentials are loaded from a
// private 0600 file at runtime; inline secrets are never permitted.
type ProductObjectStorageConfig struct {
	Enabled               bool   `mapstructure:"enabled"`
	Endpoint              string `mapstructure:"endpoint"`
	Bucket                string `mapstructure:"bucket"`
	Region                string `mapstructure:"region"`
	KeyPrefix             string `mapstructure:"key_prefix"`
	CredentialsFile       string `mapstructure:"credentials_file"`
	CAFile                string `mapstructure:"ca_file"`
	RequestTimeoutSeconds int    `mapstructure:"request_timeout_seconds"`
	MaxObjectBytes        int64  `mapstructure:"max_object_bytes"`
}

// ProductCapabilitiesConfig declares explicitly requested production Product
// capabilities. Per Phase 6 Slice 8, any explicitly requested capability whose
// runtime dependencies or formal user path are not composed must fail startup.
type ProductCapabilitiesConfig struct {
	Files       bool `mapstructure:"files"`
	Transfers   bool `mapstructure:"transfers"`
	Development bool `mapstructure:"development"`
	Recording   bool `mapstructure:"recording"`
}

// ProductWebConfig declares the optional authenticated Web BFF wrapper
// (/web/session, /web/api, /web/data, /web/transfers, /web/development,
// /web/recordings) for production Product deployments.
type ProductWebConfig struct {
	Enabled        bool   `mapstructure:"enabled"`
	PublicOrigin   string `mapstructure:"public_origin"`
	SessionKeyFile string `mapstructure:"session_key_file"`
}

func (c ProductWebConfig) isZero() bool {
	return !c.Enabled && c.PublicOrigin == "" && c.SessionKeyFile == ""
}

func (c ProductObjectStorageConfig) isZero() bool {
	return !c.Enabled && c.Endpoint == "" && c.Bucket == "" && c.Region == "" &&
		c.KeyPrefix == "" && c.CredentialsFile == "" && c.CAFile == "" &&
		c.RequestTimeoutSeconds == 0 && c.MaxObjectBytes == 0
}

func (c ProductCapabilitiesConfig) anyRequested() bool {
	return c.Files || c.Transfers || c.Development || c.Recording
}

func (c *ProductProcessConfig) validateSlice8StorageAndCapabilities() error {
	if !c.ObjectStorage.Enabled {
		if !c.ObjectStorage.isZero() {
			return errors.New("product_process.object_storage fields require object_storage.enabled=true")
		}
	} else {
		parsed, err := url.Parse(strings.TrimSpace(c.ObjectStorage.Endpoint))
		if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
			return errors.New("product_process.object_storage.endpoint must be a clean https URL")
		}
		if !objectStorageBucketPattern.MatchString(c.ObjectStorage.Bucket) {
			return errors.New("product_process.object_storage.bucket is invalid")
		}
		if !objectStorageRegionPattern.MatchString(c.ObjectStorage.Region) {
			return errors.New("product_process.object_storage.region is invalid")
		}
		prefix := strings.Trim(c.ObjectStorage.KeyPrefix, "/")
		if !objectStoragePrefixPattern.MatchString(prefix) || strings.Contains(prefix, "..") {
			return errors.New("product_process.object_storage.key_prefix is invalid")
		}
		if err := validateAbsoluteSecretPath("product_process.object_storage.credentials_file", c.ObjectStorage.CredentialsFile); err != nil {
			return err
		}
		if c.ObjectStorage.CAFile != "" {
			if err := validateAbsoluteSecretPath("product_process.object_storage.ca_file", c.ObjectStorage.CAFile); err != nil {
				return err
			}
		}
		if c.ObjectStorage.RequestTimeoutSeconds < 0 || c.ObjectStorage.RequestTimeoutSeconds > 120 {
			return errors.New("product_process.object_storage.request_timeout_seconds must be between 0 and 120")
		}
		if c.ObjectStorage.MaxObjectBytes < 0 || c.ObjectStorage.MaxObjectBytes > maxProductObjectStorageBytes {
			return errors.New("product_process.object_storage.max_object_bytes exceeds maximum transfer size")
		}
	}
	if (c.Capabilities.Files || c.Capabilities.Transfers || c.Capabilities.Recording) && !c.ObjectStorage.Enabled {
		return errors.New("requested production Files, Transfers, or Recording capabilities require product_process.object_storage.enabled=true")
	}
	if !c.Web.Enabled {
		if !c.Web.isZero() {
			return errors.New("product_process.web fields require web.enabled=true")
		}
	} else {
		parsedOrigin, err := url.Parse(strings.TrimSpace(c.Web.PublicOrigin))
		if err != nil || parsedOrigin.Scheme != "https" || parsedOrigin.Host == "" || parsedOrigin.User != nil ||
			parsedOrigin.Path != "" && parsedOrigin.Path != "/" || parsedOrigin.RawQuery != "" || parsedOrigin.Fragment != "" {
			return errors.New("product_process.web.public_origin must be a clean https origin")
		}
		if err := validateAbsoluteSecretPath("product_process.web.session_key_file", c.Web.SessionKeyFile); err != nil {
			return err
		}
	}
	return nil
}
