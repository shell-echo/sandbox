package cmd

import (
	"context"
	"encoding/hex"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/shell-echo/sandbox-runtime/config"
	"github.com/shell-echo/sandbox-runtime/internal/secretfile"
	"github.com/shell-echo/sandbox-runtime/product"
	"github.com/shell-echo/sandbox-runtime/productapi"
	productapiv1 "github.com/shell-echo/sandbox-runtime/productapi/v1"
	"github.com/shell-echo/sandbox-runtime/productweb"
)

const maxProductWebSessionKeyFileBytes int64 = 128

// buildProductProductionWebBFF loads the private 0600 32-byte (raw or 64-hex)
// session encryption key and wraps apiHandler in an authenticated
// productweb.Server. Returns (nil, nil) when cfg.Enabled is false.
func buildProductProductionWebBFF(
	cfg config.ProductWebConfig,
	apiHandler http.Handler,
	authenticator productapi.Authenticator,
) (*productweb.Server, error) {
	if !cfg.Enabled {
		return nil, nil
	}
	raw, err := secretfile.Read(cfg.SessionKeyFile, maxProductWebSessionKeyFileBytes)
	if err != nil {
		return nil, errors.New("load product web session key: invalid or unreadable private file")
	}
	var key []byte
	if len(raw) == 32 {
		key = raw
	} else {
		trimmed := strings.TrimSpace(string(raw))
		if len(trimmed) != 64 {
			return nil, errors.New("load product web session key: must be 32 raw bytes or 64 hex characters")
		}
		decoded, decErr := hex.DecodeString(trimmed)
		if decErr != nil || len(decoded) != 32 {
			return nil, errors.New("load product web session key: invalid hex encoding")
		}
		key = decoded
	}
	composed, err := composeProductSlice8WebBFF(productSlice8CompositionInputs{
		ProductAPI:           apiHandler,
		Authenticator:        authenticator,
		SessionEncryptionKey: key,
		PublicOrigin:         cfg.PublicOrigin,
	})
	if err != nil {
		return nil, err
	}
	return composed.Web, nil
}

// productSlice8CompositionInputs collects the real domain ports required to
// compose the Slice 8 authenticated Product Web BFF and its capabilities.
type productSlice8CompositionInputs struct {
	Capabilities         config.ProductCapabilitiesConfig
	ProductAPI           http.Handler
	Authenticator        productapi.Authenticator
	SessionEncryptionKey []byte
	PublicOrigin         string

	BlobStore     product.BlobStore
	ContentSource product.WorkspaceContentSource

	TransferStore    product.TransferStore
	FileStore        product.FileStore
	FileGuest        product.FileGuest
	DevStore         product.DevelopmentEnvironmentStore
	DevCatalog       product.DevelopmentTemplateCatalog
	DevGuest         product.DevelopmentGuest
	CatalogStore     product.CatalogStore
	RecordingContent product.RecordingContentStore
	Redactor         product.Redactor

	IDs   product.IDGenerator
	Clock func() time.Time
}

type productSlice8Composed struct {
	Web         *productweb.Server
	Files       *product.FileService
	Transfers   *product.TransferService
	Development *product.DevelopmentService
	Recordings  *product.RecordingService
}

// composeProductSlice8WebBFF wires explicitly requested Slice 8 capabilities
// into a real productweb.Server and fails closed if any requested capability
// lacks a required production port.
func composeProductSlice8WebBFF(in productSlice8CompositionInputs) (*productSlice8Composed, error) {
	if in.ProductAPI == nil || in.Authenticator == nil {
		return nil, errors.New("productweb composition requires ProductAPI and Authenticator")
	}
	ids := in.IDs
	if ids == nil {
		ids = product.CryptoIDGenerator{}
	}
	composed := &productSlice8Composed{}
	webOpts := productweb.Options{
		ProductAPI:           in.ProductAPI,
		Authenticator:        in.Authenticator,
		SessionEncryptionKey: in.SessionEncryptionKey,
		PublicOrigin:         in.PublicOrigin,
		Clock:                in.Clock,
	}

	if in.Capabilities.Files {
		svc, err := product.NewFileService(in.FileStore, in.FileGuest)
		if err != nil {
			return nil, errors.New("compose Slice 8 files capability: missing required FileStore or FileGuest")
		}
		composed.Files = svc
		webOpts.Files = svc
	}
	if in.Capabilities.Transfers {
		svc, err := product.NewTransferService(in.TransferStore, in.BlobStore, ids)
		if err != nil {
			return nil, errors.New("compose Slice 8 transfers capability: missing required TransferStore or BlobStore")
		}
		composed.Transfers = svc
		webOpts.Transfers = svc
	}
	if in.Capabilities.Development {
		svc, err := product.NewDevelopmentService(in.DevStore, in.DevCatalog, in.DevGuest, in.ContentSource, ids)
		if err != nil {
			return nil, errors.New("compose Slice 8 development capability: missing required Development ports")
		}
		composed.Development = svc
		webOpts.Development = svc
	}
	if in.Capabilities.Recording {
		svc, err := product.NewRecordingService(in.CatalogStore, in.RecordingContent, in.Redactor, ids, in.Clock)
		if err != nil {
			return nil, errors.New("compose Slice 8 recording capability: missing required Recording ports")
		}
		composed.Recordings = svc
		webOpts.Recordings = svc
	}

	webServer, err := productweb.New(webOpts)
	if err != nil {
		return nil, err
	}
	composed.Web = webServer
	return composed, nil
}

// dynamicSlice8Capabilities reports capability readiness based on both static
// composition and live dependency health, closing immediately when any required
// dependency becomes unhealthy and recovering when health returns.
type dynamicSlice8Capabilities struct {
	composed  *productSlice8Composed
	checkDeps func(context.Context) error
}

func (d dynamicSlice8Capabilities) Snapshot(ctx context.Context, _ productapi.Principal) ([]productapiv1.ProductCapability, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	healthy := d.composed != nil
	if healthy && d.checkDeps != nil {
		if err := d.checkDeps(ctx); err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			healthy = false
		}
	}
	stateFor := func(present bool) string {
		if present && healthy {
			return "ready"
		}
		return "unavailable"
	}
	hasFiles := d.composed != nil && d.composed.Files != nil
	hasTransfers := d.composed != nil && d.composed.Transfers != nil
	hasDev := d.composed != nil && d.composed.Development != nil
	hasRec := d.composed != nil && d.composed.Recordings != nil

	return []productapiv1.ProductCapability{
		{CapabilityID: "product.workspace", Readiness: stateFor(hasFiles || hasTransfers || hasDev || hasRec), ProtocolProfiles: []string{}},
		{CapabilityID: "product.files", Readiness: stateFor(hasFiles), ProtocolProfiles: []string{}},
		{CapabilityID: "product.transfers", Readiness: stateFor(hasTransfers), ProtocolProfiles: []string{}},
		{CapabilityID: "product.development", Readiness: stateFor(hasDev), ProtocolProfiles: []string{}},
		{CapabilityID: "product.recording", Readiness: stateFor(hasRec), ProtocolProfiles: []string{}},
	}, nil
}
