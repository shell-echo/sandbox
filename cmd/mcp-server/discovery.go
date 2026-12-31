package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	defaultPollInterval            = 5 * time.Second
	discoveryRequestTimeout        = 5 * time.Second
	notificationSubscriberBufSize  = 16
	toolsListChangedNotifyMethod   = "notifications/tools/list_changed"
	unavailableCapabilitiesDigest  = "unavailable"
	maxCapabilityDescSummaryLength = 512
)

// discoveredCapability mirrors the sanitized summary returned by
// GET /composable/capabilities. Unknown fields are ignored forward-compatibly.
type discoveredCapability struct {
	ID                   string   `json:"id"`
	Version              string   `json:"version,omitempty"`
	Category             string   `json:"category,omitempty"`
	Tags                 []string `json:"tags,omitempty"`
	Source               string   `json:"source,omitempty"`
	Adapter              string   `json:"adapter"`
	Description          string   `json:"description,omitempty"`
	WorkspaceMountMode   string   `json:"workspace_mount_mode,omitempty"`
	SupportedAccessModes []string `json:"supported_access_modes,omitempty"`
	DefaultAccessMode    string   `json:"default_access_mode,omitempty"`
	WebAccessible        bool     `json:"web_accessible,omitempty"`
	CompositeProvides    []string `json:"composite_provides,omitempty"`
	Enabled              *bool    `json:"enabled,omitempty"`
}

func (c discoveredCapability) isEnabled() bool {
	if c.Enabled == nil {
		return true
	}
	return *c.Enabled
}

type canonicalCapabilityRecord struct {
	ID                   string   `json:"id"`
	Version              string   `json:"version,omitempty"`
	Category             string   `json:"category,omitempty"`
	Tags                 []string `json:"tags,omitempty"`
	Source               string   `json:"source,omitempty"`
	Adapter              string   `json:"adapter"`
	Description          string   `json:"description,omitempty"`
	WorkspaceMountMode   string   `json:"workspace_mount_mode,omitempty"`
	SupportedAccessModes []string `json:"supported_access_modes,omitempty"`
	DefaultAccessMode    string   `json:"default_access_mode,omitempty"`
	WebAccessible        bool     `json:"web_accessible"`
	CompositeProvides    []string `json:"composite_provides,omitempty"`
	Enabled              bool     `json:"enabled"`
}

type capabilitySnapshot struct {
	initialized  bool
	available    bool
	fingerprint  string
	capabilities []discoveredCapability
	enabledIDs   []string
}

type rpcNotification struct {
	JSONRPC string `json:"jsonrpc"`
	Method  string `json:"method"`
	Params  any    `json:"params,omitempty"`
}

type notificationSubscription struct {
	hub    *notificationHub
	id     uint64
	ch     chan rpcNotification
	closed bool
}

func (sub *notificationSubscription) C() <-chan rpcNotification {
	return sub.ch
}

func (sub *notificationSubscription) Unsubscribe() {
	if sub == nil || sub.hub == nil {
		return
	}
	sub.hub.unsubscribe(sub)
}

type notificationHub struct {
	mu     sync.Mutex
	nextID uint64
	subs   map[uint64]*notificationSubscription
}

func newNotificationHub() *notificationHub {
	return &notificationHub{
		subs: make(map[uint64]*notificationSubscription),
	}
}

func (h *notificationHub) subscribe() *notificationSubscription {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.nextID++
	sub := &notificationSubscription{
		hub: h,
		id:  h.nextID,
		ch:  make(chan rpcNotification, notificationSubscriberBufSize),
	}
	h.subs[sub.id] = sub
	return sub
}

func (h *notificationHub) unsubscribe(sub *notificationSubscription) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if sub.closed {
		return
	}
	sub.closed = true
	delete(h.subs, sub.id)
	close(sub.ch)
}

func (h *notificationHub) broadcast(notif rpcNotification) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, sub := range h.subs {
		if sub.closed {
			continue
		}
		select {
		case sub.ch <- notif:
		default:
			// Buffer already holds queued notifications; coalesce without blocking.
		}
	}
}

func (h *notificationHub) count() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.subs)
}

func normalizeSortedUniqueStrings(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, raw := range in {
		v := strings.TrimSpace(raw)
		if v == "" {
			continue
		}
		if _, dup := seen[v]; dup {
			continue
		}
		seen[v] = struct{}{}
		out = append(out, v)
	}
	sort.Strings(out)
	return out
}

// computeCapabilitiesFingerprint produces a deterministic SHA-256 hex digest
// of the capability catalog regardless of backend slice ordering.
func computeCapabilitiesFingerprint(caps []discoveredCapability) string {
	records := make([]canonicalCapabilityRecord, 0, len(caps))
	for _, c := range caps {
		id := strings.TrimSpace(c.ID)
		if id == "" {
			continue
		}
		records = append(records, canonicalCapabilityRecord{
			ID:                   id,
			Version:              strings.TrimSpace(c.Version),
			Category:             strings.TrimSpace(c.Category),
			Tags:                 normalizeSortedUniqueStrings(c.Tags),
			Source:               strings.TrimSpace(c.Source),
			Adapter:              strings.TrimSpace(c.Adapter),
			Description:          strings.TrimSpace(c.Description),
			WorkspaceMountMode:   strings.TrimSpace(c.WorkspaceMountMode),
			SupportedAccessModes: normalizeSortedUniqueStrings(c.SupportedAccessModes),
			DefaultAccessMode:    strings.TrimSpace(c.DefaultAccessMode),
			WebAccessible:        c.WebAccessible,
			CompositeProvides:    normalizeSortedUniqueStrings(c.CompositeProvides),
			Enabled:              c.isEnabled(),
		})
	}
	sort.Slice(records, func(i, j int) bool {
		if records[i].ID != records[j].ID {
			return records[i].ID < records[j].ID
		}
		if records[i].Adapter != records[j].Adapter {
			return records[i].Adapter < records[j].Adapter
		}
		if records[i].Source != records[j].Source {
			return records[i].Source < records[j].Source
		}
		if records[i].Version != records[j].Version {
			return records[i].Version < records[j].Version
		}
		if records[i].Enabled != records[j].Enabled {
			return !records[i].Enabled && records[j].Enabled
		}
		return records[i].Description < records[j].Description
	})
	raw, _ := json.Marshal(records)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func (s *server) SetPollInterval(d time.Duration) {
	s.capMu.Lock()
	defer s.capMu.Unlock()
	if d < 0 {
		d = 0
	}
	s.pollInterval = d
}

func (s *server) PollInterval() time.Duration {
	s.capMu.RLock()
	defer s.capMu.RUnlock()
	return s.pollInterval
}

func (s *server) subscribeNotifications() *notificationSubscription {
	return s.hub.subscribe()
}

func (s *server) broadcastToolsListChanged() {
	s.hub.broadcast(rpcNotification{
		JSONRPC: "2.0",
		Method:  toolsListChangedNotifyMethod,
	})
}

func (s *server) currentCapabilitySnapshot() capabilitySnapshot {
	s.capMu.RLock()
	defer s.capMu.RUnlock()
	cp := s.capSnap
	cp.capabilities = append([]discoveredCapability(nil), s.capSnap.capabilities...)
	cp.enabledIDs = append([]string(nil), s.capSnap.enabledIDs...)
	return cp
}

// refreshCapabilities queries /composable/capabilities, computes a canonical
// fingerprint, updates the cached catalog, and broadcasts
// notifications/tools/list_changed if the catalog changed since baseline.
func (s *server) refreshCapabilities(ctx context.Context) (caps []discoveredCapability, enabledIDs []string, available bool, changed bool, err error) {
	status, body, callErr := s.callBackendWithTimeout(ctx, discoveryRequestTimeout, http.MethodGet, "/composable/capabilities", nil)
	if callErr != nil {
		return nil, nil, false, false, callErr
	}
	if status == http.StatusNotFound {
		changed = s.applyCapabilitySnapshot(false, unavailableCapabilitiesDigest, nil, nil)
		if changed {
			s.broadcastToolsListChanged()
		}
		return nil, nil, false, changed, nil
	}
	if status != http.StatusOK {
		return nil, nil, false, false, fmt.Errorf("unexpected capability discovery status %d", status)
	}
	var envelope struct {
		Success bool                   `json:"success"`
		Data    []discoveredCapability `json:"data"`
	}
	if uErr := json.Unmarshal([]byte(body), &envelope); uErr != nil || !envelope.Success {
		return nil, nil, false, false, errors.New("malformed capability discovery response")
	}

	seen := make(map[string]struct{}, len(envelope.Data))
	filteredCaps := make([]discoveredCapability, 0, len(envelope.Data))
	enabled := make([]string, 0, len(envelope.Data))
	for _, item := range envelope.Data {
		id := strings.TrimSpace(item.ID)
		if id == "" {
			continue
		}
		item.ID = id
		filteredCaps = append(filteredCaps, item)
		if item.isEnabled() {
			if _, dup := seen[id]; !dup {
				seen[id] = struct{}{}
				enabled = append(enabled, id)
			}
		}
	}

	fp := computeCapabilitiesFingerprint(filteredCaps)
	avail := len(enabled) > 0
	if !avail {
		fp = unavailableCapabilitiesDigest + ":" + fp
	}
	changed = s.applyCapabilitySnapshot(avail, fp, filteredCaps, enabled)
	if changed {
		s.broadcastToolsListChanged()
	}
	return filteredCaps, enabled, avail, changed, nil
}

func (s *server) applyCapabilitySnapshot(available bool, fingerprint string, caps []discoveredCapability, enabledIDs []string) bool {
	s.capMu.Lock()
	defer s.capMu.Unlock()
	changed := s.capSnap.initialized && (s.capSnap.available != available || s.capSnap.fingerprint != fingerprint)
	s.capSnap = capabilitySnapshot{
		initialized:  true,
		available:    available,
		fingerprint:  fingerprint,
		capabilities: append([]discoveredCapability(nil), caps...),
		enabledIDs:   append([]string(nil), enabledIDs...),
	}
	return changed
}

// triggerPostMutationRefresh immediately refreshes capabilities after a
// mutating capability/workspace operation (create, attach, detach, ensure, reload).
func (s *server) triggerPostMutationRefresh(ctx context.Context) {
	if ctx.Err() != nil {
		return
	}
	refreshCtx, cancel := context.WithTimeout(ctx, discoveryRequestTimeout)
	defer cancel()
	_, _, _, _, _ = s.refreshCapabilities(refreshCtx)
}

// startCapabilityPoller seeds the baseline capability snapshot (if not yet
// initialized) and runs a background poller at s.PollInterval() until ctx is
// cancelled or the returned stop function is invoked.
func (s *server) startCapabilityPoller(ctx context.Context) func() {
	interval := s.PollInterval()
	if interval <= 0 {
		return func() {}
	}
	if !s.currentCapabilitySnapshot().initialized {
		seedCtx, cancel := context.WithTimeout(ctx, discoveryRequestTimeout)
		_, _, _, _, _ = s.refreshCapabilities(seedCtx)
		cancel()
	}
	pollCtx, cancel := context.WithCancel(ctx)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-pollCtx.Done():
				return
			case <-ticker.C:
				reqCtx, reqCancel := context.WithTimeout(pollCtx, discoveryRequestTimeout)
				_, _, _, _, _ = s.refreshCapabilities(reqCtx)
				reqCancel()
			}
		}
	}()
	var once sync.Once
	return func() {
		once.Do(func() {
			cancel()
			wg.Wait()
		})
	}
}

func capabilitySchemaDescription(caps []discoveredCapability) string {
	base := "Enabled capability identifier from server discovery"
	if len(caps) == 0 {
		return base
	}
	parts := make([]string, 0, len(caps))
	for _, c := range caps {
		if !c.isEnabled() {
			continue
		}
		label := c.ID
		var meta []string
		if ad := strings.TrimSpace(c.Adapter); ad != "" {
			meta = append(meta, ad)
		}
		if src := strings.TrimSpace(c.Source); src != "" {
			meta = append(meta, src)
		}
		if len(meta) > 0 {
			label += " (" + strings.Join(meta, ", ") + ")"
		}
		if desc := strings.TrimSpace(c.Description); desc != "" {
			label += ": " + desc
		}
		parts = append(parts, label)
	}
	if len(parts) == 0 {
		return base
	}
	sort.Strings(parts)
	summary := base + " — " + strings.Join(parts, "; ")
	if len(summary) > maxCapabilityDescSummaryLength {
		summary = truncateUTF8Prefix(summary, maxCapabilityDescSummaryLength-3) + "..."
	}
	return summary
}
