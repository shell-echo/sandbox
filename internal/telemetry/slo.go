package telemetry

import (
	"errors"
	"math"
	"strings"
	"time"
)

var ErrInvalidSLO = errors.New("invalid SLO definition or window measurement")

type AlertSeverity string

const (
	AlertOK     AlertSeverity = "ok"
	AlertTicket AlertSeverity = "ticket"
	AlertPage   AlertSeverity = "page"
)

const (
	maxSafeLogFields   = 32
	maxSafeLogValueLen = 256
)

var forbiddenSensitiveKeys = map[string]struct{}{
	"authorization": {},
	"api_key":       {},
	"backend_id":    {},
	"cookie":        {},
	"credential":    {},
	"credentials":   {},
	"dsn":           {},
	"host_path":     {},
	"password":      {},
	"private_key":   {},
	"secret":        {},
	"secret_key":    {},
	"token":         {},
}

// SLO defines a frozen Phase 6 Service Level Objective with multi-window
// error-budget burn-rate thresholds.
type SLO struct {
	Name               string
	Domain             string
	TargetAvailability float64 // e.g. 0.999 for 99.9%
	ShortWindow        time.Duration
	LongWindow         time.Duration
	FastBurnMultiplier float64 // page threshold (e.g. 14.4)
	SlowBurnMultiplier float64 // ticket threshold (e.g. 6.0)
}

// WindowObservation captures bounded event counts for a single evaluation window.
type WindowObservation struct {
	TotalEvents uint64
	BadEvents   uint64
}

// BurnRateResult is the deterministic output of multi-window SLO evaluation.
type BurnRateResult struct {
	SLOName       string
	Severity      AlertSeverity
	ShortBurnRate float64
	LongBurnRate  float64
	ErrorBudget   float64
}

func (s SLO) Validate() error {
	if !validName(s.Name) || !validName(s.Domain) {
		return ErrInvalidSLO
	}
	if math.IsNaN(s.TargetAvailability) || s.TargetAvailability <= 0 || s.TargetAvailability >= 1 {
		return ErrInvalidSLO
	}
	if s.ShortWindow <= 0 || s.LongWindow <= s.ShortWindow || s.LongWindow > 30*24*time.Hour {
		return ErrInvalidSLO
	}
	if math.IsNaN(s.FastBurnMultiplier) || math.IsNaN(s.SlowBurnMultiplier) ||
		s.SlowBurnMultiplier <= 0 || s.FastBurnMultiplier <= s.SlowBurnMultiplier {
		return ErrInvalidSLO
	}
	return nil
}

// EvaluateBurnRate evaluates short- and long-window error rates against the
// SLO's error budget. Both windows must exceed a threshold to fire, avoiding
// single-spike false pages while catching sustained budget burn quickly.
func EvaluateBurnRate(slo SLO, shortWin, longWin WindowObservation) (BurnRateResult, error) {
	if err := slo.Validate(); err != nil {
		return BurnRateResult{}, err
	}
	if shortWin.BadEvents > shortWin.TotalEvents || longWin.BadEvents > longWin.TotalEvents {
		return BurnRateResult{}, ErrInvalidSLO
	}
	budget := 1.0 - slo.TargetAvailability
	burnRate := func(w WindowObservation) float64 {
		if w.TotalEvents == 0 {
			return 0
		}
		errRatio := float64(w.BadEvents) / float64(w.TotalEvents)
		return errRatio / budget
	}
	shortBurn := burnRate(shortWin)
	longBurn := burnRate(longWin)

	severity := AlertOK
	if shortBurn >= slo.FastBurnMultiplier && longBurn >= slo.FastBurnMultiplier {
		severity = AlertPage
	} else if shortBurn >= slo.SlowBurnMultiplier && longBurn >= slo.SlowBurnMultiplier {
		severity = AlertTicket
	}
	return BurnRateResult{
		SLOName:       slo.Name,
		Severity:      severity,
		ShortBurnRate: shortBurn,
		LongBurnRate:  longBurn,
		ErrorBudget:   budget,
	}, nil
}

// FrozenPhase6SLOs returns the canonical Slice 10 SLO catalog covering all 9
// required operational domains.
func FrozenPhase6SLOs() []SLO {
	return []SLO{
		{Name: "api_availability", Domain: "availability", TargetAvailability: 0.999, ShortWindow: 5 * time.Minute, LongWindow: time.Hour, FastBurnMultiplier: 14.4, SlowBurnMultiplier: 6.0},
		{Name: "api_latency_p99", Domain: "latency", TargetAvailability: 0.99, ShortWindow: 5 * time.Minute, LongWindow: time.Hour, FastBurnMultiplier: 14.4, SlowBurnMultiplier: 6.0},
		{Name: "saturation_rejection", Domain: "saturation", TargetAvailability: 0.995, ShortWindow: 5 * time.Minute, LongWindow: time.Hour, FastBurnMultiplier: 14.4, SlowBurnMultiplier: 6.0},
		{Name: "reconciliation_convergence", Domain: "reconciliation", TargetAvailability: 0.999, ShortWindow: 5 * time.Minute, LongWindow: time.Hour, FastBurnMultiplier: 14.4, SlowBurnMultiplier: 6.0},
		{Name: "queue_age_budget", Domain: "queue_age", TargetAvailability: 0.995, ShortWindow: 5 * time.Minute, LongWindow: time.Hour, FastBurnMultiplier: 14.4, SlowBurnMultiplier: 6.0},
		{Name: "session_health", Domain: "session", TargetAvailability: 0.995, ShortWindow: 5 * time.Minute, LongWindow: time.Hour, FastBurnMultiplier: 14.4, SlowBurnMultiplier: 6.0},
		{Name: "recording_integrity", Domain: "recording", TargetAvailability: 0.999, ShortWindow: 5 * time.Minute, LongWindow: time.Hour, FastBurnMultiplier: 14.4, SlowBurnMultiplier: 6.0},
		{Name: "storage_availability", Domain: "storage", TargetAvailability: 0.999, ShortWindow: 5 * time.Minute, LongWindow: time.Hour, FastBurnMultiplier: 14.4, SlowBurnMultiplier: 6.0},
		{Name: "dependency_failure_isolation", Domain: "dependency", TargetAvailability: 0.999, ShortWindow: 5 * time.Minute, LongWindow: time.Hour, FastBurnMultiplier: 14.4, SlowBurnMultiplier: 6.0},
	}
}

// NewPhase6Registry constructs a fixed low-cardinality Prometheus counter
// registry covering all Slice 10 observability domains.
func NewPhase6Registry() (*Registry, error) {
	return New([]Metric{
		{Name: "sandbox_runtime_api_requests_total", Labels: []string{"role", "outcome"}},
		{Name: "sandbox_runtime_api_latency_breaches_total", Labels: []string{"role"}},
		{Name: "sandbox_runtime_saturation_rejections_total", Labels: []string{"role"}},
		{Name: "sandbox_runtime_reconciliation_failures_total", Labels: []string{"role"}},
		{Name: "sandbox_runtime_queue_age_breaches_total", Labels: []string{"role"}},
		{Name: "sandbox_runtime_session_failures_total", Labels: []string{"profile"}},
		{Name: "sandbox_runtime_recording_failures_total", Labels: []string{"stage"}},
		{Name: "sandbox_runtime_storage_failures_total", Labels: []string{"backend"}},
		{Name: "sandbox_runtime_dependency_failures_total", Labels: []string{"dependency"}},
	})
}

// SanitizeLogFields produces a bounded, privacy-safe copy of structured log
// fields. Sensitive keys are replaced with "[REDACTED]", control characters
// are stripped, and oversize values are truncated.
func SanitizeLogFields(fields map[string]string) map[string]string {
	if len(fields) == 0 {
		return map[string]string{}
	}
	out := make(map[string]string, min(len(fields), maxSafeLogFields))
	count := 0
	for k, v := range fields {
		if count >= maxSafeLogFields {
			break
		}
		lk := strings.ToLower(strings.TrimSpace(k))
		if lk == "" || !validName(lk) {
			continue
		}
		if isSensitiveLogKey(lk) {
			out[lk] = "[REDACTED]"
			count++
			continue
		}
		cleaned := strings.Map(func(r rune) rune {
			if r < 0x20 || r == 0x7f {
				return -1
			}
			return r
		}, v)
		if len(cleaned) > maxSafeLogValueLen {
			cleaned = cleaned[:maxSafeLogValueLen]
		}
		out[lk] = cleaned
		count++
	}
	return out
}

func isSensitiveLogKey(lowerKey string) bool {
	if _, exact := forbiddenSensitiveKeys[lowerKey]; exact {
		return true
	}
	for forbidden := range forbiddenSensitiveKeys {
		if strings.Contains(lowerKey, forbidden) {
			return true
		}
	}
	return false
}
