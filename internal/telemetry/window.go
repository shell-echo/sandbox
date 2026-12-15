package telemetry

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"strings"
	"time"
)

var ErrInvalidMeasurementWindow = errors.New("invalid Slice 10 measurement window receipt")

// DashboardPanelMetric captures one deterministic SLI dashboard calculation.
type DashboardPanelMetric struct {
	SLOName              string        `json:"slo_name"`
	Domain               string        `json:"domain"`
	ObservedAvailability float64       `json:"observed_availability"`
	ErrorBudgetRemaining float64       `json:"error_budget_remaining"`
	ShortBurnRate        float64       `json:"short_burn_rate"`
	LongBurnRate         float64       `json:"long_burn_rate"`
	AlertSeverity        AlertSeverity `json:"alert_severity"`
}

// ComputeDashboardMetric evaluates availability, remaining error budget, and
// burn-rate severity for one frozen SLO over short and long observation windows.
func ComputeDashboardMetric(slo SLO, shortObs, longObs WindowObservation) (DashboardPanelMetric, error) {
	burn, err := EvaluateBurnRate(slo, shortObs, longObs)
	if err != nil {
		return DashboardPanelMetric{}, err
	}
	avail := 1.0
	if longObs.TotalEvents > 0 {
		avail = 1.0 - float64(longObs.BadEvents)/float64(longObs.TotalEvents)
	}
	errorBudget := 1.0 - slo.TargetAvailability
	consumed := 0.0
	if errorBudget > 0 {
		consumed = (1.0 - avail) / errorBudget
	}
	remaining := math.Max(0, 1.0-consumed)
	return DashboardPanelMetric{
		SLOName:              slo.Name,
		Domain:               slo.Domain,
		ObservedAvailability: avail,
		ErrorBudgetRemaining: remaining,
		ShortBurnRate:        burn.ShortBurnRate,
		LongBurnRate:         burn.LongBurnRate,
		AlertSeverity:        burn.Severity,
	}, nil
}

// MeasurementWindowReceipt records an initial non-claiming Slice 10 telemetry
// window with explicit non-claims, privacy/cardinality verification, trace
// continuity proof, and alert-injection proof.
type MeasurementWindowReceipt struct {
	Version                 int                    `json:"version"`
	RunID                   string                 `json:"run_id"`
	WindowStart             string                 `json:"window_start"`
	WindowFinish            string                 `json:"window_finish"`
	PrivacyAuditPassed      bool                   `json:"privacy_audit_passed"`
	CardinalityBounded      bool                   `json:"cardinality_bounded"`
	TraceContinuityVerified bool                   `json:"trace_continuity_verified"`
	AlertInjectionVerified  bool                   `json:"alert_injection_verified"`
	Panels                  []DashboardPanelMetric `json:"panels"`
	NonClaims               []string               `json:"non_claims"`
	ReceiptDigest           string                 `json:"receipt_digest"`
}

func (r MeasurementWindowReceipt) CanonicalDigest() string {
	r.ReceiptDigest = ""
	raw, err := json.Marshal(r)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(append([]byte("sandbox-runtime/phase6-slice10/measurement-window/v1\x00"), raw...))
	return "sha256:" + hex.EncodeToString(sum[:])
}

func (r MeasurementWindowReceipt) Validate() error {
	if r.Version != 1 || strings.TrimSpace(r.RunID) == "" || len(r.RunID) > 64 || strings.ContainsAny(r.RunID, "\x00\r\n") {
		return ErrInvalidMeasurementWindow
	}
	start, err := time.Parse(time.RFC3339Nano, r.WindowStart)
	if err != nil {
		return ErrInvalidMeasurementWindow
	}
	finish, err := time.Parse(time.RFC3339Nano, r.WindowFinish)
	if err != nil || !finish.After(start) {
		return ErrInvalidMeasurementWindow
	}
	if !r.PrivacyAuditPassed || !r.CardinalityBounded || !r.TraceContinuityVerified || !r.AlertInjectionVerified {
		return ErrInvalidMeasurementWindow
	}
	if len(r.Panels) == 0 || len(r.NonClaims) == 0 {
		return ErrInvalidMeasurementWindow
	}
	for _, nc := range r.NonClaims {
		if strings.TrimSpace(nc) == "" {
			return ErrInvalidMeasurementWindow
		}
	}
	if r.ReceiptDigest != r.CanonicalDigest() {
		return ErrInvalidMeasurementWindow
	}
	return nil
}
