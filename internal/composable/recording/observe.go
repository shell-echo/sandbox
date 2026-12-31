package recording

import "time"

// ObservedState is a strictly read-only snapshot of active slot bypass
// recordings without touching disk or store locks.
type ObservedState struct {
	ActiveRecordings int
	ActiveBySlot     map[string]int
	ObservedAt       time.Time
}

// ObserveState returns a read-only point-in-time count of active recordings
// globally and per slot ID.
func (s *Service) ObserveState() ObservedState {
	out := ObservedState{
		ActiveBySlot: make(map[string]int),
	}
	if s == nil {
		return out
	}
	now := time.Now().UTC()
	if s.clock != nil {
		now = s.clock().UTC()
	}
	out.ObservedAt = now

	s.mu.Lock()
	out.ActiveRecordings = len(s.activeByID)
	for slotID, count := range s.activeByKey {
		if slotID != "" && count > 0 {
			out.ActiveBySlot[slotID] = count
		}
	}
	s.mu.Unlock()
	return out
}
