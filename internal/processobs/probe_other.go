//go:build !linux

package processobs

import "context"

func ObserveProbe(context.Context, string, bool) (ProbeObservation, error) {
	return ProbeObservation{}, ErrIdentity
}
