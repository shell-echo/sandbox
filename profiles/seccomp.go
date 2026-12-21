package profiles

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"sync"
)

//go:embed browser/image/chromium-seccomp.json
var rawChromiumSeccompProfile []byte

var (
	chromiumSeccompOnce sync.Once
	chromiumSeccompJSON string
	chromiumSeccompErr  error
)

// ChromiumSeccompProfileJSON returns the compacted, repository-checked-in
// chromium-seccomp.json profile so Chromium's user-namespace sandbox runs
// cleanly under --cap-drop ALL, --read-only, and no-new-privileges:true
// without ever downgrading to seccomp=unconfined or --no-sandbox.
func ChromiumSeccompProfileJSON() (string, error) {
	chromiumSeccompOnce.Do(func() {
		var buf bytes.Buffer
		if err := json.Compact(&buf, rawChromiumSeccompProfile); err != nil {
			chromiumSeccompErr = err
			return
		}
		chromiumSeccompJSON = buf.String()
	})
	return chromiumSeccompJSON, chromiumSeccompErr
}
