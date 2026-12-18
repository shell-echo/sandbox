//go:build !unix

package cmd

import "github.com/shell-echo/sandbox/server/api/middleware"

func startLocalAuthReloadWatcher(_ *middleware.LocalAuthenticator) func() {
	return func() {}
}
