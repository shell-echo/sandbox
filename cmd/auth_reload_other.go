//go:build !unix

package cmd

import (
	"context"

	"github.com/shell-echo/sandbox/server/api/middleware"
)

func startLocalAuthReloadWatcher(_ *middleware.LocalAuthenticator, _ func(context.Context) error, _ func() error) func() {
	return func() {}
}
