// Package repository provides independent provider-local persistence for exec
// admission, cancellation intent, and retained result evidence.
package repository

import (
	"context"
	"errors"
	"time"

	providerexec "github.com/shell-echo/sandbox/provider/exec"
)

var (
	ErrNotFound            = errors.New("exec repository record not found")
	ErrAlreadyExists       = errors.New("exec repository record already exists")
	ErrConflict            = errors.New("exec repository conflict")
	ErrIdempotencyConflict = errors.New("exec idempotency conflict")
	ErrPending             = errors.New("exec result is pending")
	ErrExpired             = errors.New("exec result has expired")
	ErrCorrupt             = errors.New("exec repository is corrupt")
	ErrDurability          = errors.New("exec repository durability failure")
	ErrClosed              = errors.New("exec repository is closed")
)

type Repository interface {
	// ReserveExecution durably records admission before dispatch. The optional
	// dispatch argument preserves the P2.2b combined reserve-and-attach API.
	ReserveExecution(context.Context, providerexec.Request, ...providerexec.Dispatch) (providerexec.ExecutionReservation, error)
	ReserveExecutionAt(context.Context, providerexec.Request, time.Time, ...providerexec.Dispatch) (providerexec.ExecutionReservation, error)
	AttachExecution(context.Context, providerexec.ExecutionAttachment) (providerexec.ExecutionReservation, error)
	GetExecution(context.Context, string) (providerexec.ExecutionRecord, error)
	ListExecutions(context.Context) ([]providerexec.ExecutionRecord, error)
	ReserveCancellation(context.Context, providerexec.CancellationIntent) (providerexec.CancellationReservation, error)
	ReserveCancellationAt(context.Context, providerexec.CancellationIntent, time.Time) (providerexec.CancellationReservation, error)
	GetCancellation(context.Context, string) (providerexec.CancellationIntent, error)
	GetCancellationReservation(context.Context, string) (providerexec.CancellationReservation, error)
	StoreResult(context.Context, providerexec.Result) error
	GetResult(context.Context, string, time.Time) (providerexec.Result, error)
	Close() error
}

func ContextError(ctx context.Context) error {
	if ctx == nil {
		return context.Canceled
	}
	return ctx.Err()
}
