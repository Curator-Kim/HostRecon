package model

import (
	"errors"
	"fmt"
)

// Exit codes documented in PLAN.md.
const (
	ExitOK      = 0
	ExitFatal   = 1
	ExitInvalid = 2
	ExitPartial = 3
)

// UsageError is an invalid CLI argument or rule request.
type UsageError struct{ Err error }

func (e *UsageError) Error() string { return e.Err.Error() }
func (e *UsageError) Unwrap() error { return e.Err }

// FatalError prevents a valid report from being generated.
type FatalError struct{ Err error }

func (e *FatalError) Error() string { return e.Err.Error() }
func (e *FatalError) Unwrap() error { return e.Err }

// NewUsageError constructs an argument/rule validation error.
func NewUsageError(format string, args ...any) error {
	return &UsageError{Err: fmt.Errorf(format, args...)}
}

// NewFatalError constructs a report-blocking error.
func NewFatalError(format string, args ...any) error {
	return &FatalError{Err: fmt.Errorf(format, args...)}
}

// ExitCode maps errors to the documented process exit codes.
func ExitCode(err error) int {
	if err == nil {
		return ExitOK
	}
	var ue *UsageError
	if errors.As(err, &ue) {
		return ExitInvalid
	}
	return ExitFatal
}
