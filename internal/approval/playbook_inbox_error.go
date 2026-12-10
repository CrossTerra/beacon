package approval

import (
	"context"
	"errors"
	"net"
)

type playbookInboxFailure struct {
	stage, field string
	status       int
	capability   error
}

func (e playbookInboxFailure) Error() string { return errPlaybook.Error() + ": " + e.stage }
func (e playbookInboxFailure) Unwrap() error {
	if e.capability != nil {
		return errors.Join(errPlaybook, e.capability)
	}
	return errPlaybook
}

// Only fixed Beacon stages and field names are exposed; never wrap network or
// parsing errors that can carry a URL, upstream text or credential material.
var (
	ErrPlaybookInboxKey    error = playbookInboxFailure{stage: "key"}
	ErrPlaybookInboxClient error = playbookInboxFailure{stage: "client"}
)

func playbookInboxIOError(ctx context.Context, err error, status int) error {
	var network net.Error
	stage := "transport"
	if errors.Is(ctx.Err(), context.DeadlineExceeded) || errors.Is(err, context.DeadlineExceeded) ||
		errors.As(err, &network) && network.Timeout() {
		stage = "deadline"
	}
	return playbookInboxFailure{stage: stage, status: status}
}

func PlaybookInboxDiagnostic(err error) (stage string, status int, field string) {
	if err == nil {
		return "-", 0, "-"
	}
	var failure playbookInboxFailure
	if !errors.As(err, &failure) {
		var missing MissingCapability
		switch {
		case errors.As(err, &missing):
			return "client", 0, "capability"
		case errors.Is(err, context.DeadlineExceeded):
			return "deadline", 0, "-"
		default:
			return "client", 0, "-"
		}
	}
	field = failure.field
	if field == "" {
		field = "-"
	}
	return failure.stage, failure.status, field
}
