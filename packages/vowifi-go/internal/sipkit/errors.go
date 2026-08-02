package sipkit

import (
	"errors"
	"fmt"
)

var (
	ErrTransportUnavailable = errors.New("IMS SIP transport unavailable")
	ErrRequestNotSent       = errors.New("IMS SIP request was not sent")
)

func RequestNotSent(err error) error {
	if err == nil {
		return ErrRequestNotSent
	}
	return fmt.Errorf("%w: %w", ErrRequestNotSent, err)
}
