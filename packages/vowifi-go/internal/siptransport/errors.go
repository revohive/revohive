package siptransport

import "github.com/iniwex5/vowifi-go/internal/sipkit"

var (
	ErrNoSIPTransport    = sipkit.ErrTransportUnavailable
	ErrSIPRequestNotSent = sipkit.ErrRequestNotSent
)

func sipRequestNotSent(err error) error {
	return sipkit.RequestNotSent(err)
}
