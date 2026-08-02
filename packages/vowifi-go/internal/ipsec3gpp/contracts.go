package ipsec3gpp

import (
	"context"

	"github.com/emiago/sipgo/sip"
)

// Installer applies a negotiated pair of IMS IPsec security associations.
type Installer interface {
	InstallIPSec3GPP(context.Context, Policy) (func() error, error)
}

// Rekey stages authenticated SIP traffic on a new security-association pair
// until the caller explicitly commits or aborts it.
type Rekey interface {
	Do(context.Context, *sip.Request) (*sip.Response, error)
	Commit() error
	Abort() error
}

// Rekeyer starts a staged IMS IPsec rekey operation.
type Rekeyer interface {
	BeginIPSec3GPPRekey(context.Context, Policy) (Rekey, error)
}
