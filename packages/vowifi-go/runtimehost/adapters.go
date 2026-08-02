package runtimehost

import (
	"errors"
	"time"

	"github.com/iniwex5/vowifi-go/runtimehost/identity"
	swusim "github.com/iniwex5/vowifi-go/simauth"
)

type Modem interface {
	DeviceID() string
	IsHealthy() bool
	IsSimInserted() bool
	QuerySIMInserted() (bool, error)
	GetRegStatus() (int, string)
	GetNetworkMode() string
	ExecuteATSilent(cmd string, timeout time.Duration) (string, error)
	OpenLogicalChannel(aid string) (int, error)
	CloseLogicalChannel(channel int) error
	TransmitAPDU(channel int, hexAPDU string) (string, error)
	Stop()
}

type SIMAdapter interface {
	runtimeSIMAdapter() swusim.AKAProvider
}

type simAdapter struct {
	provider swusim.AKAProvider
}

func NewReaderSIMAdapter(p swusim.AKAProvider) SIMAdapter {
	if p == nil {
		return nil
	}
	return &simAdapter{provider: p}
}

func (a *simAdapter) runtimeSIMAdapter() swusim.AKAProvider {
	if a == nil {
		return nil
	}
	return a.provider
}

type ModemAccess interface {
	identity.ModemAccess
	runtimeModemAccess() Modem
}

type modemAccessAdapter struct {
	modem Modem
}

func NewModemAccessAdapter(m Modem) ModemAccess {
	if m == nil {
		return nil
	}
	return &modemAccessAdapter{modem: m}
}

func (a *modemAccessAdapter) runtimeModemAccess() Modem {
	if a == nil {
		return nil
	}
	return a.modem
}

func (a *modemAccessAdapter) Capabilities() identity.AccessCapabilities {
	if a == nil || a.modem == nil {
		return identity.AccessCapabilities{}
	}
	caps := identity.AccessCapabilities{
		LogicalChannel: true,
		APDU:           true,
	}
	if _, ok := a.modem.(interface {
		GetISIMIdentity() (identity.Identity, error)
	}); ok {
		caps.IMSIdentityProvider = true
	}
	return caps
}

func (a *modemAccessAdapter) IMSIdentityProvider() identity.IdentityProvider {
	if a == nil || a.modem == nil {
		return nil
	}
	return identityProviderAdapter{modem: a.modem}
}

type identityProviderAdapter struct {
	modem Modem
}

func (a identityProviderAdapter) GetISIMIdentity() (identity.Identity, error) {
	if a.modem == nil {
		return identity.Identity{}, errors.New("modem unavailable")
	}
	if provider, ok := a.modem.(interface {
		GetISIMIdentity() (identity.Identity, error)
	}); ok {
		return provider.GetISIMIdentity()
	}
	return identity.ReadISIMIdentity(a.modem)
}
