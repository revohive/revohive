package eapaka

import (
	"crypto/sha1"
	"errors"
)

func DeriveAKAKeys(identity string, ik, ck []byte) Keys {
	h := sha1.New()
	_, _ = h.Write([]byte(identity))
	_, _ = h.Write(ik)
	_, _ = h.Write(ck)
	mk := h.Sum(nil)
	out := fips1862PRF(mk, 160)
	return Keys{
		MK:    mk,
		KEncr: clone(out[0:16]),
		KAut:  clone(out[16:32]),
		MSK:   clone(out[32:96]),
		EMSK:  clone(out[96:160]),
	}
}

func DeriveAKAPrimeKeys(identity string, ikPrime, ckPrime []byte) Keys {
	key := append(clone(ikPrime), ckPrime...)
	seed := append([]byte("EAP-AKA'"), []byte(identity)...)
	out := hmacSHA256PRF(key, seed, 208)
	return Keys{
		MK:    clone(out[:32]),
		KEncr: clone(out[0:16]),
		KAut:  clone(out[16:48]),
		KRe:   clone(out[48:80]),
		MSK:   clone(out[80:144]),
		EMSK:  clone(out[144:208]),
	}
}

func NewFastReauthContext() *FastReauthContext {
	return &FastReauthContext{}
}

func (c *FastReauthContext) SaveReauthData(reauthID string, mk, kEncr, kAut []byte) {
	if c == nil {
		return
	}
	c.ReauthID = reauthID
	c.MK = clone(mk)
	c.KEncr = clone(kEncr)
	c.KAut = clone(kAut)
	c.Enabled = true
	c.Counter = 0
	c.CounterSmall = false
}

func (c *FastReauthContext) CanUseReauth() bool {
	return c != nil && c.Enabled && c.ReauthID != ""
}

func (c *FastReauthContext) BuildReauthResponse(nonceS []byte, counter uint16, counterSmall bool) ([]byte, error) {
	if c == nil {
		return nil, errors.New("fast reauth context nil")
	}
	c.NonceS = clone(nonceS)
	c.CounterSmall = counterSmall
	if !counterSmall {
		c.Counter = counter
	}
	attrs := []Attribute{ATCounter(counter)}
	if counterSmall {
		attrs = append(attrs, ATCounterTooSmall())
	}
	attrs = append(attrs, ATMACPlaceholder())
	return AppendAttributes(attrs...), nil
}
