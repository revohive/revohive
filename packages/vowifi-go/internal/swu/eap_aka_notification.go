package swu

import (
	"encoding/binary"
	"errors"
	"fmt"
	"strings"

	"github.com/iniwex5/vowifi-go/internal/eapaka"
	"github.com/iniwex5/vowifi-go/simauth"
	"go.uber.org/zap"
)

func (s *Session) handleEAPAKANotification(packet *eapaka.EAPPacket) ([]byte, error) {
	attrs, err := eapaka.ParseAttributes(packet.Data)
	if err != nil {
		return nil, err
	}
	notification := attrs[eapaka.AttrNotification]
	if notification == nil || len(notification.Value) < 2 {
		return nil, errors.New("EAP-AKA AT_NOTIFICATION missing or short")
	}
	code := binary.BigEndian.Uint16(notification.Value[:2])
	if macAttr := attrs[eapaka.AttrMAC]; macAttr != nil {
		s.mu.RLock()
		keys := cloneEAPKeys(s.eapKeys)
		keySet := s.eapKeySet
		s.mu.RUnlock()
		if !keySet {
			return nil, errors.New("EAP-AKA notification received before key establishment")
		}
		if err := eapaka.VerifyATMAC(packet.Encode(), eapaka.TypeAKA, keys.KAut); err != nil {
			return nil, err
		}
	}
	if s.logger != nil {
		s.logger.Info("收到 EAP-AKA Notification",
			s.swuLogFields(
				zap.Uint8("eap_identifier", packet.Identifier),
				zap.Uint16("notification_code", code),
				zap.String("meaning", eapaka.NotificationCodeToString(code)),
			)...,
		)
	}
	// The reference client acknowledges AKA/Notification with an empty subtype
	// payload; the following EAP-Success/EAP-Failure carries the final result.
	return (&eapaka.EAPPacket{
		Code:       eapaka.CodeResponse,
		Identifier: packet.Identifier,
		Type:       eapaka.TypeAKA,
		Subtype:    eapaka.SubtypeAKANotification,
	}).Encode(), nil
}

func (s *Session) currentAKAProvider() simauth.AKAProvider {
	if s == nil {
		return nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.akaProvider
}

func (s *Session) currentEAPIdentity() string {
	if s == nil || s.cfg == nil {
		return ""
	}
	s.mu.RLock()
	eapIdentity := strings.TrimSpace(s.eapIdentity)
	s.mu.RUnlock()
	if eapIdentity != "" {
		return eapIdentity
	}
	if fastID := strings.TrimSpace(s.cfg.FastReauthID); fastID != "" {
		return fastID
	}
	if identity := strings.TrimSpace(s.cfg.Identity); identity != "" {
		return identity
	}
	return buildNAI(s.cfg.IMSI, s.cfg.MCC, s.cfg.MNC)
}

func (s *Session) currentEAPIdentityForKeyDerivation() string {
	return s.currentEAPIdentity()
}

func buildNAI(imsi, mcc, mnc string) string {
	imsi = strings.TrimSpace(imsi)
	if imsi == "" {
		return ""
	}
	mcc = onlyDigitsString(mcc)
	mnc = onlyDigitsString(mnc)
	if mcc == "" && len(imsi) >= 3 {
		mcc = imsi[:3]
	}
	if mnc == "" && len(imsi) >= 5 {
		mnc = imsi[3:5]
	}
	if len(mnc) == 2 {
		mnc = "0" + mnc
	}
	if mcc == "" || mnc == "" {
		return ""
	}
	return fmt.Sprintf("0%s@nai.epc.mnc%s.mcc%s.3gppnetwork.org", imsi, numericWidth(mnc, 3), numericWidth(mcc, 3))
}

func onlyDigitsString(s string) string {
	var b strings.Builder
	for _, r := range strings.TrimSpace(s) {
		if r >= '0' && r <= '9' {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func numericWidth(s string, width int) string {
	s = onlyDigitsString(s)
	if len(s) >= width {
		return s
	}
	return strings.Repeat("0", width-len(s)) + s
}

func akaAttribute16(attrs map[byte]*eapaka.Attribute, attrType byte) ([]byte, error) {
	attr := attrs[attrType]
	if attr == nil {
		return nil, fmt.Errorf("EAP-AKA attribute %d missing", attrType)
	}
	if len(attr.Value) < 18 {
		return nil, fmt.Errorf("EAP-AKA attribute %d too short", attrType)
	}
	return clone(attr.Value[2:18]), nil
}
