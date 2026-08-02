package ipsec3gpp

import (
	"fmt"
	"strconv"
	"strings"
)

type SecurityMechanism struct {
	Alg   string
	EAlg  string
	Prot  string
	Mode  string
	SPIc  uint32
	SPIs  uint32
	PortC int
	PortS int
}

func ParseSecurityMechanisms(raw string) ([]SecurityMechanism, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	entries := splitHeaderList(raw)
	out := make([]SecurityMechanism, 0, len(entries))
	for _, entry := range entries {
		mech, ok, err := parseSecurityMechanism(entry)
		if err != nil {
			return nil, err
		}
		if ok {
			out = append(out, mech)
		}
	}
	return out, nil
}

func SelectSecurityMechanism(clientOffers, serverOffers []SecurityMechanism, strict bool) (SecurityMechanism, error) {
	_, server, err := SelectSecurityMechanismPair(clientOffers, serverOffers, strict)
	return server, err
}

func SelectSecurityMechanismPair(clientOffers, serverOffers []SecurityMechanism, strict bool) (SecurityMechanism, SecurityMechanism, error) {
	for _, server := range serverOffers {
		if !isIPSec3GPP(server) {
			continue
		}
		for _, client := range clientOffers {
			if securityMechanismCompatible(client, server) {
				return client, completeServerMechanism(client, server), nil
			}
		}
		if !strict {
			return SecurityMechanism{}, completeServerMechanism(SecurityMechanism{}, server), nil
		}
	}
	if strict {
		return SecurityMechanism{}, SecurityMechanism{}, fmt.Errorf("ipsec3gpp: no Security-Server offer matches Security-Client")
	}
	return SecurityMechanism{}, SecurityMechanism{}, fmt.Errorf("ipsec3gpp: no ipsec-3gpp Security-Server offer")
}

func completeServerMechanism(client, server SecurityMechanism) SecurityMechanism {
	out := server
	if out.Alg == "" {
		out.Alg = client.Alg
	}
	if out.EAlg == "" {
		out.EAlg = client.EAlg
	}
	if out.Prot == "" {
		out.Prot = client.Prot
	}
	if out.Mode == "" {
		out.Mode = client.Mode
	}
	if out.SPIc == 0 {
		out.SPIc = client.SPIc
	}
	if out.PortC == 0 {
		out.PortC = client.PortC
	}
	return out
}

func securityMechanismCompatible(client, server SecurityMechanism) bool {
	if !isIPSec3GPP(client) || !isIPSec3GPP(server) {
		return false
	}
	return normalizeAuthAlg(client.Alg) == normalizeAuthAlg(server.Alg) &&
		normalizeEncAlg(client.EAlg) == normalizeEncAlg(server.EAlg) &&
		normalizeProt(client.Prot) == normalizeProt(server.Prot) &&
		normalizeMode(client.Mode) == normalizeMode(server.Mode)
}

func isIPSec3GPP(mech SecurityMechanism) bool {
	return strings.EqualFold(normalizeProt(mech.Prot), "esp")
}

func parseSecurityMechanism(entry string) (SecurityMechanism, bool, error) {
	parts := splitSemicolonList(entry)
	if len(parts) == 0 {
		return SecurityMechanism{}, false, nil
	}
	if !strings.EqualFold(strings.TrimSpace(parts[0]), "ipsec-3gpp") {
		return SecurityMechanism{}, false, nil
	}
	mech := SecurityMechanism{Prot: "esp", Mode: "trans"}
	for _, part := range parts[1:] {
		key, value, ok := strings.Cut(part, "=")
		if !ok {
			continue
		}
		key = strings.ToLower(strings.TrimSpace(key))
		value = trimHeaderValue(value)
		switch key {
		case "alg":
			mech.Alg = value
		case "ealg":
			mech.EAlg = value
		case "prot":
			mech.Prot = value
		case "mod", "mode":
			mech.Mode = value
		case "spi-c":
			v, err := parseUint32Param(key, value)
			if err != nil {
				return SecurityMechanism{}, false, err
			}
			mech.SPIc = v
		case "spi-s":
			v, err := parseUint32Param(key, value)
			if err != nil {
				return SecurityMechanism{}, false, err
			}
			mech.SPIs = v
		case "port-c":
			v, err := parseIntParam(key, value)
			if err != nil {
				return SecurityMechanism{}, false, err
			}
			mech.PortC = v
		case "port-s":
			v, err := parseIntParam(key, value)
			if err != nil {
				return SecurityMechanism{}, false, err
			}
			mech.PortS = v
		}
	}
	return mech, true, nil
}

func splitHeaderList(raw string) []string {
	return splitOutsideQuotes(raw, ',')
}

func splitSemicolonList(raw string) []string {
	return splitOutsideQuotes(raw, ';')
}

func splitOutsideQuotes(raw string, sep rune) []string {
	var out []string
	start := 0
	quoted := false
	escaped := false
	for i, r := range raw {
		switch {
		case escaped:
			escaped = false
		case r == '\\':
			escaped = true
		case r == '"':
			quoted = !quoted
		case r == sep && !quoted:
			if part := strings.TrimSpace(raw[start:i]); part != "" {
				out = append(out, part)
			}
			start = i + len(string(r))
		}
	}
	if part := strings.TrimSpace(raw[start:]); part != "" {
		out = append(out, part)
	}
	return out
}

func trimHeaderValue(raw string) string {
	v := strings.TrimSpace(raw)
	if len(v) >= 2 && v[0] == '"' && v[len(v)-1] == '"' {
		v = strings.TrimSpace(v[1 : len(v)-1])
	}
	return v
}

func parseUint32Param(name, value string) (uint32, error) {
	v, err := strconv.ParseUint(strings.TrimSpace(value), 10, 32)
	if err != nil {
		return 0, fmt.Errorf("ipsec3gpp: invalid %s %q", name, value)
	}
	return uint32(v), nil
}

func parseIntParam(name, value string) (int, error) {
	v, err := strconv.Atoi(strings.TrimSpace(value))
	if err != nil || v < 0 || v > 65535 {
		return 0, fmt.Errorf("ipsec3gpp: invalid %s %q", name, value)
	}
	return v, nil
}

func normalizeAuthAlg(v string) string {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "", "hmac-sha-1-96", "hmac(sha1)", "hmac-sha1-96":
		return "hmac-sha-1-96"
	case "hmac-md5-96", "hmac(md5)":
		return "hmac-md5-96"
	default:
		return strings.ToLower(strings.TrimSpace(v))
	}
}

func normalizeEncAlg(v string) string {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "", "aes-cbc", "cbc(aes)":
		return "aes-cbc"
	case "null", "cipher_null", "ecb(cipher_null)":
		return "null"
	case "3des-cbc", "des-ede3-cbc", "cbc(des3_ede)":
		return "3des-cbc"
	default:
		return strings.ToLower(strings.TrimSpace(v))
	}
}

func normalizeProt(v string) string {
	if strings.TrimSpace(v) == "" {
		return "esp"
	}
	return strings.ToLower(strings.TrimSpace(v))
}

func normalizeMode(v string) string {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "", "trans", "transport":
		return "trans"
	default:
		return strings.ToLower(strings.TrimSpace(v))
	}
}
