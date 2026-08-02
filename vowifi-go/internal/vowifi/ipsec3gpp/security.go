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

	preference    float64
	hasPreference bool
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

func SelectSecurityMechanismPair(clientOffers, serverOffers []SecurityMechanism, strictServerOffer bool) (SecurityMechanism, SecurityMechanism, error) {
	var selectedClient SecurityMechanism
	var selectedServer SecurityMechanism
	bestScore := -1.0
	found := false
	for _, serverOffer := range serverOffers {
		client, server, ok := resolveSecurityMechanismPair(clientOffers, serverOffer, strictServerOffer)
		if !ok {
			continue
		}
		score := securityMechanismPreference(serverOffer)
		if normalizeEncAlg(server.EAlg) != "null" {
			score += 0.1
		}
		if !found || score > bestScore {
			selectedClient = client
			selectedServer = server
			bestScore = score
			found = true
		}
	}
	if found {
		return selectedClient, selectedServer, nil
	}
	if strictServerOffer {
		return SecurityMechanism{}, SecurityMechanism{}, fmt.Errorf("ipsec3gpp: no Security-Server offer matches Security-Client")
	}
	return SecurityMechanism{}, SecurityMechanism{}, fmt.Errorf("ipsec3gpp: no usable Security-Server offer")
}

func resolveSecurityMechanismPair(clientOffers []SecurityMechanism, serverOffer SecurityMechanism, strictServerOffer bool) (SecurityMechanism, SecurityMechanism, bool) {
	serverTransport := withSecurityMechanismDefaults(serverOffer)
	if !hasCompleteSecurityTransport(serverTransport) {
		return SecurityMechanism{}, SecurityMechanism{}, false
	}
	for _, clientOffer := range clientOffers {
		client, ok := canonicalSupportedSecurityMechanism(clientOffer, false)
		if !ok || !hasCompleteSecurityTransport(client) || !serverOfferMatchesClient(serverOffer, client) {
			continue
		}
		server := serverTransport
		server.Alg = client.Alg
		server.EAlg = client.EAlg
		server.Prot = client.Prot
		server.Mode = client.Mode
		return client, server, true
	}
	if strictServerOffer {
		return SecurityMechanism{}, SecurityMechanism{}, false
	}

	server, ok := canonicalSupportedSecurityMechanism(serverOffer, true)
	if !ok || !hasCompleteSecurityTransport(server) {
		return SecurityMechanism{}, SecurityMechanism{}, false
	}
	client, ok := firstSecurityClientTransport(clientOffers)
	if !ok {
		return SecurityMechanism{}, SecurityMechanism{}, false
	}
	client.Alg = server.Alg
	client.EAlg = server.EAlg
	client.Prot = server.Prot
	client.Mode = server.Mode
	return client, server, true
}

func serverOfferMatchesClient(serverOffer, client SecurityMechanism) bool {
	server := withSecurityMechanismDefaults(serverOffer)
	if strings.TrimSpace(serverOffer.Alg) != "" && normalizeAuthAlg(server.Alg) != client.Alg {
		return false
	}
	if normalizeEncAlg(server.EAlg) != client.EAlg {
		return false
	}
	if strings.TrimSpace(serverOffer.Prot) != "" && normalizeProt(server.Prot) != client.Prot {
		return false
	}
	if strings.TrimSpace(serverOffer.Mode) != "" && normalizeMode(server.Mode) != client.Mode {
		return false
	}
	return true
}

func canonicalSupportedSecurityMechanism(mech SecurityMechanism, defaultAuth bool) (SecurityMechanism, bool) {
	mech = withSecurityMechanismDefaults(mech)
	if strings.TrimSpace(mech.Alg) == "" && defaultAuth {
		mech.Alg = "hmac-sha-1-96"
	}
	mech.Alg = normalizeAuthAlg(mech.Alg)
	mech.EAlg = normalizeEncAlg(mech.EAlg)
	mech.Prot = normalizeProt(mech.Prot)
	mech.Mode = normalizeMode(mech.Mode)
	switch mech.Alg {
	case "hmac-md5-96", "hmac-sha-1-96":
	default:
		return SecurityMechanism{}, false
	}
	switch mech.EAlg {
	case "null", "aes-cbc", "3des-cbc":
	default:
		return SecurityMechanism{}, false
	}
	if mech.Prot != "esp" || mech.Mode != "trans" {
		return SecurityMechanism{}, false
	}
	return mech, true
}

func firstSecurityClientTransport(clientOffers []SecurityMechanism) (SecurityMechanism, bool) {
	for _, client := range clientOffers {
		client = withSecurityMechanismDefaults(client)
		if hasCompleteSecurityTransport(client) {
			return client, true
		}
	}
	return SecurityMechanism{}, false
}

func hasCompleteSecurityTransport(mech SecurityMechanism) bool {
	return isIPSec3GPP(mech) &&
		mech.SPIc != 0 && mech.SPIs != 0 && mech.SPIc != mech.SPIs &&
		mech.PortC > 0 && mech.PortS > 0 && mech.PortC != mech.PortS
}

func securityMechanismPreference(mech SecurityMechanism) float64 {
	if mech.hasPreference {
		return mech.preference
	}
	return 1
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
	mech := SecurityMechanism{}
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
		case "q":
			if v, err := strconv.ParseFloat(strings.TrimSpace(value), 64); err == nil {
				mech.preference = v
				mech.hasPreference = true
			}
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

func withSecurityMechanismDefaults(mech SecurityMechanism) SecurityMechanism {
	if strings.TrimSpace(mech.EAlg) == "" {
		mech.EAlg = "null"
	}
	if strings.TrimSpace(mech.Prot) == "" {
		mech.Prot = "esp"
	}
	if strings.TrimSpace(mech.Mode) == "" {
		mech.Mode = "trans"
	}
	return mech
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
	case "hmac-sha-1-96", "hmac(sha1)", "hmac-sha1-96":
		return "hmac-sha-1-96"
	case "hmac-md5-96", "hmac(md5)":
		return "hmac-md5-96"
	default:
		return strings.ToLower(strings.TrimSpace(v))
	}
}

func normalizeEncAlg(v string) string {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "aes-cbc", "cbc(aes)":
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
