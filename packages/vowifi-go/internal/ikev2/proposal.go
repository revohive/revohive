package ikev2

import (
	"fmt"
	"strings"
)

// CreateMultiProposalIKE parses one or more proposal labels into an IKE SA
// payload (one Proposal substructure per label). A malformed label returns an
// error so a misconfigured carrier preset fails loudly instead of emitting the
// wrong on-wire crypto.
func CreateMultiProposalIKE(algs ...string) (*EncryptedPayloadSA, error) {
	sa := &EncryptedPayloadSA{}
	for i, alg := range algs {
		p := NewProposal(byte(i+1), ProtocolIKE, nil)
		if err := addTransformsFromLabel(&p, alg, true); err != nil {
			return nil, fmt.Errorf("ike proposal %q: %w", alg, err)
		}
		sa.Proposals = append(sa.Proposals, p)
	}
	return sa, nil
}

// CreateMultiProposalESP parses ESP proposal labels into an SA payload. ESP
// labels are parsed best-effort: an unparseable label is skipped rather than
// failing the whole SA, matching the binary's leniency for CHILD_SA proposals.
func CreateMultiProposalESP(algs ...string) *EncryptedPayloadSA {
	sa := &EncryptedPayloadSA{}
	for i, alg := range algs {
		p := NewProposal(byte(i+1), ProtocolESP, nil)
		if err := addTransformsFromLabel(&p, alg, false); err != nil {
			continue
		}
		sa.Proposals = append(sa.Proposals, p)
	}
	return sa
}

// addTransformsFromLabel parses a proposal label and appends transforms to p in
// the binary's order (ENCR, INTEG, PRF, DH for IKE; ENCR, INTEG, ESN for ESP).
// It mirrors engine_swu.parseIKEProposal (0x131b860) and its token tables.
//
// Label grammar (lower-cased, dash-separated):
//   - IKE non-AEAD: "<encr>-<integ>-<prf>-<dh>" (4 parts) or "<encr>-<integ>-<dh>"
//     (3 parts; PRF defaults to the integrity hash, encoded in PRF transform-ID space).
//   - IKE AEAD:     "<encr>-<prf>-<dh>" (3 parts; no INTEG transform).
//   - ESP:          "<encr>-<integ>" (2 parts) or a lone AEAD encr (1 part);
//     trailing tokens are ignored so IKE-style labels fed to the ESP builder parse.
//
// IKE labels are validated strictly; unknown tokens return an error.
func addTransformsFromLabel(p *Proposal, label string, ike bool) error {
	parts := strings.Split(strings.ToLower(strings.TrimSpace(label)), "-")
	if len(parts) == 0 || parts[0] == "" {
		return fmt.Errorf("empty label")
	}
	encrID, keyBits, aead, err := parseEncrToken(parts[0])
	if err != nil {
		return err
	}
	var (
		integID, prfID, dhID uint16
		haveInteg            bool
	)
	switch {
	case ike && aead:
		if len(parts) < 3 {
			return fmt.Errorf("aead proposal: expected <encr>-<prf>-<dh>")
		}
		if prfID, err = parsePRFToken(parts[1]); err != nil {
			return err
		}
		if dhID, err = parseDHToken(parts[2]); err != nil {
			return err
		}
	case ike:
		if len(parts) != 3 && len(parts) != 4 {
			return fmt.Errorf("expected 3 or 4 parts, got %d", len(parts))
		}
		if integID, err = parseIntegToken(parts[1]); err != nil {
			return err
		}
		haveInteg = true
		prfTok, dhTok := parts[1], parts[2] // PRF defaults to the integrity hash
		if len(parts) == 4 {
			prfTok, dhTok = parts[2], parts[3]
		}
		if prfID, err = parsePRFToken(prfTok); err != nil {
			return err
		}
		if dhID, err = parseDHToken(dhTok); err != nil {
			return err
		}
	default:
		// ESP: encr + optional integ; ignore any trailing prf/dh tokens.
		if len(parts) >= 2 && !aead {
			if id, err := parseIntegToken(parts[1]); err == nil {
				integID, haveInteg = id, true
			}
		}
	}

	if keyBits > 0 {
		p.AddTransformWithKeyLen(TransformEncryption, encrID, keyBits)
	} else {
		p.AddTransform(Transform{Type: TransformEncryption, ID: encrID})
	}
	if haveInteg {
		p.AddTransform(Transform{Type: TransformIntegrity, ID: integID})
	}
	if ike {
		p.AddTransform(Transform{Type: TransformPRF, ID: prfID})
		p.AddTransform(Transform{Type: TransformDiffieHellman, ID: dhID})
	} else {
		p.AddTransform(Transform{Type: TransformExtendedSequence, ID: ESNNo})
	}
	return nil
}

// parseEncrToken mirrors the binary's parseEncr (0x131d5c0): it returns the
// on-wire encryption transform ID, the key length in bits (0 = none), and
// whether the cipher is a combined-mode AEAD (which omits a separate INTEG).
func parseEncrToken(tok string) (id uint16, keyBits uint16, aead bool, err error) {
	switch tok {
	case "des":
		return 2, 0, false, nil
	case "3des":
		return 3, 0, false, nil
	case "aes128":
		return ENCR_AES_CBC, 128, false, nil
	case "aes256":
		return ENCR_AES_CBC, 256, false, nil
	case "aes128gcm16":
		return ENCR_AES_GCM_16, 128, true, nil
	case "aes256gcm16":
		return ENCR_AES_GCM_16, 256, true, nil
	default:
		return 0, 0, false, fmt.Errorf("unsupported encryption token %q", tok)
	}
}

// parseIntegToken mirrors the binary's parseInteg (0x131d7a0).
func parseIntegToken(tok string) (uint16, error) {
	switch tok {
	case "sha1":
		return AUTH_HMAC_SHA1_96, nil
	case "sha256":
		return AUTH_HMAC_SHA2_256_128, nil
	case "sha384":
		return AUTH_HMAC_SHA2_384_192, nil
	case "sha512":
		return AUTH_HMAC_SHA2_512_256, nil
	default:
		return 0, fmt.Errorf("unsupported integrity token %q", tok)
	}
}

// parsePRFToken mirrors the binary's parsePRF (0x131d8e0): an optional "prf"
// prefix is stripped before lookup.
func parsePRFToken(tok string) (uint16, error) {
	tok = strings.TrimPrefix(tok, "prf")
	switch tok {
	case "sha1":
		return PRF_HMAC_SHA1, nil
	case "sha256":
		return PRF_HMAC_SHA2_256, nil
	case "sha384":
		return PRF_HMAC_SHA2_384, nil
	case "sha512":
		return PRF_HMAC_SHA2_512, nil
	default:
		return 0, fmt.Errorf("unsupported prf token %q", tok)
	}
}

// parseDHToken mirrors the binary's parseDH (0x131da60).
func parseDHToken(tok string) (uint16, error) {
	switch tok {
	case "modp1024":
		return DH_MODP1024, nil
	case "modp1536":
		return DH_MODP1536, nil
	case "modp2048":
		return DH_MODP2048, nil
	case "modp3072":
		return DH_MODP3072, nil
	case "modp4096":
		return DH_MODP4096, nil
	case "ecp256":
		return DH_ECP256, nil
	case "ecp384":
		return DH_ECP384, nil
	default:
		return 0, fmt.Errorf("unsupported dh token %q", tok)
	}
}
