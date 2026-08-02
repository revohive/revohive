package ipsec3gpp

import "fmt"

func DeriveSecureChannelKeys(ck, ik []byte, authAlg, encAlg string) (authKey, encKey []byte, err error) {
	authKey, err = deriveAuthKey(ik, authAlg)
	if err != nil {
		return nil, nil, err
	}
	encKey, err = deriveEncKey(ck, encAlg)
	if err != nil {
		return nil, nil, err
	}
	return authKey, encKey, nil
}

func deriveAuthKey(ik []byte, alg string) ([]byte, error) {
	switch normalizeAuthAlg(alg) {
	case "hmac-md5-96":
		if len(ik) < 16 {
			return nil, fmt.Errorf("ipsec3gpp: IK too short for HMAC-MD5-96")
		}
		return append([]byte(nil), ik[:16]...), nil
	case "hmac-sha-1-96":
		if len(ik) < 16 {
			return nil, fmt.Errorf("ipsec3gpp: IK too short for HMAC-SHA-1-96")
		}
		out := make([]byte, 20)
		copy(out, ik[:16])
		return out, nil
	default:
		return nil, fmt.Errorf("ipsec3gpp: unsupported authentication algorithm %q", alg)
	}
}

func deriveEncKey(ck []byte, alg string) ([]byte, error) {
	switch normalizeEncAlg(alg) {
	case "null":
		return nil, nil
	case "aes-cbc":
		if len(ck) < 16 {
			return nil, fmt.Errorf("ipsec3gpp: CK too short for AES-CBC")
		}
		return append([]byte(nil), ck[:16]...), nil
	case "3des-cbc":
		return Derive3DESKeyFromCK(ck)
	default:
		return nil, fmt.Errorf("ipsec3gpp: unsupported encryption algorithm %q", alg)
	}
}

func Derive3DESKeyFromCK(ck []byte) ([]byte, error) {
	if len(ck) < 16 {
		return nil, fmt.Errorf("ipsec3gpp: CK too short for 3DES")
	}
	out := make([]byte, 24)
	copy(out[:16], ck[:16])
	copy(out[16:], ck[:8])
	for i := range out {
		out[i] = setDESOddParityByte(out[i])
	}
	return out, nil
}

func setDESOddParityByte(b byte) byte {
	v := b & 0xfe
	ones := 0
	for x := v; x != 0; x >>= 1 {
		ones += int(x & 1)
	}
	if ones%2 == 0 {
		return v | 1
	}
	return v
}
