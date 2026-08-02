package ipsec

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/des"
	"crypto/hmac"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"errors"
	"hash"
)

func (sa *SecurityAssociation) aeadKeyAndSalt() ([]byte, []byte, error) {
	if sa == nil {
		return nil, nil, errors.New("nil security association")
	}
	key := sa.EncryptionKey
	if len(key) == 20 || len(key) == 28 || len(key) == 36 {
		return key[:len(key)-4], key[len(key)-4:], nil
	}
	if len(key) == 16 || len(key) == 24 || len(key) == 32 {
		if len(sa.IntegrityKey) == 4 {
			return key, sa.IntegrityKey, nil
		}
	}
	return nil, nil, ErrUnsupportedCipher
}

func (sa *SecurityAssociation) cipher() (cipher.Block, error) {
	if sa == nil {
		return nil, errors.New("nil security association")
	}
	label, _ := sa.EncryptionAlg.(string)
	switch label {
	case "", "aes-cbc":
		if len(sa.EncryptionKey) != 16 && len(sa.EncryptionKey) != 24 && len(sa.EncryptionKey) != 32 {
			return nil, ErrUnsupportedCipher
		}
		return aes.NewCipher(sa.EncryptionKey)
	case "3des-cbc", "des-ede3-cbc":
		if len(sa.EncryptionKey) != 24 {
			return nil, ErrUnsupportedCipher
		}
		return des.NewTripleDESCipher(sa.EncryptionKey)
	default:
		return nil, ErrUnsupportedCipher
	}
}

func (sa *SecurityAssociation) effectiveICVLength() int {
	if sa == nil {
		return 0
	}
	if sa.IsAEAD {
		return 16
	}
	if sa.ICVLength > 0 {
		return sa.ICVLength
	}
	return icvLength(sa.IntegrityAlg)
}

func integritySum(sa *SecurityAssociation, data []byte) []byte {
	icvLen := sa.effectiveICVLength()
	if icvLen == 0 {
		return nil
	}
	mac := hmac.New(hashForAlg(sa.IntegrityAlg), sa.IntegrityKey)
	mac.Write(data)
	sum := mac.Sum(nil)
	if icvLen > len(sum) {
		icvLen = len(sum)
	}
	return sum[:icvLen]
}

// hashForAlg selects the HMAC hash for a CBC Child SA's integrity algorithm.
// alg is the negotiated integrity-algorithm label (e.g. "hmac-sha256-128"). It
// type-asserts to string rather than fmt.Sprint-ing the value: a non-string
// (a programming error) used to route onto whatever hash whose name appeared as
// a substring of its formatted form; it now falls through to the SHA-256
// default explicitly. Exact label matching also avoids substring collisions.
func hashForAlg(alg any) func() hash.Hash {
	label, _ := alg.(string)
	switch label {
	case "hmac-md5-96":
		return md5.New
	case "hmac-sha1-96":
		return sha1.New
	case "hmac-sha384-192":
		return sha512.New384
	case "hmac-sha512-256":
		return sha512.New
	default:
		return sha256.New
	}
}

func icvLength(alg any) int {
	label, _ := alg.(string)
	switch label {
	case "none":
		return 0
	case "hmac-md5-96":
		return 12
	case "hmac-sha1-96":
		return 12
	case "hmac-sha384-192":
		return 24
	case "hmac-sha512-256":
		return 32
	default:
		return 16
	}
}

func isNullEncryption(alg any) bool {
	label, _ := alg.(string)
	switch label {
	case "null", "cipher-null", "cipher_null", "ecb(cipher_null)":
		return true
	default:
		return false
	}
}
