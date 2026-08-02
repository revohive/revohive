package imscore

import (
	"crypto/md5"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

const defaultDigestAlgorithm = "AKAv1-MD5"

type DigestResponseInput struct {
	Username string
	Realm    string
	Password string
	Method   string
	URI      string
	Nonce    string
	QOP      string
	NC       string
	CNonce   string
}

type AKADigestResponseInput struct {
	Username string
	Realm    string
	Method   string
	URI      string
	Nonce    string
	QOP      string
	NC       string
	CNonce   string
	RES      []byte
}

func ParseDigestChallenge(raw string) map[string]string {
	v := strings.TrimSpace(raw)
	if len(v) >= len("digest") && strings.EqualFold(v[:len("digest")], "digest") {
		v = strings.TrimSpace(v[len("digest"):])
	}
	out := make(map[string]string)
	for _, part := range strings.Split(v, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		kv := strings.SplitN(part, "=", 2)
		if len(kv) != 2 {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(kv[0]))
		val := strings.Trim(strings.TrimSpace(kv[1]), `"`)
		if key != "" {
			out[key] = val
		}
	}
	return out
}

func ParseAKANonce(raw string) (rand16, autn16 []byte, ok bool) {
	v := strings.Trim(strings.TrimSpace(raw), `"`)
	v = strings.TrimSpace(v)
	if v == "" {
		return nil, nil, false
	}
	decoded, err := base64.StdEncoding.DecodeString(v)
	if err != nil || len(decoded) < 32 {
		return nil, nil, false
	}
	return append([]byte(nil), decoded[:16]...), append([]byte(nil), decoded[16:32]...), true
}

func ComputeDigestResponse(in DigestResponseInput) string {
	username := strings.TrimSpace(in.Username)
	realm := strings.TrimSpace(in.Realm)
	password := in.Password
	method := strings.TrimSpace(in.Method)
	uri := strings.TrimSpace(in.URI)
	nonce := strings.TrimSpace(in.Nonce)
	qop := normalizeDigestQOP(in.QOP)
	ha1 := md5Hex(username + ":" + realm + ":" + password)
	ha2 := md5Hex(method + ":" + uri)
	if qop == "" {
		return md5Hex(ha1 + ":" + nonce + ":" + ha2)
	}
	nc := strings.TrimSpace(in.NC)
	if nc == "" {
		nc = "00000001"
	}
	cnonce := strings.TrimSpace(in.CNonce)
	return md5Hex(ha1 + ":" + nonce + ":" + nc + ":" + cnonce + ":" + qop + ":" + ha2)
}

func ComputeAKAv1MD5DigestResponse(in AKADigestResponseInput) (string, error) {
	username := strings.TrimSpace(in.Username)
	realm := strings.TrimSpace(in.Realm)
	method := strings.TrimSpace(in.Method)
	uri := strings.TrimSpace(in.URI)
	nonce := strings.TrimSpace(in.Nonce)
	if username == "" || realm == "" || method == "" || uri == "" || nonce == "" {
		return "", errors.New("missing digest parameter")
	}
	if len(in.RES) == 0 {
		return "", errors.New("empty RES")
	}
	qop := normalizeDigestQOP(in.QOP)
	nc := strings.TrimSpace(in.NC)
	cnonce := strings.TrimSpace(in.CNonce)
	if qop != "" && (nc == "" || cnonce == "") {
		return "", errors.New("qop requires nc and cnonce")
	}

	ha1 := akaMD5Hex(username, realm, in.RES)
	ha2 := md5Hex(method + ":" + uri)
	if qop == "" {
		return md5Hex(ha1 + ":" + nonce + ":" + ha2), nil
	}
	return md5Hex(ha1 + ":" + nonce + ":" + nc + ":" + cnonce + ":" + qop + ":" + ha2), nil
}

func normalizeDigestQOP(raw string) string {
	for _, part := range strings.Split(raw, ",") {
		part = strings.ToLower(strings.Trim(strings.TrimSpace(part), `"`))
		if part == "auth" {
			return "auth"
		}
	}
	return strings.ToLower(strings.Trim(strings.TrimSpace(raw), `"`))
}

func buildAuthorizationAKAv1MD5(username, realm, nonce, uri, response, algorithm, qop, nc, cnonce string) string {
	username = strings.TrimSpace(username)
	realm = strings.TrimSpace(realm)
	nonce = strings.TrimSpace(nonce)
	uri = strings.TrimSpace(uri)
	response = strings.TrimSpace(response)
	algorithm = strings.TrimSpace(algorithm)
	if algorithm == "" {
		algorithm = defaultDigestAlgorithm
	}
	qop = strings.TrimSpace(qop)
	if qop == "" {
		return fmt.Sprintf(`Digest username="%s",realm="%s",nonce="%s",uri="%s",response="%s",algorithm=%s`,
			username, realm, nonce, uri, response, algorithm)
	}
	return fmt.Sprintf(`Digest username="%s",realm="%s",nonce="%s",uri="%s",response="%s",algorithm=%s,qop=%s,nc=%s,cnonce="%s"`,
		username, realm, nonce, uri, response, algorithm, qop, strings.TrimSpace(nc), strings.TrimSpace(cnonce))
}

// buildBootstrapAuthorizationAKAv1MD5 builds the Authorization header carried on
// the initial (unauthenticated) REGISTER. IMS AKA (RFC 3310 / 3GPP TS 24.229)
// requires the first REGISTER to advertise the private identity (IMPI) via a
// digest with empty response and empty nonce so the S-CSCF can locate the
// subscriber and issue the 401 challenge. Omitting it makes the network reject
// the request with 403 Forbidden instead of challenging.
//
// The field order and the presence of the algorithm token mirror the reference
// client exactly (binary rodata 0x25b7bd2 / 0x25b62a3):
//   - withAlgorithm=true:  Digest uri="…",username="…",algorithm=AKAv1-MD5,response="",realm="…",nonce=""
//   - withAlgorithm=false: Digest uri="…",username="…",response="",realm="…",nonce=""
func buildBootstrapAuthorizationAKAv1MD5(uri, username, realm string, withAlgorithm bool) string {
	uri = strings.TrimSpace(uri)
	username = strings.TrimSpace(username)
	realm = strings.TrimSpace(realm)
	if withAlgorithm {
		return fmt.Sprintf(`Digest uri="%s",username="%s",algorithm=AKAv1-MD5,response="",realm="%s",nonce=""`,
			uri, username, realm)
	}
	return fmt.Sprintf(`Digest uri="%s",username="%s",response="",realm="%s",nonce=""`,
		uri, username, realm)
}

func buildAUTSAuthorizationAKAv1MD5(username, realm, nonce, uri string, auts []byte, algorithm string) string {
	algorithm = strings.TrimSpace(algorithm)
	if algorithm == "" {
		algorithm = defaultDigestAlgorithm
	}
	return fmt.Sprintf(`Digest username="%s", realm="%s", nonce="%s", uri="%s", response="", auts="%s", algorithm=%s`,
		strings.TrimSpace(username),
		strings.TrimSpace(realm),
		strings.TrimSpace(nonce),
		strings.TrimSpace(uri),
		base64.StdEncoding.EncodeToString(auts),
		algorithm,
	)
}

func randomDigestCNonce() (string, error) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

func akaMD5Hex(username, realm string, res []byte) string {
	h := md5.New()
	_, _ = h.Write([]byte(username + ":" + realm + ":"))
	_, _ = h.Write(res)
	return hex.EncodeToString(h.Sum(nil))
}

func md5Hex(v string) string {
	sum := md5.Sum([]byte(v))
	return hex.EncodeToString(sum[:])
}
