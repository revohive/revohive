package ims

import (
	"errors"
	"fmt"
	"strings"

	"github.com/emiago/sipgo/sip"
	swusim "github.com/iniwex5/vowifi-go/simauth"
)

func ProcessAKAChallenge(header string, in AKAChallengeInput) (AKAChallengeResult, error) {
	if strings.TrimSpace(header) == "" {
		return AKAChallengeResult{}, errors.New("missing auth header in 401")
	}
	if in.SIM == nil {
		return AKAChallengeResult{}, ErrNoAKAProvider
	}
	challenge := ParseDigestChallenge(header)
	nonce := strings.TrimSpace(challenge["nonce"])
	rand16, autn16, ok := ParseAKANonce(nonce)
	if !ok {
		return AKAChallengeResult{}, errors.New("nonce is not AKA")
	}
	realm := strings.TrimSpace(challenge["realm"])
	if realm == "" {
		realm = strings.TrimSpace(in.Realm)
	}
	uri := strings.TrimSpace(challenge["uri"])
	if uri == "" {
		uri = strings.TrimSpace(in.URI)
	}
	username := strings.TrimSpace(in.Username)
	method := strings.TrimSpace(in.Method)
	if method == "" {
		method = string(sip.REGISTER)
	}
	algorithm := strings.TrimSpace(challenge["algorithm"])
	if algorithm == "" {
		algorithm = defaultDigestAlgorithm
	}
	qop := normalizeDigestQOP(challenge["qop"])

	aka, err := in.SIM.CalculateAKA(rand16, autn16)
	if err != nil && (!errors.Is(err, swusim.ErrSyncFailure) || len(aka.AUTS) == 0) {
		return AKAChallengeResult{}, fmt.Errorf("CalculateAKA error: %w", err)
	}
	out := AKAChallengeResult{
		Realm:     realm,
		Nonce:     nonce,
		Algorithm: algorithm,
		QOP:       qop,
		RAND:      rand16,
		AUTN:      autn16,
		RES:       append([]byte(nil), aka.RES...),
		CK:        append([]byte(nil), aka.CK...),
		IK:        append([]byte(nil), aka.IK...),
		AUTS:      append([]byte(nil), aka.AUTS...),
	}
	if len(aka.AUTS) > 0 {
		out.SyncFailure = true
		out.Authorization = buildAUTSAuthorizationAKAv1MD5(username, realm, nonce, uri, aka.AUTS, algorithm)
		return out, nil
	}

	nc, cnonce := "", ""
	if qop != "" {
		nc = "00000001"
		newCNonce := in.NewCNonce
		if newCNonce == nil {
			newCNonce = randomDigestCNonce
		}
		c, err := newCNonce()
		if err != nil {
			return AKAChallengeResult{}, fmt.Errorf("generate cnonce error: %v", err)
		}
		cnonce = strings.TrimSpace(c)
	}
	response, err := ComputeAKAv1MD5DigestResponse(AKADigestResponseInput{
		Username: username,
		Realm:    realm,
		Method:   method,
		URI:      uri,
		Nonce:    nonce,
		QOP:      qop,
		NC:       nc,
		CNonce:   cnonce,
		RES:      aka.RES,
	})
	if err != nil {
		return AKAChallengeResult{}, fmt.Errorf("ComputeAKAv1MD5DigestResponse error: %v", err)
	}
	out.NC = nc
	out.CNonce = cnonce
	out.Authorization = buildAuthorizationAKAv1MD5(username, realm, nonce, uri, response, algorithm, qop, nc, cnonce)
	return out, nil
}
