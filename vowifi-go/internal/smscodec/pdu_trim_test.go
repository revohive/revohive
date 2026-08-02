package smscodec

import (
	"encoding/hex"
	"strings"
	"testing"
)

const fixedSlotPaddedDeliverPDU = "0791448720003023400ED0E7B4D97C0E9BCD000062500221230140A00500036A0402CAA0B49B5E96BBCB741DE81C369B5DECFC8B2E0FDBCBEC3099FC76CF158A6198CD9E83C6EF391D1488B960AF76DA5DA79741F437A81D5E9741613719242F8FCB697BD905A296F1F439282C2F8366303888FE06CDCB6E32485CA783CCF27219447F83E4E571396D2FBB40C4303D0C4ACF416374587E2E9341613A480683BF9A429742617CCB41000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"

func TestDecodeDeliverTPDUTrimsFixedSlotPadding(t *testing.T) {
	raw, err := hex.DecodeString(fixedSlotPaddedDeliverPDU)
	if err != nil {
		t.Fatal(err)
	}
	smscLen := int(raw[0])
	_, text, _, concat, err := DecodeDeliverTPDU(raw[1+smscLen:])
	if err != nil {
		t.Fatalf("DecodeDeliverTPDU: %v", err)
	}
	if strings.TrimSpace(text) == "" {
		t.Fatal("decoded text is empty")
	}
	if !concat.IsConcat || concat.Total != 4 || concat.Seq != 2 {
		t.Fatalf("concat=%+v, want total=4 seq=2", concat)
	}
}

func TestDecodeDeliverTPDUAcceptsNonZeroGSM7SpareBits(t *testing.T) {
	raw, err := hex.DecodeString("04038101F100006250724190410A3754747A0E4ABBCD6F793B4C4FBFDDA0F41CE47ED341617B38CD0E8BD96590F92D07E5DF7539283C1EBFEB6E3A889E87971B")
	if err != nil {
		t.Fatal(err)
	}
	sender, text, _, concat, err := DecodeDeliverTPDU(raw)
	if err != nil {
		t.Fatalf("DecodeDeliverTPDU: %v", err)
	}
	if sender != "101" || text != "This information is not available for your account type" {
		t.Fatalf("sender=%q text=%q", sender, text)
	}
	if concat.IsConcat {
		t.Fatalf("concat=%+v, want non-concat", concat)
	}
}
