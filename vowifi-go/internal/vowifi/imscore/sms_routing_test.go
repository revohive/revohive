package imscore

import "testing"

func TestNormalizeSMSRecipient(t *testing.T) {
	tests := []struct {
		name    string
		raw     string
		mcc     string
		want    string
		wantErr bool
	}{
		{name: "E164", raw: "+491791630341", mcc: "262", want: "+491791630341"},
		{name: "international prefix", raw: "00491791630341", mcc: "262", want: "+491791630341"},
		{name: "plus international prefix", raw: "+00491791630341", mcc: "262", want: "+491791630341"},
		{name: "German national", raw: "01791630341", mcc: "262", want: "+491791630341"},
		{name: "invalid plus national repaired", raw: "+01791630341", mcc: "262", want: "+491791630341"},
		{name: "German subscriber", raw: "1791630341", mcc: "262", want: "+491791630341"},
		{name: "formatted German national", raw: "(0179) 163-0341", mcc: "262", want: "+491791630341"},
		{name: "US national", raw: "4155550123", mcc: "310", want: "+14155550123"},
		{name: "short code", raw: "10086", mcc: "262", want: "10086"},
		{name: "unknown MCC full international", raw: "491791630341", mcc: "999", want: "+491791630341"},
		{name: "unknown MCC national", raw: "01791630341", mcc: "999", wantErr: true},
		{name: "invalid character", raw: "+49/179", mcc: "262", wantErr: true},
		{name: "empty international prefix", raw: "00", mcc: "262", wantErr: true},
		{name: "too long", raw: "+1234567890123456", mcc: "310", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := normalizeSMSRecipient(tt.raw, tt.mcc)
			if tt.wantErr {
				if err == nil {
					t.Fatalf("normalizeSMSRecipient(%q, %q)=%q err=nil", tt.raw, tt.mcc, got)
				}
				return
			}
			if err != nil || got != tt.want {
				t.Fatalf("normalizeSMSRecipient(%q, %q)=%q err=%v want %q", tt.raw, tt.mcc, got, err, tt.want)
			}
		})
	}
}
