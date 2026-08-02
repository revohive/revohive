package smsnotify

import (
	"testing"

	"github.com/iniwex5/vowifi-go/smscodec"
)

func TestShouldSuppressReceivedSMS(t *testing.T) {
	cases := []struct {
		name    string
		content smscodec.Content
		want    bool
	}{
		{
			name:    "sim ota encrypted",
			content: smscodec.Content{Kind: smscodec.ContentKindSIMOTA, PossiblyEncrypted: true},
			want:    true,
		},
		{
			name:    "oma cp decode failed",
			content: smscodec.Content{Kind: smscodec.ContentKindOMACP, PossiblyEncrypted: true},
			want:    true,
		},
		{
			name:    "normal text sms",
			content: smscodec.NewTextContent("hello world"),
			want:    false,
		},
		{
			name:    "decoded oma summary",
			content: smscodec.Content{Kind: smscodec.ContentKindOMACP},
			want:    false,
		},
		{
			name:    "text that resembles legacy marker",
			content: smscodec.NewTextContent("[SIM OTA 23.048]\ndecrypt=not_attempted"),
			want:    false,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := ShouldSuppressReceivedSMS(tc.content)
			if got != tc.want {
				t.Fatalf("ShouldSuppressReceivedSMS()=%v want=%v content=%+v", got, tc.want, tc.content)
			}
		})
	}
}

func TestShouldSuppressSMSNotificationUsesReceivedSMSPolicy(t *testing.T) {
	content := smscodec.Content{Kind: smscodec.ContentKindSIMOTA, PossiblyEncrypted: true}
	if !ShouldSuppressSMSNotification(content) {
		t.Fatal("ShouldSuppressSMSNotification() = false, want true")
	}
}
