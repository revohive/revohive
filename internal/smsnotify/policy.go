package smsnotify

import "github.com/iniwex5/vowifi-go/smscodec"

func ShouldSuppressReceivedSMS(content smscodec.Content) bool {
	if content.Kind == smscodec.ContentKindSIMOTA {
		return true
	}
	return content.PossiblyEncrypted
}

func ShouldSuppressSMSNotification(content smscodec.Content) bool {
	return ShouldSuppressReceivedSMS(content)
}
