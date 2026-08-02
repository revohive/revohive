package socks5

import (
	"net"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

func TestParseDNSResponseMatchesQuestionAndReturnsAddress(t *testing.T) {
	name := dnsmessage.MustNewName("epdg.example.test.")
	question := dnsmessage.Question{Name: name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}
	message := buildDNSResponseForTest(t, 0x1234, question, [4]byte{198, 51, 100, 7})

	ips, cname, matched, err := parseDNSResponse(message, 0x1234, question)
	if err != nil {
		t.Fatalf("parseDNSResponse: %v", err)
	}
	if !matched || cname != "" || len(ips) != 1 || !ips[0].Equal(net.IPv4(198, 51, 100, 7)) {
		t.Fatalf("result matched=%v cname=%q ips=%v", matched, cname, ips)
	}
	if _, _, matched, err := parseDNSResponse(message, 0x9999, question); err != nil || matched {
		t.Fatalf("mismatched transaction = matched=%v err=%v", matched, err)
	}
}

func buildDNSResponseForTest(t *testing.T, id uint16, question dnsmessage.Question, address [4]byte) []byte {
	t.Helper()
	builder := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: id, Response: true, RecursionAvailable: true})
	builder.EnableCompression()
	if err := builder.StartQuestions(); err != nil {
		t.Fatal(err)
	}
	if err := builder.Question(question); err != nil {
		t.Fatal(err)
	}
	if err := builder.StartAnswers(); err != nil {
		t.Fatal(err)
	}
	header := dnsmessage.ResourceHeader{Name: question.Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60}
	if err := builder.AResource(header, dnsmessage.AResource{A: address}); err != nil {
		t.Fatal(err)
	}
	message, err := builder.Finish()
	if err != nil {
		t.Fatal(err)
	}
	return message
}
