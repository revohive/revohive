package socks5

import (
	"io"
	"net"
	"testing"
)

func TestNegotiateUsernamePassword(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	serverErr := make(chan error, 1)
	go func() {
		var methodsHeader [2]byte
		if _, err := io.ReadFull(server, methodsHeader[:]); err != nil {
			serverErr <- err
			return
		}
		methods := make([]byte, int(methodsHeader[1]))
		if _, err := io.ReadFull(server, methods); err != nil {
			serverErr <- err
			return
		}
		if _, err := server.Write([]byte{version5, authUserPassword}); err != nil {
			serverErr <- err
			return
		}
		var authHeader [2]byte
		if _, err := io.ReadFull(server, authHeader[:]); err != nil {
			serverErr <- err
			return
		}
		username := make([]byte, int(authHeader[1]))
		if _, err := io.ReadFull(server, username); err != nil {
			serverErr <- err
			return
		}
		var passwordLength [1]byte
		if _, err := io.ReadFull(server, passwordLength[:]); err != nil {
			serverErr <- err
			return
		}
		password := make([]byte, int(passwordLength[0]))
		if _, err := io.ReadFull(server, password); err != nil {
			serverErr <- err
			return
		}
		if string(username) != "alice" || string(password) != "secret" {
			t.Errorf("credentials = %q/%q", username, password)
		}
		_, err := server.Write([]byte{userPassVersion, 0})
		serverErr <- err
	}()

	method, err := negotiate(client, "alice", "secret")
	if err != nil {
		t.Fatalf("negotiate: %v", err)
	}
	if method != authUserPassword {
		t.Fatalf("method = 0x%02x", method)
	}
	if err := <-serverErr; err != nil {
		t.Fatalf("server: %v", err)
	}
}
