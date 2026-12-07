package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"net"
	"net/netip"
	"testing"
	"time"

	"go4.org/netipx"
)

func TestDomesticRequiresQualifiedDestination(t *testing.T) {
	var builder netipx.IPSetBuilder
	builder.AddPrefix(netip.MustParsePrefix("223.5.5.0/24"))
	networks, _ := builder.IPSet()
	relay := domesticRelay{networks: networks, plan: domesticPlan{
		DeniedNames: []string{"domain:claude.com", "domain:openai.com", "full:fcmtoken.googleapis.com"},
	}}
	for _, test := range []struct {
		host, address string
		allow         bool
	}{
		{"www.example.cn", "223.5.5.5", true}, {"claude.com", "223.5.5.5", false},
		{"API.CLAUDE.COM.", "223.5.5.5", false}, {"api.openai.com", "223.5.5.5", false},
		{"fcmtoken.googleapis.com", "223.5.5.5", false}, {"", "223.5.5.5", false},
		{"223.5.5.5", "223.5.5.5", false}, {"www.example.cn", "1.1.1.1", false},
		{"www.example.cn", "192.168.1.1", false}, {"www.example.cn", "2408::1", false},
	} {
		got := relay.qualify(test.host, netip.MustParseAddr(test.address))
		if got != test.allow {
			t.Errorf("qualification of %+v = %v", test, got)
		}
	}
}

func TestDomesticSOCKSAuthenticationAndConnect(t *testing.T) {
	handshake := []byte{1, 2, 1, 11}
	handshake = append(handshake, []byte("cc-domestic")...)
	handshake = append(handshake, 3, 'k', 'e', 'y', 5, 1, 0, 1, 223, 5, 5, 5, 1, 187)
	var reply bytes.Buffer
	host, port, err := socksDestination(bytes.NewReader(handshake), &reply, "key")
	if err != nil || host != "223.5.5.5" || port != 443 || !bytes.Equal(reply.Bytes(), []byte{5, 2, 1, 0}) {
		t.Fatalf("valid request was not accepted: %q:%d %v, reply %v", host, port, err, reply.Bytes())
	}
	if _, _, err := socksDestination(bytes.NewReader(handshake), &reply, "other"); err == nil {
		t.Fatal("accepted the wrong password")
	}
	udp := bytes.Clone(handshake)
	udp[len(udp)-9] = 3
	if _, _, err := socksDestination(bytes.NewReader(udp), &reply, "key"); err == nil {
		t.Fatal("accepted UDP")
	}
}

func TestDomesticTLSPreviewPreservesRecord(t *testing.T) {
	for _, name := range []string{"example.cn", "api.claude.com", ""} {
		client, server := net.Pipe()
		server.SetDeadline(time.Now().Add(time.Second))
		client.SetDeadline(time.Now().Add(time.Second))
		done := make(chan struct{})
		go func() {
			defer close(done)
			defer client.Close()
			_ = tls.Client(client, &tls.Config{ServerName: name, InsecureSkipVerify: true}).Handshake()
		}()
		host, raw, ech := previewDestination(server)
		server.Close()
		<-done
		if ech || host != name || len(raw) < 5 || raw[0] != 22 {
			t.Errorf("invalid preview of %q: host %q, %d bytes", name, host, len(raw))
		}
	}
}

func TestDesktopFallbackKeepsDestinationAndAuthentication(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	name := make(chan string, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(time.Second))
		first, _ := readBytes(conn, 1)
		if !bytes.Equal(first, []byte{5}) {
			return
		}
		host, port, err := socksDestination(conn, conn, "fallback-secret")
		if err != nil || port != 443 {
			return
		}
		conn.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
		name <- host
	}()
	r := domesticRelay{plan: domesticPlan{Token: "fallback-secret",
		Fallback: domesticFallback{Port: uint16(listener.Addr().(*net.TCPAddr).Port)}}}
	conn, err := r.fixedConnect(context.Background(), "www.example.cn", 443)
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	if host := <-name; host != "www.example.cn" {
		t.Fatalf("wrong fallback host: %q", host)
	}
}
