package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestIsolatedConfigAndRedaction(t *testing.T) {
	var original obj
	json.Unmarshal([]byte(`{"dns":{"tag":"resolver"},"outbounds":[{"protocol":"vmess","tag":"proxy"}],"routing":{"rules":[{"inboundTag":["resolver"],"outboundTag":"proxy"}]},"api":{"tag":"api"},"inbounds":[{"port":10808}]}`), &original)
	raw, err := trialConfig(original, 43000, "temporary")
	if err != nil || !bytes.Contains(raw, []byte("resolver")) || bytes.Contains(raw, []byte("10808")) || bytes.Contains(raw, []byte(`"api"`)) {
		t.Fatalf("unexpected isolation: %v", err)
	}
	labels := strings.Join(markers("failed to dial websocket to private.example > auth failed [secret] > i/o timeout"), ",")
	if labels != "websocket-dial-failure,authentication-failure,io-timeout" {
		t.Fatal(labels)
	}
}

func TestLocalXrayChain(t *testing.T) {
	exe := os.Getenv("CC_TEST_XRAY")
	if exe == "" {
		t.Skip("CC_TEST_XRAY not supplied")
	}
	server, _ := net.Listen("tcp4", "127.0.0.1:0")
	if server == nil {
		t.Fatal("mock listener")
	}
	defer server.Close()
	received := make(chan struct{}, 1)
	mock := http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Xray's HTTP outbound opens a CONNECT tunnel even for plaintext target traffic.
		if r.Method != "CONNECT" || r.Host != "test.invalid:80" {
			http.Error(w, "unexpected target", 400)
			return
		}
		c, rw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer c.Close()
		io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\n")
		req, err := http.ReadRequest(rw.Reader)
		if err != nil || req.URL.Path != "/check" {
			return
		}
		received <- struct{}{}
		io.WriteString(c, "HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
	})}
	go mock.Serve(server)
	defer mock.Close()
	port := server.Addr().(*net.TCPAddr).Port
	cfg := obj{"outbounds": []any{obj{"protocol": "http", "tag": "proxy", "settings": obj{"servers": []any{obj{"address": "127.0.0.1", "port": port}}}}}}
	root := t.TempDir()
	exe, err := filepath.Abs(exe)
	if err != nil {
		t.Fatal(err)
	}
	r := report{}
	if err = isolated(root, exe, cfg, "http://test.invalid/check", 5*time.Second, &r); err != nil || r.Isolated == nil || r.Isolated.Status != 204 {
		t.Fatalf("%v %+v %+v", err, r.Isolated, r.Markers)
	}
	select {
	case <-received:
	default:
		t.Fatal("mock upstream was bypassed")
	}
	mock.Close()
	failed := report{}
	if err := isolated(root, exe, cfg, "http://test.invalid/check", 7*time.Second, &failed); err != nil {
		t.Fatal(err)
	}
	if failed.Isolated == nil || failed.Isolated.Status != 0 || !strings.Contains(strings.Join(failed.Markers, ","), "tcp-refused") {
		t.Fatalf("expected failed outbound TCP dial, got %+v, %v", failed.Isolated, failed.Markers)
	}
}
