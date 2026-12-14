package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSplitTarget(t *testing.T) {
	cases := []struct {
		in       string
		wantHost string
		wantPort int
	}{
		{"example.com", "example.com", 443},
		{"example.com:8443", "example.com", 8443},
		{"[::1]:8443", "::1", 8443},
		{"::1", "::1", 443},
		{"example.com:https", "example.com", 443},
	}
	for _, c := range cases {
		host, port := splitTarget(c.in, 443)
		if host != c.wantHost || port != c.wantPort {
			t.Errorf("splitTarget(%q) = %q,%d want %q,%d", c.in, host, port, c.wantHost, c.wantPort)
		}
	}
}

func TestProtocolName(t *testing.T) {
	cases := map[uint16]string{
		tls.VersionTLS10: "TLSv1.0",
		tls.VersionTLS12: "TLSv1.2",
		tls.VersionTLS13: "TLSv1.3",
	}
	for version, want := range cases {
		if got := protocolName(version); got != want {
			t.Errorf("protocolName(%#x) = %q want %q", version, got, want)
		}
	}
}

func TestIsTimeout(t *testing.T) {
	if !isTimeout(context.DeadlineExceeded) {
		t.Error("context.DeadlineExceeded should be a timeout")
	}
	if !isTimeout(fmt.Errorf("dial: %w", os.ErrDeadlineExceeded)) {
		t.Error("wrapped net timeout should be a timeout")
	}
	if isTimeout(errors.New("connection refused")) {
		t.Error("plain error should not be a timeout")
	}
	var dnsErr error = &net.DNSError{Err: "no such host", IsNotFound: true}
	if isTimeout(dnsErr) {
		t.Error("DNS not-found should not be a timeout")
	}
}

// A port that answers but does not speak TLS must come back as a plain error,
// with no partial handshake data attached.
func TestProbeNonTLSServer(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skipf("cannot listen on loopback: %v", err)
	}
	defer ln.Close()

	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		// What a plain HTTP server does when handed a ClientHello.
		io.WriteString(conn, "HTTP/1.1 400 Bad Request\r\n\r\n")
		conn.Close()
	}()

	r := probe(context.Background(), modeTLS, target{addr: ln.Addr().String()}, 443, 3*time.Second)
	t.Logf("error = %q", r.Error)
	// Some build sandboxes permit listen but deny connect; without this the
	// test would pass on the dial error without ever reaching a handshake.
	if strings.Contains(r.Error, "operation not permitted") {
		t.Skipf("sandbox blocked the dial, handshake not exercised: %s", r.Error)
	}
	if r.Error == "" {
		t.Fatal("expected an error for a non-TLS server")
	}
	if !strings.Contains(r.Error, "does not look like a TLS handshake") {
		t.Errorf("want the non-TLS record error, got %q", r.Error)
	}
	if r.Protocol != "" || r.Certificate != "" || r.Verification != "" {
		t.Errorf("expected no handshake data, got %+v", r)
	}
	if r.DaysLeft != nil {
		t.Error("days_left should be absent when there is no certificate")
	}
	if r.Reason != reasonNotTLS {
		t.Errorf("reason = %q want %q", r.Reason, reasonNotTLS)
	}
}

// A refused port and a non-TLS port both fail, but the fix for each is
// different, so they must not collapse to the same reason code.
func TestProbeConnectRefused(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skipf("cannot listen on loopback: %v", err)
	}
	addr := ln.Addr().String()
	ln.Close()

	r := probe(context.Background(), modeTLS, target{addr: addr}, 443, 3*time.Second)
	if r.Error == "" {
		t.Fatal("expected an error dialling a closed port")
	}
	if strings.Contains(r.Error, "operation not permitted") {
		t.Skipf("sandbox blocked the dial: %s", r.Error)
	}
	if r.Reason != reasonConnectRefused {
		t.Errorf("reason = %q want %q (error was %q)", r.Reason, reasonConnectRefused, r.Error)
	}
}

func TestGroupsOfferedIncludesHybrid(t *testing.T) {
	names := groupNames(offeredGroups)
	if len(names) == 0 {
		t.Fatal("no groups offered")
	}
	// Hybrid must be offered, and first: a server that supports it should not
	// be reported as classical because we ranked X25519 above it.
	if names[0] != "X25519MLKEM768" {
		t.Errorf("first offered group = %q, want X25519MLKEM768", names[0])
	}
}

func TestVerifyReason(t *testing.T) {
	cases := []struct {
		name     string
		err      error
		chainLen int
		want     string
	}{
		{"hostname", x509.HostnameError{Host: "a.example"}, 3, reasonHostnameMismatch},
		{"expired", x509.CertificateInvalidError{Reason: x509.Expired}, 3, reasonExpired},
		{"untrusted root", x509.UnknownAuthorityError{}, 3, reasonUntrustedRoot},
		{"leaf only", x509.UnknownAuthorityError{}, 1, reasonChainIncomplete},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := verifyReason(c.err, c.chainLen); got != c.want {
				t.Errorf("verifyReason() = %q want %q", got, c.want)
			}
		})
	}
}

func TestDescribeKey(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	var r result
	describeKey(&x509.Certificate{PublicKeyAlgorithm: x509.RSA, PublicKey: &rsaKey.PublicKey}, &r)
	if r.LeafKeyAlgorithm != "RSA" {
		t.Errorf("algorithm = %q want RSA", r.LeafKeyAlgorithm)
	}
	if r.LeafKeyBits == nil || *r.LeafKeyBits != 2048 {
		t.Errorf("bits = %v want 2048", r.LeafKeyBits)
	}
	if r.LeafKeyCurve != "" {
		t.Errorf("curve = %q want empty for RSA", r.LeafKeyCurve)
	}

	ecKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	r = result{}
	describeKey(&x509.Certificate{PublicKeyAlgorithm: x509.ECDSA, PublicKey: &ecKey.PublicKey}, &r)
	if r.LeafKeyAlgorithm != "ECDSA" {
		t.Errorf("algorithm = %q want ECDSA", r.LeafKeyAlgorithm)
	}
	// The report's certificate axis compares this against "P-384", so the exact
	// spelling is load-bearing.
	if r.LeafKeyCurve != "P-384" {
		t.Errorf("curve = %q want P-384", r.LeafKeyCurve)
	}
	if r.LeafKeyBits != nil {
		t.Errorf("bits = %v want nil for EC", r.LeafKeyBits)
	}
}

// Exercises the whole handshake path offline: a real TLS server with a real
// certificate, so the negotiated group and the parsed leaf fields are covered
// without probing anything outside this machine.
func TestDescribeStateOverPipe(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "probe.test"},
		DNSNames:     []string{"probe.test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	clientConn, serverConn := net.Pipe()
	defer clientConn.Close()
	go func() {
		defer serverConn.Close()
		s := tls.Server(serverConn, &tls.Config{
			Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		})
		s.HandshakeContext(context.Background())
		io.Copy(io.Discard, s)
	}()

	// SNI and the verification name come from the target, not the dial address:
	// the separation the AWS estate needs, where the probe reaches an ELB name
	// but the certificate is issued for the hostname clients use.
	c := tls.Client(clientConn, probeConfig("probe.test"))
	if err := c.HandshakeContext(context.Background()); err != nil {
		t.Fatalf("handshake: %v", err)
	}

	r := result{GroupsOffered: groupNames(offeredGroups)}
	describeState(c.ConnectionState(), "probe.test", &r)

	if r.Error != "" {
		t.Fatalf("unexpected error: %s", r.Error)
	}
	if r.Protocol != "TLSv1.3" {
		t.Errorf("protocol = %q want TLSv1.3", r.Protocol)
	}
	if r.Group != "X25519MLKEM768" {
		t.Errorf("group = %q; both ends are Go with hybrid offered first, so it should be negotiated", r.Group)
	}
	if r.LeafCN != "probe.test" {
		t.Errorf("leaf_cn = %q want probe.test", r.LeafCN)
	}
	if r.LeafKeyAlgorithm != "ECDSA" || r.LeafKeyCurve != "P-384" {
		t.Errorf("leaf key = %q/%q want ECDSA/P-384", r.LeafKeyAlgorithm, r.LeafKeyCurve)
	}
	if r.VerificationHostname != "probe.test" {
		t.Errorf("verification_hostname = %q want probe.test", r.VerificationHostname)
	}
	// Self-signed and sent alone, so the anchor genuinely does not resolve.
	if r.RootCN != "" {
		t.Errorf("root_cn = %q want empty for an unresolvable anchor", r.RootCN)
	}
	if r.Verification != "Error" || r.Reason != reasonChainIncomplete {
		t.Errorf("verification = %q reason = %q want Error/%s", r.Verification, r.Reason, reasonChainIncomplete)
	}
}

// net.Pipe keeps this off the network, so the wire format and every reply case
// are exercised even where sockets are unavailable.
func TestPGStartTLS(t *testing.T) {
	cases := []struct {
		name    string
		reply   byte
		wantErr string
	}{
		{"willing", 'S', ""},
		{"refused", 'N', "refused TLS"},
		{"error response", 'E', "returned an error"},
		{"not postgres", 'H', "not a postgres server"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			client, server := net.Pipe()
			defer client.Close()

			got := make(chan []byte, 1)
			go func() {
				defer server.Close()
				req := make([]byte, 8)
				if _, err := io.ReadFull(server, req); err != nil {
					got <- nil
					return
				}
				got <- req
				server.Write([]byte{c.reply})
			}()

			err := pgStartTLS(client)
			if c.wantErr == "" && err != nil {
				t.Fatalf("pgStartTLS() = %v, want nil", err)
			}
			if c.wantErr != "" {
				if err == nil {
					t.Fatalf("pgStartTLS() = nil, want error containing %q", c.wantErr)
				}
				if !strings.Contains(err.Error(), c.wantErr) {
					t.Errorf("pgStartTLS() = %q, want it to contain %q", err, c.wantErr)
				}
			}

			req := <-got
			if len(req) != 8 {
				t.Fatalf("server read %d bytes, want 8", len(req))
			}
			if n := binary.BigEndian.Uint32(req[0:4]); n != 8 {
				t.Errorf("SSLRequest length = %d, want 8", n)
			}
			if code := binary.BigEndian.Uint32(req[4:8]); code != pgSSLRequestCode {
				t.Errorf("SSLRequest code = %d, want %d", code, pgSSLRequestCode)
			}
		})
	}
}

func TestReadTargets(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "hosts.txt")
	content := "a.example\n\n# comment\n  b.example:8443  \nc.example\r\nd.example:443 app.example.no\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := readTargets([]string{path})
	if err != nil {
		t.Fatal(err)
	}
	want := []target{
		{addr: "a.example"},
		{addr: "b.example:8443"},
		{addr: "c.example"},
		{addr: "d.example:443", verify: "app.example.no"},
	}
	if len(got) != len(want) {
		t.Fatalf("got %v want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("target %d = %+v want %+v", i, got[i], want[i])
		}
	}
}

// A null intended_hostname rendered by jq would otherwise be verified against
// literally, turning every row into a hostname mismatch.
func TestReadTargetsRejectsLiteralNull(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "hosts.txt")
	if err := os.WriteFile(path, []byte("a.example:443 null\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readTargets([]string{path}); err == nil {
		t.Fatal("expected an error for a literal null verify name")
	}
}

func TestReadTargetsBareHostnameHint(t *testing.T) {
	_, err := readTargets([]string{"example.com"})
	if err == nil {
		t.Fatal("expected an error for a nonexistent file")
	}
	if !strings.Contains(err.Error(), "to probe one host") {
		t.Errorf("error should hint at single-host usage, got: %v", err)
	}
}
