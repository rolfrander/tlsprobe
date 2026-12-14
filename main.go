// Command tlsprobe records the TLS handshake and leaf certificate of each host
// it is given and emits one JSON object per host.
package main

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const name = "tlsprobe"

// How TLS is reached on the connection.
const (
	modeTLS      = "tls"      // TLS from the first byte
	modePostgres = "postgres" // in-band SSLRequest negotiation first
)

const (
	defaultPortTLS      = 443
	defaultPortPostgres = 5432
)

// Sanitized failure codes, the vocabulary in data/README.md. The normalizer
// joins on these rather than pattern-matching the human-readable error, which
// is why they are produced here and not downstream.
const (
	reasonDNSNXDomain      = "dns_nxdomain"
	reasonConnectTimeout   = "connect_timeout"
	reasonConnectRefused   = "connect_refused"
	reasonHandshakeTO      = "handshake_timeout"
	reasonHandshakeFailed  = "handshake_failed"
	reasonNotTLS           = "not_tls_handshake"
	reasonHostnameMismatch = "hostname_mismatch"
	reasonUntrustedRoot    = "untrusted_root"
	reasonExpired          = "expired"
	reasonChainIncomplete  = "chain_incomplete"
)

// Offered explicitly rather than left to the toolchain default: the report has
// to tell "server chose classical despite a hybrid offer" from "nothing hybrid
// was offered", and a Go release changing its defaults must not silently change
// our findings. Hybrid first so a capable server picks it.
var offeredGroups = []tls.CurveID{
	tls.X25519MLKEM768,
	tls.X25519,
	tls.CurveP256,
	tls.CurveP384,
	tls.CurveP521,
}

func groupNames(ids []tls.CurveID) []string {
	names := make([]string, len(ids))
	for i, id := range ids {
		names[i] = id.String()
	}
	return names
}

type result struct {
	DNS                  string   `json:"dns"`
	Port                 int      `json:"port"`
	Protocol             string   `json:"protocol,omitempty"`
	Ciphersuite          string   `json:"ciphersuite,omitempty"`
	Group                string   `json:"group,omitempty"`
	GroupsOffered        []string `json:"groups_offered,omitempty"`
	Certificate          string   `json:"certificate,omitempty"`
	LeafCN               string   `json:"leaf_cn,omitempty"`
	LeafKeyAlgorithm     string   `json:"leaf_key_algorithm,omitempty"`
	LeafKeyBits          *int     `json:"leaf_key_bits,omitempty"`
	LeafKeyCurve         string   `json:"leaf_key_curve,omitempty"`
	Issuer               string   `json:"issuer,omitempty"`
	IssuerCN             string   `json:"issuer_cn,omitempty"`
	RootCN               string   `json:"root_cn,omitempty"`
	SANs                 []string `json:"sans,omitempty"`
	NotAfter             string   `json:"not_after,omitempty"`
	DaysLeft             *int     `json:"days_left,omitempty"`
	SignatureAlgorithm   string   `json:"signature_algorithm,omitempty"`
	ChainLength          int      `json:"chain_length,omitempty"`
	Verification         string   `json:"verification,omitempty"`
	VerificationHostname string   `json:"verification_hostname,omitempty"`
	VerificationError    string   `json:"verification_error,omitempty"`
	Error                string   `json:"error,omitempty"`
	Reason               string   `json:"reason,omitempty"`
}

// target is one input line: the address to dial, plus the name to put in SNI
// and verify against when it differs from that address.
type target struct {
	addr   string
	verify string
}

func usage() {
	fmt.Fprintf(os.Stdout, `Usage: %[1]s [options] [file ...]
       cat hosts.txt | %[1]s

Reads DNS names from the files given as arguments, or from stdin. Lines are
"host", "host:port", or "host:port verify-name"; blanks and #-comments are
skipped.

A second field on a line sets SNI and the verification hostname independently
of the address dialled, so an endpoint reached by its load balancer name can
still be verified against the name clients use.

Options:
  -m MODE    tls (default) or postgres, which sends an SSLRequest first
  -p PORT    default port when a line has none (443, or 5432 for -m postgres)
  -n NAME    verify every host against NAME unless its line names one
  -t SECS    per-host timeout (default 10)
  -j N       probe N hosts concurrently, output stays ordered (default 1)
  -J         emit a single JSON array instead of one object per line
  -h         this message

Examples:
  %[1]s hosts.txt
  echo foo.bar.com | %[1]s
  echo "my-alb-1.eu-west-1.elb.amazonaws.com:443 app.example.no" | %[1]s
  %[1]s -m postgres db-hosts.txt
  %[1]s -j 16 hosts.txt | jq -r 'select(.verification == "Error") | .dns'
  %[1]s -j 16 hosts.txt | jq -r 'select(.days_left != null and .days_left < 30) | .dns'
  %[1]s -J hosts.txt > tls.json
`, name)
}

// Matches the strings openssl s_client -brief prints, so output stays
// comparable with the data the shell version produced.
func protocolName(v uint16) string {
	switch v {
	case tls.VersionTLS13:
		return "TLSv1.3"
	case tls.VersionTLS12:
		return "TLSv1.2"
	case tls.VersionTLS11:
		return "TLSv1.1"
	case tls.VersionTLS10:
		return "TLSv1.0"
	}
	return tls.VersionName(v)
}

func splitTarget(target string, defaultPort int) (string, int) {
	host, port, err := net.SplitHostPort(target)
	if err != nil {
		return target, defaultPort
	}
	n, err := strconv.Atoi(port)
	if err != nil {
		return host, defaultPort
	}
	return host, n
}

func isTimeout(err error) bool {
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// A prober has to reach endpoints a normal client would refuse: Go's client
// defaults to TLS 1.2 and secure suites only, which would report a bare
// handshake failure for a legacy endpoint instead of describing it.
func probeConfig(serverName string) *tls.Config {
	suites := make([]uint16, 0, 32)
	for _, c := range tls.CipherSuites() {
		suites = append(suites, c.ID)
	}
	for _, c := range tls.InsecureCipherSuites() {
		suites = append(suites, c.ID)
	}
	return &tls.Config{
		ServerName:         serverName,
		InsecureSkipVerify: true, // collect first, then verify explicitly below
		MinVersion:         tls.VersionTLS10,
		CipherSuites:       suites,
		CurvePreferences:   offeredGroups,
	}
}

// PostgreSQL does not start in TLS. The client sends an 8-byte SSLRequest and
// the server answers with one byte saying whether TLS may follow on the same
// socket, so a plain TLS dial to 5432 only ever sees that single byte and fails
// (or, behind a proxy that never answers, hangs until the timeout).
// https://www.postgresql.org/docs/current/protocol-flow.html#PROTOCOL-FLOW-SSL
const pgSSLRequestCode = 80877103

func pgStartTLS(conn net.Conn) error {
	req := make([]byte, 8)
	binary.BigEndian.PutUint32(req[0:4], 8)
	binary.BigEndian.PutUint32(req[4:8], pgSSLRequestCode)
	if _, err := conn.Write(req); err != nil {
		return fmt.Errorf("sending postgres SSLRequest: %w", err)
	}

	var reply [1]byte
	if _, err := io.ReadFull(conn, reply[:]); err != nil {
		return fmt.Errorf("reading postgres SSLRequest reply: %w", err)
	}
	switch reply[0] {
	case 'S':
		return nil
	case 'N':
		return errors.New("postgres server refused TLS (SSLRequest answered 'N')")
	case 'E':
		return errors.New("postgres server returned an error to SSLRequest")
	default:
		return fmt.Errorf("unexpected postgres SSLRequest reply %q, not a postgres server?", reply[0])
	}
}

// phaseError says whether the connection died before or during the handshake.
// A timeout means something different in each: connect_timeout is a blocked
// route, handshake_timeout is a host that accepted and then said nothing.
type phaseError struct {
	connecting bool
	err        error
}

func (e *phaseError) Error() string { return e.err.Error() }
func (e *phaseError) Unwrap() error { return e.err }

// Both modes dial plain TCP and then hand the socket to tls.Client, rather than
// letting tls.Dialer do both, so the two phases stay distinguishable in the
// reason code.
func dialTLS(ctx context.Context, mode, serverName, addr string) (*tls.Conn, error) {
	raw, err := (&net.Dialer{}).DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, &phaseError{connecting: true, err: err}
	}
	// DialContext stops honouring ctx once connected, so the negotiation reads
	// below need the deadline set on the socket or they can hang past -t.
	if deadline, ok := ctx.Deadline(); ok {
		raw.SetDeadline(deadline)
	}
	if mode == modePostgres {
		if err := pgStartTLS(raw); err != nil {
			raw.Close()
			return nil, &phaseError{err: err}
		}
	}
	conn := tls.Client(raw, probeConfig(serverName))
	if err := conn.HandshakeContext(ctx); err != nil {
		raw.Close()
		return nil, &phaseError{err: err}
	}
	return conn, nil
}

func connectReason(err error) string {
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
		return reasonDNSNXDomain
	}
	if isTimeout(err) {
		return reasonConnectTimeout
	}
	if errors.Is(err, syscall.ECONNREFUSED) {
		return reasonConnectRefused
	}
	return reasonHandshakeFailed
}

func handshakeReason(err error) string {
	// A plain HTTP server answering a ClientHello lands here: the bytes back are
	// not a TLS record at all.
	var rhe tls.RecordHeaderError
	if errors.As(err, &rhe) {
		return reasonNotTLS
	}
	if isTimeout(err) {
		return reasonHandshakeTO
	}
	return reasonHandshakeFailed
}

func dialReason(err error) string {
	var pe *phaseError
	if errors.As(err, &pe) && pe.connecting {
		return connectReason(err)
	}
	return handshakeReason(err)
}

// verifyReason maps a path-building failure onto the sanitized vocabulary.
// chainLen distinguishes the two shapes of an unknown authority: a peer that
// sent only its leaf did not send enough to build a path, which is a server
// misconfiguration, whereas a full chain to an anchor we do not trust is a
// trust decision. They need different fixes, so they get different codes.
func verifyReason(err error, chainLen int) string {
	var hostErr x509.HostnameError
	if errors.As(err, &hostErr) {
		return reasonHostnameMismatch
	}
	var invalid x509.CertificateInvalidError
	if errors.As(err, &invalid) && invalid.Reason == x509.Expired {
		return reasonExpired
	}
	var unknown x509.UnknownAuthorityError
	if errors.As(err, &unknown) {
		if chainLen <= 1 {
			return reasonChainIncomplete
		}
		return reasonUntrustedRoot
	}
	return reasonHandshakeFailed
}

func describeKey(leaf *x509.Certificate, r *result) {
	r.LeafKeyAlgorithm = leaf.PublicKeyAlgorithm.String()
	switch pub := leaf.PublicKey.(type) {
	case *rsa.PublicKey:
		bits := pub.N.BitLen()
		r.LeafKeyBits = &bits
	case *ecdsa.PublicKey:
		r.LeafKeyCurve = pub.Curve.Params().Name
	}
}

func probe(ctx context.Context, mode string, t target, defaultPort int, timeout time.Duration) result {
	host, port := splitTarget(t.addr, defaultPort)
	r := result{DNS: host, Port: port, GroupsOffered: groupNames(offeredGroups)}

	// The name to present and judge against, which is the dialled host unless
	// the caller supplied the name clients actually use.
	verifyName := t.verify
	if verifyName == "" {
		verifyName = host
	}

	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	conn, err := dialTLS(ctx, mode, verifyName, net.JoinHostPort(host, strconv.Itoa(port)))
	if err != nil {
		if isTimeout(err) {
			r.Error = fmt.Sprintf("timed out after %s", timeout)
		} else {
			r.Error = err.Error()
		}
		r.Reason = dialReason(err)
		return r
	}
	defer conn.Close()

	describeState(conn.ConnectionState(), verifyName, &r)
	return r
}

// Separated from the dial so the whole output path can be exercised over a
// net.Pipe handshake, with no socket for a sandbox to refuse.
func describeState(state tls.ConnectionState, verifyName string, r *result) {
	r.Protocol = protocolName(state.Version)
	r.Ciphersuite = tls.CipherSuiteName(state.CipherSuite)
	if state.CurveID != 0 {
		r.Group = state.CurveID.String()
	}
	r.ChainLength = len(state.PeerCertificates)
	if r.ChainLength == 0 {
		r.Error = "server sent no certificate"
		r.Reason = reasonHandshakeFailed
		return
	}

	leaf := state.PeerCertificates[0]
	r.Certificate = leaf.Subject.String()
	r.LeafCN = leaf.Subject.CommonName
	r.Issuer = leaf.Issuer.String()
	r.IssuerCN = leaf.Issuer.CommonName
	r.SANs = leaf.DNSNames
	r.NotAfter = leaf.NotAfter.UTC().Format(time.RFC3339)
	days := int(time.Until(leaf.NotAfter).Hours() / 24)
	r.DaysLeft = &days
	r.SignatureAlgorithm = leaf.SignatureAlgorithm.String()
	describeKey(leaf, r)

	intermediates := x509.NewCertPool()
	for _, c := range state.PeerCertificates[1:] {
		intermediates.AddCert(c)
	}

	// Resolve the anchor separately from judging the name. A chain can build
	// cleanly to a trusted root and still be the wrong name for this address,
	// which is the common case across the AWS estate; reporting root_cn only on
	// full success would leave it null for every one of those.
	if chains, err := leaf.Verify(x509.VerifyOptions{Intermediates: intermediates}); err == nil {
		anchor := chains[0][len(chains[0])-1]
		r.RootCN = anchor.Subject.CommonName
	}

	r.VerificationHostname = verifyName
	if _, err := leaf.Verify(x509.VerifyOptions{
		DNSName:       verifyName,
		Intermediates: intermediates,
	}); err != nil {
		r.Verification = "Error"
		r.VerificationError = err.Error()
		r.Reason = verifyReason(err, r.ChainLength)
	} else {
		r.Verification = "OK"
	}
}

func parseTarget(line string) (target, error) {
	fields := strings.Fields(line)
	t := target{addr: fields[0]}
	if len(fields) > 1 {
		// A jq expression over a null intended_hostname prints "null", which
		// would otherwise be verified against literally and report every
		// endpoint as a hostname mismatch.
		if fields[1] == "null" {
			return target{}, fmt.Errorf("line %q has a literal \"null\" verify name; emit no second field instead (jq: use `// empty`)", line)
		}
		t.verify = fields[1]
	}
	return t, nil
}

func readTargets(files []string) ([]target, error) {
	var targets []target
	var parseErr error
	scan := func(r io.Reader) {
		sc := bufio.NewScanner(r)
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			t, err := parseTarget(line)
			if err != nil {
				if parseErr == nil {
					parseErr = err
				}
				continue
			}
			targets = append(targets, t)
		}
	}
	if len(files) == 0 {
		scan(os.Stdin)
		return targets, parseErr
	}
	for _, f := range files {
		fh, err := os.Open(f)
		if err != nil {
			// Arguments are host *files*, so a bare hostname lands here and the
			// bare open error reads like a bug rather than a usage mistake.
			if errors.Is(err, os.ErrNotExist) && !strings.ContainsAny(f, "/\\") {
				return nil, fmt.Errorf("no such file %q; to probe one host: echo %s | %s", f, f, name)
			}
			return nil, err
		}
		scan(fh)
		fh.Close()
	}
	return targets, parseErr
}

func main() {
	mode := flag.String("m", modeTLS, "negotiation mode: tls or postgres")
	port := flag.Int("p", defaultPortTLS, "default port when a line has none")
	verify := flag.String("n", "", "verify every host against this name unless its line names one")
	timeout := flag.Int("t", 10, "per-host timeout in seconds")
	jobs := flag.Int("j", 1, "probe N hosts concurrently")
	array := flag.Bool("J", false, "emit a single JSON array")
	help := flag.Bool("h", false, "show usage")
	flag.Usage = func() { usage() }
	flag.Parse()

	if *help {
		usage()
		return
	}
	if *mode != modeTLS && *mode != modePostgres {
		fmt.Fprintf(os.Stderr, "%s: unknown mode %q (want %s or %s)\n", name, *mode, modeTLS, modePostgres)
		os.Exit(2)
	}
	if *jobs < 1 {
		*jobs = 1
	}

	// Probing postgres on 443 is never what was meant, so -m postgres moves the
	// default port unless -p says otherwise.
	portGiven := false
	flag.Visit(func(f *flag.Flag) {
		if f.Name == "p" {
			portGiven = true
		}
	})
	if *mode == modePostgres && !portGiven {
		*port = defaultPortPostgres
	}

	targets, err := readTargets(flag.Args())
	if err != nil {
		fmt.Fprintf(os.Stderr, "%s: %v\n", name, err)
		os.Exit(1)
	}
	if len(targets) == 0 {
		fmt.Fprintf(os.Stderr, "%s: no hosts on input\n", name)
		os.Exit(1)
	}
	if *verify != "" {
		for i := range targets {
			if targets[i].verify == "" {
				targets[i].verify = *verify
			}
		}
	}

	results := make([]chan result, len(targets))
	for i := range results {
		results[i] = make(chan result, 1)
	}
	slots := make(chan struct{}, *jobs)
	ctx := context.Background()
	perHost := time.Duration(*timeout) * time.Second
	for i, t := range targets {
		go func() {
			slots <- struct{}{}
			defer func() { <-slots }()
			results[i] <- probe(ctx, *mode, t, *port, perHost)
		}()
	}

	out := bufio.NewWriter(os.Stdout)
	defer out.Flush()
	enc := json.NewEncoder(out)

	// Receiving in index order keeps output aligned with input even though the
	// probes themselves finish out of order.
	if *array {
		all := make([]result, 0, len(targets))
		for i := range results {
			all = append(all, <-results[i])
		}
		enc.SetIndent("", "  ")
		enc.Encode(all)
		return
	}
	for i := range results {
		enc.Encode(<-results[i])
		out.Flush()
	}
}
