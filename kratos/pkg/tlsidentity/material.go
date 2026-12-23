package tlsidentity

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"regexp"
	"slices"
	"strings"
	"time"
)

// Snapshot binds a client identity to the exact trust bundle used to verify it.
// The certificate and roots are shared read-only by a generation of transports.
type Snapshot struct {
	pair         tls.Certificate
	roots        *x509.CertPool
	fingerprints []string
	localRoot    string
	notAfter     time.Time
	now          func() time.Time
}

func Fingerprint(cert *x509.Certificate) string {
	sum := sha256.Sum256(cert.Raw)
	return hex.EncodeToString(sum[:])
}

func (s *Snapshot) LocalRoot() string { return s.localRoot }

func (s *Snapshot) Check() error {
	if s == nil || s.remaining() <= 0 {
		return errExpired
	}
	return nil
}

func (s *Snapshot) remaining() time.Duration {
	now := s.now()
	if now.Before(s.pair.Leaf.NotBefore) {
		return 0
	}
	return s.notAfter.Sub(now)
}

// ClientConfig leaves ServerName to net/http, which uses the upstream URL.
func (s *Snapshot) ClientConfig() *tls.Config {
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		RootCAs:      s.roots,
		Certificates: []tls.Certificate{s.pair},
		Time:         s.now,
	}
}

var (
	errExpired  = errors.New("expired")
	errParse    = errors.New("parse")
	workloadURI = regexp.MustCompile(`^spiffe://[a-z0-9._-]+/ns/[a-z0-9-]+/sa/[a-z0-9.-]+$`)
)

// pem.Decode may skip malformed blocks. A torn write must never silently drop
// a trust anchor, even when another block is still valid.
func nextBlock(data []byte) (*pem.Block, []byte, error) {
	begin := []byte("-----BEGIN ")
	block, rest := pem.Decode(data)
	if block == nil || len(block.Headers) != 0 || !bytes.HasPrefix(data, begin) ||
		bytes.Count(data[:len(data)-len(rest)], begin) != 1 {
		return nil, nil, errParse
	}
	return block, bytes.TrimSpace(rest), nil
}

func certificates(data []byte) ([]*x509.Certificate, error) {
	var certs []*x509.Certificate
	data = bytes.TrimSpace(data)
	for {
		block, rest, err := nextBlock(data)
		if err != nil || block.Type != "CERTIFICATE" {
			return nil, errParse
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, errParse
		}
		certs = append(certs, cert)
		if len(rest) == 0 {
			return certs, nil
		}
		data = rest
	}
}

func parse(ca, cert, key []byte, now func() time.Time) (*Snapshot, error) {
	roots, err := certificates(ca)
	if err != nil {
		return nil, err
	}
	s := &Snapshot{roots: x509.NewCertPool(), now: now}
	for _, root := range roots {
		if !root.IsCA {
			return nil, errParse
		}
		s.roots.AddCert(root)
		if fp := Fingerprint(root); !slices.Contains(s.fingerprints, fp) {
			s.fingerprints = append(s.fingerprints, fp)
		}
	}
	chain, err := certificates(cert)
	if err != nil {
		return nil, err
	}
	key = bytes.TrimSpace(key)
	if _, rest, err := nextBlock(key); err != nil || len(rest) != 0 {
		return nil, errParse
	}
	s.pair, err = tls.X509KeyPair(bytes.TrimSpace(cert), key)
	if err != nil {
		// crypto/tls has no typed error for mismatched key pairs.
		if strings.Contains(err.Error(), "does not match") {
			return nil, errors.New("mismatch")
		}
		return nil, errParse
	}
	leaf := chain[0]
	s.pair.Leaf = leaf
	at := now()
	if at.Before(leaf.NotBefore) || !at.Before(leaf.NotAfter) {
		return nil, errExpired
	}
	if len(leaf.URIs) != 1 || !workloadURI.MatchString(leaf.URIs[0].String()) {
		return nil, errors.New("san")
	}
	// Verify alone treats a missing EKU as unrestricted.
	if leaf.IsCA || !slices.Contains(leaf.ExtKeyUsage, x509.ExtKeyUsageClientAuth) ||
		(leaf.KeyUsage != 0 && leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0) {
		return nil, errors.New("usage")
	}
	intermediates := x509.NewCertPool()
	for _, intermediate := range chain[1:] {
		intermediates.AddCert(intermediate)
	}
	chains, err := leaf.Verify(x509.VerifyOptions{
		Roots: s.roots, Intermediates: intermediates, CurrentTime: at,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	})
	if err != nil {
		return nil, errors.New("chain")
	}
	best, end := longestChain(chains)
	s.notAfter, s.localRoot = end, Fingerprint(best[len(best)-1])
	return s, nil
}

// longestChain returns the verified chain that stays valid longest, with the
// end of its validity. A leaf usually expires before both roots of a
// rollover, so a tie goes to the root that expires later. Otherwise the order
// of the bundle or the verifier could keep reporting the old root.
func longestChain(chains [][]*x509.Certificate) ([]*x509.Certificate, time.Time) {
	var best []*x509.Certificate
	var usable time.Time
	for _, c := range chains {
		end := c[0].NotAfter
		for _, cert := range c[1:] {
			if cert.NotAfter.Before(end) {
				end = cert.NotAfter
			}
		}
		if best == nil || end.After(usable) ||
			end.Equal(usable) && c[len(c)-1].NotAfter.After(best[len(best)-1].NotAfter) {
			best, usable = c, end
		}
	}
	return best, usable
}

// RootFingerprint identifies the root of a peer's longest-lived verified chain.
func RootFingerprint(chains [][]*x509.Certificate) string {
	best, _ := longestChain(chains)
	return Fingerprint(best[len(best)-1])
}
