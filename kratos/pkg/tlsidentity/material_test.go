package tlsidentity

import (
	"crypto/x509"
	"testing"
	"time"
)

// The usual rollover: the leaf expires before both roots, so both chains end
// together and only the roots' own lifetimes tell them apart.
func TestRolloverReportsNewRoot(t *testing.T) {
	m := issueWithRoots(t, nil, 24*time.Hour, 48*time.Hour)
	s, err := parse(m.ca, m.cert, m.key, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	next := s.fingerprints[1]
	if s.LocalRoot() != next {
		t.Error("local root is still the old one")
	}
	leaf := s.pair.Leaf
	chains, err := leaf.Verify(x509.VerifyOptions{Roots: s.roots, KeyUsages: leaf.ExtKeyUsage})
	if err != nil || len(chains) != 2 {
		t.Fatalf("%d chains, %v", len(chains), err)
	}
	for _, order := range [][][]*x509.Certificate{chains, {chains[1], chains[0]}} {
		if RootFingerprint(order) != next {
			t.Error("peer root depends on the verifier's order")
		}
	}
}
