package wish

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

const sharedWishHost = "127.0.0.1:2222"

func testHostTrust(t *testing.T) hostTrust {
	t.Helper()
	home := t.TempDir()
	if err := os.Chmod(home, 0700); err != nil {
		t.Fatal(err)
	}
	return newHostTrust(filepath.Join(home, ".ssh", "known_hosts"))
}

func approvedFixture(key ssh.PublicKey) string {
	return "warden-wish-approved-hosts-v1\n" +
		base64.RawURLEncoding.EncodeToString([]byte(sharedWishHost)) + " " +
		base64.StdEncoding.EncodeToString(key.Marshal()) + "\n"
}

func writeTrustFixture(t *testing.T, path, data string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
}

func TestWishHostTrustRequiresNoDisagreementAcrossSources(t *testing.T) {
	first, _ := wishTestSigner(t)
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	other, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	key, different := first.PublicKey(), other.PublicKey()
	manual := func(key ssh.PublicKey) string { return knownhosts.Line([]string{sharedWishHost}, key) + "\n" }
	for _, tc := range []struct {
		name, manualFile, approvedFile, want string
	}{
		{"neither file", "", "", "unknown"},
		{"manual only", manual(key), "", ""},
		{"approved only", "", approvedFixture(key), ""},
		{"agree", manual(key), approvedFixture(key), ""},
		{"manual different algorithm vetoes matching approval", manual(different), approvedFixture(key), "changed"},
		{"approved different algorithm vetoes matching manual", manual(key), approvedFixture(different), "changed"},
		{"manual revocation vetoes matching approval", "@revoked " + manual(key), approvedFixture(key), "revoked"},
		{"revocation only does not imply host approval", "@revoked " + manual(different), "", "unknown"},
		{"malformed manual vetoes matching approval", "not a key\n", approvedFixture(key), "store"},
		{"unmarked approved file vetoes matching manual", manual(key), manual(key), "store"},
		{"malformed approved record vetoes matching manual", manual(key), approvedFixture(key) + "malformed\n", "store"},
		{"duplicate owned endpoint is invalid", manual(key), approvedFixture(key) + approvedFixture(different)[len("warden-wish-approved-hosts-v1\n"):], "store"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			trust := testHostTrust(t)
			if tc.manualFile != "" {
				writeTrustFixture(t, trust.manualFile, tc.manualFile)
			}
			if tc.approvedFile != "" {
				writeTrustFixture(t, filepath.Join(trust.approvedDir, "approved_hosts"), tc.approvedFile)
			}
			err := trust.verify(t.Context(), sharedWishHost, &net.TCPAddr{Port: 2222}, key)
			var changed *knownhosts.KeyError
			var revoked *knownhosts.RevokedError
			match := map[string]bool{
				"": err == nil, "unknown": errors.Is(err, errUnknownHost),
				"changed": errors.As(err, &changed) && len(changed.Want) != 0,
				"revoked": errors.As(err, &revoked), "store": errors.Is(err, errHostKeyStore),
			}
			if !match[tc.want] {
				t.Fatalf("verify = %v, want %q", err, tc.want)
			}
		})
	}
}

func TestWishHostTrustRejectsPresentUnusableManualFiles(t *testing.T) {
	key, _ := wishTestSigner(t)
	for _, kind := range []string{"directory", "dangling symlink", "unreadable file"} {
		t.Run(kind, func(t *testing.T) {
			trust := testHostTrust(t)
			writeTrustFixture(t, filepath.Join(trust.approvedDir, "approved_hosts"), approvedFixture(key.PublicKey()))
			if err := os.Mkdir(filepath.Dir(trust.manualFile), 0700); err != nil {
				t.Fatal(err)
			}
			var err error
			switch kind {
			case "directory":
				err = os.Mkdir(trust.manualFile, 0700)
			case "dangling symlink":
				err = os.Symlink("not-there", trust.manualFile)
			case "unreadable file":
				if os.Geteuid() == 0 {
					t.Skip("root can read mode 000 files")
				}
				err = os.WriteFile(trust.manualFile, nil, 0000)
			}
			if err != nil {
				t.Fatal(err)
			}
			if err := trust.verify(t.Context(), sharedWishHost, &net.TCPAddr{Port: 2222}, key.PublicKey()); !errors.Is(err, errHostKeyStore) {
				t.Fatalf("present unusable manual file was treated as absent: %v", err)
			}
		})
	}
}

func TestInteractiveHostVerifierDoesNotRotateOnRekey(t *testing.T) {
	trust := testHostTrust(t)
	saved, _ := wishTestSigner(t)
	changed, _ := wishTestSigner(t)
	path := filepath.Join(trust.approvedDir, approvedPinName)
	initial := approvedFixture(saved.PublicKey())
	writeTrustFixture(t, path, initial)
	remote := &net.TCPAddr{Port: 2222}
	setup, cancel := context.WithCancel(t.Context())
	defer cancel()
	verify := interactiveHostVerifier(t.Context(), setup, nil, trust)
	if err := verify(sharedWishHost, remote, saved.PublicKey()); err != nil {
		t.Fatal(err)
	}
	checkRekey := func() {
		t.Helper()
		var mismatch *knownhosts.KeyError
		if err := verify(sharedWishHost, remote, changed.PublicKey()); !errors.As(err, &mismatch) {
			t.Fatalf("changed host key was not reported on rekey: %v", err)
		}
	}
	checkRekey() // The preceding jump may rekey while the next hop is being set up.
	cancel()
	checkRekey()
	if got, err := os.ReadFile(path); err != nil || string(got) != initial {
		t.Fatalf("rekey altered trust: %q, %v", got, err)
	}
}

func TestWishHostTrustPreservesManualHostCertificates(t *testing.T) {
	signed, _ := wishTestSigner(t)
	ca, _ := wishTestSigner(t)
	wrong, _ := wishTestSigner(t)
	cert := &ssh.Certificate{
		Key: signed.PublicKey(), CertType: ssh.HostCert, ValidPrincipals: []string{"127.0.0.1"},
		ValidBefore: ssh.CertTimeInfinity,
	}
	if err := cert.SignCert(rand.Reader, ca); err != nil {
		t.Fatal(err)
	}
	authority := "@cert-authority " + knownhosts.Line([]string{sharedWishHost}, ca.PublicKey()) + "\n"
	for _, tc := range []struct {
		name, manual, approved string
		want                   bool
	}{
		{"manual CA", authority, "", true},
		{"CA agrees with approved key", authority, approvedFixture(signed.PublicKey()), true},
		{"CA disagrees with approved key", authority, approvedFixture(wrong.PublicKey()), false},
		{"approval cannot authorize a certificate", "", approvedFixture(signed.PublicKey()), false},
		{"revoked CA", authority + "@revoked " + knownhosts.Line([]string{"*"}, ca.PublicKey()) + "\n", approvedFixture(signed.PublicKey()), false},
		{"revoked underlying key", authority + "@revoked " + knownhosts.Line([]string{"*"}, signed.PublicKey()) + "\n", approvedFixture(signed.PublicKey()), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			trust := testHostTrust(t)
			if tc.manual != "" {
				writeTrustFixture(t, trust.manualFile, tc.manual)
			}
			if tc.approved != "" {
				writeTrustFixture(t, filepath.Join(trust.approvedDir, "approved_hosts"), tc.approved)
			}
			verify := interactiveHostVerifier(t.Context(), t.Context(), nil, trust)
			err := verify(sharedWishHost, &net.TCPAddr{Port: 2222}, cert)
			if (err == nil) != tc.want || errors.Is(err, errUnknownHost) {
				t.Fatalf("verify = %v, want accepted=%v and no prompt", err, tc.want)
			}
		})
	}
}
