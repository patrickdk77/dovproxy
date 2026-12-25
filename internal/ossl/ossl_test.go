package ossl

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

func selfSigned(t testing.TB) (certPEM, keyPEM string) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "ossl test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	kd, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kd}))
}

func baseSettings(cert, key string) *Settings {
	return &Settings{MinProtocol: "TLSv1.2", CipherList: "ALL:!kRSA:!SRP:!kDHd:!DSS:!aNULL:!eNULL:!EXPORT:!DES:!3DES:!MD5:!PSK:!RC4:!ADH:!LOW@STRENGTH",
		Tickets: true, Cert: cert, Key: key, AllowInvalidCert: true, CertUsernameField: "commonName"}
}

func TestContextReadBack(t *testing.T) {
	if err := Check(); err != nil {
		t.Fatal(err)
	}
	t.Log(Version())
	cert, key := selfSigned(t)
	c, err := NewCtx(baseSettings(cert, key))
	if err != nil {
		t.Fatal(err)
	}
	slots, err := c.Slots()
	if err != nil || len(slots) != 1 || len(slots[0].Certs) != 1 {
		t.Fatalf("slots %+v %v", slots, err)
	}
	k, err := x509.ParsePKCS8PrivateKey(slots[0].Key)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := k.(*ecdsa.PrivateKey); !ok {
		t.Fatalf("key %T", k)
	}
	p, err := ParamsFor(c, c)
	if err != nil {
		t.Fatal(err)
	}
	if p.Level != 2 || p.MinVersion != 0x0303 || p.MaxVersion != 0x0304 || !p.TicketsAllowed || p.CompressionUsable {
		t.Fatalf("params %+v", p)
	}
	for _, id := range []uint16{0x1301, 0x1302, 0x1303, 0xc02b} {
		if !slices.Contains(p.Suites, id) {
			t.Errorf("suite %04x missing from %x", id, p.Suites)
		}
	}
	g, err := Groups("", 2)
	if err != nil || !slices.Contains(g, 29) || !slices.Contains(g, 23) {
		t.Fatalf("groups %v %v", g, err)
	}
	if name, bits, alg, ok := CipherInfo(0x1301); !ok || name != "TLS_AES_128_GCM_SHA256" || bits != 128 || alg != 128 {
		t.Fatalf("cipher info %s %d %d %v", name, bits, alg, ok)
	}
	if _, err := NewCtx(&Settings{Cert: cert, Key: key, CipherList: "NOSUCH", CertUsernameField: "commonName"}); err == nil ||
		!strings.HasPrefix(err.Error(), "Can't set cipher list to 'NOSUCH' (ssl_cipher_list setting): ") {
		t.Fatalf("bad cipher list: %v", err)
	}
}

// Contexts built and dropped, and every readback, chain
// build, verification and cipher lookup run 20000 times a round, leave the process's
// memory flat. The rounds run in memround, built without the race detector, whose RSS
// moves by up to 800 KiB between rounds with no leak, where the race detector's moved
// by 3.5 MiB. A leak of 16 bytes a cipher lookup grew it by about 700 KiB a round.
// The test compares the higher of the readings after rounds 2 and 3 with the lower of
// those after rounds 7 and 8.
func TestReloadsKeepMemoryFlat(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "memround")
	if out, err := exec.CommandContext(t.Context(), "go", "build", "-o", bin, "./testdata/memround").CombinedOutput(); err != nil { // #nosec G204 -- builds the test's own program with go build
		t.Fatalf("go build: %v\n%s", err, out)
	}
	out, err := exec.CommandContext(t.Context(), bin, "8", "20", "1000").Output() // #nosec G204 -- runs the program this test just built
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			t.Fatalf("memround: %v\n%s", err, ee.Stderr)
		}
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	kib := make([]int, 0, len(lines))
	for _, l := range lines {
		f := strings.Fields(l)
		if len(f) != 2 {
			t.Fatalf("memround printed %q", l)
		}
		n, err := strconv.Atoi(f[1])
		if err != nil || n <= 0 {
			t.Fatalf("memround printed %q", l)
		}
		kib = append(kib, n)
	}
	if len(kib) != 8 {
		t.Fatalf("memround printed %d rounds", len(kib))
	}
	early, late := kib[1:3], kib[6:8]
	t.Logf("RSS in KiB after each round: %v", kib)
	if slices.Min(late) > slices.Max(early)+1024 {
		t.Fatalf("RSS grew from %v KiB to %v KiB over five rounds", early, late)
	}
}
