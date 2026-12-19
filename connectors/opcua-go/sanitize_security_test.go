package main

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"math"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gopcua/opcua/ua"
	connectorv1 "github.com/sensifai/industrial-mcp/connectors/opcua-go/gen/sensifai/connector/v1"
)

func TestSanitizeIndustrialTextStripsBidiAndControlsPreservingUnicode(t *testing.T) {
	raw := "Temp\u202E_ÄÖÜ_\u200B电机\r\n"
	got := SanitizeIndustrialText(raw)
	if strings.ContainsRune(got, '\u202E') || strings.ContainsRune(got, '\u200B') {
		t.Fatalf("dangerous bidi/zero-width rune leaked: %q", got)
	}
	if !strings.Contains(got, "ÄÖÜ") || !strings.Contains(got, "电机") {
		t.Fatalf("legitimate Unicode corrupted: %q", got)
	}
}

func makeSelfSignedDER(t *testing.T, bits int, notBefore, notAfter time.Time, ip string) []byte {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatalf("rsa keygen: %v", err)
	}
	tmpl := x509.Certificate{
		SerialNumber:          big.NewInt(42),
		Subject:               pkix.Name{CommonName: "test-opcua"},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		BasicConstraintsValid: true,
		IPAddresses:           []net.IP{net.ParseIP(ip)},
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("x509 create: %v", err)
	}
	return der
}

func TestValidateServerCertificateFailsClosed(t *testing.T) {
	now := time.Now()
	validDER := makeSelfSignedDER(t, 2048, now.Add(-time.Hour), now.Add(24*time.Hour), "127.0.0.1")
	rogueDER := makeSelfSignedDER(t, 2048, now.Add(-time.Hour), now.Add(24*time.Hour), "127.0.0.1")
	expiredDER := makeSelfSignedDER(t, 2048, now.Add(-48*time.Hour), now.Add(-1*time.Hour), "127.0.0.1")

	rejDir := filepath.Join(t.TempDir(), "rejected")

	if err := ValidateServerCertificate(
		&ua.EndpointDescription{ServerCertificate: validDER},
		"127.0.0.1",
		[][]byte{validDER},
		rejDir,
	); err != nil {
		t.Fatalf("valid pinned cert rejected: %v", err)
	}

	if err := ValidateServerCertificate(
		&ua.EndpointDescription{ServerCertificate: rogueDER},
		"127.0.0.1",
		[][]byte{validDER},
		rejDir,
	); err == nil {
		t.Fatalf("rogue unpinned cert succeeded unexpectedly")
	}

	if err := ValidateServerCertificate(
		&ua.EndpointDescription{ServerCertificate: expiredDER},
		"127.0.0.1",
		[][]byte{expiredDER},
		rejDir,
	); err == nil {
		t.Fatalf("expired cert succeeded unexpectedly")
	}

	if err := ValidateServerCertificate(
		&ua.EndpointDescription{ServerCertificate: validDER},
		"10.10.10.99",
		[][]byte{validDER},
		rejDir,
	); err == nil {
		t.Fatalf("SAN host mismatch succeeded unexpectedly")
	}
}

func TestOpcUaGoContainsZeroWriteOrCallPrimitives(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	forbidden := []string{
		"WriteRequest",
		"CallRequest",
		"RegisterNodesRequest",
		".Write(",
		".Call(",
	}
	for _, ent := range entries {
		name := ent.Name()
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		raw, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		text := string(raw)
		for _, tok := range forbidden {
			if strings.Contains(text, tok) {
				t.Fatalf("forbidden write/call primitive %q found in %s", tok, name)
			}
		}
	}
}

func TestNormalizeOpcUaDataValueQualityAndNaNFailClosed(t *testing.T) {
	ts := time.Unix(1700000000, 0).UTC()
	dvGood := &ua.DataValue{
		Status:          ua.StatusOK,
		SourceTimestamp: ts,
		Value:           ua.MustVariant(42.5),
	}
	p := NormalizeOpcUaDataValue("ns=2;i=1000", dvGood, 999)
	if p.Quality.Status != connectorv1.DataQuality_STATUS_GOOD || p.GetFloat64Val() != 42.5 || !p.HasSourceTimestamp {
		t.Fatalf("unexpected normalized good sample: %+v", p)
	}

	dvNaN := &ua.DataValue{
		Status: ua.StatusOK,
		Value:  ua.MustVariant(math.NaN()),
	}
	pn := NormalizeOpcUaDataValue("ns=2;i=1001", dvNaN, 999)
	if pn.Quality.Status != connectorv1.DataQuality_STATUS_BAD_DATA || pn.Value != nil {
		t.Fatalf("NaN was not stripped fail-closed: %+v", pn)
	}

	dvBad := &ua.DataValue{
		Status: ua.StatusBadNodeIDUnknown,
		Value:  ua.MustVariant(123.0),
	}
	pb := NormalizeOpcUaDataValue("ns=2;i=999999", dvBad, 999)
	if pb.Quality.Status != connectorv1.DataQuality_STATUS_BAD_CONFIG || pb.Value != nil {
		t.Fatalf("bad node status leaked value or wrong quality: %+v", pb)
	}
}
