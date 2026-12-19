package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"time"

	"github.com/gopcua/opcua/ua"
)

// ValidateServerCertificate enforces fail-closed X.509 certificate pinning,
// validity period checking, minimum public key strength (RSA >= 2048 or ECDSA),
// and SAN host verification before connecting to an OPC UA endpoint.
func ValidateServerCertificate(
	ep *ua.EndpointDescription,
	expectedHost string,
	trustedCertDER [][]byte,
	rejectedDir string,
) error {
	if ep == nil || len(ep.ServerCertificate) == 0 {
		return errors.New("OPC UA server presented empty certificate")
	}
	if len(trustedCertDER) == 0 {
		return errors.New("fail-closed: zero trusted OPC UA server certificates pinned")
	}

	sum := sha256.Sum256(ep.ServerCertificate)
	fp := hex.EncodeToString(sum[:])

	matched := false
	for _, pinned := range trustedCertDER {
		if len(pinned) > 0 && bytes.Equal(pinned, ep.ServerCertificate) {
			matched = true
			break
		}
	}
	if !matched {
		if rejectedDir != "" {
			_ = os.MkdirAll(rejectedDir, 0o700)
			_ = os.WriteFile(filepath.Join(rejectedDir, fp+".der"), ep.ServerCertificate, 0o600)
		}
		return fmt.Errorf("untrusted OPC UA server certificate sha256=%s (rejected fail-closed)", fp)
	}

	cert, err := x509.ParseCertificate(ep.ServerCertificate)
	if err != nil {
		return fmt.Errorf("malformed OPC UA server X.509 certificate: %w", err)
	}

	now := time.Now()
	if now.Before(cert.NotBefore) || now.After(cert.NotAfter) {
		return fmt.Errorf("OPC UA server cert expired/not yet valid: %v..%v", cert.NotBefore, cert.NotAfter)
	}

	switch pub := cert.PublicKey.(type) {
	case *rsa.PublicKey:
		if pub.N.BitLen() < 2048 {
			return fmt.Errorf("OPC UA server RSA key %d bits < 2048 minimum", pub.N.BitLen())
		}
	case *ecdsa.PublicKey:
		if pub.Curve.Params().BitSize < 256 {
			return fmt.Errorf("OPC UA server ECDSA curve %d bits < 256 minimum", pub.Curve.Params().BitSize)
		}
	default:
		return errors.New("unsupported OPC UA server public key algorithm")
	}

	hostMatch := false
	for _, ip := range cert.IPAddresses {
		if ip.String() == expectedHost {
			hostMatch = true
			break
		}
	}
	if !hostMatch {
		for _, dns := range cert.DNSNames {
			if dns == expectedHost {
				hostMatch = true
				break
			}
		}
	}
	if !hostMatch && (expectedHost == "127.0.0.1" || expectedHost == "localhost") {
		for _, dns := range cert.DNSNames {
			if dns == "localhost" {
				hostMatch = true
				break
			}
		}
		for _, ip := range cert.IPAddresses {
			if ip.String() == "127.0.0.1" {
				hostMatch = true
				break
			}
		}
	}
	if !hostMatch {
		return fmt.Errorf("OPC UA server cert SAN does not match host `%s`", expectedHost)
	}

	return nil
}

// GenerateEphemeralClientCert creates an isolated self-signed RSA-2048 client keypair
// with an application URI matching OPC UA Basic256Sha256 client identity constraints.
func GenerateEphemeralClientCert(dir, appURI string) (string, string, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", "", err
	}
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return "", "", err
	}
	u, err := url.Parse(appURI)
	if err != nil {
		return "", "", err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	if err != nil {
		return "", "", err
	}

	tmpl := x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   "Sensifai Industrial MCP OPC UA Read-Only Client",
			Organization: []string{"Sensifai"},
		},
		NotBefore:             time.Now().Add(-1 * time.Hour),
		NotAfter:              time.Now().Add(30 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment | x509.KeyUsageDataEncipherment | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		URIs:                  []*url.URL{u},
		DNSNames:              []string{"localhost"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
	}
	derBytes, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		return "", "", err
	}

	certPath := filepath.Join(dir, "client-cert.pem")
	keyPath := filepath.Join(dir, "client-key.pem")

	if err := os.WriteFile(
		certPath,
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: derBytes}),
		0o600,
	); err != nil {
		return "", "", err
	}
	if err := os.WriteFile(
		keyPath,
		pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(priv)}),
		0o600,
	); err != nil {
		return "", "", err
	}
	return certPath, keyPath, nil
}
