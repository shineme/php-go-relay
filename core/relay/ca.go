package relay

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const maxLeafCertCache = 512

// CAInfo describes the local root CA certificate without exposing private key material.
type CAInfo struct {
	Exists      bool   `json:"exists"`
	CertPath    string `json:"cert_path"`
	KeyPath     string `json:"key_path"`
	Fingerprint string `json:"fingerprint"`
	NotAfter    string `json:"not_after"`
	CommonName  string `json:"common_name"`
}

// LocalCA holds an in-memory root CA certificate/key and caches signed per-host leaf certs.
type LocalCA struct {
	certPath string
	keyPath  string
	cert     *x509.Certificate
	key      *ecdsa.PrivateKey
	certPEM  []byte

	mu    sync.RWMutex
	cache map[string]*cachedLeaf
}

type cachedLeaf struct {
	tlsCert   *tls.Certificate
	expiresAt time.Time
}

// DefaultCADir returns %APPDATA%/php-relay/ca (or OS equivalent).
func DefaultCADir() (string, error) {
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "php-relay", "ca"), nil
}

// InspectCA returns metadata for the CA files in caDir if they exist.
func InspectCA(caDir string) CAInfo {
	certPath := filepath.Join(caDir, "ca.crt")
	keyPath := filepath.Join(caDir, "ca.key")
	info := CAInfo{
		Exists:   false,
		CertPath: certPath,
		KeyPath:  keyPath,
	}
	pemBytes, err := os.ReadFile(certPath)
	if err != nil {
		return info
	}
	if _, err := os.Stat(keyPath); err != nil {
		return info
	}
	block, _ := pem.Decode(pemBytes)
	if block == nil || block.Type != "CERTIFICATE" {
		return info
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return info
	}
	sum := sha256.Sum256(cert.Raw)
	info.Exists = true
	info.Fingerprint = formatFingerprint(sum[:])
	info.NotAfter = cert.NotAfter.Format("2006-01-02")
	info.CommonName = cert.Subject.CommonName
	return info
}

// LoadOrCreateCA loads an existing local CA from caDir or creates a new ECDSA P-256 CA.
// It never modifies the operating system certificate store.
func LoadOrCreateCA(caDir string) (*LocalCA, error) {
	certPath := filepath.Join(caDir, "ca.crt")
	keyPath := filepath.Join(caDir, "ca.key")

	ca, err := loadCA(certPath, keyPath)
	if err == nil {
		return ca, nil
	}
	return CreateCA(caDir)
}

// CreateCA generates and persists a brand-new local ECDSA P-256 root CA in caDir.
func CreateCA(caDir string) (*LocalCA, error) {
	if err := os.MkdirAll(caDir, 0o700); err != nil {
		return nil, fmt.Errorf("create CA dir: %w", err)
	}
	certPath := filepath.Join(caDir, "ca.crt")
	keyPath := filepath.Join(caDir, "ca.key")

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate CA key: %w", err)
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   "PHP-Go Relay Local CA",
			Organization: []string{"PHP-Go Relay (Local Only)"},
		},
		NotBefore:             now.Add(-1 * time.Hour),
		NotAfter:              now.AddDate(10, 0, 0),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
	}

	derBytes, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, fmt.Errorf("create CA cert: %w", err)
	}
	cert, err := x509.ParseCertificate(derBytes)
	if err != nil {
		return nil, err
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, err
	}

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: derBytes})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	if err := os.WriteFile(certPath, certPEM, 0o644); err != nil {
		return nil, fmt.Errorf("write CA cert: %w", err)
	}
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		return nil, fmt.Errorf("write CA key: %w", err)
	}

	return &LocalCA{
		certPath: certPath,
		keyPath:  keyPath,
		cert:     cert,
		key:      key,
		certPEM:  certPEM,
		cache:    make(map[string]*cachedLeaf),
	}, nil
}

func loadCA(certPath, keyPath string) (*LocalCA, error) {
	certPEM, err := os.ReadFile(certPath)
	if err != nil {
		return nil, err
	}
	keyPEM, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, err
	}
	cb, _ := pem.Decode(certPEM)
	if cb == nil {
		return nil, errors.New("invalid CA cert PEM")
	}
	cert, err := x509.ParseCertificate(cb.Bytes)
	if err != nil {
		return nil, err
	}
	if time.Now().After(cert.NotAfter) {
		return nil, errors.New("local CA certificate expired")
	}
	kb, _ := pem.Decode(keyPEM)
	if kb == nil {
		return nil, errors.New("invalid CA key PEM")
	}
	key, err := x509.ParseECPrivateKey(kb.Bytes)
	if err != nil {
		return nil, err
	}
	return &LocalCA{
		certPath: certPath,
		keyPath:  keyPath,
		cert:     cert,
		key:      key,
		certPEM:  certPEM,
		cache:    make(map[string]*cachedLeaf),
	}, nil
}

// Info returns metadata for this loaded CA.
func (ca *LocalCA) Info() CAInfo {
	sum := sha256.Sum256(ca.cert.Raw)
	return CAInfo{
		Exists:      true,
		CertPath:    ca.certPath,
		KeyPath:     ca.keyPath,
		Fingerprint: formatFingerprint(sum[:]),
		NotAfter:    ca.cert.NotAfter.Format("2006-01-02"),
		CommonName:  ca.cert.Subject.CommonName,
	}
}

// CertPEM returns the PEM-encoded public CA certificate bytes.
func (ca *LocalCA) CertPEM() []byte {
	out := make([]byte, len(ca.certPEM))
	copy(out, ca.certPEM)
	return out
}

// GetCertificateForHost returns a cached or newly signed leaf TLS certificate for host.
func (ca *LocalCA) GetCertificateForHost(host string) (*tls.Certificate, error) {
	host = strings.TrimSpace(strings.Trim(host, "[]"))
	if host == "" {
		return nil, errors.New("empty TLS target host")
	}
	cacheKey := strings.ToLower(host)
	now := time.Now()

	ca.mu.RLock()
	if entry, ok := ca.cache[cacheKey]; ok && now.Before(entry.expiresAt.Add(-1*time.Hour)) {
		ca.mu.RUnlock()
		return entry.tlsCert, nil
	}
	ca.mu.RUnlock()

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}
	expiresAt := now.AddDate(0, 0, 30)
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName: host,
		},
		NotBefore:   now.Add(-5 * time.Minute),
		NotAfter:    expiresAt,
		KeyUsage:    x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if ip := net.ParseIP(host); ip != nil {
		tmpl.IPAddresses = []net.IP{ip}
	} else {
		tmpl.DNSNames = []string{host}
	}

	derBytes, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &leafKey.PublicKey, ca.key)
	if err != nil {
		return nil, err
	}
	tlsCert := &tls.Certificate{
		Certificate: [][]byte{derBytes, ca.cert.Raw},
		PrivateKey:  leafKey,
	}

	ca.mu.Lock()
	if len(ca.cache) >= maxLeafCertCache {
		// Simple eviction to keep memory bounded.
		ca.cache = make(map[string]*cachedLeaf)
	}
	ca.cache[cacheKey] = &cachedLeaf{
		tlsCert:   tlsCert,
		expiresAt: expiresAt,
	}
	ca.mu.Unlock()

	return tlsCert, nil
}

func randomSerial() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	return rand.Int(rand.Reader, limit)
}

func formatFingerprint(sum []byte) string {
	h := strings.ToUpper(hex.EncodeToString(sum))
	var b strings.Builder
	for i := 0; i < len(h); i += 2 {
		if i > 0 {
			b.WriteByte(':')
		}
		b.WriteString(h[i : i+2])
	}
	return b.String()
}
