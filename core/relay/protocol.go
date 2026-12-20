package relay

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"strconv"
	"strings"
	"time"
)

const (
	HeaderTimestamp = "X-Relay-Ts"
	HeaderNonce     = "X-Relay-Nonce"
	HeaderEncrypted = "X-Relay-Enc"
	HeaderSignature = "X-Relay-Sig"

	MaxClockSkewSeconds = 300
	DefaultTimeoutSec   = 20
	DefaultMaxRedirects = 5
)

// RequestEnvelope matches the JSON envelope expected by server/relay.php.
type RequestEnvelope struct {
	Mode            string              `json:"mode"`
	Method          string              `json:"method,omitempty"`
	URL             string              `json:"url,omitempty"`
	Headers         map[string][]string `json:"headers,omitempty"`
	Body            string              `json:"body,omitempty"` // base64 encoded
	Timeout         int                 `json:"timeout,omitempty"`
	FollowRedirects *bool               `json:"follow_redirects,omitempty"`
	MaxRedirects    *int                `json:"max_redirects,omitempty"`
}

// ResponseEnvelope matches the JSON envelope returned by server/relay.php.
type ResponseEnvelope struct {
	Ok                 bool                `json:"ok"`
	Error              string              `json:"error,omitempty"`
	Message            string              `json:"message,omitempty"`
	Version            string              `json:"version,omitempty"`
	PHPVersion         string              `json:"php_version,omitempty"`
	ServerTime         int64               `json:"server_time,omitempty"`
	Curl               bool                `json:"curl,omitempty"`
	OpenSSL            bool                `json:"openssl,omitempty"`
	EncryptionRequired bool                `json:"encryption_required,omitempty"`
	AllowPrivate       bool                `json:"allow_private_targets,omitempty"`
	AllowlistCount     int                 `json:"allowlist_count,omitempty"`
	MaxExecutionTime   int                 `json:"max_execution_time,omitempty"`
	MemoryLimit        string              `json:"memory_limit,omitempty"`
	MaxRequestBytes    int64               `json:"max_request_bytes,omitempty"`
	MaxResponseBytes   int64               `json:"max_response_bytes,omitempty"`
	Status             int                 `json:"status,omitempty"`
	FinalURL           string              `json:"final_url,omitempty"`
	Redirects          int                 `json:"redirects,omitempty"`
	ElapsedMs          int64               `json:"elapsed_ms,omitempty"`
	Headers            map[string][]string `json:"headers,omitempty"`
	Body               string              `json:"body,omitempty"` // base64 encoded
	BodyBytes          int                 `json:"body_bytes,omitempty"`
}

// AuthHeaders carries the HMAC-SHA256 authentication metadata for a frame.
type AuthHeaders struct {
	Timestamp string
	Nonce     string
	Encrypted string // "0" or "1"
	Signature string
}

// DeriveKey derives a 32-byte AES-256 key from the shared secret via SHA-256.
// Matches PHP: hash('sha256', RELAY_SECRET, true)
func DeriveKey(secret string) []byte {
	sum := sha256.Sum256([]byte(secret))
	return sum[:]
}

// ComputeSignature computes hex(HMAC-SHA256(secret, ts + "\n" + nonce + "\n" + enc + "\n" + rawBody)).
func ComputeSignature(secret, ts, nonce, encFlag string, rawBody []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(ts))
	mac.Write([]byte("\n"))
	mac.Write([]byte(nonce))
	mac.Write([]byte("\n"))
	mac.Write([]byte(encFlag))
	mac.Write([]byte("\n"))
	mac.Write(rawBody)
	return hex.EncodeToString(mac.Sum(nil))
}

// RandomNonce returns a 32-character hex nonce (16 random bytes).
func RandomNonce() (string, error) {
	b := make([]byte, 16)
	if _, err := io.ReadFull(rand.Reader, b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// EncryptPayload encodes plaintext as base64(12-byte IV || 16-byte GCM tag || ciphertext).
// Matches PHP: base64_encode($iv . $tag . $ciphertext) with openssl_encrypt('aes-256-gcm').
func EncryptPayload(secret string, plaintext []byte) (string, error) {
	block, err := aes.NewCipher(DeriveKey(secret))
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	iv := make([]byte, gcm.NonceSize()) // 12 bytes
	if _, err := io.ReadFull(rand.Reader, iv); err != nil {
		return "", err
	}
	// Go's Seal returns ciphertext || tag (16 bytes).
	sealed := gcm.Seal(nil, iv, plaintext, nil)
	tagLen := gcm.Overhead() // 16 bytes
	if len(sealed) < tagLen {
		return "", errors.New("unexpected GCM output length")
	}
	ciphertext := sealed[:len(sealed)-tagLen]
	tag := sealed[len(sealed)-tagLen:]

	blob := make([]byte, 0, len(iv)+len(tag)+len(ciphertext))
	blob = append(blob, iv...)
	blob = append(blob, tag...)
	blob = append(blob, ciphertext...)
	return base64.StdEncoding.EncodeToString(blob), nil
}

// DecryptPayload decodes base64(12-byte IV || 16-byte GCM tag || ciphertext).
func DecryptPayload(secret, encoded string) ([]byte, error) {
	blob, err := base64.StdEncoding.DecodeString(strings.TrimSpace(encoded))
	if err != nil {
		return nil, fmt.Errorf("invalid base64 envelope: %w", err)
	}
	block, err := aes.NewCipher(DeriveKey(secret))
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	ivLen := gcm.NonceSize()
	tagLen := gcm.Overhead()
	if len(blob) < ivLen+tagLen {
		return nil, errors.New("encrypted payload too short")
	}
	iv := blob[:ivLen]
	tag := blob[ivLen : ivLen+tagLen]
	ciphertext := blob[ivLen+tagLen:]

	// Reassemble ciphertext || tag for Go's gcm.Open.
	sealed := make([]byte, 0, len(ciphertext)+len(tag))
	sealed = append(sealed, ciphertext...)
	sealed = append(sealed, tag...)
	plaintext, err := gcm.Open(nil, iv, sealed, nil)
	if err != nil {
		return nil, fmt.Errorf("decryption failed: %w", err)
	}
	return plaintext, nil
}

// EncodeEnvelope serializes, optionally encrypts, and signs a JSON payload.
func EncodeEnvelope(secret string, payload any, encrypt bool, now time.Time) ([]byte, AuthHeaders, error) {
	rawJSON, err := json.Marshal(payload)
	if err != nil {
		return nil, AuthHeaders{}, err
	}
	encFlag := "0"
	wireBody := rawJSON
	if encrypt {
		encStr, err := EncryptPayload(secret, rawJSON)
		if err != nil {
			return nil, AuthHeaders{}, err
		}
		encFlag = "1"
		wireBody = []byte(encStr)
	}
	nonce, err := RandomNonce()
	if err != nil {
		return nil, AuthHeaders{}, err
	}
	ts := strconv.FormatInt(now.Unix(), 10)
	sig := ComputeSignature(secret, ts, nonce, encFlag, wireBody)
	return wireBody, AuthHeaders{
		Timestamp: ts,
		Nonce:     nonce,
		Encrypted: encFlag,
		Signature: sig,
	}, nil
}

// VerifyAndDecodeEnvelope verifies HMAC signature, timestamp window, and decodes the JSON envelope.
func VerifyAndDecodeEnvelope(secret string, headers AuthHeaders, wireBody []byte, out any, now time.Time) error {
	tsStr := strings.TrimSpace(headers.Timestamp)
	nonce := strings.TrimSpace(headers.Nonce)
	encFlag := strings.TrimSpace(headers.Encrypted)
	sig := strings.ToLower(strings.TrimSpace(headers.Signature))

	if tsStr == "" || nonce == "" || sig == "" || (encFlag != "0" && encFlag != "1") {
		return errors.New("missing or invalid relay auth headers")
	}
	ts, err := strconv.ParseInt(tsStr, 10, 64)
	if err != nil {
		return errors.New("invalid relay timestamp header")
	}
	if math.Abs(float64(now.Unix()-ts)) > MaxClockSkewSeconds {
		return errors.New("relay response timestamp outside allowed clock skew")
	}
	expected := ComputeSignature(secret, tsStr, nonce, encFlag, wireBody)
	if !hmac.Equal([]byte(expected), []byte(sig)) {
		return errors.New("relay response HMAC signature mismatch")
	}
	jsonBytes := wireBody
	if encFlag == "1" {
		plain, err := DecryptPayload(secret, string(wireBody))
		if err != nil {
			return err
		}
		jsonBytes = plain
	}
	if err := json.Unmarshal(jsonBytes, out); err != nil {
		return fmt.Errorf("invalid envelope JSON: %w", err)
	}
	return nil
}
