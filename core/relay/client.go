package relay

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

const maxClientWireBytes = 32 * 1024 * 1024 // 32 MiB safety cap for base64 envelope

// PingResult summarizes a health check against a remote PHP relay node.
type PingResult struct {
	Ok                 bool   `json:"ok"`
	LatencyMs          int64  `json:"latency_ms"`
	Version            string `json:"version"`
	PHPVersion         string `json:"php_version"`
	ServerTime         int64  `json:"server_time"`
	Curl               bool   `json:"curl"`
	OpenSSL            bool   `json:"openssl"`
	EncryptionRequired bool   `json:"encryption_required"`
	AllowPrivate       bool   `json:"allow_private_targets"`
	AllowlistCount     int    `json:"allowlist_count"`
	MaxExecutionTime   int    `json:"max_execution_time"`
	MemoryLimit        string `json:"memory_limit"`
	MaxRequestBytes    int64  `json:"max_request_bytes"`
	MaxResponseBytes   int64  `json:"max_response_bytes"`
	Encrypted          bool   `json:"encrypted"`
	Error              string `json:"error,omitempty"`
}

// ForwardRequest represents a single HTTP/HTTPS request to forward via relay.php.
type ForwardRequest struct {
	Method          string              `json:"method"`
	URL             string              `json:"url"`
	Headers         map[string][]string `json:"headers,omitempty"`
	Body            []byte              `json:"body,omitempty"`
	TimeoutSec      int                 `json:"timeout_sec,omitempty"`
	FollowRedirects *bool               `json:"follow_redirects,omitempty"`
	MaxRedirects    *int                `json:"max_redirects,omitempty"`
}

// ForwardResult contains the decoded upstream response returned by relay.php.
type ForwardResult struct {
	Status       int                 `json:"status"`
	FinalURL     string              `json:"final_url"`
	Redirects    int                 `json:"redirects"`
	RemoteMs     int64               `json:"remote_ms"`
	TotalMs      int64               `json:"total_ms"`
	WireReqBytes int                 `json:"wire_req_bytes"`
	WireResBytes int                 `json:"wire_res_bytes"`
	Headers      map[string][]string `json:"headers"`
	Body         []byte              `json:"body"`
}

// Client communicates with a remote server/relay.php endpoint.
type Client struct {
	profile Profile
	http    *http.Client
}

// NewClient creates a new relay Client for the given profile.
func NewClient(profile Profile) (*Client, error) {
	if err := profile.Validate(); err != nil {
		return nil, err
	}
	transport := &http.Transport{
		// Critical anti-loop Layer 1: NEVER route relay.php control traffic through OS/env HTTP proxy.
		Proxy: nil,
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: profile.InsecureSkipVerify,
			MinVersion:         tls.VersionTLS12,
		},
		MaxIdleConns:        32,
		MaxIdleConnsPerHost: 16,
		IdleConnTimeout:     60 * time.Second,
	}
	timeout := time.Duration(profile.TimeoutSec+10) * time.Second
	return &Client{
		profile: profile,
		http: &http.Client{
			Transport: transport,
			Timeout:   timeout,
		},
	}, nil
}

// Profile returns a copy of the client's active profile.
func (c *Client) Profile() Profile {
	return c.profile
}

// Ping verifies connectivity, auth signature, encryption support, and PHP runtime info.
func (c *Client) Ping(ctx context.Context) PingResult {
	start := time.Now()
	env := RequestEnvelope{Mode: "ping"}
	respEnv, _, _, err := c.exchange(ctx, env)
	latency := time.Since(start).Milliseconds()
	if err != nil {
		return PingResult{
			Ok:        false,
			LatencyMs: latency,
			Encrypted: c.profile.Encrypt,
			Error:     err.Error(),
		}
	}
	if !respEnv.Ok {
		return PingResult{
			Ok:        false,
			LatencyMs: latency,
			Encrypted: c.profile.Encrypt,
			Error:     formatEnvelopeError(respEnv),
		}
	}
	return PingResult{
		Ok:                 true,
		LatencyMs:          latency,
		Version:            respEnv.Version,
		PHPVersion:         respEnv.PHPVersion,
		ServerTime:         respEnv.ServerTime,
		Curl:               respEnv.Curl,
		OpenSSL:            respEnv.OpenSSL,
		EncryptionRequired: respEnv.EncryptionRequired,
		AllowPrivate:       respEnv.AllowPrivate,
		AllowlistCount:     respEnv.AllowlistCount,
		MaxExecutionTime:   respEnv.MaxExecutionTime,
		MemoryLimit:        respEnv.MemoryLimit,
		MaxRequestBytes:    respEnv.MaxRequestBytes,
		MaxResponseBytes:   respEnv.MaxResponseBytes,
		Encrypted:          c.profile.Encrypt,
	}
}

// Forward sends an HTTP/HTTPS request through relay.php and returns the upstream response.
func (c *Client) Forward(ctx context.Context, req ForwardRequest) (*ForwardResult, error) {
	if strings.TrimSpace(req.URL) == "" {
		return nil, errors.New("target URL is required")
	}
	method := strings.ToUpper(strings.TrimSpace(req.Method))
	if method == "" {
		method = http.MethodGet
	}
	timeout := req.TimeoutSec
	if timeout <= 0 {
		timeout = c.profile.TimeoutSec
	}
	follow := c.profile.FollowRedirects
	if req.FollowRedirects != nil {
		follow = *req.FollowRedirects
	}
	maxRedir := DefaultMaxRedirects
	if req.MaxRedirects != nil {
		maxRedir = *req.MaxRedirects
	}

	env := RequestEnvelope{
		Mode:            "forward",
		Method:          method,
		URL:             req.URL,
		Headers:         req.Headers,
		Timeout:         timeout,
		FollowRedirects: &follow,
		MaxRedirects:    &maxRedir,
	}
	if len(req.Body) > 0 {
		env.Body = base64.StdEncoding.EncodeToString(req.Body)
	}

	start := time.Now()
	respEnv, wireReqBytes, wireResBytes, err := c.exchange(ctx, env)
	totalMs := time.Since(start).Milliseconds()
	if err != nil {
		return nil, err
	}
	if !respEnv.Ok {
		return nil, errors.New(formatEnvelopeError(respEnv))
	}

	var decodedBody []byte
	if respEnv.Body != "" {
		decodedBody, err = base64.StdEncoding.DecodeString(respEnv.Body)
		if err != nil {
			return nil, fmt.Errorf("decode upstream body: %w", err)
		}
	}

	return &ForwardResult{
		Status:       respEnv.Status,
		FinalURL:     respEnv.FinalURL,
		Redirects:    respEnv.Redirects,
		RemoteMs:     respEnv.ElapsedMs,
		TotalMs:      totalMs,
		WireReqBytes: wireReqBytes,
		WireResBytes: wireResBytes,
		Headers:      respEnv.Headers,
		Body:         decodedBody,
	}, nil
}

func (c *Client) exchange(ctx context.Context, env RequestEnvelope) (ResponseEnvelope, int, int, error) {
	now := time.Now()
	wireBody, auth, err := EncodeEnvelope(c.profile.Secret, env, c.profile.Encrypt, now)
	if err != nil {
		return ResponseEnvelope{}, 0, 0, fmt.Errorf("encode envelope: %w", err)
	}

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, c.profile.Endpoint, bytes.NewReader(wireBody))
	if err != nil {
		return ResponseEnvelope{}, 0, 0, err
	}
	contentType := "application/json; charset=utf-8"
	if c.profile.Encrypt {
		contentType = "text/plain; charset=utf-8"
	}
	httpReq.Header.Set("Content-Type", contentType)
	httpReq.Header.Set("Cache-Control", "no-store")
	httpReq.Header.Set(HeaderTimestamp, auth.Timestamp)
	httpReq.Header.Set(HeaderNonce, auth.Nonce)
	httpReq.Header.Set(HeaderEncrypted, auth.Encrypted)
	httpReq.Header.Set(HeaderSignature, auth.Signature)

	httpResp, err := c.http.Do(httpReq)
	if err != nil {
		return ResponseEnvelope{}, len(wireBody), 0, fmt.Errorf("relay transport error: %w", err)
	}
	defer httpResp.Body.Close()

	respWire, err := io.ReadAll(io.LimitReader(httpResp.Body, maxClientWireBytes+1))
	if err != nil {
		return ResponseEnvelope{}, len(wireBody), 0, fmt.Errorf("read relay response: %w", err)
	}
	if len(respWire) > maxClientWireBytes {
		return ResponseEnvelope{}, len(wireBody), len(respWire), errors.New("relay response exceeded client size limit")
	}

	respAuth := AuthHeaders{
		Timestamp: httpResp.Header.Get(HeaderTimestamp),
		Nonce:     httpResp.Header.Get(HeaderNonce),
		Encrypted: httpResp.Header.Get(HeaderEncrypted),
		Signature: httpResp.Header.Get(HeaderSignature),
	}

	// If relay returned a signed envelope (even on 4xx/5xx application errors), verify and decode it.
	if respAuth.Signature != "" {
		var respEnv ResponseEnvelope
		if err := VerifyAndDecodeEnvelope(c.profile.Secret, respAuth, respWire, &respEnv, time.Now()); err != nil {
			return ResponseEnvelope{}, len(wireBody), len(respWire), err
		}
		return respEnv, len(wireBody), len(respWire), nil
	}

	// Unsigned plain JSON error (e.g., 401 auth failure before envelope handling, or 404/500 from web server).
	var plainErr ResponseEnvelope
	if json.Unmarshal(respWire, &plainErr) == nil && plainErr.Error != "" {
		return ResponseEnvelope{}, len(wireBody), len(respWire), fmt.Errorf("HTTP %d: %s", httpResp.StatusCode, formatEnvelopeError(plainErr))
	}
	snippet := strings.TrimSpace(string(respWire))
	if len(snippet) > 180 {
		snippet = snippet[:180] + "..."
	}
	if snippet == "" {
		return ResponseEnvelope{}, len(wireBody), len(respWire), fmt.Errorf("unexpected HTTP %d from relay endpoint", httpResp.StatusCode)
	}
	return ResponseEnvelope{}, len(wireBody), len(respWire), fmt.Errorf("unexpected HTTP %d: %s", httpResp.StatusCode, snippet)
}

func formatEnvelopeError(env ResponseEnvelope) string {
	if env.Message != "" && env.Error != "" {
		return fmt.Sprintf("%s (%s)", env.Message, env.Error)
	}
	if env.Message != "" {
		return env.Message
	}
	if env.Error != "" {
		return env.Error
	}
	return "unknown relay error"
}
