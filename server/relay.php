<?php
/**
 * Single-File Authenticated HTTP/HTTPS Relay Gateway (PHP 7.4 - 8.4)
 *
 * Designed for legitimate self-hosted API/web request forwarding on servers
 * you own or are authorized to use. Comply with your hosting provider's ToS/AUP.
 *
 * Protocol Overview:
 * - Client sends POST request with headers:
 *     X-Relay-Ts    : Unix timestamp (seconds)
 *     X-Relay-Nonce : Random hex string (16-64 chars)
 *     X-Relay-Enc   : "0" (plain JSON) or "1" (AES-256-GCM base64 envelope)
 *     X-Relay-Sig   : hex(HMAC-SHA256(secret, ts + "\n" + nonce + "\n" + enc + "\n" + rawBody))
 * - Plain JSON request envelope:
 *     {
 *       "mode": "ping" | "forward",
 *       "method": "GET",
 *       "url": "https://example.com/path",
 *       "headers": { "Accept": "application/json" },
 *       "body": "<base64>",
 *       "timeout": 20,
 *       "follow_redirects": true,
 *       "max_redirects": 5
 *     }
 * - Encrypted envelope (X-Relay-Enc: 1):
 *     rawBody = base64(12-byte IV || 16-byte GCM Tag || ciphertext)
 *     Key     = SHA-256(RELAY_SECRET, raw=true)
 * - Response mirrors the request encryption flag with X-Relay-Enc / X-Relay-Ts / X-Relay-Nonce / X-Relay-Sig.
 */

declare(strict_types=1);

// ============================================================================
// Configuration — Change RELAY_SECRET before deploying!
// ============================================================================
const RELAY_SECRET = 'CHANGE_ME_TO_A_STRONG_RANDOM_SECRET_32_CHARS';

// Require HTTPS for requests hitting relay.php (recommended in production).
// Set to false only for local testing (e.g. http://127.0.0.1:8080/relay.php).
const REQUIRE_HTTPS = false;

// Allowed clock skew in seconds for HMAC timestamp validation (anti-replay).
const MAX_CLOCK_SKEW_SECONDS = 300;

// Enforce AES-256-GCM payload encryption (if true, X-Relay-Enc: 0 is rejected).
const REQUIRE_ENCRYPTION = false;

// Optional upstream host allowlist (empty array = allow any public HTTP/HTTPS host).
// Supports exact matches ("api.example.com") and wildcard subdomains ("*.example.com").
const ALLOWED_HOSTS = [
    // 'api.example.com',
    // '*.example.com',
];

// Block private, loopback, link-local, and reserved IPs by default (SSRF protection).
const ALLOW_PRIVATE_TARGETS = false;

// Payload & timeout limits suited for standard PHP hosting environments.
const MAX_REQUEST_BYTES = 8 * 1024 * 1024;    // 8 MiB
const MAX_RESPONSE_BYTES = 16 * 1024 * 1024;  // 16 MiB
const DEFAULT_TIMEOUT_SECONDS = 20;
const MAX_TIMEOUT_SECONDS = 45;
const MAX_REDIRECTS_LIMIT = 10;

// Set to true only when troubleshooting; disables sensitive detail masking.
const DEBUG_ERRORS = false;

// ============================================================================
// Runtime Hardening
// ============================================================================
error_reporting(0);
@ini_set('display_errors', '0');
@ini_set('zlib.output_compression', '0');

const RELAY_VERSION = '1.0.0';

// ============================================================================
// Entrypoint
// ============================================================================
main();

function main(): void
{
    if (PHP_SAPI === 'cli') {
        fwrite(STDOUT, "php-relay v" . RELAY_VERSION . " (PHP " . PHP_VERSION . ")\n");
        fwrite(STDOUT, "cURL: " . (function_exists('curl_init') ? 'OK' : 'MISSING') . "\n");
        fwrite(STDOUT, "OpenSSL: " . (function_exists('openssl_encrypt') ? 'OK' : 'MISSING') . "\n");
        fwrite(STDOUT, "Secret configured: " . (isSecretConfigured() ? 'YES' : 'NO (change RELAY_SECRET!)') . "\n");
        return;
    }

    // Minimal GET probe without exposing secrets or internals.
    $method = strtoupper((string)($_SERVER['REQUEST_METHOD'] ?? 'GET'));
    if ($method === 'GET' || $method === 'HEAD') {
        http_response_code(200);
        header('Content-Type: text/plain; charset=utf-8');
        header('Cache-Control: no-store');
        if ($method === 'GET') {
            echo "php-relay online\n";
        }
        return;
    }

    if ($method !== 'POST') {
        sendPlainError(405, 'method_not_allowed', 'Only POST requests are accepted.');
        return;
    }

    if (!isSecretConfigured()) {
        sendPlainError(500, 'misconfigured', 'RELAY_SECRET has not been configured.');
        return;
    }

    if (REQUIRE_HTTPS && !isHttpsRequest()) {
        sendPlainError(403, 'https_required', 'HTTPS is required.');
        return;
    }

    if (!function_exists('curl_init')) {
        sendPlainError(500, 'missing_curl', 'PHP cURL extension is required.');
        return;
    }

    // Read raw request body with strict size limit.
    $rawBody = readRequestBody(MAX_REQUEST_BYTES);
    if ($rawBody === null) {
        sendPlainError(413, 'payload_too_large', 'Request body exceeds server limit.');
        return;
    }

    // Authenticate request via HMAC-SHA256.
    $ts = trim(getHeaderValue('X-Relay-Ts'));
    $nonce = trim(getHeaderValue('X-Relay-Nonce'));
    $encFlag = trim(getHeaderValue('X-Relay-Enc'));
    $sig = strtolower(trim(getHeaderValue('X-Relay-Sig')));

    if ($ts === '' || $nonce === '' || $sig === '' || ($encFlag !== '0' && $encFlag !== '1')) {
        sendPlainError(401, 'missing_auth_headers', 'Missing or invalid relay auth headers.');
        return;
    }

    if (!ctype_digit($ts)) {
        sendPlainError(401, 'invalid_timestamp', 'Invalid timestamp header.');
        return;
    }

    $now = time();
    if (abs($now - (int)$ts) > MAX_CLOCK_SKEW_SECONDS) {
        sendPlainError(401, 'timestamp_expired', 'Request timestamp outside allowed window.');
        return;
    }

    if (strlen($nonce) < 16 || strlen($nonce) > 128 || !preg_match('/^[a-zA-Z0-9_-]+$/', $nonce)) {
        sendPlainError(401, 'invalid_nonce', 'Invalid nonce header.');
        return;
    }

    if (!preg_match('/^[a-f0-9]{64}$/', $sig)) {
        sendPlainError(401, 'invalid_signature', 'Invalid signature format.');
        return;
    }

    $expectedSig = computeSignature($ts, $nonce, $encFlag, $rawBody);
    if (!hash_equals($expectedSig, $sig)) {
        sendPlainError(401, 'signature_mismatch', 'Authentication failed.');
        return;
    }

    $useEnc = ($encFlag === '1');
    if (REQUIRE_ENCRYPTION && !$useEnc) {
        sendPlainError(403, 'encryption_required', 'AES-256-GCM envelope encryption is required.');
        return;
    }

    // Decode envelope (optionally decrypting AES-256-GCM).
    $jsonPayload = $rawBody;
    if ($useEnc) {
        if (!function_exists('openssl_decrypt')) {
            sendPlainError(500, 'missing_openssl', 'PHP OpenSSL extension is required for encryption.');
            return;
        }
        $decrypted = decryptPayload($rawBody);
        if ($decrypted === null) {
            sendPlainError(400, 'decrypt_failed', 'Failed to decrypt request payload.');
            return;
        }
        $jsonPayload = $decrypted;
    }

    $req = json_decode($jsonPayload, true);
    if (!is_array($req)) {
        sendSignedResponse(400, [
            'ok' => false,
            'error' => 'invalid_json',
            'message' => 'Request envelope is not valid JSON.',
        ], $useEnc);
        return;
    }

    $mode = (string)($req['mode'] ?? 'forward');
    if ($mode === 'ping') {
        handlePing($useEnc);
        return;
    }
    if ($mode === 'forward') {
        handleForward($req, $useEnc);
        return;
    }

    sendSignedResponse(400, [
        'ok' => false,
        'error' => 'unknown_mode',
        'message' => 'Unsupported relay mode.',
    ], $useEnc);
}

// ============================================================================
// Handlers
// ============================================================================
function handlePing(bool $useEnc): void
{
    $maxExec = (int)ini_get('max_execution_time');
    $memLimit = (string)ini_get('memory_limit');
    sendSignedResponse(200, [
        'ok' => true,
        'version' => RELAY_VERSION,
        'php_version' => PHP_VERSION,
        'server_time' => time(),
        'curl' => function_exists('curl_init'),
        'openssl' => function_exists('openssl_encrypt'),
        'encryption_required' => REQUIRE_ENCRYPTION,
        'allow_private_targets' => ALLOW_PRIVATE_TARGETS,
        'allowlist_count' => count(ALLOWED_HOSTS),
        'max_execution_time' => $maxExec,
        'memory_limit' => $memLimit,
        'max_request_bytes' => MAX_REQUEST_BYTES,
        'max_response_bytes' => MAX_RESPONSE_BYTES,
    ], $useEnc);
}

function handleForward(array $req, bool $useEnc): void
{
    $url = trim((string)($req['url'] ?? ''));
    $method = strtoupper(trim((string)($req['method'] ?? 'GET')));
    $allowedMethods = ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS'];
    if (!in_array($method, $allowedMethods, true)) {
        sendSignedResponse(400, [
            'ok' => false,
            'error' => 'invalid_method',
            'message' => 'Unsupported HTTP method.',
        ], $useEnc);
        return;
    }

    $validationError = validateTargetUrl($url, $resolvedIp, $targetPort, $targetHost);
    if ($validationError !== null) {
        sendSignedResponse(403, [
            'ok' => false,
            'error' => 'target_blocked',
            'message' => $validationError,
        ], $useEnc);
        return;
    }

    $timeout = isset($req['timeout']) ? (int)$req['timeout'] : DEFAULT_TIMEOUT_SECONDS;
    if ($timeout < 1) {
        $timeout = DEFAULT_TIMEOUT_SECONDS;
    }
    if ($timeout > MAX_TIMEOUT_SECONDS) {
        $timeout = MAX_TIMEOUT_SECONDS;
    }

    $followRedirects = array_key_exists('follow_redirects', $req) ? (bool)$req['follow_redirects'] : true;
    $maxRedirects = isset($req['max_redirects']) ? (int)$req['max_redirects'] : 5;
    if ($maxRedirects < 0) {
        $maxRedirects = 0;
    }
    if ($maxRedirects > MAX_REDIRECTS_LIMIT) {
        $maxRedirects = MAX_REDIRECTS_LIMIT;
    }

    // Decode upstream request body (base64).
    $bodyBytes = '';
    if (isset($req['body']) && is_string($req['body']) && $req['body'] !== '') {
        $decoded = base64_decode($req['body'], true);
        if ($decoded === false) {
            sendSignedResponse(400, [
                'ok' => false,
                'error' => 'invalid_body_encoding',
                'message' => 'Request body must be valid base64.',
            ], $useEnc);
            return;
        }
        $bodyBytes = $decoded;
    }

    // Sanitize upstream headers.
    $inputHeaders = isset($req['headers']) && is_array($req['headers']) ? $req['headers'] : [];
    $forwardHeaders = sanitizeRequestHeaders($inputHeaders);

    $startMs = (int)round(microtime(true) * 1000);
    $currentUrl = $url;
    $redirectCount = 0;
    $currentMethod = $method;
    $currentBody = $bodyBytes;
    $currentHeaders = $forwardHeaders;
    $lastResult = null;

    // Follow redirects manually so every redirect hop passes SSRF and allowlist checks.
    while (true) {
        $hopError = validateTargetUrl($currentUrl, $hopIp, $hopPort, $hopHost);
        if ($hopError !== null) {
            sendSignedResponse(403, [
                'ok' => false,
                'error' => 'redirect_blocked',
                'message' => $hopError,
            ], $useEnc);
            return;
        }

        $lastResult = executeSingleCurl(
            $currentUrl,
            $hopHost,
            $hopPort,
            $hopIp,
            $currentMethod,
            $currentHeaders,
            $currentBody,
            $timeout
        );

        if ($lastResult['error'] !== '') {
            sendSignedResponse(502, [
                'ok' => false,
                'error' => $lastResult['error_code'],
                'message' => $lastResult['error'],
                'elapsed_ms' => (int)round(microtime(true) * 1000) - $startMs,
            ], $useEnc);
            return;
        }

        $status = (int)$lastResult['status'];
        $isRedirect = in_array($status, [301, 302, 303, 307, 308], true);
        if (!$followRedirects || !$isRedirect || $redirectCount >= $maxRedirects) {
            break;
        }

        $location = findHeaderFirstValue($lastResult['headers'], 'location');
        if ($location === '') {
            break;
        }

        $nextUrl = resolveRedirectUrl($currentUrl, $location);
        if ($nextUrl === '') {
            break;
        }

        $redirectCount++;
        $currentUrl = $nextUrl;

        // Per RFC semantics, switch to GET on 303 (and 301/302 for non-GET/HEAD).
        if ($status === 303 || (($status === 301 || $status === 302) && !in_array($currentMethod, ['GET', 'HEAD'], true))) {
            $currentMethod = 'GET';
            $currentBody = '';
            $currentHeaders = removeHeaderByName($currentHeaders, 'content-length');
            $currentHeaders = removeHeaderByName($currentHeaders, 'content-type');
        }
    }

    $elapsedMs = (int)round(microtime(true) * 1000) - $startMs;

    sendSignedResponse(200, [
        'ok' => true,
        'status' => (int)$lastResult['status'],
        'final_url' => $currentUrl,
        'redirects' => $redirectCount,
        'elapsed_ms' => $elapsedMs,
        'headers' => $lastResult['headers'],
        'body' => base64_encode($lastResult['body']),
        'body_bytes' => strlen($lastResult['body']),
    ], $useEnc);
}

// ============================================================================
// cURL Execution (with DNS pinning to prevent DNS rebinding)
// ============================================================================
function executeSingleCurl(
    string $url,
    string $host,
    int $port,
    string $pinnedIp,
    string $method,
    array $headers,
    string $bodyBytes,
    int $timeout
): array {
    $ch = curl_init();
    $respHeaders = [];
    $respBody = '';
    $tooLarge = false;

    curl_setopt($ch, CURLOPT_URL, $url);
    curl_setopt($ch, CURLOPT_RETURNTRANSFER, false);
    curl_setopt($ch, CURLOPT_FOLLOWLOCATION, false);
    curl_setopt($ch, CURLOPT_TIMEOUT, $timeout);
    curl_setopt($ch, CURLOPT_CONNECTTIMEOUT, min(10, $timeout));
    curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, true);
    curl_setopt($ch, CURLOPT_SSL_VERIFYHOST, 2);
    curl_setopt($ch, CURLOPT_ENCODING, ''); // Auto-decompress gzip/deflate/br if supported

    // Pin DNS resolution to the validated IP (prevents TOCTOU DNS rebinding).
    if ($pinnedIp !== '') {
        $resolveHost = strpos($pinnedIp, ':') !== false ? '[' . $pinnedIp . ']' : $pinnedIp;
        curl_setopt($ch, CURLOPT_RESOLVE, [$host . ':' . $port . ':' . $resolveHost]);
    }

    // Restrict protocols strictly to HTTP/HTTPS.
    if (defined('CURLPROTO_HTTP') && defined('CURLPROTO_HTTPS')) {
        curl_setopt($ch, CURLOPT_PROTOCOLS, CURLPROTO_HTTP | CURLPROTO_HTTPS);
        curl_setopt($ch, CURLOPT_REDIR_PROTOCOLS, CURLPROTO_HTTP | CURLPROTO_HTTPS);
    }

    if ($method === 'HEAD') {
        curl_setopt($ch, CURLOPT_NOBODY, true);
    } elseif ($method === 'GET') {
        curl_setopt($ch, CURLOPT_HTTPGET, true);
    } else {
        curl_setopt($ch, CURLOPT_CUSTOMREQUEST, $method);
        if ($bodyBytes !== '') {
            curl_setopt($ch, CURLOPT_POSTFIELDS, $bodyBytes);
        }
    }

    if (!empty($headers)) {
        curl_setopt($ch, CURLOPT_HTTPHEADER, $headers);
    }

    curl_setopt($ch, CURLOPT_HEADERFUNCTION, static function ($curl, string $headerLine) use (&$respHeaders): int {
        $len = strlen($headerLine);
        $trimmed = trim($headerLine);
        if ($trimmed === '') {
            return $len;
        }
        // Reset headers on interim responses (e.g. 100 Continue).
        if (stripos($trimmed, 'HTTP/') === 0) {
            $respHeaders = [];
            return $len;
        }
        $pos = strpos($trimmed, ':');
        if ($pos === false) {
            return $len;
        }
        $name = trim(substr($trimmed, 0, $pos));
        $value = trim(substr($trimmed, $pos + 1));
        $lower = strtolower($name);
        // Strip hop-by-hop and transfer-length headers because body is decoded and re-framed.
        $skip = [
            'transfer-encoding',
            'connection',
            'keep-alive',
            'proxy-authenticate',
            'proxy-authorization',
            'te',
            'trailer',
            'upgrade',
            'content-encoding',
            'content-length',
        ];
        if (in_array($lower, $skip, true)) {
            return $len;
        }
        if (!isset($respHeaders[$name])) {
            $respHeaders[$name] = [];
        }
        $respHeaders[$name][] = $value;
        return $len;
    });

    curl_setopt($ch, CURLOPT_WRITEFUNCTION, static function ($curl, string $chunk) use (&$respBody, &$tooLarge): int {
        if (strlen($respBody) + strlen($chunk) > MAX_RESPONSE_BYTES) {
            $tooLarge = true;
            return 0; // Abort transfer
        }
        $respBody .= $chunk;
        return strlen($chunk);
    });

    $ok = curl_exec($ch);
    $status = (int)curl_getinfo($ch, CURLINFO_HTTP_CODE);
    $curlErrNo = curl_errno($ch);
    $curlErr = curl_error($ch);
    curl_close($ch);

    if ($tooLarge) {
        return [
            'status' => 0,
            'headers' => [],
            'body' => '',
            'error_code' => 'response_too_large',
            'error' => 'Upstream response exceeded MAX_RESPONSE_BYTES.',
        ];
    }

    if ($ok === false) {
        return [
            'status' => 0,
            'headers' => [],
            'body' => '',
            'error_code' => 'upstream_error',
            'error' => DEBUG_ERRORS
                ? ('cURL #' . $curlErrNo . ': ' . $curlErr)
                : 'Failed to reach upstream target.',
        ];
    }

    return [
        'status' => $status,
        'headers' => $respHeaders,
        'body' => $respBody,
        'error_code' => '',
        'error' => '',
    ];
}

// ============================================================================
// Security & URL Validation
// ============================================================================
function validateTargetUrl(string $url, ?string &$resolvedIp, ?int &$port, ?string &$host): ?string
{
    $resolvedIp = '';
    $port = 0;
    $host = '';

    if ($url === '' || !filter_var($url, FILTER_VALIDATE_URL)) {
        return 'Invalid target URL.';
    }

    $parts = parse_url($url);
    if (!is_array($parts)) {
        return 'Unable to parse target URL.';
    }

    $scheme = strtolower((string)($parts['scheme'] ?? ''));
    if ($scheme !== 'http' && $scheme !== 'https') {
        return 'Only http and https URLs are allowed.';
    }

    if (isset($parts['user']) || isset($parts['pass'])) {
        return 'Embedded URL credentials are not allowed.';
    }

    $host = strtolower(trim((string)($parts['host'] ?? ''), '[]'));
    if ($host === '') {
        return 'Target URL is missing a host.';
    }

    $port = isset($parts['port']) ? (int)$parts['port'] : ($scheme === 'https' ? 443 : 80);
    if ($port < 1 || $port > 65535) {
        return 'Invalid target port.';
    }

    if (!empty(ALLOWED_HOSTS) && !isHostAllowed($host, ALLOWED_HOSTS)) {
        return 'Target host is not in ALLOWED_HOSTS.';
    }

    // Check literal IP or resolve DNS records.
    if (filter_var($host, FILTER_VALIDATE_IP)) {
        if (!ALLOW_PRIVATE_TARGETS && !isPublicIp($host)) {
            return 'Private or reserved IP targets are blocked.';
        }
        $resolvedIp = $host;
        return null;
    }

    $ips = resolveHostIps($host);
    if (empty($ips)) {
        // Fallback when dns_get_record is disabled on restricted hosts.
        $fallback = gethostbyname($host);
        if ($fallback !== $host && filter_var($fallback, FILTER_VALIDATE_IP)) {
            $ips = [$fallback];
        } else {
            return 'Could not resolve target hostname.';
        }
    }

    foreach ($ips as $ip) {
        if (!ALLOW_PRIVATE_TARGETS && !isPublicIp($ip)) {
            return 'Resolved target IP is private or reserved.';
        }
    }

    $resolvedIp = $ips[0];
    return null;
}

function isHostAllowed(string $host, array $patterns): bool
{
    foreach ($patterns as $pattern) {
        $p = strtolower(trim((string)$pattern));
        if ($p === '') {
            continue;
        }
        if ($host === $p) {
            return true;
        }
        if (strpos($p, '*.') === 0) {
            $suffix = substr($p, 1); // ".example.com"
            if (strlen($host) > strlen($suffix) && substr($host, -strlen($suffix)) === $suffix) {
                return true;
            }
        }
    }
    return false;
}

function resolveHostIps(string $host): array
{
    $ips = [];
    if (function_exists('dns_get_record')) {
        $recordsA = @dns_get_record($host, DNS_A);
        if (is_array($recordsA)) {
            foreach ($recordsA as $r) {
                if (isset($r['ip']) && filter_var($r['ip'], FILTER_VALIDATE_IP)) {
                    $ips[] = $r['ip'];
                }
            }
        }
        $recordsAAAA = @dns_get_record($host, DNS_AAAA);
        if (is_array($recordsAAAA)) {
            foreach ($recordsAAAA as $r) {
                if (isset($r['ipv6']) && filter_var($r['ipv6'], FILTER_VALIDATE_IP)) {
                    $ips[] = $r['ipv6'];
                }
            }
        }
    }
    return array_values(array_unique($ips));
}

function isPublicIp(string $ip): bool
{
    $flags = FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE;
    return filter_var($ip, FILTER_VALIDATE_IP, $flags) !== false;
}

// ============================================================================
// Crypto & Signing Helpers
// ============================================================================
function isSecretConfigured(): bool
{
    return RELAY_SECRET !== '' && RELAY_SECRET !== 'CHANGE_ME_TO_A_STRONG_RANDOM_SECRET_32_CHARS';
}

function deriveKey(): string
{
    return hash('sha256', RELAY_SECRET, true);
}

function computeSignature(string $ts, string $nonce, string $encFlag, string $rawBody): string
{
    $msg = $ts . "\n" . $nonce . "\n" . $encFlag . "\n" . $rawBody;
    return hash_hmac('sha256', $msg, RELAY_SECRET);
}

function encryptPayload(string $plaintext): ?string
{
    $iv = random_bytes(12);
    $tag = '';
    $ciphertext = openssl_encrypt($plaintext, 'aes-256-gcm', deriveKey(), OPENSSL_RAW_DATA, $iv, $tag, '', 16);
    if ($ciphertext === false || strlen($tag) !== 16) {
        return null;
    }
    return base64_encode($iv . $tag . $ciphertext);
}

function decryptPayload(string $encoded): ?string
{
    $blob = base64_decode($encoded, true);
    if ($blob === false || strlen($blob) < 28) {
        return null;
    }
    $iv = substr($blob, 0, 12);
    $tag = substr($blob, 12, 16);
    $ciphertext = substr($blob, 28);
    $plaintext = openssl_decrypt($ciphertext, 'aes-256-gcm', deriveKey(), OPENSSL_RAW_DATA, $iv, $tag);
    if ($plaintext === false) {
        return null;
    }
    return $plaintext;
}

// ============================================================================
// HTTP & Header Helpers
// ============================================================================
function isHttpsRequest(): bool
{
    if (!empty($_SERVER['HTTPS']) && strtolower((string)$_SERVER['HTTPS']) !== 'off') {
        return true;
    }
    if (isset($_SERVER['SERVER_PORT']) && (int)$_SERVER['SERVER_PORT'] === 443) {
        return true;
    }
    $fwdProto = strtolower(trim((string)($_SERVER['HTTP_X_FORWARDED_PROTO'] ?? '')));
    if ($fwdProto === 'https') {
        return true;
    }
    return false;
}

function readRequestBody(int $limit): ?string
{
    $in = fopen('php://input', 'rb');
    if ($in === false) {
        return '';
    }
    $data = '';
    while (!feof($in)) {
        $chunk = fread($in, 65536);
        if ($chunk === false) {
            break;
        }
        $data .= $chunk;
        if (strlen($data) > $limit) {
            fclose($in);
            return null;
        }
    }
    fclose($in);
    return $data;
}

function getHeaderValue(string $name): string
{
    $serverKey = 'HTTP_' . strtoupper(str_replace('-', '_', $name));
    if (isset($_SERVER[$serverKey])) {
        return (string)$_SERVER[$serverKey];
    }
    if (function_exists('getallheaders')) {
        $headers = getallheaders();
        if (is_array($headers)) {
            $target = strtolower($name);
            foreach ($headers as $k => $v) {
                if (strtolower((string)$k) === $target) {
                    return is_array($v) ? (string)($v[0] ?? '') : (string)$v;
                }
            }
        }
    }
    return '';
}

function sanitizeRequestHeaders(array $inputHeaders): array
{
    $blocked = [
        'host',
        'content-length',
        'transfer-encoding',
        'connection',
        'keep-alive',
        'proxy-authenticate',
        'proxy-authorization',
        'proxy-connection',
        'te',
        'trailer',
        'upgrade',
        'accept-encoding', // Let cURL handle decompression cleanly
    ];

    $out = [];
    foreach ($inputHeaders as $name => $value) {
        $cleanName = trim((string)$name);
        if ($cleanName === '' || !preg_match('/^[a-zA-Z0-9-]+$/', $cleanName)) {
            continue;
        }
        $lower = strtolower($cleanName);
        if (in_array($lower, $blocked, true) || strpos($lower, 'x-relay-') === 0) {
            continue;
        }
        $values = is_array($value) ? $value : [$value];
        foreach ($values as $v) {
            $cleanVal = str_replace(["\r", "\n"], '', (string)$v);
            $out[] = $cleanName . ': ' . $cleanVal;
        }
    }
    return $out;
}

function removeHeaderByName(array $headers, string $targetLower): array
{
    $out = [];
    foreach ($headers as $line) {
        $pos = strpos($line, ':');
        if ($pos === false) {
            continue;
        }
        $name = strtolower(trim(substr($line, 0, $pos)));
        if ($name !== $targetLower) {
            $out[] = $line;
        }
    }
    return $out;
}

function findHeaderFirstValue(array $headers, string $targetLower): string
{
    foreach ($headers as $name => $values) {
        if (strtolower((string)$name) === $targetLower) {
            if (is_array($values) && isset($values[0])) {
                return (string)$values[0];
            }
            if (is_string($values)) {
                return $values;
            }
        }
    }
    return '';
}

function resolveRedirectUrl(string $baseUrl, string $location): string
{
    $location = trim($location);
    if ($location === '') {
        return '';
    }
    if (preg_match('#^https?://#i', $location)) {
        return $location;
    }
    $base = parse_url($baseUrl);
    if (!is_array($base) || !isset($base['scheme'], $base['host'])) {
        return '';
    }
    $scheme = $base['scheme'];
    $host = $base['host'];
    $port = isset($base['port']) ? ':' . $base['port'] : '';
    $origin = $scheme . '://' . $host . $port;

    if (strpos($location, '//') === 0) {
        return $scheme . ':' . $location;
    }
    if (strpos($location, '/') === 0) {
        return $origin . $location;
    }
    $basePath = (string)($base['path'] ?? '/');
    $dir = substr($basePath, 0, (int)strrpos($basePath, '/') + 1);
    return $origin . $dir . $location;
}

function sendSignedResponse(int $httpCode, array $payload, bool $useEnc): void
{
    $json = json_encode($payload, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
    if ($json === false) {
        sendPlainError(500, 'encode_failed', 'Failed to encode response JSON.');
        return;
    }

    $body = $json;
    $encFlag = '0';
    if ($useEnc) {
        $encrypted = encryptPayload($json);
        if ($encrypted === null) {
            sendPlainError(500, 'encrypt_failed', 'Failed to encrypt response payload.');
            return;
        }
        $body = $encrypted;
        $encFlag = '1';
    }

    $ts = (string)time();
    $nonce = bin2hex(random_bytes(16));
    $sig = computeSignature($ts, $nonce, $encFlag, $body);

    http_response_code($httpCode);
    header('Content-Type: ' . ($useEnc ? 'text/plain; charset=utf-8' : 'application/json; charset=utf-8'));
    header('Cache-Control: no-store');
    header('X-Relay-Ts: ' . $ts);
    header('X-Relay-Nonce: ' . $nonce);
    header('X-Relay-Enc: ' . $encFlag);
    header('X-Relay-Sig: ' . $sig);
    echo $body;
}

function sendPlainError(int $httpCode, string $error, string $message): void
{
    http_response_code($httpCode);
    header('Content-Type: application/json; charset=utf-8');
    header('Cache-Control: no-store');
    echo json_encode([
        'ok' => false,
        'error' => $error,
        'message' => $message,
    ], JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
}
