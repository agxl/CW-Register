<?php

/**
 * Developer: Andy Goldau
 * © 2026 CW-Register by PanelLayer, a brand of Subdomain LTD and managed on behalf of GoMaKe UG. All rights reserved.
 * 
 * DISCLAIMER: This software is provided "as is" without any warranty of any kind.
 * CW-Register is an independent software solution and is not affiliated with,
 * endorsed by, or sponsored by Control Web Panel (CWP) or its developers.
 * The CWP API is used solely via its official, documented REST interface.
 */

// Suppress PHP error output to prevent information disclosure
error_reporting(0);
ini_set('display_errors', '0');

$isHttps = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off')
  || (isset($_SERVER['SERVER_PORT']) && $_SERVER['SERVER_PORT'] == 443)
  || (isset($_SERVER['HTTP_X_FORWARDED_PROTO']) && $_SERVER['HTTP_X_FORWARDED_PROTO'] === 'https');

session_start([
  'cookie_httponly' => true,
  'cookie_samesite' => 'Lax',
  'cookie_secure'   => $isHttps,
]);
require_once __DIR__ . '/config.php';

// ── Security Headers ───────────────────────────────────────────────────────
header("X-Frame-Options: DENY");
header("X-Content-Type-Options: nosniff");
header("Referrer-Policy: no-referrer");
header("Permissions-Policy: geolocation=(), microphone=(), camera=()");
// HSTS: Enforce HTTPS for 1 year (only sent over HTTPS to avoid breaking HTTP fallback)
if ($isHttps) {
  header("Strict-Transport-Security: max-age=31536000; includeSubDomains");
}
header(
  "Content-Security-Policy: default-src 'self'; "
  . "script-src 'self' 'unsafe-inline' https://js.hcaptcha.com https://www.google.com https://www.gstatic.com https://cdn.jsdelivr.net "
  . "https://challenges.cloudflare.com https://service.mtcaptcha.com https://service2.mtcaptcha.com; "
  . "frame-src 'self' https://hcaptcha.com https://*.hcaptcha.com https://www.google.com https://challenges.cloudflare.com https://service.mtcaptcha.com https://service2.mtcaptcha.com; "
  . "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com https://fonts.bunny.net; "
  . "font-src 'self' https://fonts.gstatic.com https://fonts.bunny.net; "
  . "connect-src 'self' https://api.hcaptcha.com https://*.hcaptcha.com https://challenges.cloudflare.com https://www.google.com https://service.mtcaptcha.com https://service2.mtcaptcha.com https://api.pwnedpasswords.com; "
  . "img-src 'self' data: https://*.hcaptcha.com https://www.google.com https://www.gstatic.com https://service.mtcaptcha.com https://service2.mtcaptcha.com;"
);


// ── CSRF Token ─────────────────────────────────────────────────────────────
if (empty($_SESSION['csrf_token'])) {
  $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
}
$csrf = $_SESSION['csrf_token'];

// ── Rate Limiting (Token Bucket) ──────────────────────────────────────────
if (defined('TRUST_PROXY_HEADERS') && TRUST_PROXY_HEADERS) {
  $ip = $_SERVER['HTTP_CF_CONNECTING_IP'] ?? $_SERVER['HTTP_X_FORWARDED_FOR'] ?? $_SERVER['REMOTE_ADDR'] ?? '0.0.0.0';
} else {
  $ip = $_SERVER['REMOTE_ADDR'] ?? '0.0.0.0';
}
$ip = explode(',', trim($ip))[0];

$rateLimitDir = __DIR__ . '/data/limits';
if (!is_dir($rateLimitDir)) @mkdir($rateLimitDir, 0750, true);

$ipHash = hash('sha256', (defined('LOG_IP_SALT') ? LOG_IP_SALT : 'fallback') . $ip);
$limitFile = $rateLimitDir . '/limit_' . $ipHash . '.php';

$capacity = RATE_LIMIT_MAX;
$refillRate = $capacity / RATE_LIMIT_WINDOW;
$tokens = $capacity;
$lastUpdate = time();

$rateLimited = false;
$isPost = ($_SERVER['REQUEST_METHOD'] === 'POST');

$fp = @fopen($limitFile, 'c+');
if ($fp) {
  if (flock($fp, LOCK_EX)) {
    $raw = stream_get_contents($fp);
    if (strlen($raw) > 15) {
      $data = json_decode(substr($raw, 15), true);
      if (is_array($data)) {
        $tokens = $data['tokens'] ?? $capacity;
        $lastUpdate = $data['last_update'] ?? time();
      }
    }
    
    $now = time();
    $elapsed = $now - $lastUpdate;
    $tokens += $elapsed * $refillRate;
    if ($tokens > $capacity) $tokens = $capacity;
    
    if ($isPost) {
      if ($tokens >= 1) {
        $tokens -= 1;
        $rateLimited = false;
      } else {
        $rateLimited = true;
      }
    } else {
      $rateLimited = ($tokens < 1);
    }
    
    rewind($fp);
    ftruncate($fp, 0);
    fwrite($fp, "<?php exit; ?>\n" . json_encode([
      'tokens' => $tokens,
      'last_update' => $now
    ]));
    
    flock($fp, LOCK_UN);
  }
  fclose($fp);
}

// ── API Function ───────────────────────────────────────────────────────────
/**
 * Creates a new user account via the CWP REST API.
 * Endpoint: POST https://CWP_HOST:2304/v1/account
 * Auth: API key in POST body (not HTTP Basic Auth).
 * Response: JSON {"status": "OK", "msj": "..."} or {"status": "Error", "msj": "..."}
 */
function cwpCreateUser(array $data): array
{
  $host = rtrim(CWP_HOST, '/');
  // Strip any scheme already in CWP_HOST and rebuild cleanly
  $hostClean = preg_replace('#^https?://#i', '', $host);
  $url = 'https://' . $hostClean . ':' . CWP_API_PORT . '/v1/account';

  $payload = http_build_query(array_merge([
    'key'        => CWP_API_KEY,
    'action'     => 'add',
    'package'    => CWP_DEFAULT_PACKAGE,
    'server_ips' => CWP_SERVER_IP,
  ], $data));

  $ch = curl_init($url);
  $timeout = defined('CWP_TIMEOUT') ? CWP_TIMEOUT : 90;
  curl_setopt_array($ch, [
    CURLOPT_POST           => true,
    CURLOPT_POSTFIELDS     => $payload,
    CURLOPT_RETURNTRANSFER => true,
    CURLOPT_SSL_VERIFYPEER => CWP_SSL_VERIFY,
    CURLOPT_SSL_VERIFYHOST => CWP_SSL_VERIFY ? 2 : 0,
    CURLOPT_CONNECTTIMEOUT => 10,
    CURLOPT_TIMEOUT        => $timeout,
    CURLOPT_HTTPHEADER     => ['Content-Type: application/x-www-form-urlencoded'],
  ]);
  $response = curl_exec($ch);
  $httpCode = curl_getinfo($ch, CURLINFO_HTTP_CODE);
  $errno    = curl_errno($ch);
  $errorMsg = curl_error($ch);
  curl_close($ch);

  if ($errno) {
    return ['success' => false, 'message' => 'Connection to CWP server failed: ' . htmlspecialchars($errorMsg)];
  }

  if ($httpCode === 0) {
    return ['success' => false, 'message' => 'Could not reach CWP API (port ' . CWP_API_PORT . '). Check CWP_HOST, CWP_API_PORT, and that the firewall allows port ' . CWP_API_PORT . '.'];
  }

  // CWP always returns JSON
  $parsed = json_decode((string) $response, true);

  if (!is_array($parsed)) {
    // Non-JSON response (e.g. connection refused page or unexpected HTML)
    $cleanResponse = trim(strip_tags((string) $response));
    $snippet = (mb_strlen($cleanResponse) > 200) ? mb_substr($cleanResponse, 0, 200) . '...' : $cleanResponse;
    return ['success' => false, 'message' => 'Unexpected CWP response (HTTP ' . $httpCode . '): ' . htmlspecialchars($snippet ?: '(empty)')];
  }

  $status = strtolower($parsed['status'] ?? '');
  $msg    = $parsed['msj'] ?? $parsed['message'] ?? '';

  if ($status === 'ok' || $status === 'success') {
    return ['success' => true, 'message' => 'Account successfully created!'];
  }

  // CWP error – surface the API message if available
  if (!empty($msg)) {
    return ['success' => false, 'message' => htmlspecialchars($msg)];
  }

  return ['success' => false, 'message' => 'Unknown error from CWP API (HTTP ' . $httpCode . ').'];
}

// ── Audit Log ──────────────────────────────────────────────────────────────
/**
 * Writes a GDPR-compliant, JSON-Lines audit entry to the log file.
 * IPs are pseudonymized via a salted SHA-256 hash (not reversible without the salt).
 * Email addresses are masked to protect PII (e.g. j***@gmail.com).
 * The log file is rotated when it exceeds AUDIT_LOG_MAX_SIZE bytes.
 */
function auditLog(string $username, string $email, string $domain, string $result, string $reason): void
{
  if (!defined('AUDIT_LOG_ENABLED') || !AUDIT_LOG_ENABLED) return;

  $logPath = AUDIT_LOG_PATH;
  $logDir  = dirname($logPath);
  if (!is_dir($logDir)) @mkdir($logDir, 0750, true);

  // Rotate if over size limit
  if (file_exists($logPath) && filesize($logPath) > AUDIT_LOG_MAX_SIZE) {
    @rename($logPath, $logPath . '.' . date('Ymd-His'));
  }

  // Pseudonymize IP (GDPR: no plaintext personal data)
  $rawIp  = $_SERVER['REMOTE_ADDR'] ?? '0.0.0.0';
  $anonIp = substr(hash('sha256', $rawIp . LOG_IP_SALT), 0, 16);

  // Mask email (keep first char + domain for debugging)
  $maskedEmail = '';
  if ($email && strpos($email, '@') !== false) {
    [$local, $dom] = explode('@', $email, 2);
    $maskedEmail   = substr($local, 0, 1) . '***@' . $dom;
  }

  $entry = json_encode([
    't'      => date('c'),
    'ip'     => $anonIp,
    'user'   => $username,
    'domain' => $domain,
    'email'  => $maskedEmail,
    'result' => $result,
    'reason' => $reason ?: null,
  ], JSON_UNESCAPED_UNICODE);

  $fp = @fopen($logPath, 'a');
  if ($fp) {
    flock($fp, LOCK_EX);
    if (filesize($logPath) === 0) {
      fwrite($fp, "<?php exit; ?>\n");
    }
    fwrite($fp, $entry . "\n");
    flock($fp, LOCK_UN);
    fclose($fp);
  }
}

// ── DNS MX Check ───────────────────────────────────────────────────────────
/**
 * Checks if a domain has valid MX records.
 * Results are cached in the session for 60s to prevent DNS flooding on retries.
 * Fail-open: returns true if DNS resolution itself fails.
 */
function checkEmailMx(string $domain): bool
{
  if (!defined('ENABLE_MX_CHECK') || !ENABLE_MX_CHECK) return true;
  if (!$domain) return false;

  $cacheKey = 'mx_' . md5($domain);
  if (isset($_SESSION[$cacheKey]) && (time() - $_SESSION[$cacheKey]['ts']) < 60) {
    return $_SESSION[$cacheKey]['result'];
  }

  // checkdnsrr returns false on both "no MX" and "resolution failure"
  // Use dns_get_record for more control; fall back to true on error (fail-open)
  set_error_handler(function() {}, E_WARNING);
  $records = dns_get_record($domain, DNS_MX | DNS_A);
  restore_error_handler();

  // Fail-open: if dns_get_record returns false (DNS unavailable), allow registration
  if ($records === false) {
    $_SESSION[$cacheKey] = ['result' => true, 'ts' => time()];
    return true;
  }

  $hasMx = !empty($records);
  $_SESSION[$cacheKey] = ['result' => $hasMx, 'ts' => time()];
  return $hasMx;
}

// ── Invite Code Validation ─────────────────────────────────────────────────
/**
 * Validates an invite code and marks it as used if INVITE_SINGLE_USE is true.
 * Uses exclusive file locking to prevent race conditions.
 */
function validateInviteCode(string $code): bool
{
  if (!defined('INVITE_ONLY_MODE') || !INVITE_ONLY_MODE) return true;

  $code = strtoupper(preg_replace('/[^A-Z0-9\-]/', '', strtoupper(trim($code))));
  if (!$code) return false;

  // Check against configured valid codes (timing-safe loop)
  $isValid = false;
  foreach (INVITE_CODES as $validCode) {
    if (hash_equals(strtoupper(trim($validCode)), $code)) {
      $isValid = true;
      break;
    }
  }
  if (!$isValid) return false;

  if (!defined('INVITE_SINGLE_USE') || !INVITE_SINGLE_USE) return true;

  // Check and mark as used via flat file with exclusive lock
  $file = INVITE_CODES_FILE;
  $dir  = dirname($file);
  if (!is_dir($dir)) @mkdir($dir, 0750, true);
  if (!file_exists($file)) file_put_contents($file, "<?php exit; ?>\n" . json_encode(['used' => []]));

  $fp = @fopen($file, 'r+');
  if (!$fp) return false; // Cannot acquire file handle → deny

  $result = false;
  if (flock($fp, LOCK_EX)) {
    $raw = stream_get_contents($fp);
    $jsonStr = substr($raw, 15) ?: '{}';
    $data = json_decode($jsonStr, true) ?? ['used' => []];
    if (!in_array($code, (array)($data['used'] ?? []), true)) {
      $data['used'][] = $code;
      rewind($fp);
      ftruncate($fp, 0);
      fwrite($fp, "<?php exit; ?>\n" . json_encode($data, JSON_PRETTY_PRINT));
      $result = true;
    }
    flock($fp, LOCK_UN);
  }
  fclose($fp);
  return $result;
}



/**
 * Sends a POST request to a CAPTCHA verification API and returns decoded JSON.
 * NOTE: SSL verification is always enabled for external CAPTCHA APIs regardless
 * of CWP_SSL_VERIFY, which only applies to the local CWP server connection.
 */
function captchaCurl(string $url, array $data): array
{
  $ch = curl_init($url);
  curl_setopt_array($ch, [
    CURLOPT_POST           => true,
    CURLOPT_POSTFIELDS     => http_build_query($data),
    CURLOPT_RETURNTRANSFER => true,
    CURLOPT_SSL_VERIFYPEER => true,  // Always enforce SSL for external CAPTCHA providers
    CURLOPT_SSL_VERIFYHOST => 2,     // Always enforce hostname verification
    CURLOPT_TIMEOUT        => 10,
  ]);
  $res = curl_exec($ch);
  curl_close($ch);
  return json_decode((string) $res, true) ?? [];
}

/**
 * Verifies an ALTCHA proof-of-work payload without any external API call.
 * Steps: decode base64-JSON → check algorithm → verify PoW hash → verify HMAC signature → check expiry.
 */
function verifyAltchaPayload(string $payload): bool
{
  if (!$payload)
    return false;
  $data = json_decode(base64_decode($payload), true);
  if (!is_array($data))
    return false;

  $alg = $data['algorithm'] ?? '';
  $challenge = $data['challenge'] ?? '';
  $salt = $data['salt'] ?? '';
  $number = (string) ($data['number'] ?? '');
  $signature = $data['signature'] ?? '';

  // Only SHA-256 is supported
  if ($alg !== 'SHA-256')
    return false;

  // Check expiry embedded in salt params (e.g. "abc123?expires=1234567890")
  $query = parse_url($salt, PHP_URL_QUERY) ?? '';
  parse_str($query, $saltParams);
  if (isset($saltParams['expires']) && time() > (int) $saltParams['expires'])
    return false;

  // Verify Proof-of-Work: hash(salt + number) must equal challenge
  if (hash('sha256', $salt . $number) !== $challenge)
    return false;

  // Verify HMAC signature: prevents crafted challenges
  $expected = hash_hmac('sha256', $challenge, ALTCHA_HMAC_KEY);
  return hash_equals($expected, $signature);
}

/**
 * Dispatches to the configured CAPTCHA provider and returns true on success.
 */
function verifyCaptcha(): bool
{
  $provider = CAPTCHA_PROVIDER;
  if ($provider === 'none')
    return true;

  if ($provider === 'hcaptcha') {
    $token = $_POST['h-captcha-response'] ?? '';
    if (!$token)
      return false;
    $r = captchaCurl('https://api.hcaptcha.com/siteverify', [
      'secret' => HCAPTCHA_SECRET_KEY,
      'response' => $token,
      'remoteip' => $_SERVER['REMOTE_ADDR'] ?? '',
    ]);
    return ($r['success'] ?? false) === true;
  }

  if ($provider === 'recaptcha') {
    $token = $_POST['g-recaptcha-response'] ?? '';
    if (!$token)
      return false;
    $r = captchaCurl('https://www.google.com/recaptcha/api/siteverify', [
      'secret' => RECAPTCHA_SECRET_KEY,
      'response' => $token,
      'remoteip' => $_SERVER['REMOTE_ADDR'] ?? '',
    ]);
    return ($r['success'] ?? false) === true;
  }

  if ($provider === 'altcha') {
    return verifyAltchaPayload($_POST['altcha'] ?? '');
  }

  if ($provider === 'turnstile') {
    $token = $_POST['cf-turnstile-response'] ?? '';
    if (!$token)
      return false;
    $r = captchaCurl('https://challenges.cloudflare.com/turnstile/v0/siteverify', [
      'secret' => TURNSTILE_SECRET_KEY,
      'response' => $token,
      'remoteip' => $_SERVER['REMOTE_ADDR'] ?? '',
    ]);
    return ($r['success'] ?? false) === true;
  }

  if ($provider === 'mtcaptcha') {
    $token = $_POST['mtcaptcha-verifiedtoken'] ?? '';
    if (!$token)
      return false;
    // MTCaptcha uses GET for verification
    $url = 'https://service.mtcaptcha.com/mtcv1/api/checktoken'
      . '?privatekey=' . urlencode(MTCAPTCHA_PRIVATE_KEY)
      . '&token=' . urlencode($token);
    $ch = curl_init($url);
    curl_setopt_array($ch, [
      CURLOPT_RETURNTRANSFER => true,
      CURLOPT_SSL_VERIFYPEER => true,  // Always enforce SSL for external CAPTCHA providers
      CURLOPT_SSL_VERIFYHOST => 2,     // Always enforce hostname verification
      CURLOPT_TIMEOUT        => 10,
    ]);
    $res = curl_exec($ch);
    $errno = curl_errno($ch);
    curl_close($ch);
    if ($errno || !$res)
      return false;
    $parsed = json_decode($res, true);
    return ($parsed['success'] ?? false) === true;
  }

  return false;
}

// ── Process Form ───────────────────────────────────────────────────────────
$result = null;
if ($rateLimited && $_SERVER['REQUEST_METHOD'] !== 'POST') {
  $result = ['success' => false, 'message' => 'Too many registration attempts. Please wait a few minutes before trying again.'];
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
  // Honeypot check
  if (!empty($_POST['website_hp'])) {
    // Silently drop bot registration but pretend it succeeded
    $result = ['success' => true, 'message' => 'Account successfully created!'];
  } elseif (!hash_equals($csrf, $_POST['csrf_token'] ?? '')) {
    $result = ['success' => false, 'message' => 'Invalid security token. Please refresh the page.'];
  } elseif ($rateLimited) {
    $result = ['success' => false, 'message' => 'Too many registrations. Please wait a few minutes.'];
  } elseif (CAPTCHA_PROVIDER !== 'none' && !verifyCaptcha()) {
    $result = ['success' => false, 'message' => 'CAPTCHA verification failed. Please try again.'];
  } else {
    $username = strtolower(trim($_POST['username'] ?? ''));
    $email = filter_var(trim($_POST['email'] ?? ''), FILTER_VALIDATE_EMAIL);
    $domain = trim($_POST['domain'] ?? '');
    $passwd = $_POST['passwd'] ?? '';
    $passwd2 = $_POST['passwd2'] ?? '';
    $emailDomain = $email ? substr(strrchr($email, "@"), 1) : '';

    // Reserved Names Check
    $isReservedDomain = false;
    if (!empty($domain)) {
      $lowerDomain = strtolower($domain);
      $blockSub = defined('BLOCK_RESERVED_SUBDOMAINS') && BLOCK_RESERVED_SUBDOMAINS;
      foreach (RESERVED_DOMAINS as $rd) {
        $lowerRd = strtolower($rd);
        if ($lowerDomain === $lowerRd) {
          $isReservedDomain = true;
          break;
        }
        if ($blockSub && str_ends_with($lowerDomain, '.' . $lowerRd)) {
          $isReservedDomain = true;
          break;
        }
      }
    }

    if (MAINTENANCE_MODE) {
      $result = ['success' => false, 'message' => 'Registrations are currently paused.'];
      auditLog($username ?? '', $email ?: '', $domain ?? '', 'fail', 'maintenance_mode');
    } elseif ((!empty(TOS_URL) || !empty(PRIVACY_URL)) && empty($_POST['tos_agree'])) {
      $result = ['success' => false, 'message' => 'You must agree to the Terms of Service and Privacy Policy.'];
      auditLog($username ?? '', $email ?: '', $domain ?? '', 'fail', 'tos_not_agreed');
    } elseif (INVITE_ONLY_MODE && !validateInviteCode($_POST['invite_code'] ?? '')) {
      $result = ['success' => false, 'message' => 'invite_invalid'];
      auditLog($username ?? '', $email ?: '', $domain ?? '', 'fail', 'invite_invalid');
    } elseif (!preg_match('/^[a-z]{6,8}$/', $username)) {
      $result = ['success' => false, 'message' => 'Username must be 6-8 lowercase letters only (a-z, no digits or special characters). This is a CWP requirement.'];
      auditLog($username, $email ?: '', $domain ?? '', 'fail', 'username_invalid');
    } elseif (in_array(strtolower($username), RESERVED_USERNAMES)) {
      $result = ['success' => false, 'message' => 'This username is reserved and cannot be registered.'];
      auditLog($username, $email ?: '', $domain ?? '', 'fail', 'username_reserved');
    } elseif (!$email) {
      $result = ['success' => false, 'message' => 'Please enter a valid email address.'];
      auditLog($username, '', $domain ?? '', 'fail', 'email_invalid');
    } elseif ($emailDomain && in_array(strtolower($emailDomain), BLOCKED_EMAIL_DOMAINS)) {
      $result = ['success' => false, 'message' => 'This email provider is not allowed. Please use a valid email address.'];
      auditLog($username, $email, $domain ?? '', 'fail', 'email_domain_blocked');
    } elseif ($emailDomain && !checkEmailMx($emailDomain)) {
      $result = ['success' => false, 'message' => 'email_mx_invalid'];
      auditLog($username, $email, $domain ?? '', 'fail', 'email_mx_no_records');
    } elseif (empty($domain) || !filter_var($domain, FILTER_VALIDATE_DOMAIN, FILTER_FLAG_HOSTNAME) || strpos($domain, '.') === false) {
      $result = ['success' => false, 'message' => 'Please enter a valid domain (e.g. example.com).'];
      auditLog($username, $email, $domain ?? '', 'fail', 'domain_invalid');
    } elseif ($isReservedDomain) {
      $result = ['success' => false, 'message' => 'This domain is reserved and cannot be registered.'];
      auditLog($username, $email, $domain, 'fail', 'domain_reserved');
    } elseif (strlen($passwd) < PASSWD_MIN_LENGTH) {
      $result = ['success' => false, 'message' => 'Password must be at least ' . PASSWD_MIN_LENGTH . ' characters long.'];
      auditLog($username, $email, $domain, 'fail', 'password_too_short');
    } elseif (PASSWD_REQUIRE_COMPLEXITY && (!preg_match('/[A-Z]/', $passwd) || !preg_match('/[a-z]/', $passwd) || !preg_match('/[0-9]/', $passwd))) {
      $result = ['success' => false, 'message' => 'Password must contain at least one uppercase letter, one lowercase letter, and one number.'];
      auditLog($username, $email, $domain, 'fail', 'password_complexity');
    } elseif ($passwd !== $passwd2) {
      $result = ['success' => false, 'message' => 'Passwords do not match.'];
      auditLog($username, $email, $domain, 'fail', 'password_mismatch');
    } else {
      // Allow up to 120 seconds for slow CWP server responses
      @set_time_limit(120);

      // Release PHP session lock so session file is not locked during long CWP cURL request
      if (session_status() === PHP_SESSION_ACTIVE) {
        session_write_close();
      }

      $result = cwpCreateUser([
        'user'   => $username,
        'email'  => $email,
        'domain' => $domain,
        'pass'   => $passwd,
      ]);

      auditLog($username, $email, $domain, $result['success'] ? 'success' : 'fail', $result['success'] ? '' : 'cwp_api_error');
      if ($result['success']) {
        if (WEBHOOK_ENABLED && !empty(WEBHOOK_URL)) {
          $payload = json_encode(['content' => "🔔 **New Registration**\nUser: `{$username}`\nDomain: `{$domain}`\nEmail: `{$email}`"]);
          $ch = curl_init(WEBHOOK_URL);
          curl_setopt($ch, CURLOPT_HTTPHEADER, ['Content-Type: application/json']);
          curl_setopt($ch, CURLOPT_POST, 1);
          curl_setopt($ch, CURLOPT_POSTFIELDS, $payload);
          curl_setopt($ch, CURLOPT_RETURNTRANSFER, true);
          curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, true);  // Enforce SSL for webhook
          curl_setopt($ch, CURLOPT_SSL_VERIFYHOST, 2);     // Enforce hostname verification
          curl_setopt($ch, CURLOPT_TIMEOUT, 3);
          curl_exec($ch);
          curl_close($ch);
        }

        if (!empty(ADMIN_EMAIL)) {
          $subject = "New Registration: $username";
          $msg = "A new user has registered.\n\nUsername: $username\nDomain: $domain\nEmail: $email\nDate: " . date('Y-m-d H:i:s') . "\nIP: " . ($_SERVER['REMOTE_ADDR'] ?? 'Unknown');
          $rawHost = $_SERVER['HTTP_HOST'] ?? 'localhost';
          $host = preg_replace('/[^a-zA-Z0-9\.\-]/', '', $rawHost) ?: 'localhost';
          // Strip newlines to prevent email header injection
          $safeEmail = str_replace(["", "\n"], '', filter_var($email, FILTER_SANITIZE_EMAIL));
          $headers = "From: no-reply@" . $host . "\r\n" .
            "Reply-To: " . $safeEmail . "\r\n" .
            "X-Mailer: PHP/" . phpversion();
          @mail(ADMIN_EMAIL, $subject, $msg, $headers);
        }

        // ── Demo Mode: Track account for scheduled deletion ─────────────────
        if (defined('DEMO_MODE') && DEMO_MODE) {
          $demoFile = defined('DEMO_ACCOUNTS_FILE') ? DEMO_ACCOUNTS_FILE : (__DIR__ . '/data/demo_accounts.json');
          $demoDir  = dirname($demoFile);
          if (!is_dir($demoDir)) { @mkdir($demoDir, 0750, true); }
          $accounts = [];
          if (is_file($demoFile)) {
            $raw = file_get_contents($demoFile);
            $accounts = json_decode($raw, true) ?: [];
          }
          $accounts[$username] = [
            'domain'      => $domain,
            'email'       => $email,
            'created_at'  => time(),
            'delete_after'=> time() + (defined('DEMO_LIFETIME_HOURS') ? (int)DEMO_LIFETIME_HOURS : 2) * 3600,
          ];
          file_put_contents($demoFile, json_encode($accounts, JSON_PRETTY_PRINT), LOCK_EX);
        }
      }
    }
  }

  // Re-open session if closed to safely update CSRF token on success
  if (session_status() !== PHP_SESSION_ACTIVE) {
    @session_start([
      'cookie_httponly' => true,
      'cookie_samesite' => 'Lax',
      'cookie_secure'   => $isHttps,
    ]);
  }

  if ($result && $result['success']) {
    // Regenerate CSRF token only on successful account creation
    $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
    $csrf = $_SESSION['csrf_token'];
  } else {
    // Keep existing CSRF token intact on form re-display / validation error
    $csrf = $_SESSION['csrf_token'] ?? $csrf;
  }
}

$now = date('j.n.Y, H:i');
?>
<!DOCTYPE html>
<html lang="en" data-theme="light">

<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title><?= SITE_TITLE ?></title>
  <meta name="description" content="Control Web Panel Account Registration" />
  <meta name="robots" content="noindex, nofollow, noarchive, nosnippet" />
  <meta name="googlebot" content="noindex, nofollow" />
  <link rel="icon" type="image/svg+xml"
    href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 42 42'%3E%3Crect width='42' height='42' rx='10' fill='%23b52526'/%3E%3Cpath d='M8 21L16 13L24 21L16 29L8 21Z' fill='%23ffffff'/%3E%3Cpath d='M18 21L26 13L34 21L26 29L18 21Z' fill='%23ffffff' opacity='.6'/%3E%3C/svg%3E" />
  <?php
  $fontProvider = defined('FONT_PROVIDER') ? FONT_PROVIDER : 'bunny';
  if ($fontProvider === 'bunny'): ?>
    <link rel="preconnect" href="https://fonts.bunny.net" />
    <link href="https://fonts.bunny.net/css?family=inter:300,400,500,600&amp;display=swap" rel="stylesheet" />
  <?php elseif ($fontProvider === 'google'): ?>
    <link rel="preconnect" href="https://fonts.googleapis.com" />
    <link href="https://fonts.googleapis.com/css2?family=Inter:wght@300;400;500;600&amp;display=swap" rel="stylesheet" />
  <?php endif; ?>
  <?php if (CAPTCHA_PROVIDER === 'hcaptcha'): ?>
    <script src="https://js.hcaptcha.com/1/api.js" async defer></script>
  <?php elseif (CAPTCHA_PROVIDER === 'recaptcha'): ?>
    <script src="https://www.google.com/recaptcha/api.js" async defer></script>
  <?php elseif (CAPTCHA_PROVIDER === 'altcha'): ?>
    <script type="module" src="https://cdn.jsdelivr.net/npm/altcha/dist/altcha.min.js"></script>
  <?php elseif (CAPTCHA_PROVIDER === 'turnstile'): ?>
    <script src="https://challenges.cloudflare.com/turnstile/v0/api.js" async defer></script>
  <?php elseif (CAPTCHA_PROVIDER === 'mtcaptcha'): ?>
    <script>
      var mtcaptchaConfig = { "sitekey": "<?= htmlspecialchars(MTCAPTCHA_SITE_KEY) ?>" };
      (function () {
        var mt_service = document.createElement('script');
        mt_service.async = true;
        mt_service.src = 'https://service.mtcaptcha.com/mtcv1/client/mtcaptcha.min.js';
        (document.getElementsByTagName('head')[0] || document.getElementsByTagName('body')[0]).appendChild(mt_service);
        var mt_service2 = document.createElement('script');
        mt_service2.async = true;
        mt_service2.src = 'https://service2.mtcaptcha.com/mtcv1/client/mtcaptcha2.min.js';
        (document.getElementsByTagName('head')[0] || document.getElementsByTagName('body')[0]).appendChild(mt_service2);
      })();
    </script>
  <?php endif; ?>
  <style>
    :root {
      --bg: #f4f5f7;
      --poly: transparent;
      --card: #ffffff;
      --card-b: #e2e8f0;
      --input-bg: #ffffff;
      --input-b: #cbd5e1;
      --input-bh: #1abc9c;
      --text: #1e293b;
      --sub: #64748b;
      --btn: #1abc9c;
      --btn-h: #16a085;
      --btn-text: #fff;
      --err-bg: rgba(220, 53, 69, .08);
      --err-b: rgba(220, 53, 69, .3);
      --err-text: #c0392b;
      --ok-bg: rgba(27, 163, 130, .08);
      --ok-b: rgba(27, 163, 130, .3);
      --ok-text: #1a8a44;
      --time: #64748b;
      --icon-btn: rgba(0, 0, 0, .06);
      --icon-bth: rgba(0, 0, 0, .12);
      --sb-track: rgba(0, 0, 0, .05);
      --sb-thumb: rgba(0, 0, 0, .25);
      --sb-thumb-h: rgba(0, 0, 0, .4);
    }

    

    *,
    *::before,
    *::after {
      box-sizing: border-box;
      margin: 0;
      padding: 0
    }

    * {
      scrollbar-width: thin;
      scrollbar-color: var(--sb-thumb) var(--sb-track)
    }

    ::-webkit-scrollbar {
      width: 8px;
      height: 8px
    }

    ::-webkit-scrollbar-track {
      background: var(--sb-track);
      border-radius: 4px
    }

    ::-webkit-scrollbar-thumb {
      background: var(--sb-thumb);
      border-radius: 4px;
      transition: background .2s
    }

    ::-webkit-scrollbar-thumb:hover {
      background: var(--sb-thumb-h)
    }


    body {
      font-family: 'Inter', sans-serif;
      background: var(--bg);
      color: var(--text);
      min-height: 100vh;
      display: flex;
      flex-direction: column;
      align-items: center;
      justify-content: center;
      transition: background .35s, color .35s;
      position: relative;
      overflow-x: hidden;
      overflow-y: auto;
    }
    
    .cwp-wrapper {
      display: flex;
      flex-direction: row;
      align-items: flex-start;
      justify-content: center;
      gap: 50px;
      width: 100%;
      max-width: 950px;
      margin: 0 auto;
      padding: 20px;
    }
    
    @media (max-width: 800px) {
      .cwp-wrapper { flex-direction: column; align-items: center; }
    }
    
    .cwp-left {
      flex: 1;
      max-width: 450px;
      text-align: left;
      padding-top: 20px;
    }
    
    .cwp-footer {
      position: fixed;
      bottom: 0; left: 0; right: 0;
      padding: 15px 40px;
      display: flex;
      justify-content: space-between;
      color: #777;
      font-size: 13px;
      border-top: 1px solid #e1e5eb;
      background: #f4f5f7;
    }
    .cwp-footer a { color: #337ab7; text-decoration: none; }


    /* Preloader */
    #preloader {
      position: fixed;
      top: 0;
      left: 0;
      width: 100%;
      height: 100%;
      background: var(--bg);
      z-index: 9999;
      display: grid;
      place-content: center;
      transition: opacity 0.5s ease, visibility 0.5s ease;
    }

    #preloader.hidden {
      opacity: 0;
      visibility: hidden;
    }

    #preloader-spinner {
      color: #1abc9c;
      display: inline-block;
      position: relative;
      width: 80px;
      height: 80px;
    }

    #preloader-spinner div {
      box-sizing: border-box;
      display: block;
      position: absolute;
      width: 96px;
      height: 96px;
      margin: 8px;
      border: 8px solid currentColor;
      border-radius: 50%;
      animation: lds-ring 1.2s cubic-bezier(0.5, 0, 0.5, 1) infinite;
      border-color: currentColor transparent transparent transparent;
    }

    #preloader-spinner div:nth-child(1) {
      animation-delay: -0.45s;
    }

    #preloader-spinner div:nth-child(2) {
      animation-delay: -0.3s;
    }

    #preloader-spinner div:nth-child(3) {
      animation-delay: -0.15s;
    }

    @keyframes lds-ring {
      0% {
        transform: rotate(0deg);
      }

      100% {
        transform: rotate(360deg);
      }
    }

    /* Polygon-Background */
    .bg-poly {
      position: fixed;
      inset: 0;
      z-index: 0;
      overflow: hidden;
      pointer-events: none;
    }

    .bg-poly svg {
      width: 100%;
      height: 100%;
      opacity: .45
    }

    [data-theme="light"] .bg-poly svg {
      opacity: .3
    }

    /* Top-Right Controls */
    .top-controls {
      position: fixed;
      top: 16px;
      right: 20px;
      display: flex;
      gap: 10px;
      align-items: center;
      z-index: 100;
    }

    .icon-btn {
      width: 36px;
      height: 36px;
      border-radius: 50%;
      background: var(--icon-btn);
      border: 1px solid var(--card-b);
      display: flex;
      align-items: center;
      justify-content: center;
      cursor: pointer;
      transition: background .2s;
      color: var(--text);
    }

    .icon-btn:hover {
      background: var(--icon-bth)
    }

    .icon-btn svg {
      width: 18px;
      height: 18px
    }

    /* Language Dropdown */
    .lang-dropdown-wrap {
      position: relative
    }

    .lang-btn {
      display: flex;
      align-items: center;
      gap: 6px;
      background: var(--icon-btn);
      border: 1px solid var(--card-b);
      border-radius: 18px;
      padding: 6px 14px;
      color: var(--text);
      font-family: inherit;
      font-size: .82rem;
      font-weight: 500;
      cursor: pointer;
      transition: background .2s;
    }

    .lang-btn:hover {
      background: var(--icon-bth)
    }

    .lang-btn svg {
      width: 15px;
      height: 15px;
      opacity: .85
    }

    .lang-dropdown {
      position: absolute;
      top: calc(100% + 6px);
      right: 0;
      background: var(--card);
      border: 1px solid var(--card-b);
      border-radius: 12px;
      padding: 6px;
      width: 170px;
      max-height: 260px;
      overflow-y: auto;
      box-shadow: 0 12px 32px rgba(0, 0, 0, .35);
      display: none;
      z-index: 200;
    }

    .lang-dropdown.show {
      display: block
    }

    .lang-item {
      display: flex;
      align-items: center;
      justify-content: space-between;
      width: 100%;
      padding: 7px 10px;
      border: none;
      background: transparent;
      color: var(--text);
      font-family: inherit;
      font-size: .82rem;
      border-radius: 6px;
      cursor: pointer;
      text-align: left;
      transition: background .15s;
    }

    .lang-item:hover {
      background: var(--input-bg)
    }

    .lang-item.active {
      color: var(--btn);
      font-weight: 600
    }

    /* Card */
    .card {
      position: relative;
      z-index: 1;
      background: var(--card);
      border: 1px solid var(--card-b);
      border-radius: 20px;
      padding: 40px 44px 36px;
      width: 100%;
      max-width: 480px;
      box-shadow: 0 24px 64px rgba(0, 0, 0, .4);
      transition: background .35s, border-color .35s, box-shadow .35s;
    }

    [data-theme="light"] .card {
      box-shadow: 0 12px 40px rgba(0, 0, 0, .15)
    }

    /* Logo */
    .logo {
      display: flex;
      align-items: center;
      gap: 12px;
      justify-content: center;
      margin-bottom: 28px
    }

    .logo-icon {
      width: 42px;
      height: 42px
    }

    .logo-text h1 {
      font-size: 1.45rem;
      font-weight: 600;
      letter-spacing: -.02em;
      color: var(--text)
    }

    .logo-text p {
      font-size: .72rem;
      letter-spacing: .22em;
      color: var(--sub);
      text-transform: uppercase;
      margin-top: 1px
    }

    /* Alert */
    .alert {
      border-radius: 10px;
      padding: 12px 14px;
      font-size: .85rem;
      margin-bottom: 20px;
      border: 1px solid;
      line-height: 1.5;
    }

    .alert-error {
      background: var(--err-bg);
      border-color: var(--err-b);
      color: var(--err-text)
    }

    .alert-success {
      background: var(--ok-bg);
      border-color: var(--ok-b);
      color: var(--ok-text)
    }

    .alert a {
      color: inherit;
      font-weight: 600
    }

    /* Form */
    .field {
      margin-bottom: 18px
    }

    label {
      display: block;
      font-size: .82rem;
      font-weight: 500;
      margin-bottom: 6px;
      color: var(--sub)
    }

    .input-wrap {
      position: relative
    }

    input[type=text],
    input[type=email],
    input[type=password] {
      width: 100%;
      background: var(--input-bg);
      border: 1px solid var(--input-b);
      border-radius: 8px;
      color: var(--text);
      font-family: inherit;
      font-size: .9rem;
      padding: 10px 14px;
      outline: none;
      transition: border-color .2s, background .2s;
    }

    input:focus {
      border-color: var(--input-bh)
    }

    input::placeholder {
      color: var(--sub);
      opacity: .7
    }

    .eye-btn {
      position: absolute;
      right: 12px;
      top: 50%;
      transform: translateY(-50%);
      background: none;
      border: none;
      cursor: pointer;
      color: var(--sub);
      display: flex;
      padding: 4px;
      transition: color .2s;
    }

    .eye-btn:hover {
      color: var(--text)
    }

    .eye-btn svg.hide-icon {
      display: none
    }

    .pw-field {
      padding-right: 42px !important
    }

    .copy-pw-btn {
      background: none;
      border: 1px solid var(--input-b);
      border-radius: 6px;
      cursor: pointer;
      color: var(--sub);
      font-size: 0.78rem;
      padding: 4px 10px;
      display: flex;
      align-items: center;
      gap: 5px;
      transition: all .2s;
      white-space: nowrap;
    }

    .copy-pw-btn:hover {
      color: var(--text);
      border-color: var(--btn)
    }

    .copy-pw-btn.copied {
      color: #2ecc71;
      border-color: #2ecc71
    }

    /* Row */
    .field-row {
      display: grid;
      grid-template-columns: 1fr 1fr;
      gap: 14px
    }

    /* Submit */
    .btn {
      width: 100%;
      padding: 11px;
      background: var(--btn);
      color: var(--btn-text);
      border: none;
      border-radius: 10px;
      font-family: inherit;
      font-size: .95rem;
      font-weight: 500;
      cursor: pointer;
      display: flex;
      align-items: center;
      justify-content: center;
      gap: 8px;
      transition: background .2s, transform .1s, opacity .2s;
      margin-top: 22px;
    }

    .btn:hover {
      background: var(--btn-h)
    }

    .btn:active {
      transform: scale(.98)
    }

    .btn:disabled {
      opacity: .6;
      cursor: not-allowed
    }

    .spinner {
      width: 18px;
      height: 18px;
      border: 2px solid rgba(255, 255, 255, .4);
      border-top-color: #fff;
      border-radius: 50%;
      animation: spin .7s linear infinite;
      display: none;
    }

    @keyframes spin {
      to {
        transform: rotate(360deg)
      }
    }

    /* Password Strength Meter */
    .pw-meter {
      margin-top: 10px;
    }

    .pw-meter-bar {
      height: 4px;
      background: var(--input-bg);
      border-radius: 2px;
      overflow: hidden;
      border: 1px solid var(--input-b);
    }

    .pw-meter-fill {
      height: 100%;
      width: 0%;
      transition: width 0.3s ease, background-color 0.3s ease;
    }

    .pw-meter-text {
      font-size: 0.75rem;
      margin-top: 4px;
      color: var(--sub);
      display: flex;
      justify-content: space-between;
    }

    /* Password Checklist */
    .pw-checklist {
      list-style: none;
      margin-top: 10px;
      padding: 0;
      display: grid;
      grid-template-columns: 1fr 1fr;
      gap: 6px 10px;
    }
    .pw-check-item {
      display: flex;
      align-items: center;
      gap: 5px;
      font-size: 0.74rem;
      color: var(--sub);
      transition: color 0.2s;
    }
    .pw-check-item .check-icon {
      width: 15px; height: 15px;
      border-radius: 50%;
      border: 1.5px solid var(--sub);
      display: flex; align-items: center; justify-content: center;
      flex-shrink: 0;
      transition: background 0.2s, border-color 0.2s;
      font-size: 0.65rem;
    }
    .pw-check-item.ok { color: var(--ok-text); }
    .pw-check-item.ok .check-icon {
      background: var(--ok-text);
      border-color: var(--ok-text);
      color: #fff;
    }

    /* HIBP Status */
    .hibp-status {
      font-size: 0.78rem;
      margin-top: 8px;
      padding: 6px 10px;
      border-radius: 6px;
      display: none;
    }
    .hibp-status.checking { display:block; color: var(--sub); }
    .hibp-status.warning  { display:block; color: var(--err-text); background: var(--err-bg); border: 1px solid var(--err-b); }
    .hibp-status.ok       { display:block; color: var(--ok-text); background: var(--ok-bg); border: 1px solid var(--ok-b); }


    .help-fab-wrap {
      position: fixed;
      bottom: 20px;
      left: 20px;
      z-index: 100;
    }

    .help-fab {
      display: flex;
      align-items: center;
      gap: 8px;
      background: var(--icon-btn);
      border: 1px solid var(--card-b);
      border-radius: 20px;
      padding: 8px 16px;
      color: var(--text);
      font-family: inherit;
      font-size: 0.85rem;
      font-weight: 500;
      cursor: pointer;
      transition: background 0.2s;
    }

    .help-fab:hover {
      background: var(--icon-bth);
    }

    .help-fab svg {
      color: var(--btn);
    }

    .help-menu {
      position: absolute;
      bottom: calc(100% + 10px);
      left: 0;
      background: var(--card);
      border: 1px solid var(--card-b);
      border-radius: 12px;
      padding: 6px;
      width: 180px;
      box-shadow: 0 12px 32px rgba(0, 0, 0, .35);
      display: none;
      flex-direction: column;
      z-index: 200;
    }

    .help-menu.show {
      display: flex;
      animation: fadeIn 0.2s ease-out;
    }

    .help-menu a {
      padding: 8px 12px;
      color: var(--text);
      text-decoration: none;
      font-size: 0.85rem;
      border-radius: 6px;
      transition: background 0.15s;
    }

    .help-menu a:hover {
      background: var(--input-bg);
    }

    /* Bottom time */
    .bottom-time {
      position: fixed;
      bottom: 18px;
      font-size: .78rem;
      color: var(--time);
      z-index: 1;
      transition: color .35s;
    }

    .login-link {
      text-align: center;
      margin-top: 16px;
      font-size: .82rem;
      color: var(--sub)
    }

    .login-link a {
      color: var(--btn);
      text-decoration: none;
      font-weight: 500
    }

    .login-link a:hover {
      text-decoration: underline
    }

    /* ALTCHA Widget Theming */
    altcha-widget {
      --altcha-color-border: var(--input-b);
      --altcha-color-border-focus: var(--input-bh);
      --altcha-color-background: var(--input-bg);
      --altcha-color-text: var(--text);
      --altcha-color-text-secondary: var(--sub);
      --altcha-border-radius: 8px;
      width: 100%;
      margin-top: 18px;
      display: block;
    }

    /* ── Cookie Banner ──────────────────────────────────────────────────────── */
    #cookieBanner {
      position: fixed;
      bottom: 0;
      left: 0;
      right: 0;
      z-index: 9998;
      background: rgba(255, 255, 255, 0.96);
      backdrop-filter: blur(16px);
      -webkit-backdrop-filter: blur(16px);
      border-top: 1px solid rgba(181, 37, 38, 0.25);
      padding: 16px 24px;
      display: flex;
      align-items: center;
      gap: 16px;
      flex-wrap: wrap;
      justify-content: space-between;
      transform: translateY(100%);
      transition: transform 0.4s cubic-bezier(0.16, 1, 0.3, 1);
    }

    #cookieBanner.visible {
      transform: translateY(0);
    }

    [data-theme="light"] #cookieBanner {
      background: rgba(255, 255, 255, 0.96);
      border-top: 1px solid rgba(27, 163, 130, 0.3);
    }

    #cookieBanner p {
      font-size: 0.83rem;
      color: var(--sub);
      line-height: 1.5;
      margin: 0;
      flex: 1;
      min-width: 200px;
    }

    #cookieAcceptBtn {
      background: var(--btn);
      color: #fff;
      border: none;
      border-radius: 8px;
      padding: 9px 22px;
      font-family: inherit;
      font-size: 0.85rem;
      font-weight: 600;
      cursor: pointer;
      transition: background 0.2s, transform 0.1s;
      white-space: nowrap;
      flex-shrink: 0;
    }

    #cookieAcceptBtn:hover {
      background: var(--btn-h);
    }

    #cookieAcceptBtn:active {
      transform: scale(0.97);
    }

    /* ── Accessibility Widget ───────────────────────────────────────────────── */
    #a11yWidget {
      position: fixed;
      bottom: 20px;
      right: 20px;
      z-index: 500;
      display: flex;
      flex-direction: column;
      align-items: flex-end;
      gap: 8px;
    }

    #a11yToggleBtn {
      width: 40px;
      height: 40px;
      border-radius: 50%;
      background: var(--btn);
      border: none;
      color: #fff;
      display: flex;
      align-items: center;
      justify-content: center;
      cursor: pointer;
      box-shadow: none;
      transition: background 0.2s, transform 0.2s;
    }

    #a11yToggleBtn:hover {
      background: var(--btn-h);
      transform: scale(1.08);
      box-shadow: none;
    }

    #a11yToggleBtn svg {
      width: 20px;
      height: 20px;
    }

    #a11yPanel {
      background: var(--card);
      border: 1px solid var(--card-b);
      border-radius: 14px;
      padding: 14px 16px;
      width: 210px;
      box-shadow: 0 16px 40px rgba(0, 0, 0, 0.35);
      display: none;
      flex-direction: column;
      gap: 10px;
      animation: fadeIn 0.2s ease-out;
    }

    #a11yPanel.open {
      display: flex;
    }

    #a11yPanel h4 {
      font-size: 0.78rem;
      font-weight: 600;
      color: var(--sub);
      text-transform: uppercase;
      letter-spacing: 0.1em;
      margin: 0 0 4px;
      border-bottom: 1px solid var(--card-b);
      padding-bottom: 8px;
    }

    .a11y-row {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 8px;
    }

    .a11y-label {
      font-size: 0.82rem;
      color: var(--text);
    }

    .a11y-controls {
      display: flex;
      align-items: center;
      gap: 6px;
    }

    .a11y-btn {
      width: 28px;
      height: 28px;
      border-radius: 6px;
      background: var(--input-bg);
      border: 1px solid var(--input-b);
      color: var(--text);
      font-size: 0.9rem;
      font-family: inherit;
      cursor: pointer;
      display: flex;
      align-items: center;
      justify-content: center;
      transition: background 0.15s;
    }

    .a11y-btn:hover {
      background: var(--icon-bth);
    }

    .a11y-toggle-switch {
      position: relative;
      width: 36px;
      height: 20px;
      cursor: pointer;
    }

    .a11y-toggle-switch input {
      opacity: 0;
      width: 0;
      height: 0;
      position: absolute;
    }

    .a11y-slider {
      position: absolute;
      inset: 0;
      background: var(--input-bg);
      border: 1px solid var(--input-b);
      border-radius: 10px;
      transition: background 0.2s;
    }

    .a11y-slider::before {
      content: '';
      position: absolute;
      width: 14px;
      height: 14px;
      left: 2px;
      top: 2px;
      background: var(--sub);
      border-radius: 50%;
      transition: transform 0.2s, background 0.2s;
    }

    .a11y-toggle-switch input:checked + .a11y-slider {
      background: var(--btn);
      border-color: var(--btn);
    }

    .a11y-toggle-switch input:checked + .a11y-slider::before {
      transform: translateX(16px);
      background: #fff;
    }

    #a11yFontSize {
      font-size: 0.78rem;
      color: var(--sub);
      min-width: 22px;
      text-align: center;
    }

    /* ── Right-to-Left (RTL) Layout Styles ─────────────────────────────────── */
    [dir="rtl"] {
      direction: rtl;
      text-align: right;
    }

    [dir="rtl"] input[type="text"],
    [dir="rtl"] input[type="email"],
    [dir="rtl"] input[type="password"] {
      text-align: right !important;
      direction: rtl !important;
    }

    [dir="rtl"] .cwp-left,
    [dir="rtl"] .logo-text {
      text-align: right !important;
    }

    [dir="rtl"] .top-controls {
      right: auto !important;
      left: 20px !important;
    }

    [dir="rtl"] .lang-dropdown {
      right: auto !important;
      left: 0 !important;
    }

    [dir="rtl"] .lang-item {
      text-align: right !important;
    }

    [dir="rtl"] .eye-btn {
      right: auto !important;
      left: 12px !important;
    }

    [dir="rtl"] .pw-field {
      padding-right: 14px !important;
      padding-left: 42px !important;
    }

    [dir="rtl"] .pw-meter-text {
      flex-direction: row-reverse;
    }

    [dir="rtl"] .pw-check-item {
      flex-direction: row;
    }

    [dir="rtl"] .help-fab-wrap {
      left: auto !important;
      right: 20px !important;
    }

    [dir="rtl"] .help-menu {
      left: auto !important;
      right: 0 !important;
    }

    [dir="rtl"] #a11yWidget {
      right: auto !important;
      left: 20px !important;
    }

    [dir="rtl"] #a11yMenu {
      right: auto !important;
      left: 0 !important;
    }

    [dir="rtl"] #cookieBanner {
      text-align: right !important;
    }

    [dir="rtl"] .field-row {
      direction: rtl;
    }

    [dir="rtl"] .cwp-footer {
      flex-direction: row-reverse;
    }
  </style>
</head>

<body>

  <!-- Preloader -->
  <div id="preloader">
    <div id="preloader-spinner">
      <div></div>
      <div></div>
      <div></div>
    </div>
  </div>

  <!-- Polygon Background -->
  <div class="bg-poly" aria-hidden="true" style="display:none;">
    <svg viewBox="0 0 1440 900" xmlns="http://www.w3.org/2000/svg" preserveAspectRatio="xMidYMid slice">
      <defs>
        <linearGradient id="g1" x1="0%" y1="0%" x2="100%" y2="100%">
          <stop offset="0%" stop-color="#1a2744" />
          <stop offset="100%" stop-color="#0a0f1e" />
        </linearGradient>
      </defs>
      <polygon points="0,0 480,0 240,300" fill="#1a2744" opacity=".6" />
      <polygon points="480,0 960,0 720,240" fill="#162038" opacity=".5" />
      <polygon points="960,0 1440,0 1200,200" fill="#0d1525" opacity=".7" />
      <polygon points="0,300 240,300 0,600" fill="#111a2e" opacity=".5" />
      <polygon points="240,300 600,150 480,450" fill="#1c2940" opacity=".4" />
      <polygon points="600,150 960,0 720,240" fill="#162038" opacity=".4" />
      <polygon points="1200,200 1440,0 1440,400" fill="#0e1826" opacity=".6" />
      <polygon points="0,600 0,900 300,900" fill="#141f33" opacity=".5" />
      <polygon points="300,900 600,700 900,900" fill="#0d1828" opacity=".4" />
      <polygon points="900,900 1440,700 1440,900" fill="#111c30" opacity=".6" />
      <polygon points="600,700 900,500 1200,700" fill="#172240" opacity=".35" />
      <polygon points="0,600 300,900 600,700 480,450" fill="#0f1a2e" opacity=".3" />
      <polygon points="1200,200 1440,400 1200,700 900,500" fill="#0c1622" opacity=".4" />
    </svg>
  </div>

  <!-- Theme Toggle & Language Selector -->
  
  </div>

  <!-- CWP Wrapper -->
  <div class="cwp-wrapper">
    <!-- Left Column -->
    <div class="cwp-left">
      <div class="logo" style="justify-content: flex-start; margin-bottom: 25px; gap: 15px;">
        <svg class="logo-icon" viewBox="0 0 42 42" fill="none" xmlns="http://www.w3.org/2000/svg" style="width:65px; height:65px; flex-shrink:0;">
          <rect width="42" height="42" rx="10" fill="#b52526" opacity=".15" />
          <path d="M8 21L16 13L24 21L16 29L8 21Z" fill="#b52526" />
          <path d="M18 21L26 13L34 21L26 29L18 21Z" fill="#b52526" opacity=".6" />
        </svg>
        <div class="logo-text" style="text-align: left;">
          <h1 style="color:#1e293b; font-size: 1.8rem; margin:0; line-height: 1.1; display:flex; align-items:center;">
             <span style="color:#b52526; font-weight:800; font-size:2rem; margin-right:4px;">CWP</span> <span style="font-style:italic;">Control</span>
          </h1>
          <p style="margin:0; font-weight:700; font-size:0.85rem; letter-spacing:3px; background:#4a6b8c; color:#fff; display:inline-block; padding:1px 6px; border-radius:2px; margin-top:2px;">WEB PANEL</p>
        </div>
      </div>
      <p style="color:#666; font-size:14px; line-height:1.6; margin-bottom:15px;" data-i18n="welcome_desc">
        Welcome to the web hosting control panel. Log in to your account to manage your websites, files, databases, emails, and many other services.
      </p>
      <p style="color:#666; font-size:14px; line-height:1.6;" data-i18n="welcome_subdesc">
        Domains, emails, and redirects can be configured here.
      </p>
    </div>

  <!-- Card (Right Column) -->
  <div class="card" style="margin:0; width: 100%; max-width: 400px; box-shadow: 0 1px 3px rgba(0,0,0,0.1); border: 1px solid var(--card-b); border-radius: 2px;">

    <?php if (MAINTENANCE_MODE): ?>
      <div style="text-align:center; padding: 40px 10px 20px;">
        <svg width="64" height="64" viewBox="0 0 24 24" fill="none" stroke="var(--sub)" stroke-width="2"
          stroke-linecap="round" stroke-linejoin="round" style="margin-bottom:20px; display:inline-block;">
          <path
            d="M14.7 6.3a1 1 0 0 0 0 1.4l1.6 1.6a1 1 0 0 0 1.4 0l3.77-3.77a6 6 0 0 1-7.94 7.94l-6.91 6.91a2.12 2.12 0 0 1-3-3l6.91-6.91a6 6 0 0 1 7.94-7.94l-3.76 3.76z">
          </path>
        </svg>
        <h2 style="margin-bottom:12px; font-weight:600; font-size:1.5rem; color:var(--text);"
          data-i18n="maintenance_heading">Maintenance Mode</h2>
        <p style="color:var(--sub); margin-bottom:20px; font-size: 1rem; line-height:1.5;" data-i18n="maintenance_text">
          New registrations are currently paused for maintenance. Please check back later.
        </p>
      </div>
    <?php elseif ($result && $result['success']): ?>
      <div style="text-align:center; padding: 30px 10px 10px; animation: fadeIn 0.4s ease-out;">
        <svg width="72" height="72" viewBox="0 0 24 24" fill="none" stroke="var(--ok-text)" stroke-width="2"
          stroke-linecap="round" stroke-linejoin="round" style="margin-bottom:20px; display:inline-block;">
          <path d="M22 11.08V12a10 10 0 1 1-5.93-9.14"></path>
          <polyline points="22 4 12 14.01 9 11.01"></polyline>
        </svg>
        <h2 style="margin-bottom:12px; font-weight:600; font-size:1.6rem; color:var(--text);" data-i18n="success_heading">
          Account Created!</h2>
        <p style="color:var(--sub); margin-bottom:15px; font-size: 1rem; line-height:1.5;">
          <?= htmlspecialchars($result['message']) ?>
        </p>
        <div
          style="background: rgba(46, 204, 113, 0.1); border: 1px solid rgba(46, 204, 113, 0.3); border-radius: 8px; padding: 12px; margin-bottom: <?= (defined('DEMO_MODE') && DEMO_MODE) ? '15' : '25' ?>px;">
          <p style="color: var(--ok-text); font-size: 0.85rem; margin: 0; line-height: 1.4;" data-i18n="setup_2fa">
            We recommend enabling Two-Factor Authentication (2FA) in the panel.
          </p>
        </div>
        <?php if (defined('DEMO_MODE') && DEMO_MODE): ?>
        <p style="background:rgba(255,108,47,0.12); border:1px solid rgba(255,108,47,0.4); border-radius:10px; padding:12px 16px; margin-bottom:25px; font-size:0.9rem; line-height:1.5; color:var(--text);"
          data-i18n-demo-hours="<?= (int)(defined('DEMO_LIFETIME_HOURS') ? DEMO_LIFETIME_HOURS : 2) ?>"
          data-i18n="demo_notice">
          ⏱ This is a demo account and will be automatically deleted after <?= (int)(defined('DEMO_LIFETIME_HOURS') ? DEMO_LIFETIME_HOURS : 2) ?> hour(s).
        </p>
        <?php endif; ?>
        <a href="<?= htmlspecialchars(PANEL_URL) ?>" class="btn"
          style="text-decoration:none; display:inline-flex; width:auto; padding:0 32px;" data-i18n="to_login">To Login</a>
      </div>
    <?php else: ?>
      <?php if ($result && !$result['success']): ?>
        <div class="alert alert-error">
          <?= htmlspecialchars($result['message']) ?>
        </div>
      <?php endif; ?>

      <form method="POST" action="" id="regForm" novalidate autocomplete="off">
        <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($csrf) ?>" />
        <input type="text" name="website_hp" style="display:none" tabindex="-1" autocomplete="off">

        <div class="field">
          <label for="username" data-i18n="username">Username</label>
          <input type="text" id="username" name="username" data-i18n-ph="username_ph" placeholder="6–8 chars, a-z only"
            value="<?= htmlspecialchars($_POST['username'] ?? '') ?>" maxlength="8" autocomplete="username" required>
        </div>

        <div class="field">
          <label for="email" data-i18n="email">Email Address</label>
          <input type="email" id="email" name="email" data-i18n-ph="email_ph" placeholder="user@example.com"
            value="<?= htmlspecialchars($_POST['email'] ?? '') ?>" autocomplete="email" required>
          <div id="emailSuggestion" style="display:none; font-size: 0.85rem; margin-top: 6px; color: var(--sub);">
            <span data-i18n="did_you_mean">Did you mean</span> <a href="#" id="emailSuggestionLink"
              style="color: var(--btn); text-decoration: none; font-weight: 500;"></a>?
          </div>
        </div>

        <div class="field">
          <label for="domain" data-i18n="domain">Domain</label>
          <input type="text" id="domain" name="domain" data-i18n-ph="domain_ph" placeholder="example.com"
            value="<?= htmlspecialchars($_POST['domain'] ?? '') ?>" autocomplete="off" required>
        </div>

        <div class="field-row">
          <div class="field" style="margin-bottom:0">
            <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:6px;">
              <label for="passwd" data-i18n="password" style="margin-bottom:0;">Password</label>
              <button type="button" id="generatePwBtn"
                style="background:none; border:none; cursor:pointer; color:var(--btn); font-size:0.75rem; display:flex; align-items:center; gap:4px; padding:0;">
                <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"
                  stroke-linecap="round" stroke-linejoin="round">
                  <path d="M13 2L3 14h9l-1 8 10-12h-9l1-8z" />
                </svg>
                <span data-i18n="generate">Generate</span>
              </button>
            </div>
            <div class="input-wrap">
              <input type="password" id="passwd" name="passwd" class="pw-field" data-i18n-ph="password_ph"
                placeholder="Min. <?= PASSWD_MIN_LENGTH ?> chars" autocomplete="new-password" required>
              <button type="button" class="eye-btn" data-target="passwd" aria-label="Show password">
                <!-- Eye open (default: password hidden) -->
                <svg class="show-icon" xmlns="http://www.w3.org/2000/svg" width="18" height="18" fill="none"
                  viewBox="0 0 24 24" stroke="currentColor" stroke-width="2">
                  <path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z" />
                  <circle cx="12" cy="12" r="3" />
                </svg>
                <!-- Eye closed (shown when password is visible) -->
                <svg class="hide-icon" xmlns="http://www.w3.org/2000/svg" width="18" height="18" fill="none"
                  viewBox="0 0 24 24" stroke="currentColor" stroke-width="2" style="display:none">
                  <path
                    d="M17.94 17.94A10.07 10.07 0 0 1 12 20c-7 0-11-8-11-8a18.45 18.45 0 0 1 5.06-5.94M9.9 4.24A9.12 9.12 0 0 1 12 4c7 0 11 8 11 8a18.5 18.5 0 0 1-2.16 3.19m-6.72-1.07a3 3 0 1 1-4.24-4.24" />
                  <line x1="1" y1="1" x2="23" y2="23" />
                </svg>
              </button>
            </div>
          </div>
          <div class="field" style="margin-bottom:0">
            <label for="passwd2" data-i18n="confirm">Confirm</label>
            <div class="input-wrap">
              <input type="password" id="passwd2" name="passwd2" class="pw-field" data-i18n-ph="confirm_ph"
                placeholder="Repeat" autocomplete="new-password" required>
              <button type="button" class="eye-btn" data-target="passwd2" aria-label="Show password">
                <svg class="show-icon" xmlns="http://www.w3.org/2000/svg" width="18" height="18" fill="none"
                  viewBox="0 0 24 24" stroke="currentColor" stroke-width="2">
                  <path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z" />
                  <circle cx="12" cy="12" r="3" />
                </svg>
                <svg class="hide-icon" xmlns="http://www.w3.org/2000/svg" width="18" height="18" fill="none"
                  viewBox="0 0 24 24" stroke="currentColor" stroke-width="2" style="display:none">
                  <path
                    d="M17.94 17.94A10.07 10.07 0 0 1 12 20c-7 0-11-8-11-8a18.45 18.45 0 0 1 5.06-5.94M9.9 4.24A9.12 9.12 0 0 1 12 4c7 0 11 8 11 8a18.5 18.5 0 0 1-2.16 3.19m-6.72-1.07a3 3 0 1 1-4.24-4.24" />
                  <line x1="1" y1="1" x2="23" y2="23" />
                </svg>
              </button>
            </div>
          </div>
        </div>

        <div class="pw-meter" id="pwMeter">
          <div class="pw-meter-bar">
            <div class="pw-meter-fill" id="pwMeterFill"></div>
          </div>
          <div class="pw-meter-text">
            <span id="pwHint" data-i18n="pw_hint">A-Z, a-z, 0-9</span>
            <div style="display:flex; align-items:center; gap:10px;">
              <span id="pwMeterText"></span>
              <button type="button" id="copyPwBtn" class="copy-pw-btn" style="display:none;" title="Copy password">
                <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"
                  stroke-linecap="round" stroke-linejoin="round">
                  <rect x="9" y="9" width="13" height="13" rx="2" ry="2"></rect>
                  <path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"></path>
                </svg>
                <span id="copyPwLabel" data-i18n="copy_pw">Copy</span>
              </button>
            </div>
          </div>
        </div>

        <?php if (defined('PASSWD_SHOW_CHECKLIST') && PASSWD_SHOW_CHECKLIST): ?>
        <ul class="pw-checklist" id="pwChecklist"
            data-min="<?= PASSWD_MIN_LENGTH ?>"
            data-complexity="<?= PASSWD_REQUIRE_COMPLEXITY ? '1' : '0' ?>">
          <li class="pw-check-item" id="chk-length">
            <span class="check-icon">✓</span>
            <span data-i18n-min="pw_req_length">At least <?= PASSWD_MIN_LENGTH ?> characters</span>
          </li>
          <?php if (PASSWD_REQUIRE_COMPLEXITY): ?>
          <li class="pw-check-item" id="chk-upper">
            <span class="check-icon">✓</span>
            <span data-i18n="pw_req_upper">One uppercase letter (A-Z)</span>
          </li>
          <li class="pw-check-item" id="chk-lower">
            <span class="check-icon">✓</span>
            <span data-i18n="pw_req_lower">One lowercase letter (a-z)</span>
          </li>
          <li class="pw-check-item" id="chk-number">
            <span class="check-icon">✓</span>
            <span data-i18n="pw_req_number">One number (0-9)</span>
          </li>
          <?php endif; ?>
        </ul>
        <?php endif; ?>

        <?php if (defined('ENABLE_HIBP_CHECK') && ENABLE_HIBP_CHECK): ?>
        <div class="hibp-status" id="hibpStatus"></div>
        <?php endif; ?>

        <?php if (defined('INVITE_ONLY_MODE') && INVITE_ONLY_MODE): ?>
          <div class="field">
            <label for="invite_code" data-i18n="invite_code">Invitation Code</label>
            <input type="text" id="invite_code" name="invite_code"
                   data-i18n-ph="invite_code_ph" placeholder="Enter your invite code"
                   maxlength="32" autocomplete="off" spellcheck="false"
                   style="text-transform:uppercase; letter-spacing:0.05em;">
          </div>
        <?php endif; ?>

        <div class="field" style="display: flex; align-items: center; justify-content: space-between; margin-top: 20px; margin-bottom: 20px;">
          <label style="margin:0; font-weight: 500; font-size: 0.9rem;" data-i18n="language">Language</label>
          <div class="lang-dropdown-wrap" id="langWrap" style="position:relative; width: 60%;">
            <button type="button" class="lang-btn" id="langBtn" aria-label="Select language" aria-expanded="false" style="width: 100%; display:flex; justify-content: space-between; align-items:center; background: #fff; border: 1px solid #cbd5e1; border-radius: 4px; padding: 8px 12px; color: #333; cursor:pointer;">
              <span id="currentLangLabel">English</span>
              <svg width="16" height="16" fill="none" stroke="currentColor" stroke-width="2" viewBox="0 0 24 24"><path d="M6 9l6 6 6-6"></path></svg>
            </button>
            <div class="lang-dropdown" id="langDropdown" role="menu" style="width: 100%; top: 100%; right: 0; position:absolute; background:#fff; border:1px solid #cbd5e1; border-radius:4px; margin-top:4px; box-shadow:0 4px 6px rgba(0,0,0,0.1); z-index:100; max-height:200px; overflow-y:auto;"></div>
          </div>
        </div>

        <?php if (!empty(TOS_URL) || !empty(PRIVACY_URL)): ?>
          <div class="field" style="margin-top: 15px; display: flex; align-items: flex-start; gap: 8px;">
            <input type="checkbox" id="tos_agree" name="tos_agree" value="1" required
              style="margin-top: 3px; cursor: pointer; width: auto;">
            <label for="tos_agree"
              style="font-size: 0.85rem; color: var(--sub); line-height: 1.4; font-weight: normal; cursor: pointer;">
              <span data-i18n="tos_prefix">I agree to the</span>
              <?php if (!empty(TOS_URL)): ?>
                <a href="<?= htmlspecialchars(TOS_URL) ?>" target="_blank" data-i18n="tos_link"
                  style="color: var(--btn);">Terms of Service</a>
              <?php endif; ?>
              <?php if (!empty(TOS_URL) && !empty(PRIVACY_URL)): ?>
                <span data-i18n="tos_and">and</span>
              <?php endif; ?>
              <?php if (!empty(PRIVACY_URL)): ?>
                <a href="<?= htmlspecialchars(PRIVACY_URL) ?>" target="_blank" data-i18n="privacy_link"
                  style="color: var(--btn);">Privacy Policy</a>
              <?php endif; ?>
            </label>
          </div>
        <?php endif; ?>

        <div class="captcha-wrapper" style="margin-top: 18px; display: flex; justify-content: center; width: 100%;">
          <?php if (CAPTCHA_PROVIDER === 'hcaptcha'): ?>
            <div class="h-captcha" data-sitekey="<?= htmlspecialchars(HCAPTCHA_SITE_KEY) ?>"></div>
          <?php elseif (CAPTCHA_PROVIDER === 'recaptcha'): ?>
            <div class="g-recaptcha" data-sitekey="<?= htmlspecialchars(RECAPTCHA_SITE_KEY) ?>"></div>
          <?php elseif (CAPTCHA_PROVIDER === 'altcha'): ?>
            <altcha-widget challengeurl="altcha-challenge.php"></altcha-widget>
          <?php elseif (CAPTCHA_PROVIDER === 'turnstile'): ?>
            <div class="cf-turnstile" data-sitekey="<?= htmlspecialchars(TURNSTILE_SITE_KEY) ?>"
              <?= $rateLimited ? 'data-execution="execute"' : '' ?>></div>
          <?php elseif (CAPTCHA_PROVIDER === 'mtcaptcha'): ?>
            <div class="mtcaptcha"></div>
          <?php endif; ?>
        </div>

        <button type="submit" class="btn" id="submitBtn" <?= $rateLimited ? 'disabled' : '' ?>>
          <div class="spinner" id="spinner"></div>
          <span id="submitLabel" data-i18n="register">Register</span>
        </button>
      </form>

      <p class="login-link">
        <span data-i18n="already_registered">Already registered?</span> <a href="<?= htmlspecialchars(PANEL_URL) ?>"
          target="_blank" data-i18n="to_login">To Login</a>
      </p>
    <?php endif; ?>
  </div>
  </div> <!-- Close cwp-wrapper -->

  

  <div class="bottom-time" id="clock" style="display:none;"><?= htmlspecialchars($now) ?></div>

  <?php if (defined('COOKIE_BANNER_ENABLED') && COOKIE_BANNER_ENABLED): ?>
  <!-- Cookie Consent Banner -->
  <div id="cookieBanner" role="dialog" aria-label="Cookie consent" aria-live="polite">
    <p id="cookieBannerText" data-i18n="cookie_text"><?= htmlspecialchars(COOKIE_BANNER_TEXT) ?></p>
    <button id="cookieAcceptBtn" type="button" data-i18n="cookie_accept"><?= htmlspecialchars(COOKIE_BANNER_BTN) ?></button>
  </div>
  <?php endif; ?>

  <?php if (defined('ACCESSIBILITY_WIDGET_ENABLED') && ACCESSIBILITY_WIDGET_ENABLED): ?>
  <!-- Accessibility Widget -->
  <div id="a11yWidget" role="complementary" aria-label="Accessibility tools">
    <div id="a11yPanel" role="region" aria-label="Accessibility options">
      <h4 data-i18n="a11y_title">Accessibility</h4>
      <div class="a11y-row">
        <span class="a11y-label" data-i18n="a11y_font_size">Font Size</span>
        <div class="a11y-controls">
          <button class="a11y-btn" id="a11yFontDec" aria-label="Decrease font size" title="Decrease font size">A−</button>
          <span id="a11yFontSize">100%</span>
          <button class="a11y-btn" id="a11yFontInc" aria-label="Increase font size" title="Increase font size">A+</button>
        </div>
      </div>
      <div class="a11y-row">
        <span class="a11y-label" data-i18n="a11y_high_contrast">High Contrast</span>
        <label class="a11y-toggle-switch" aria-label="Toggle high contrast">
          <input type="checkbox" id="a11yContrast">
          <span class="a11y-slider"></span>
        </label>
      </div>
      <div class="a11y-row">
        <span class="a11y-label" data-i18n="a11y_grayscale">Grayscale</span>
        <label class="a11y-toggle-switch" aria-label="Toggle grayscale">
          <input type="checkbox" id="a11yGrayscale">
          <span class="a11y-slider"></span>
        </label>
      </div>
      <div class="a11y-row">
        <span class="a11y-label" data-i18n="a11y_reduce_motion">Reduce Motion</span>
        <label class="a11y-toggle-switch" aria-label="Toggle reduce motion">
          <input type="checkbox" id="a11yMotion">
          <span class="a11y-slider"></span>
        </label>
      </div>
    </div>
    <button id="a11yToggleBtn" aria-label="Open accessibility tools" aria-expanded="false" aria-controls="a11yPanel">
      <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
        <circle cx="12" cy="12" r="10"/>
        <path d="M12 8v4l2 2"/>
        <circle cx="12" cy="7" r="1" fill="currentColor" stroke="none"/>
        <path d="M9 17l1.5-4.5M15 17l-1.5-4.5M9 12.5h6"/>
      </svg>
    </button>
  </div>
  <?php endif; ?>

  <?php if (!empty(SUPPORT_EMAIL) || !empty(SUPPORT_URL)): ?>
    <div class="help-fab-wrap" id="helpFabWrap">
      <button class="help-fab" type="button" id="helpFabBtn">
        <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"
          stroke-linecap="round" stroke-linejoin="round">
          <circle cx="12" cy="12" r="10"></circle>
          <path d="M9.09 9a3 3 0 0 1 5.83 1c0 2-3 3-3 3"></path>
          <line x1="12" y1="17" x2="12.01" y2="17"></line>
        </svg>
        <span data-i18n="need_help">Need help?</span>
      </button>
      <div class="help-menu" id="helpMenu">
        <a href="<?= !empty(SUPPORT_URL) ? htmlspecialchars(SUPPORT_URL) : 'mailto:' . htmlspecialchars(SUPPORT_EMAIL) ?>"
          target="_blank" data-i18n="contact_support">Contact Support</a>
        <a href="<?php
            $resetMail = !empty(SUPPORT_RESET_EMAIL) ? SUPPORT_RESET_EMAIL : SUPPORT_EMAIL;
            echo 'mailto:' . htmlspecialchars($resetMail)
                . '?subject=' . rawurlencode('Password Reset Request')
                . '&body=' . rawurlencode("Hello,\n\nI would like to request a password reset for my account.\n\nUsername: \nRegistered domain: \n\nThank you.");
          ?>" data-i18n="forgot_password">Forgot Password?</a>
      </div>
    </div>
  <?php endif; ?>

  <script>
    // ── Theme toggle removed ──────────────────────────────────────────────────
    // ── Password Strength Meter ───────────────────────────────────────────────
    const pwInput = document.getElementById('passwd');
    const pwMeterFill = document.getElementById('pwMeterFill');
    const pwMeterText = document.getElementById('pwMeterText');

    if (pwInput) {
      pwInput.addEventListener('input', function () {
        const val = this.value;
        if (!val) {
          pwMeterFill.style.width = '0%';
          pwMeterText.textContent = '';
          return;
        }
        let score = 0;
        if (val.length >= <?= PASSWD_MIN_LENGTH ?>) score++;
        if (/[A-Z]/.test(val)) score++;
        if (/[a-z]/.test(val)) score++;
        if (/[0-9]/.test(val)) score++;
        if (/[^A-Za-z0-9]/.test(val)) score++;

        const langCode = localStorage.getItem('cwp_lang') || 'en';
        const curDict = I18N[langCode] || I18N['en'];
        let width = '25%', color = '#ff4d4d', label = curDict.pw_weak || 'Weak';
        if (score >= 4) {
          width = '100%'; color = '#2ecc71'; label = curDict.pw_strong || 'Strong';
        } else if (score >= 3) {
          width = '66%'; color = '#ffa64d'; label = curDict.pw_medium || 'Medium';
        } else if (score >= 2) {
          width = '33%'; color = '#ff4d4d'; label = curDict.pw_weak || 'Weak';
        }

        pwMeterFill.style.width = width;
        pwMeterFill.style.backgroundColor = color;
        pwMeterText.textContent = label;
        pwMeterText.style.color = color;
      });
    }

    // ── Multi-Language (i18n) Engine ───────────────────────────────────────────
    const I18N = {
  "en": {
    "name": "English",
    "subtitle": "web control panel",
    "email": "Email Address",
    "email_ph": "user@example.com",
    "password": "Password",
    "password_ph": "Min. 8 chars",
    "confirm": "Confirm",
    "confirm_ph": "Repeat",
    "register": "Register",
    "already_registered": "Already registered?",
    "to_login": "To Login",
    "to_panel": "To Panel",
    "pw_hint": "A-Z, a-z, 0-9",
    "pw_weak": "Weak",
    "pw_medium": "Medium",
    "pw_strong": "Strong",
    "please_wait": "Please wait...",
    "success_heading": "Account Created!",
    "generate": "Generate",
    "maintenance_heading": "Maintenance Mode",
    "maintenance_text": "New registrations are temporarily paused for maintenance. Please check back later.",
    "tos_prefix": "I agree to the",
    "tos_link": "Terms of Service",
    "tos_and": "and",
    "privacy_link": "Privacy Policy",
    "did_you_mean": "Did you mean",
    "setup_2fa": "We recommend enabling Two-Factor Authentication (2FA) after accepting the invite.",
    "copy_pw": "Copy",
    "need_help": "Need Help?",
    "contact_support": "Contact Support",
    "forgot_password": "Forgot Password?",
    "pw_req_length": "At least {n} characters",
    "pw_req_upper": "One uppercase letter (A-Z)",
    "pw_req_lower": "One lowercase letter (a-z)",
    "pw_req_number": "One number (0-9)",
    "email_mx_invalid": "The email domain does not appear to accept mail.",
    "pw_hibp_warning": "⚠️ This password appeared in {n} data breach(es).",
    "pw_hibp_ok": "✓ Password not found in known data breaches.",
    "pw_hibp_checking": "Checking password security...",
    "invite_code": "Invitation Code",
    "invite_code_ph": "Enter your invitation code",
    "invite_required": "An invitation code is required to register.",
    "invite_invalid": "Invalid or already used invitation code.",
    "demo_notice": "⏱ This is a demo account and will be automatically deleted after {n} hour(s).",
    "username": "Username",
    "username_ph": "6–8 chars, a-z only",
    "domain": "Domain",
    "domain_ph": "example.com",
    "welcome_desc": "Welcome to the web hosting control panel. Log in to your account to manage your websites, files, databases, emails, and many other services.",
    "welcome_subdesc": "Domains, emails, and redirects can be configured here.",
    "language": "Language",
    "cookie_text": "We use essential cookies for security (CSRF, session). By continuing, you agree to our cookie usage.",
    "cookie_accept": "Accept & Continue",
    "a11y_title": "Accessibility",
    "a11y_font_size": "Font Size",
    "a11y_high_contrast": "High Contrast",
    "a11y_grayscale": "Grayscale",
    "a11y_reduce_motion": "Reduce Motion"
  },
  "de": {
    "name": "Deutsch",
    "subtitle": "Web-Control-Panel",
    "email": "E-Mail-Adresse",
    "email_ph": "user@example.com",
    "password": "Passwort",
    "password_ph": "Mind. 8 Zeichen",
    "confirm": "Bestätigen",
    "confirm_ph": "Wiederholen",
    "register": "Registrieren",
    "already_registered": "Bereits registriert?",
    "to_login": "Zum Login",
    "to_panel": "Zum Panel",
    "pw_hint": "A-Z, a-z, 0-9",
    "pw_weak": "Schwach",
    "pw_medium": "Mittel",
    "pw_strong": "Stark",
    "please_wait": "Bitte warten...",
    "success_heading": "Konto erstellt!",
    "generate": "Erzeugen",
    "maintenance_heading": "Wartungsmodus",
    "maintenance_text": "Neu-Registrierungen sind wegen Wartungsarbeiten vorübergehend pausiert. Bitte versuche es später erneut.",
    "tos_prefix": "Ich akzeptiere die",
    "tos_link": "Nutzungsbedingungen",
    "tos_and": "und die",
    "privacy_link": "Datenschutzerklärung",
    "did_you_mean": "Meintest du",
    "setup_2fa": "Wir empfehlen, die Zwei-Faktor-Authentifizierung (2FA) nach dem Annehmen der Einladung zu aktivieren.",
    "copy_pw": "Kopieren",
    "need_help": "Brauchst du Hilfe?",
    "contact_support": "Support kontaktieren",
    "forgot_password": "Passwort vergessen?",
    "pw_req_length": "Mindestens {n} Zeichen",
    "pw_req_upper": "Ein Großbuchstabe (A-Z)",
    "pw_req_lower": "Ein Kleinbuchstabe (a-z)",
    "pw_req_number": "Eine Zahl (0-9)",
    "email_mx_invalid": "Die E-Mail-Domain scheint keine E-Mails zu empfangen.",
    "pw_hibp_warning": "⚠️ Dieses Passwort tauchte in {n} Datenlecks auf.",
    "pw_hibp_ok": "✓ Passwort in bekannten Datenlecks nicht gefunden.",
    "pw_hibp_checking": "Passwortsicherheit wird geprüft...",
    "invite_code": "Einladungscode",
    "invite_code_ph": "Gib deinen Einladungscode ein",
    "invite_required": "Für die Registrierung ist ein Einladungscode erforderlich.",
    "invite_invalid": "Ungültiger oder bereits verwendeter Einladungscode.",
    "demo_notice": "⏱ Dies ist ein Demo-Konto und wird nach {n} Stunde(n) automatisch gelöscht.",
    "username": "Benutzername",
    "username_ph": "6–8 Zeichen, nur a-z",
    "domain": "Domain",
    "domain_ph": "beispiel.de",
    "welcome_desc": "Willkommen im Webhosting-Kontrollfeld. Melden Sie sich bei Ihrem Konto an, um Ihre Websites, Dateien, Datenbanken, E-Mails und viele andere Dienste zu verwalten.",
    "welcome_subdesc": "Hier können Domains, E-Mails und Weiterleitungen konfiguriert werden.",
    "language": "Sprache",
    "cookie_text": "Wir verwenden notwendige Cookies für die Sicherheit (CSRF, Sitzung). Durch die Nutzung stimmen Sie der Cookie-Verwendung zu.",
    "cookie_accept": "Akzeptieren & Weiter",
    "a11y_title": "Barrierefreiheit",
    "a11y_font_size": "Schriftgröße",
    "a11y_high_contrast": "Hoher Kontrast",
    "a11y_grayscale": "Graustufen",
    "a11y_reduce_motion": "Bewegung reduzieren"
  },
  "fr": {
    "name": "Français",
    "subtitle": "panneau de contrôle web",
    "email": "Adresse e-mail",
    "email_ph": "user@example.com",
    "password": "Mot de passe",
    "password_ph": "Min. 8 caract.",
    "confirm": "Confirmer",
    "confirm_ph": "Répéter",
    "register": "S'inscrire",
    "already_registered": "Déjà inscrit ?",
    "to_login": "Connexion",
    "to_panel": "Accéder au panneau",
    "pw_hint": "A-Z, a-z, 0-9",
    "pw_weak": "Faible",
    "pw_medium": "Moyen",
    "pw_strong": "Fort",
    "please_wait": "Veuillez patienter...",
    "success_heading": "Compte créé !",
    "generate": "Générer",
    "maintenance_heading": "Mode maintenance",
    "maintenance_text": "Les nouvelles inscriptions sont temporairement suspendues pour maintenance.",
    "tos_prefix": "J'accepte les",
    "tos_link": "Conditions d'utilisation",
    "tos_and": "et la",
    "privacy_link": "Politique de confidentialité",
    "did_you_mean": "Vouliez-vous dire",
    "setup_2fa": "Nous vous recommandons d'activer l'authentification à deux facteurs (2FA).",
    "copy_pw": "Copier",
    "need_help": "Besoin d'aide ?",
    "contact_support": "Contacter le support",
    "forgot_password": "Mot de passe oublié ?",
    "pw_req_length": "Au moins {n} caractères",
    "pw_req_upper": "Une majuscule (A-Z)",
    "pw_req_lower": "Une minuscule (a-z)",
    "pw_req_number": "Un chiffre (0-9)",
    "email_mx_invalid": "Le domaine e-mail ne semble pas recevoir de courriels.",
    "pw_hibp_warning": "⚠️ Ce mot de passe est apparu dans {n} fuites de données.",
    "pw_hibp_ok": "✓ Mot de passe sûr.",
    "pw_hibp_checking": "Vérification de la sécurité...",
    "invite_code": "Code d'invitation",
    "invite_code_ph": "Entrez votre code",
    "invite_required": "Un code d'invitation est requis.",
    "invite_invalid": "Code invalide ou déjà utilisé.",
    "demo_notice": "⏱ Ce compte de démonstration sera supprimé après {n} heure(s).",
    "username": "Nom d'utilisateur",
    "username_ph": "6–8 car., a-z uniquement",
    "domain": "Domaine",
    "domain_ph": "exemple.fr",
    "welcome_desc": "Bienvenue sur le panneau de contrôle d'hébergement web. Connectez-vous à votre compte pour gérer vos sites web, fichiers, bases de données, e-mails et bien d'autres services.",
    "welcome_subdesc": "Ici, les domaines, e-mails et redirections peuvent être configurés.",
    "language": "Langue",
    "cookie_text": "Nous utilisons des cookies essentiels pour la sécurité (CSRF, session). En continuant, vous acceptez leur utilisation.",
    "cookie_accept": "Accepter et continuer",
    "a11y_title": "Accessibilité",
    "a11y_font_size": "Taille de police",
    "a11y_high_contrast": "Haut contraste",
    "a11y_grayscale": "Niveaux de gris",
    "a11y_reduce_motion": "Réduire les animations"
  },
  "cs": {
    "name": "Čeština",
    "subtitle": "webový ovládací panel",
    "email": "E-mailová adresa",
    "email_ph": "user@example.com",
    "password": "Heslo",
    "password_ph": "Min. 8 znaků",
    "confirm": "Potvrdit",
    "confirm_ph": "Zopakovat heslo",
    "register": "Registrovat",
    "already_registered": "Již jste registrováni?",
    "to_login": "Přihlásit se",
    "to_panel": "Do panelu",
    "pw_hint": "A-Z, a-z, 0-9",
    "pw_weak": "Slabé",
    "pw_medium": "Střední",
    "pw_strong": "Silné",
    "please_wait": "Čekejte prosím...",
    "success_heading": "Účet vytvořen!",
    "generate": "Generovat",
    "maintenance_heading": "Režim údržby",
    "maintenance_text": "Nové registrace jsou dočasně pozastaveny z důvodu údržby.",
    "tos_prefix": "Souhlasím s",
    "tos_link": "Podmínkami služby",
    "tos_and": "a",
    "privacy_link": "Zásadami ochrany osobních údajů",
    "did_you_mean": "Měli jste na mysli",
    "setup_2fa": "Doporučujeme zapnout dvoufázové ověření (2FA).",
    "copy_pw": "Kopírovat",
    "need_help": "Potřebujete pomoc?",
    "contact_support": "Kontaktovat podporu",
    "forgot_password": "Zapomněli jste heslo?",
    "pw_req_length": "Alespoň {n} znaků",
    "pw_req_upper": "Jedno velké písmeno (A-Z)",
    "pw_req_lower": "Jedno malé písmeno (a-z)",
    "pw_req_number": "Jedno číslo (0-9)",
    "email_mx_invalid": "E-mailová doména zřejmě nepřijímá zprávy.",
    "pw_hibp_warning": "⚠️ Toto heslo se objevilo v {n} únicích dat.",
    "pw_hibp_ok": "✓ Heslo nebylo nalezeno v žádném úniku dat.",
    "pw_hibp_checking": "Kontrola bezpečnosti hesla...",
    "invite_code": "Kód pozvánky",
    "invite_code_ph": "Zadejte kód pozvánky",
    "invite_required": "K registraci je vyžadován kód pozvánky.",
    "invite_invalid": "Neplatný nebo použitý kód.",
    "demo_notice": "⏱ Toto je demo účet a bude automaticky smazán po {n} hodině/hodinách.",
    "username": "Uživatelské jméno",
    "username_ph": "6–8 znaků, pouze a-z",
    "domain": "Doména",
    "domain_ph": "priklad.cz",
    "welcome_desc": "Vítejte v ovládacím panelu webhostingu. Přihlaste se ke svému účtu a spravujte své webové stránky, soubory, databáze, e-maily a mnoho dalších služeb.",
    "welcome_subdesc": "Zde můžete konfigurovat domény, e-maily a přesměrování.",
    "language": "Jazyk",
    "cookie_text": "Používáme nezbytné soubory cookie pro bezpečnost (CSRF, relace). Pokračováním souhlasíte s jejich používáním.",
    "cookie_accept": "Přijmout a pokračovat",
    "a11y_title": "Usnadnění přístupu",
    "a11y_font_size": "Velikost písma",
    "a11y_high_contrast": "Vysoký kontrast",
    "a11y_grayscale": "Stupně šedi",
    "a11y_reduce_motion": "Omezit pohyb"
  },
  "el": {
    "name": "Ελληνικά",
    "subtitle": "πίνακας ελέγχου web",
    "email": "Διεύθυνση Email",
    "email_ph": "user@example.com",
    "password": "Κωδικός",
    "password_ph": "Τουλάχ. 8 χαρ.",
    "confirm": "Επιβεβαίωση",
    "confirm_ph": "Επανάληψη",
    "register": "Εγγραφή",
    "already_registered": "Είστε ήδη εγγεγραμμένοι;",
    "to_login": "Σύνδεση",
    "to_panel": "Στο Panel",
    "pw_hint": "A-Z, a-z, 0-9",
    "pw_weak": "Αδύναμος",
    "pw_medium": "Μέτριος",
    "pw_strong": "Ισχυρός",
    "please_wait": "Παρακαλώ περιμένετε...",
    "success_heading": "Ο λογαριασμός δημιουργήθηκε!",
    "generate": "Δημιουργία",
    "maintenance_heading": "Λειτουργία Συντήρησης",
    "maintenance_text": "Οι εγγραφές είναι προσωρινά κλειστές για συντήρηση.",
    "tos_prefix": "Συμφωνώ με τους",
    "tos_link": "Όρους Χρήσης",
    "tos_and": "και την",
    "privacy_link": "Πολιτική Απορρήτου",
    "did_you_mean": "Μήπως εννοούσατε",
    "setup_2fa": "Συνιστούμε να ενεργοποιήσετε το 2FA.",
    "copy_pw": "Αντιγραφή",
    "need_help": "Χρειάζεστε βοήθεια;",
    "contact_support": "Επικοινωνία με υποστήριξη",
    "forgot_password": "Ξεχάσατε τον κωδικό;",
    "pw_req_length": "Τουλάχιστον {n} χαρακτήρες",
    "pw_req_upper": "Ένα κεφαλαίο γράμμα (A-Z)",
    "pw_req_lower": "Ένα πεζό γράμμα (a-z)",
    "pw_req_number": "Έναν αριθμό (0-9)",
    "email_mx_invalid": "Ο τομέας του email δεν λαμβάνει μηνύματα.",
    "pw_hibp_warning": "⚠️ Ο κωδικός βρέθηκε σε {n} διαρροές.",
    "pw_hibp_ok": "✓ Ο κωδικός είναι ασφαλής.",
    "pw_hibp_checking": "Έλεγχος ασφαλείας κωδικού...",
    "invite_code": "Κωδικός Πρόσκλησης",
    "invite_code_ph": "Εισάγετε τον κωδικό",
    "invite_required": "Απαιτείται κωδικός πρόσκλησης.",
    "invite_invalid": "Μη έγκυρος κωδικός.",
    "demo_notice": "⏱ Αυτός είναι δοκιμαστικός λογαριασμός και θα διαγραφεί σε {n} ώρα(ες).",
    "username": "Όνομα χρήστη",
    "username_ph": "6–8 χαρακτήρες, μόνο a-z",
    "domain": "Τομέας (Domain)",
    "domain_ph": "paradeigma.gr",
    "welcome_desc": "Καλώς ορίσατε στον πίνακα ελέγχου φιλοξενίας ιστοσελίδων. Συνδεθείτε στον λογαριασμό σας για να διαχειριστείτε τους ιστότοπους, τα αρχεία, τις βάσεις δεδομένων, τα email και πολλές άλλες υπηρεσίες.",
    "welcome_subdesc": "Εδώ μπορείτε να διαμορφώσετε τομείς, email και ανακατευθύνσεις.",
    "language": "Γλώσσα",
    "cookie_text": "Χρησιμοποιούμε απαραίτητα cookies για ασφάλεια (CSRF, συνεδρία). Συνεχίζοντας, συμφωνείτε με τη χρήση cookies.",
    "cookie_accept": "Αποδοχή & Συνέχεια",
    "a11y_title": "Προσβασιμότητα",
    "a11y_font_size": "Μέγεθος γραμματοσειράς",
    "a11y_high_contrast": "Υψηλή αντίθεση",
    "a11y_grayscale": "Κλίμακα του γκρι",
    "a11y_reduce_motion": "Μείωση κίνησης"
  },
  "it": {
    "name": "Italiano",
    "subtitle": "pannello di controllo web",
    "email": "Indirizzo Email",
    "email_ph": "user@example.com",
    "password": "Password",
    "password_ph": "Min. 8 caratt.",
    "confirm": "Conferma",
    "confirm_ph": "Ripeti",
    "register": "Registrati",
    "already_registered": "Già registrato?",
    "to_login": "Accedi",
    "to_panel": "Al Pannello",
    "pw_hint": "A-Z, a-z, 0-9",
    "pw_weak": "Debole",
    "pw_medium": "Media",
    "pw_strong": "Forte",
    "please_wait": "Attendere prego...",
    "success_heading": "Account Creato!",
    "generate": "Genera",
    "maintenance_heading": "Manutenzione",
    "maintenance_text": "Le registrazioni sono temporaneamente sospese per manutenzione.",
    "tos_prefix": "Accetto i",
    "tos_link": "Termini di Servizio",
    "tos_and": "e la",
    "privacy_link": "Informativa sulla Privacy",
    "did_you_mean": "Intendevi forse",
    "setup_2fa": "Consigliamo di attivare l'Autenticazione a Due Fattori (2FA).",
    "copy_pw": "Copia",
    "need_help": "Serve aiuto?",
    "contact_support": "Contatta il Supporto",
    "forgot_password": "Password dimenticata?",
    "pw_req_length": "Almeno {n} caratteri",
    "pw_req_upper": "Una lettera maiuscola (A-Z)",
    "pw_req_lower": "Una lettera minuscola (a-z)",
    "pw_req_number": "Un numero (0-9)",
    "email_mx_invalid": "Il dominio email non sembra accettare posta.",
    "pw_hibp_warning": "⚠️ Questa password è apparsa in {n} violazioni di dati.",
    "pw_hibp_ok": "✓ Password sicura.",
    "pw_hibp_checking": "Verifica sicurezza password...",
    "invite_code": "Codice Invito",
    "invite_code_ph": "Inserisci il codice",
    "invite_required": "È richiesto un codice di invito.",
    "invite_invalid": "Codice non valido o già usato.",
    "demo_notice": "⏱ Questo è un account demo e verrà eliminato dopo {n} ora/e.",
    "username": "Nome utente",
    "username_ph": "6–8 caratteri, solo a-z",
    "domain": "Dominio",
    "domain_ph": "esempio.it",
    "welcome_desc": "Benvenuto nel pannello di controllo del web hosting. Accedi al tuo account per gestire siti web, file, database, e-mail e molti altri servizi.",
    "welcome_subdesc": "Qui puoi configurare domini, e-mail e reindirizzamenti.",
    "language": "Lingua",
    "cookie_text": "Utilizziamo cookie essenziali per la sicurezza (CSRF, sessione). Continuando, accetti l'uso dei cookie.",
    "cookie_accept": "Accetta e continua",
    "a11y_title": "Accessibilità",
    "a11y_font_size": "Dimensione testo",
    "a11y_high_contrast": "Alto contrasto",
    "a11y_grayscale": "Scala di grigi",
    "a11y_reduce_motion": "Riduci movimento"
  },
  "he": {
    "name": "עברית",
    "subtitle": "לוח בקרה לאינטרנט",
    "email": "כתובת אימייל",
    "email_ph": "user@example.com",
    "password": "סיסמה",
    "password_ph": "מינימום 8 תווים",
    "confirm": "אישור",
    "confirm_ph": "חזור על הסיסמה",
    "register": "הרשמה",
    "already_registered": "כבר רשום?",
    "to_login": "להתחברות",
    "to_panel": "ללוח הבקרה",
    "pw_hint": "A-Z, a-z, 0-9",
    "pw_weak": "חלש",
    "pw_medium": "בינוני",
    "pw_strong": "חזק",
    "please_wait": "אנא המתן...",
    "success_heading": "החשבון נוצר!",
    "generate": "צור סיסמה",
    "maintenance_heading": "מצב תחזוקה",
    "maintenance_text": "ההרשמה מושהית זמנית עקב תחזוקה.",
    "tos_prefix": "אני מסכים ל",
    "tos_link": "תנאי השימוש",
    "tos_and": "ול",
    "privacy_link": "מדיניות הפרטיות",
    "did_you_mean": "האם התכוונת ל",
    "setup_2fa": "אנו ממליצים להפעיל אימות דו-שלבי (2FA).",
    "copy_pw": "העתק",
    "need_help": "זקוק לעזרה?",
    "contact_support": "צור קשר עם התמיכה",
    "forgot_password": "שכחת סיסמה?",
    "pw_req_length": "לפחות {n} תווים",
    "pw_req_upper": "אות גדולה אחת (A-Z)",
    "pw_req_lower": "אות קטנה אחת (a-z)",
    "pw_req_number": "מספר אחד (0-9)",
    "email_mx_invalid": "נראה שדומיין האימייל אינו מקבל דואר.",
    "pw_hibp_warning": "⚠️ סיסמה זו הופיעה ב-{n} דליפות נתונים.",
    "pw_hibp_ok": "✓ הסיסמה בטוחה.",
    "pw_hibp_checking": "בודק אבטחת סיסמה...",
    "invite_code": "קוד הזמנה",
    "invite_code_ph": "הזן קוד",
    "invite_required": "נדרש קוד הזמנה.",
    "invite_invalid": "קוד לא חוקי או שכבר נעשה בו שימוש.",
    "demo_notice": "⏱ זהו חשבון הדגמה והוא יימחק בעוד {n} שעות.",
    "username": "שם משתמש",
    "username_ph": "6–8 תווים, a-z בלבד",
    "domain": "דומיין",
    "domain_ph": "example.co.il",
    "welcome_desc": "ברוכים הבאים ללוח הבקרה של אחסון האתרים. התחבר לחשבונך כדי לנהל את האתרים, הקבצים, מסדי הנתונים, האימיילים ושירותים רבים אחרים.",
    "welcome_subdesc": "כאן ניתן להגדיר דומיינים, אימיילים והפניות.",
    "language": "שפה",
    "cookie_text": "אנו משתמשים בעוגיות חיוניות לאבטחה (CSRF, הפעלה). בהמשך השימוש אתה מסכים לשימוש בעוגיות.",
    "cookie_accept": "אשר והמשך",
    "a11y_title": "נגישות",
    "a11y_font_size": "גודל גופן",
    "a11y_high_contrast": "ניגודיות גבוהה",
    "a11y_grayscale": "גווני אפור",
    "a11y_reduce_motion": "הפחתת תנועה"
  },
  "hu": {
    "name": "Magyar",
    "subtitle": "webes vezérlőpult",
    "email": "E-mail cím",
    "email_ph": "user@example.com",
    "password": "Jelszó",
    "password_ph": "Min. 8 karakt.",
    "confirm": "Megerősítés",
    "confirm_ph": "Ismétlés",
    "register": "Regisztráció",
    "already_registered": "Már regisztrált?",
    "to_login": "Bejelentkezés",
    "to_panel": "A Panelhez",
    "pw_hint": "A-Z, a-z, 0-9",
    "pw_weak": "Gyenge",
    "pw_medium": "Közepes",
    "pw_strong": "Erős",
    "please_wait": "Kérjük, várjon...",
    "success_heading": "Fiók létrehozva!",
    "generate": "Generálás",
    "maintenance_heading": "Karbantartás",
    "maintenance_text": "Az új regisztrációk ideiglenesen szünetelnek karbantartás miatt.",
    "tos_prefix": "Elfogadom a",
    "tos_link": "Szolgáltatási Feltételeket",
    "tos_and": "és az",
    "privacy_link": "Adatvédelmi Szabályzatot",
    "did_you_mean": "Erre gondolt:",
    "setup_2fa": "Javasoljuk a kétlépcsős azonosítás (2FA) bekapcsolását.",
    "copy_pw": "Másolás",
    "need_help": "Segítségre van szüksége?",
    "contact_support": "Kapcsolatfelvétel",
    "forgot_password": "Elfelejtett jelszó?",
    "pw_req_length": "Legalább {n} karakter",
    "pw_req_upper": "Egy nagybetű (A-Z)",
    "pw_req_lower": "Egy kisbetű (a-z)",
    "pw_req_number": "Egy szám (0-9)",
    "email_mx_invalid": "Az e-mail domain nem fogad leveleket.",
    "pw_hibp_warning": "⚠️ Ez a jelszó {n} adatszivárgásban szerepelt.",
    "pw_hibp_ok": "✓ A jelszó biztonságos.",
    "pw_hibp_checking": "Jelszó ellenőrzése...",
    "invite_code": "Meghívó Kód",
    "invite_code_ph": "Írja be a kódot",
    "invite_required": "Meghívó kód megadása kötelező.",
    "invite_invalid": "Érvénytelen vagy már felhasznált kód.",
    "demo_notice": "⏱ Ez egy demó fiók, amely {n} óra múlva automatikusan törlődik.",
    "username": "Felhasználónév",
    "username_ph": "6–8 karakter, csak a-z",
    "domain": "Domain",
    "domain_ph": "pelda.hu",
    "welcome_desc": "Üdvözöljük a webtárhely vezérlőpultján. Jelentkezzen be fiókjába a webhelyek, fájlok, adatbázisok, e-mailek és sok más szolgáltatás kezeléséhez.",
    "welcome_subdesc": "Itt konfigurálhatja a domaineket, e-maileket és átirányításokat.",
    "language": "Nyelv",
    "cookie_text": "Alapvető sütiket használunk a biztonság érdekében (CSRF, munkamenet). A folytatással elfogadja a sütik használatát.",
    "cookie_accept": "Elfogadás és folytatás",
    "a11y_title": "Kisegítő lehetőségek",
    "a11y_font_size": "Betűméret",
    "a11y_high_contrast": "Nagy kontraszt",
    "a11y_grayscale": "Szürkeárnyalat",
    "a11y_reduce_motion": "Mozgás csökkentése"
  },
  "ro": {
    "name": "Română",
    "subtitle": "panou de control web",
    "email": "Adresă Email",
    "email_ph": "user@example.com",
    "password": "Parolă",
    "password_ph": "Min. 8 caract.",
    "confirm": "Confirmare",
    "confirm_ph": "Repetă",
    "register": "Înregistrare",
    "already_registered": "Deja înregistrat?",
    "to_login": "Autentificare",
    "to_panel": "Către Panou",
    "pw_hint": "A-Z, a-z, 0-9",
    "pw_weak": "Slabă",
    "pw_medium": "Medie",
    "pw_strong": "Puternică",
    "please_wait": "Vă rugăm așteptați...",
    "success_heading": "Cont Creat!",
    "generate": "Generare",
    "maintenance_heading": "Mentenanță",
    "maintenance_text": "Înregistrările sunt suspendate temporar pentru mentenanță.",
    "tos_prefix": "Sunt de acord cu",
    "tos_link": "Termenii de Serviciu",
    "tos_and": "și",
    "privacy_link": "Politica de Confidențialitate",
    "did_you_mean": "Ați vrut să scrieți",
    "setup_2fa": "Vă recomandăm să activați Autentificarea în 2 Pași (2FA).",
    "copy_pw": "Copiază",
    "need_help": "Aveți nevoie de ajutor?",
    "contact_support": "Contactați Suportul",
    "forgot_password": "Ai uitat parola?",
    "pw_req_length": "Cel puțin {n} caractere",
    "pw_req_upper": "O literă mare (A-Z)",
    "pw_req_lower": "O literă mică (a-z)",
    "pw_req_number": "Un număr (0-9)",
    "email_mx_invalid": "Domeniul email nu acceptă mesaje.",
    "pw_hibp_warning": "⚠️ Această parolă a apărut în {n} scurgeri de date.",
    "pw_hibp_ok": "✓ Parolă sigură.",
    "pw_hibp_checking": "Se verifică securitatea parolei...",
    "invite_code": "Cod Invitație",
    "invite_code_ph": "Introduceți codul",
    "invite_required": "Este necesar un cod de invitație.",
    "invite_invalid": "Cod invalid sau deja folosit.",
    "demo_notice": "⏱ Acesta este un cont demo și va fi șters după {n} oră/ore.",
    "username": "Nume de utilizator",
    "username_ph": "6–8 caractere, doar a-z",
    "domain": "Domeniu",
    "domain_ph": "exemplu.ro",
    "welcome_desc": "Bun venit în panoul de control pentru găzduire web. Autentificați-vă în cont pentru a vă gestiona site-urile web, fișierele, bazele de date, e-mailurile și multe alte servicii.",
    "welcome_subdesc": "Aici pot fi configurate domeniile, e-mailurile și redirecționările.",
    "language": "Limbă",
    "cookie_text": "Folosim cookie-uri esențiale pentru securitate (CSRF, sesiune). Continuând, sunteți de acord cu utilizarea cookie-urilor.",
    "cookie_accept": "Acceptă și continuă",
    "a11y_title": "Accesibilitate",
    "a11y_font_size": "Dimensiune text",
    "a11y_high_contrast": "Contrast ridicat",
    "a11y_grayscale": "Nuanțe de gri",
    "a11y_reduce_motion": "Reducere mișcare"
  },
  "fa": {
    "name": "فارسی",
    "subtitle": "کنترل پنل وب",
    "email": "آدرس ایمیل",
    "email_ph": "user@example.com",
    "password": "رمز عبور",
    "password_ph": "حداقل ۸ نویسه",
    "confirm": "تایید",
    "confirm_ph": "تکرار",
    "register": "ثبت نام",
    "already_registered": "قبلاً ثبت نام کرده‌اید؟",
    "to_login": "ورود",
    "to_panel": "رفتن به پنل",
    "pw_hint": "A-Z, a-z, 0-9",
    "pw_weak": "ضعیف",
    "pw_medium": "متوسط",
    "pw_strong": "قوی",
    "please_wait": "لطفاً صبر کنید...",
    "success_heading": "حساب ایجاد شد!",
    "generate": "تولید رمز",
    "maintenance_heading": "در حال تعمیرات",
    "maintenance_text": "ثبت نام جدید به دلیل تعمیرات موقتاً متوقف شده است.",
    "tos_prefix": "من موافقم با",
    "tos_link": "شرایط خدمات",
    "tos_and": "و",
    "privacy_link": "حریم خصوصی",
    "did_you_mean": "آیا منظورتان این بود",
    "setup_2fa": "توصیه می‌کنیم تأیید دومرحله‌ای (2FA) را فعال کنید.",
    "copy_pw": "کپی",
    "need_help": "نیاز به کمک دارید؟",
    "contact_support": "تماس با پشتیبانی",
    "forgot_password": "فراموشی رمز عبور؟",
    "pw_req_length": "حداقل {n} کاراکتر",
    "pw_req_upper": "یک حرف بزرگ (A-Z)",
    "pw_req_lower": "یک حرف کوچک (a-z)",
    "pw_req_number": "یک عدد (0-9)",
    "email_mx_invalid": "به نظر می‌رسد دامنه ایمیل پیام دریافت نمی‌کند.",
    "pw_hibp_warning": "⚠️ این رمز در {n} نشت اطلاعات فاش شده است.",
    "pw_hibp_ok": "✓ رمز عبور امن است.",
    "pw_hibp_checking": "در حال بررسی امنیت رمز...",
    "invite_code": "کد دعوت",
    "invite_code_ph": "کد را وارد کنید",
    "invite_required": "کد دعوت الزامی است.",
    "invite_invalid": "کد نامعتبر است یا قبلاً استفاده شده.",
    "demo_notice": "⏱ این یک حساب نمایشی است و پس از {n} ساعت حذف خواهد شد.",
    "username": "نام کاربری",
    "username_ph": "۶–۸ کاراکتر، فقط a-z",
    "domain": "دامنه",
    "domain_ph": "example.ir",
    "welcome_desc": "به کنترل پنل میزبانی وب خوش آمدید. برای مدیریت وب‌سایت‌ها، فایل‌ها، پایگاه‌های داده، ایمیل‌ها و سایر خدمات وارد حساب خود شوید.",
    "welcome_subdesc": "در اینجا می‌توانید دامنه‌ها، ایمیل‌ها و هدایت‌ها را پیکربندی کنید.",
    "language": "زبان",
    "cookie_text": "ما از کوکی‌های ضروری برای امنیت (CSRF، نشست) استفاده می‌کنیم. با ادامه، با استفاده از کوکی‌ها موافقت می‌کنید.",
    "cookie_accept": "پذیرش و ادامه",
    "a11y_title": "دسترسی‌پذیری",
    "a11y_font_size": "اندازه قلم",
    "a11y_high_contrast": "کنتراست بالا",
    "a11y_grayscale": "مقیاس خاکستری",
    "a11y_reduce_motion": "کاهش پویانمایی"
  },
  "ar": {
    "name": "العربية",
    "subtitle": "لوحة تحكم الويب",
    "email": "البريد الإلكتروني",
    "email_ph": "user@example.com",
    "password": "كلمة المرور",
    "password_ph": "٨ أحرف على الأقل",
    "confirm": "تأكيد",
    "confirm_ph": "تكرار",
    "register": "تسجيل",
    "already_registered": "مسجل بالفعل؟",
    "to_login": "تسجيل الدخول",
    "to_panel": "إلى اللوحة",
    "pw_hint": "A-Z, a-z, 0-9",
    "pw_weak": "ضعيفة",
    "pw_medium": "متوسطة",
    "pw_strong": "قوية",
    "please_wait": "الرجاء الانتظار...",
    "success_heading": "تم إنشاء الحساب!",
    "generate": "توليد",
    "maintenance_heading": "وضع الصيانة",
    "maintenance_text": "التسجيل متوقف مؤقتاً لأعمال الصيانة.",
    "tos_prefix": "أوافق على",
    "tos_link": "شروط الخدمة",
    "tos_and": "و",
    "privacy_link": "سياسة الخصوصية",
    "did_you_mean": "هل تقصد",
    "setup_2fa": "نوصي بتفعيل المصادقة الثنائية (2FA).",
    "copy_pw": "نسخ",
    "need_help": "تحتاج مساعدة؟",
    "contact_support": "اتصل بالدعم",
    "forgot_password": "نسيت كلمة المرور؟",
    "pw_req_length": "على الأقل {n} أحرف",
    "pw_req_upper": "حرف كبير واحد (A-Z)",
    "pw_req_lower": "حرف صغير واحد (a-z)",
    "pw_req_number": "رقم واحد (0-9)",
    "email_mx_invalid": "نطاق البريد الإلكتروني لا يستقبل رسائل.",
    "pw_hibp_warning": "⚠️ ظهرت هذه الكلمة في {n} تسريبات.",
    "pw_hibp_ok": "✓ كلمة المرور آمنة.",
    "pw_hibp_checking": "جاري فحص الأمان...",
    "invite_code": "كود الدعوة",
    "invite_code_ph": "أدخل كود الدعوة",
    "invite_required": "كود الدعوة مطلوب للتسجيل.",
    "invite_invalid": "كود غير صالح أو مستخدم مسبقاً.",
    "demo_notice": "⏱ هذا حساب تجريبي وسيتم حذفه تلقائياً بعد {n} ساعة.",
    "username": "اسم المستخدم",
    "username_ph": "6–8 أحرف، a-z فقط",
    "domain": "النطاق",
    "domain_ph": "example.com",
    "welcome_desc": "مرحباً بك في لوحة تحكم استضافة الويب. قم بالتسجيل إلى حسابك لإدارة مواقع الويب، الملفات، قواعد البيانات، البريد الإلكتروني والعديد من الخدمات الأخرى.",
    "welcome_subdesc": "يمكن هنا تهيئة النطاقات والبريد الإلكتروني وإعادة التوجيه.",
    "language": "اللغة",
    "cookie_text": "نحن نستخدم ملفات تعريف الارتباط الأساسية للأمان (CSRF، الجلسة). بالمتابعة، فإنك توافق على استخدام ملفات تعريف الارتباط.",
    "cookie_accept": "قبول ومتابعة",
    "a11y_title": "إمكانية الوصول",
    "a11y_font_size": "حجم الخط",
    "a11y_high_contrast": "تباين عالٍ",
    "a11y_grayscale": "تدرج رمادي",
    "a11y_reduce_motion": "تقليل الحركة"
  },
  "sk": {
    "name": "Slovenčina",
    "subtitle": "webový ovládací panel",
    "email": "E-mailová adresa",
    "email_ph": "user@example.com",
    "password": "Heslo",
    "password_ph": "Min. 8 znakov",
    "confirm": "Potvrdiť",
    "confirm_ph": "Zopakovať",
    "register": "Registrovať",
    "already_registered": "Už ste zaregistrovaný?",
    "to_login": "Prihlásiť sa",
    "to_panel": "Do panela",
    "pw_hint": "A-Z, a-z, 0-9",
    "pw_weak": "Slabé",
    "pw_medium": "Stredné",
    "pw_strong": "Silné",
    "please_wait": "Čakajte prosím...",
    "success_heading": "Účet vytvorený!",
    "generate": "Generovať",
    "maintenance_heading": "Režim údržby",
    "maintenance_text": "Nové registrácie sú dočasne pozastavené z dôvodu údržby.",
    "tos_prefix": "Súhlasím s",
    "tos_link": "Podmienkami služby",
    "tos_and": "a",
    "privacy_link": "Zásadami ochrany osobných údajov",
    "did_you_mean": "Mali ste na mysli",
    "setup_2fa": "Odporúčame zapnúť dvojfázové overenie (2FA).",
    "copy_pw": "Kopírovať",
    "need_help": "Potrebujete pomoc?",
    "contact_support": "Kontaktovať podporu",
    "forgot_password": "Zabudli ste heslo?",
    "pw_req_length": "Aspoň {n} znakov",
    "pw_req_upper": "Jedno veľké písmeno (A-Z)",
    "pw_req_lower": "Jedno malé písmeno (a-z)",
    "pw_req_number": "Jedno číslo (0-9)",
    "email_mx_invalid": "E-mailová doména zrejme neprijíma správy.",
    "pw_hibp_warning": "⚠️ Toto heslo sa objavilo v {n} únikoch dát.",
    "pw_hibp_ok": "✓ Heslo nebolo nájdené v únikoch dát.",
    "pw_hibp_checking": "Kontrola bezpečnosti hesla...",
    "invite_code": "Kód pozvánky",
    "invite_code_ph": "Zadajte kód",
    "invite_required": "Pre registráciu je vyžadovaný kód pozvánky.",
    "invite_invalid": "Neplatný alebo použitý kód.",
    "demo_notice": "⏱ Toto je demo účet a bude automaticky zmazaný po {n} hodinách.",
    "username": "Používateľské meno",
    "username_ph": "6–8 znakov, iba a-z",
    "domain": "Doména",
    "domain_ph": "priklad.sk",
    "welcome_desc": "Vitajte v ovládacom paneli webhostingu. Prihláste sa do svojho účtu a spravujte svoje webové stránky, súbory, databázy, e-maily a mnohé ďalšie služby.",
    "welcome_subdesc": "Tu môžete konfigurovať domény, e-maily a presmerovania.",
    "language": "Jazyk",
    "cookie_text": "Používame nevyhnutné súbory cookie na zaistenie bezpečnosti (CSRF, relácia). Pokračovaním súhlasíte s ich používaním.",
    "cookie_accept": "Prijať a pokračovať",
    "a11y_title": "Uľahčenie prístupu",
    "a11y_font_size": "Veľkosť písma",
    "a11y_high_contrast": "Vysoký kontrast",
    "a11y_grayscale": "Stupne šedej",
    "a11y_reduce_motion": "Obmedziť pohyb"
  },
  "hr": {
    "name": "Hrvatski",
    "subtitle": "web kontrolna ploča",
    "email": "Email adresa",
    "email_ph": "user@example.com",
    "password": "Lozinka",
    "password_ph": "Min. 8 znakova",
    "confirm": "Potvrdi",
    "confirm_ph": "Ponovi",
    "register": "Registracija",
    "already_registered": "Već ste registrirani?",
    "to_login": "Prijava",
    "to_panel": "U Panel",
    "pw_hint": "A-Z, a-z, 0-9",
    "pw_weak": "Slaba",
    "pw_medium": "Srednja",
    "pw_strong": "Jaka",
    "please_wait": "Pričekajte...",
    "success_heading": "Račun stvoren!",
    "generate": "Generiraj",
    "maintenance_heading": "Održavanje",
    "maintenance_text": "Nove registracije su privremeno obustavljene zbog održavanja.",
    "tos_prefix": "Slažem se s",
    "tos_link": "Uvjetima korištenja",
    "tos_and": "i",
    "privacy_link": "Pravilima privatnosti",
    "did_you_mean": "Jeste li mislili",
    "setup_2fa": "Preporučujemo omogućavanje dvostruke provjere (2FA).",
    "copy_pw": "Kopiraj",
    "need_help": "Trebate pomoć?",
    "contact_support": "Kontaktirajte podršku",
    "forgot_password": "Zaboravili ste lozinku?",
    "pw_req_length": "Najmanje {n} znakova",
    "pw_req_upper": "Jedno veliko slovo (A-Z)",
    "pw_req_lower": "Jedno malo slovo (a-z)",
    "pw_req_number": "Jedan broj (0-9)",
    "email_mx_invalid": "Email domena ne prihvaća poštu.",
    "pw_hibp_warning": "⚠️ Ova lozinka se pojavila u {n} curenja podataka.",
    "pw_hibp_ok": "✓ Lozinka je sigurna.",
    "pw_hibp_checking": "Provjera sigurnosti lozinke...",
    "invite_code": "Pozivni kod",
    "invite_code_ph": "Unesite kod",
    "invite_required": "Pozivni kod je obavezan.",
    "invite_invalid": "Nevažeći ili već iskorišten kod.",
    "demo_notice": "⏱ Ovo je demo račun i bit će izbrisan za {n} sat(i).",
    "username": "Korisničko ime",
    "username_ph": "6–8 znakova, samo a-z",
    "domain": "Domena",
    "domain_ph": "primjer.hr",
    "welcome_desc": "Dobrodošli na upravljačku ploču web hostinga. Prijavite se na svoj račun kako biste upravljali web stranicama, datotekama, bazama podataka, e-poštom i mnogim drugim uslugama.",
    "welcome_subdesc": "Ovdje možete konfigurirati domene, e-poštu i preusmjeravanja.",
    "language": "Jezik",
    "cookie_text": "Koristimo osnovne kolačiće za sigurnost (CSRF, sesija). Nastavkom pristajete na upotrebu kolačića.",
    "cookie_accept": "Prihvati i nastavi",
    "a11y_title": "Pristupačnost",
    "a11y_font_size": "Veličina fonta",
    "a11y_high_contrast": "Visok kontrast",
    "a11y_grayscale": "Sivi tonovi",
    "a11y_reduce_motion": "Smanji kretanje"
  },
  "bs": {
    "name": "Bosanski",
    "subtitle": "web kontrolni panel",
    "email": "Email adresa",
    "email_ph": "user@example.com",
    "password": "Lozinka",
    "password_ph": "Min. 8 znakova",
    "confirm": "Potvrdi",
    "confirm_ph": "Ponovi",
    "register": "Registracija",
    "already_registered": "Već ste registrovani?",
    "to_login": "Prijava",
    "to_panel": "U Panel",
    "pw_hint": "A-Z, a-z, 0-9",
    "pw_weak": "Slaba",
    "pw_medium": "Srednja",
    "pw_strong": "Jaka",
    "please_wait": "Pričekajte...",
    "success_heading": "Račun napravljen!",
    "generate": "Generiši",
    "maintenance_heading": "Održavanje",
    "maintenance_text": "Nove registracije su privremeno obustavljene zbog održavanja.",
    "tos_prefix": "Slažem se sa",
    "tos_link": "Uslovima korištenja",
    "tos_and": "i",
    "privacy_link": "Pravilima privatnosti",
    "did_you_mean": "Da li ste mislili",
    "setup_2fa": "Preporučujemo omogućavanje dvofaktorske autentifikacije (2FA).",
    "copy_pw": "Kopiraj",
    "need_help": "Trebate pomoć?",
    "contact_support": "Kontaktirajte podršku",
    "forgot_password": "Zaboravili ste lozinku?",
    "pw_req_length": "Najmanje {n} znakova",
    "pw_req_upper": "Jedno veliko slovo (A-Z)",
    "pw_req_lower": "Jedno malo slovo (a-z)",
    "pw_req_number": "Jedan broj (0-9)",
    "email_mx_invalid": "Email domena ne prihvata poštu.",
    "pw_hibp_warning": "⚠️ Ova lozinka se pojavila u {n} curenja podataka.",
    "pw_hibp_ok": "✓ Lozinka je sigurna.",
    "pw_hibp_checking": "Provjera sigurnosti lozinke...",
    "invite_code": "Pozivni kod",
    "invite_code_ph": "Unesite kod",
    "invite_required": "Pozivni kod je obavezan.",
    "invite_invalid": "Nevažeći ili iskorišten kod.",
    "demo_notice": "⏱ Ovo je demo račun i bit će izbrisan za {n} sat(i).",
    "username": "Korisničko ime",
    "username_ph": "6–8 znakova, samo a-z",
    "domain": "Domena",
    "domain_ph": "primjer.ba",
    "welcome_desc": "Dobrodošli na upravljačku ploču web hostinga. Prijavite se na svoj račun kako biste upravljali web stranicama, datotekama, bazama podataka, e-poštom i mnogim drugim uslugama.",
    "welcome_subdesc": "Ovdje možete konfigurirati domene, e-poštu i preusmjeravanja.",
    "language": "Jezik",
    "cookie_text": "Koristimo osnovne kolačiće za sigurnost (CSRF, sesija). Nastavkom pristajete na upotrebu kolačića.",
    "cookie_accept": "Prihvati i nastavi",
    "a11y_title": "Pristupačnost",
    "a11y_font_size": "Veličina fonta",
    "a11y_high_contrast": "Visok kontrast",
    "a11y_grayscale": "Sivi tonovi",
    "a11y_reduce_motion": "Smanji kretanje"
  },
  "sr": {
    "name": "Srpski",
    "subtitle": "веб контролни панел",
    "email": "Емаил адреса",
    "email_ph": "user@example.com",
    "password": "Лозинка",
    "password_ph": "Мин. 8 знакова",
    "confirm": "Потврди",
    "confirm_ph": "Понови",
    "register": "Регистрација",
    "already_registered": "Већ сте регистровани?",
    "to_login": "Пријава",
    "to_panel": "У Панел",
    "pw_hint": "А-Ш, а-ш, 0-9",
    "pw_weak": "Слаба",
    "pw_medium": "Средња",
    "pw_strong": "Јака",
    "please_wait": "Сачекајте...",
    "success_heading": "Налог је креиран!",
    "generate": "Генериши",
    "maintenance_heading": "Одржавање",
    "maintenance_text": "Нове регистрације су привремено обустављене због одржавања.",
    "tos_prefix": "Слажем се са",
    "tos_link": "Условима коришћења",
    "tos_and": "и",
    "privacy_link": "Политиком приватности",
    "did_you_mean": "Да ли сте мислили",
    "setup_2fa": "Препоручујемо да омогућите двофакторску аутентификацију (2FA).",
    "copy_pw": "Копирај",
    "need_help": "Треба вам помоћ?",
    "contact_support": "Контактирајте подршку",
    "forgot_password": "Заборавили сте лозинку?",
    "pw_req_length": "Најмање {n} знакова",
    "pw_req_upper": "Једно велико слово (A-Z)",
    "pw_req_lower": "Једно мало слово (a-z)",
    "pw_req_number": "Један број (0-9)",
    "email_mx_invalid": "Емаил домен не прихвата пошту.",
    "pw_hibp_warning": "⚠️ Ова лозинка се појавила у {n} цурења података.",
    "pw_hibp_ok": "✓ Лозинка је сигурна.",
    "pw_hibp_checking": "Провера сигурности лозинке...",
    "invite_code": "Позивни код",
    "invite_code_ph": "Унесите код",
    "invite_required": "Позивни код је обавезан.",
    "invite_invalid": "Неважећи или искоришћен код.",
    "demo_notice": "⏱ Ово је демо налог и биће обрисан за {n} сат(и).",
    "username": "Korisničko ime",
    "username_ph": "6–8 znakova, samo a-z",
    "domain": "Domena",
    "domain_ph": "primer.rs",
    "welcome_desc": "Dobrodošli na kontrolnu tablu web hostinga. Prijavite se na svoj nalog kako biste upravljali veb-sajtovima, datotekama, bazama podataka, e-poštom i mnogim drugim uslugama.",
    "welcome_subdesc": "Ovde možete konfigurisati domene, e-poštu i preusmeravanja.",
    "language": "Jezik",
    "cookie_text": "Koristimo neophodne kolačiće za bezbednost (CSRF, sesija). Nastavkom pristajete na upotrebu kolačića.",
    "cookie_accept": "Prihvati i nastavi",
    "a11y_title": "Pristupačnost",
    "a11y_font_size": "Veličina fonta",
    "a11y_high_contrast": "Visok kontrast",
    "a11y_grayscale": "Sivi tonovi",
    "a11y_reduce_motion": "Smanji kretanje"
  },
  "uk": {
    "name": "Українська",
    "subtitle": "веб-панель керування",
    "email": "Електронна адреса",
    "email_ph": "user@example.com",
    "password": "Пароль",
    "password_ph": "Мін. 8 симв.",
    "confirm": "Підтвердити",
    "confirm_ph": "Повторити",
    "register": "Зареєструватися",
    "already_registered": "Вже зареєстровані?",
    "to_login": "Увійти",
    "to_panel": "До панелі",
    "pw_hint": "A-Z, a-z, 0-9",
    "pw_weak": "Слабкий",
    "pw_medium": "Середній",
    "pw_strong": "Надійний",
    "please_wait": "Будь ласка, зачекайте...",
    "success_heading": "Обліковий запис створено!",
    "generate": "Згенерувати",
    "maintenance_heading": "Технічне обслуговування",
    "maintenance_text": "Нові реєстрації тимчасово призупинені.",
    "tos_prefix": "Я погоджуюсь з",
    "tos_link": "Умовами обслуговування",
    "tos_and": "та",
    "privacy_link": "Політикою конфіденційності",
    "did_you_mean": "Можливо, ви мали на увазі",
    "setup_2fa": "Рекомендуємо увімкнути двофакторну автентифікацію (2FA).",
    "copy_pw": "Копіювати",
    "need_help": "Потрібна допомога?",
    "contact_support": "Зв'язатися з підтримкою",
    "forgot_password": "Забули пароль?",
    "pw_req_length": "Щонайменше {n} символів",
    "pw_req_upper": "Одна велика літера (A-Z)",
    "pw_req_lower": "Одна мала літера (a-z)",
    "pw_req_number": "Одна цифра (0-9)",
    "email_mx_invalid": "Домен електронної пошти не приймає листи.",
    "pw_hibp_warning": "⚠️ Цей пароль було знайдено у {n} витоках даних.",
    "pw_hibp_ok": "✓ Пароль безпечний.",
    "pw_hibp_checking": "Перевірка безпеки пароля...",
    "invite_code": "Код запрошення",
    "invite_code_ph": "Введіть код",
    "invite_required": "Для реєстрації потрібен код запрошення.",
    "invite_invalid": "Недійсний або використаний код.",
    "demo_notice": "⏱ Це демо-акаунт, його буде видалено через {n} год.",
    "username": "Ім'я користувача",
    "username_ph": "6–8 символів, лише a-z",
    "domain": "Домен",
    "domain_ph": "example.com.ua",
    "welcome_desc": "Ласкаво просимо до панелі керування веб-хостингом. Увійдіть у свій обліковий запис, щоб керувати сайтами, файлами, базами даних, електронною поштою та багатьма іншими службами.",
    "welcome_subdesc": "Тут можна налаштувати домени, електронну пошту та перенаправлення.",
    "language": "Мова",
    "cookie_text": "Ми використовуємо необхідні файли cookie для безпеки (CSRF, сесія). Продовжуючи, ви погоджуєтеся з використанням файлів cookie.",
    "cookie_accept": "Прийняти та продовжити",
    "a11y_title": "Доступність",
    "a11y_font_size": "Розмір шрифту",
    "a11y_high_contrast": "Висока контрастність",
    "a11y_grayscale": "Відтінки сірого",
    "a11y_reduce_motion": "Зменшити рух"
  },
  "da": {
    "name": "Dansk",
    "subtitle": "web kontrolpanel",
    "email": "E-mailadresse",
    "email_ph": "user@example.com",
    "password": "Adgangskode",
    "password_ph": "Min. 8 tegn",
    "confirm": "Bekræft",
    "confirm_ph": "Gentag",
    "register": "Registrer",
    "already_registered": "Allerede registreret?",
    "to_login": "Log ind",
    "to_panel": "Til Panel",
    "pw_hint": "A-Z, a-z, 0-9",
    "pw_weak": "Svag",
    "pw_medium": "Medium",
    "pw_strong": "Stærk",
    "please_wait": "Vent venligst...",
    "success_heading": "Konto oprettet!",
    "generate": "Generer",
    "maintenance_heading": "Vedligeholdelse",
    "maintenance_text": "Nye registreringer er midlertidigt sat på pause.",
    "tos_prefix": "Jeg accepterer",
    "tos_link": "Servicevilkårene",
    "tos_and": "og",
    "privacy_link": "Privatlivspolitikken",
    "did_you_mean": "Mente du",
    "setup_2fa": "Vi anbefaler at aktivere totrinsbekræftelse (2FA).",
    "copy_pw": "Kopier",
    "need_help": "Brug for hjælp?",
    "contact_support": "Kontakt Support",
    "forgot_password": "Glemt adgangskode?",
    "pw_req_length": "Mindst {n} tegn",
    "pw_req_upper": "Et stort bogstav (A-Z)",
    "pw_req_lower": "Et lille bogstav (a-z)",
    "pw_req_number": "Et tal (0-9)",
    "email_mx_invalid": "E-mail domænet lader ikke til at modtage post.",
    "pw_hibp_warning": "⚠️ Denne adgangskode dukkede op i {n} datalæk.",
    "pw_hibp_ok": "✓ Adgangskoden er sikker.",
    "pw_hibp_checking": "Tjekker adgangskodens sikkerhed...",
    "invite_code": "Invitationskode",
    "invite_code_ph": "Indtast kode",
    "invite_required": "En invitationskode er påkrævet.",
    "invite_invalid": "Ugyldig eller allerede brugt kode.",
    "demo_notice": "⏱ Dette er en demokonto og vil blive slettet om {n} time(r).",
    "username": "Brugernavn",
    "username_ph": "6–8 tegn, kun a-z",
    "domain": "Domæne",
    "domain_ph": "eksempel.dk",
    "welcome_desc": "Velkommen til kontrolpanelet for webhosting. Log ind på din konto for at administrere dine websteder, filer, databaser, e-mails og mange andre tjenester.",
    "welcome_subdesc": "Her kan domæner, e-mails og omdirigeringer konfigureres.",
    "language": "Sprog",
    "cookie_text": "Vi bruger nødvendige cookies til sikkerhed (CSRF, session). Ved at fortsætte accepterer du vores brug af cookies.",
    "cookie_accept": "Accepter og fortsæt",
    "a11y_title": "Tilgængelighed",
    "a11y_font_size": "Skriftstørrelse",
    "a11y_high_contrast": "Høj kontrast",
    "a11y_grayscale": "Gråtoner",
    "a11y_reduce_motion": "Reducer bevægelse"
  },
  "ka": {
    "name": "ქართული",
    "subtitle": "ვებ მართვის პანელი",
    "email": "ელ. ფოსტა",
    "email_ph": "user@example.com",
    "password": "პაროლი",
    "password_ph": "მინ. 8 სიმბოლო",
    "confirm": "დადასტურება",
    "confirm_ph": "გამეორება",
    "register": "რეგისტრაცია",
    "already_registered": "უკვე დარეგისტრირდით?",
    "to_login": "შესვლა",
    "to_panel": "პანელზე",
    "pw_hint": "A-Z, a-z, 0-9",
    "pw_weak": "სუსტი",
    "pw_medium": "საშუალო",
    "pw_strong": "ძლიერი",
    "please_wait": "გთხოვთ დაელოდოთ...",
    "success_heading": "ანგარიში შეიქმნა!",
    "generate": "გენერირება",
    "maintenance_heading": "ტექნიკური მომსახურება",
    "maintenance_text": "რეგისტრაცია დროებით შეჩერებულია.",
    "tos_prefix": "ვეთანხმები",
    "tos_link": "მომსახურების პირობებს",
    "tos_and": "და",
    "privacy_link": "კონფიდენციალურობის პოლიტიკას",
    "did_you_mean": "იგულისხმეთ",
    "setup_2fa": "გირჩევთ ჩართოთ ორფაქტორიანი ავთენტიფიკაცია (2FA).",
    "copy_pw": "კოპირება",
    "need_help": "გჭირდებათ დახმარება?",
    "contact_support": "დაუკავშირდით მხარდაჭერას",
    "forgot_password": "დაგავიწყდათ პაროლი?",
    "pw_req_length": "მინიმუმ {n} სიმბოლო",
    "pw_req_upper": "ერთი დიდი ასო (A-Z)",
    "pw_req_lower": "ერთი პატარა ასო (a-z)",
    "pw_req_number": "ერთი ციფრი (0-9)",
    "email_mx_invalid": "დომენი არ იღებს წერილებს.",
    "pw_hibp_warning": "⚠️ ეს პაროლი ნაპოვნია {n} მონაცემთა გაჟონვაში.",
    "pw_hibp_ok": "✓ პაროლი უსაფრთხოა.",
    "pw_hibp_checking": "მოწმდება პაროლის უსაფრთხოება...",
    "invite_code": "მოწვევის კოდი",
    "invite_code_ph": "შეიყვანეთ კოდი",
    "invite_required": "რეგისტრაციისთვის საჭიროა მოწვევის კოდი.",
    "invite_invalid": "არასწორი ან გამოყენებული კოდი.",
    "demo_notice": "⏱ ეს დემო ანგარიშია და წაიშლება {n} საათში.",
    "username": "მომხმარებლის სახელი",
    "username_ph": "6–8 სიმბოლო, მხოლოდ a-z",
    "domain": "დომენი",
    "domain_ph": "example.ge",
    "welcome_desc": "კეთილი იყოს თქვენი მობრძანება ვებ-ჰოსტინგის მართვის პანელში. შედიხართ თქვენს ანგარიშში ვებსაიტების, ფაილების, მონაცემთა ბაზების, ელფოსტის და მრავალი სხვა სერვისის საბართავად.",
    "welcome_subdesc": "აქ შეგიძლიათ დომენების, ელფოსტისა და გადამისამართებების კონფიგურაცია.",
    "language": "ენა",
    "cookie_text": "ჩვენ ვიყენებთ აუცილებელ ქუქი-ფაილებს უსაფრთხოებისთვის (CSRF, სესია). გაგრძელებით თქვენ ეთანხმებით ქუქიების გამოყენებას.",
    "cookie_accept": "მიღება და გაგრძელება",
    "a11y_title": "მისაწვდომობა",
    "a11y_font_size": "შრიფტის ზომა",
    "a11y_high_contrast": "მაღალი კონტრასტი",
    "a11y_grayscale": "ნაცრისფერი ტონები",
    "a11y_reduce_motion": "მოძრაობის შემცირება"
  },
  "pt": {
    "name": "Português",
    "subtitle": "painel de controlo web",
    "email": "Endereço de E-mail",
    "email_ph": "user@example.com",
    "password": "Palavra-passe",
    "password_ph": "Mín. 8 caract.",
    "confirm": "Confirmar",
    "confirm_ph": "Repetir",
    "register": "Registar",
    "already_registered": "Já registado?",
    "to_login": "Entrar",
    "to_panel": "Ir para o Painel",
    "pw_hint": "A-Z, a-z, 0-9",
    "pw_weak": "Fraca",
    "pw_medium": "Média",
    "pw_strong": "Forte",
    "please_wait": "Por favor aguarde...",
    "success_heading": "Conta Criada!",
    "generate": "Gerar",
    "maintenance_heading": "Manutenção",
    "maintenance_text": "Novos registos estão temporariamente suspensos.",
    "tos_prefix": "Concordo com os",
    "tos_link": "Termos de Serviço",
    "tos_and": "e a",
    "privacy_link": "Política de Privacidade",
    "did_you_mean": "Queria dizer",
    "setup_2fa": "Recomendamos ativar a Autenticação de Dois Fatores (2FA).",
    "copy_pw": "Copiar",
    "need_help": "Precisa de ajuda?",
    "contact_support": "Contactar Suporte",
    "forgot_password": "Esqueceu-se da palavra-passe?",
    "pw_req_length": "Pelo menos {n} caracteres",
    "pw_req_upper": "Uma letra maiúscula (A-Z)",
    "pw_req_lower": "Uma letra minúscula (a-z)",
    "pw_req_number": "Um número (0-9)",
    "email_mx_invalid": "O domínio do e-mail não parece receber mensagens.",
    "pw_hibp_warning": "⚠️ Esta palavra-passe apareceu em {n} fugas de dados.",
    "pw_hibp_ok": "✓ A palavra-passe é segura.",
    "pw_hibp_checking": "A verificar a segurança...",
    "invite_code": "Código de Convite",
    "invite_code_ph": "Insira o código",
    "invite_required": "É necessário um código de convite.",
    "invite_invalid": "Código inválido ou já usado.",
    "demo_notice": "⏱ Esta é uma conta de demonstração e será apagada após {n} hora(s).",
    "username": "Nome de Utilizador",
    "username_ph": "6–8 carateres, apenas a-z",
    "domain": "Domínio",
    "domain_ph": "exemplo.pt",
    "welcome_desc": "Bem-vindo ao painel de controlo de alojamento web. Inicie sessão na sua conta para gerir os seus sites, ficheiros, bases de dados, e-mails e muitos outros serviços.",
    "welcome_subdesc": "Aqui pode configurar domínios, e-mails e redirecionamentos.",
    "language": "Idioma",
    "cookie_text": "Utilizamos cookies essenciais para segurança (CSRF, sessão). Ao continuar, concorda com a utilização de cookies.",
    "cookie_accept": "Aceitar e continuar",
    "a11y_title": "Acessibilidade",
    "a11y_font_size": "Tamanho da letra",
    "a11y_high_contrast": "Alto contraste",
    "a11y_grayscale": "Escala de cinzentos",
    "a11y_reduce_motion": "Reduzir movimento"
  },
  "nl": {
    "name": "Nederlands",
    "subtitle": "web controlepaneel",
    "email": "E-mailadres",
    "email_ph": "user@example.com",
    "password": "Wachtwoord",
    "password_ph": "Min. 8 tekens",
    "confirm": "Bevestigen",
    "confirm_ph": "Herhalen",
    "register": "Registreren",
    "already_registered": "Al geregistreerd?",
    "to_login": "Inloggen",
    "to_panel": "Naar Paneel",
    "pw_hint": "A-Z, a-z, 0-9",
    "pw_weak": "Zwak",
    "pw_medium": "Gemiddeld",
    "pw_strong": "Sterk",
    "please_wait": "Even geduld...",
    "success_heading": "Account Aangemaakt!",
    "generate": "Genereren",
    "maintenance_heading": "Onderhoud",
    "maintenance_text": "Nieuwe registraties zijn tijdelijk gepauzeerd.",
    "tos_prefix": "Ik ga akkoord met de",
    "tos_link": "Servicevoorwaarden",
    "tos_and": "en het",
    "privacy_link": "Privacybeleid",
    "did_you_mean": "Bedoelde u",
    "setup_2fa": "We raden aan om Tweestapsverificatie (2FA) in te schakelen.",
    "copy_pw": "Kopiëren",
    "need_help": "Hulp nodig?",
    "contact_support": "Contacteer Support",
    "forgot_password": "Wachtwoord vergeten?",
    "pw_req_length": "Minimaal {n} tekens",
    "pw_req_upper": "Eén hoofdletter (A-Z)",
    "pw_req_lower": "Eén kleine letter (a-z)",
    "pw_req_number": "Eén cijfer (0-9)",
    "email_mx_invalid": "Het e-maildomein lijkt geen mail te accepteren.",
    "pw_hibp_warning": "⚠️ Dit wachtwoord is in {n} datalekken voorgekomen.",
    "pw_hibp_ok": "✓ Wachtwoord is veilig.",
    "pw_hibp_checking": "Wachtwoordbeveiliging controleren...",
    "invite_code": "Uitnodigingscode",
    "invite_code_ph": "Voer uw code in",
    "invite_required": "Een uitnodigingscode is vereist.",
    "invite_invalid": "Ongeldige of reeds gebruikte code.",
    "demo_notice": "⏱ Dit is een demo-account en wordt na {n} uur verwijderd.",
    "username": "Gebruikersnaam",
    "username_ph": "6–8 tekens, alleen a-z",
    "domain": "Domein",
    "domain_ph": "voorbeeld.nl",
    "welcome_desc": "Welkom bij het webhosting controlepaneel. Log in op uw account om uw websites, bestanden, databases, e-mails en vele andere diensten te beheren.",
    "welcome_subdesc": "Hier kunt u domeinen, e-mails en omleidingen configureren.",
    "language": "Taal",
    "cookie_text": "Wij gebruiken essentiële cookies voor veiligheid (CSRF, sessie). Door verder te gaan, gaat u akkoord met ons cookiegebruik.",
    "cookie_accept": "Accepteren en doorgaan",
    "a11y_title": "Toegankelijkheid",
    "a11y_font_size": "Tekstgrootte",
    "a11y_high_contrast": "Hoog contrast",
    "a11y_grayscale": "Grijstinten",
    "a11y_reduce_motion": "Verminder beweging"
  },
  "id": {
    "name": "Bahasa Indonesia",
    "subtitle": "panel kontrol web",
    "email": "Alamat Email",
    "email_ph": "user@example.com",
    "password": "Kata Sandi",
    "password_ph": "Min. 8 karakter",
    "confirm": "Konfirmasi",
    "confirm_ph": "Ulangi",
    "register": "Daftar",
    "already_registered": "Sudah terdaftar?",
    "to_login": "Masuk",
    "to_panel": "Ke Panel",
    "pw_hint": "A-Z, a-z, 0-9",
    "pw_weak": "Lemah",
    "pw_medium": "Sedang",
    "pw_strong": "Kuat",
    "please_wait": "Mohon tunggu...",
    "success_heading": "Akun Dibuat!",
    "generate": "Hasilkan",
    "maintenance_heading": "Mode Pemeliharaan",
    "maintenance_text": "Pendaftaran baru dihentikan sementara.",
    "tos_prefix": "Saya setuju dengan",
    "tos_link": "Syarat Ketentuan",
    "tos_and": "dan",
    "privacy_link": "Kebijakan Privasi",
    "did_you_mean": "Apakah maksud Anda",
    "setup_2fa": "Kami menyarankan untuk mengaktifkan Autentikasi Dua Faktor (2FA).",
    "copy_pw": "Salin",
    "need_help": "Butuh Bantuan?",
    "contact_support": "Hubungi Dukungan",
    "forgot_password": "Lupa Sandi?",
    "pw_req_length": "Setidaknya {n} karakter",
    "pw_req_upper": "Satu huruf besar (A-Z)",
    "pw_req_lower": "Satu huruf kecil (a-z)",
    "pw_req_number": "Satu angka (0-9)",
    "email_mx_invalid": "Domain email tampaknya tidak dapat menerima pesan.",
    "pw_hibp_warning": "⚠️ Kata sandi ini muncul di {n} kebocoran data.",
    "pw_hibp_ok": "✓ Kata sandi aman.",
    "pw_hibp_checking": "Memeriksa keamanan sandi...",
    "invite_code": "Kode Undangan",
    "invite_code_ph": "Masukkan kode",
    "invite_required": "Kode undangan diperlukan.",
    "invite_invalid": "Kode tidak valid atau sudah digunakan.",
    "demo_notice": "⏱ Ini adalah akun demo dan akan dihapus dalam {n} jam.",
    "username": "Nama Pengguna",
    "username_ph": "6–8 karakter, hanya a-z",
    "domain": "Domain",
    "domain_ph": "contoh.com",
    "welcome_desc": "Selamat datang di panel kontrol web hosting. Masuk ke akun Anda untuk mengelola situs web, file, database, email, dan banyak layanan lainnya.",
    "welcome_subdesc": "Di sini Anda dapat mengonfigurasi domain, email, dan pengalihan.",
    "language": "Bahasa",
    "cookie_text": "Kami menggunakan cookie esensial untuk keamanan (CSRF, sesi). Dengan melanjutkan, Anda menyetujui penggunaan cookie kami.",
    "cookie_accept": "Terima & Lanjutkan",
    "a11y_title": "Aksesibilitas",
    "a11y_font_size": "Ukuran Font",
    "a11y_high_contrast": "Kontras Tinggi",
    "a11y_grayscale": "Skala Abu-abu",
    "a11y_reduce_motion": "Kurangi Gerakan"
  },
  "hi": {
    "name": "हिन्दी",
    "subtitle": "वेब कंट्रोल पैनल",
    "email": "ईमेल पता",
    "email_ph": "user@example.com",
    "password": "पासवर्ड",
    "password_ph": "न्यूनतम 8 वर्ण",
    "confirm": "पुष्टि करें",
    "confirm_ph": "दोहराएं",
    "register": "रजिस्टर करें",
    "already_registered": "पहले से पंजीकृत हैं?",
    "to_login": "लॉगिन करें",
    "to_panel": "पैनल पर जाएं",
    "pw_hint": "A-Z, a-z, 0-9",
    "pw_weak": "कमज़ोर",
    "pw_medium": "मध्यम",
    "pw_strong": "मजबूत",
    "please_wait": "कृपया प्रतीक्षा करें...",
    "success_heading": "खाता बन गया!",
    "generate": "जनरेट करें",
    "maintenance_heading": "रखरखाव",
    "maintenance_text": "रखरखाव के कारण नए पंजीकरण अस्थायी रूप से रोक दिए गए हैं।",
    "tos_prefix": "मैं सहमत हूँ",
    "tos_link": "सेवा की शर्तों",
    "tos_and": "और",
    "privacy_link": "गोपनीयता नीति",
    "did_you_mean": "क्या आपका मतलब था",
    "setup_2fa": "हम टू-फैक्टर ऑथेंटिकेशन (2FA) सक्षम करने की सलाह देते हैं।",
    "copy_pw": "कॉपी करें",
    "need_help": "मदद चाहिए?",
    "contact_support": "सहायता से संपर्क करें",
    "forgot_password": "पासवर्ड भूल गए?",
    "pw_req_length": "कम से कम {n} वर्ण",
    "pw_req_upper": "एक बड़ा अक्षर (A-Z)",
    "pw_req_lower": "एक छोटा अक्षर (a-z)",
    "pw_req_number": "एक संख्या (0-9)",
    "email_mx_invalid": "ईमेल डोमेन मेल स्वीकार नहीं कर रहा है।",
    "pw_hibp_warning": "⚠️ यह पासवर्ड {n} डेटा लीक में पाया गया है।",
    "pw_hibp_ok": "✓ पासवर्ड सुरक्षित है।",
    "pw_hibp_checking": "पासवर्ड सुरक्षा की जाँच कर रहा है...",
    "invite_code": "आमंत्रण कोड",
    "invite_code_ph": "कोड दर्ज करें",
    "invite_required": "पंजीकरण के लिए आमंत्रण कोड आवश्यक है।",
    "invite_invalid": "अमान्य या उपयोग किया गया कोड।",
    "demo_notice": "⏱ यह डेमो खाता है और {n} घंटे बाद हटा दिया जाएगा।",
    "username": "उपयोगकर्ता नाम",
    "username_ph": "6–8 अक्षर, केवल a-z",
    "domain": "डोमेन",
    "domain_ph": "example.in",
    "welcome_desc": "वेब होस्टिंग कंट्रोल पैनल में आपका स्वागत है। अपनी वेबसाइटों, फ़ाइलों, डेटाबेस, ईमेल और कई अन्य सेवाओं को प्रबंधित करने के लिए अपने खाते में लॉग इन करें।",
    "welcome_subdesc": "यहाँ डोमेन, ईमेल और रीडायरेक्ट कॉन्फ़िगर किए जा सकते हैं।",
    "language": "भाषा",
    "cookie_text": "हम सुरक्षा (CSRF, सत्र) के लिए आवश्यक कुकीज़ का उपयोग करते हैं। जारी रखकर, आप हमारे कुकी उपयोग से सहमत होते हैं।",
    "cookie_accept": "स्वीकार करें और जारी रखें",
    "a11y_title": "सुगमता",
    "a11y_font_size": "फ़ॉन्ट का आकार",
    "a11y_high_contrast": "उच्च कंट्रास्ट",
    "a11y_grayscale": "ग्रेस्केल",
    "a11y_reduce_motion": "गति कम करें"
  },
  "pl": {
    "name": "Polski",
    "subtitle": "internetowy panel sterowania",
    "email": "Adres e-mail",
    "email_ph": "user@example.com",
    "password": "Hasło",
    "password_ph": "Min. 8 znaków",
    "confirm": "Potwierdź",
    "confirm_ph": "Powtórz",
    "register": "Zarejestruj się",
    "already_registered": "Już zarejestrowany?",
    "to_login": "Zaloguj się",
    "to_panel": "Do panelu",
    "pw_hint": "A-Z, a-z, 0-9",
    "pw_weak": "Słabe",
    "pw_medium": "Średnie",
    "pw_strong": "Silne",
    "please_wait": "Proszę czekać...",
    "success_heading": "Konto Utworzone!",
    "generate": "Generuj",
    "maintenance_heading": "Przerwa Techniczna",
    "maintenance_text": "Nowe rejestracje są tymczasowo wstrzymane z powodu prac konserwacyjnych.",
    "tos_prefix": "Zgadzam się z",
    "tos_link": "Regulaminem Świadczenia Usług",
    "tos_and": "oraz",
    "privacy_link": "Polityką Prywatności",
    "did_you_mean": "Czy chodziło Ci o",
    "setup_2fa": "Zalecamy włączenie uwierzytelniania dwuskładnikowego (2FA).",
    "copy_pw": "Kopiuj",
    "need_help": "Potrzebujesz pomocy?",
    "contact_support": "Skontaktuj się ze wsparciem",
    "forgot_password": "Zapomniałeś hasła?",
    "pw_req_length": "Co najmniej {n} znaków",
    "pw_req_upper": "Jedna wielka litera (A-Z)",
    "pw_req_lower": "Jedna mała litera (a-z)",
    "pw_req_number": "Jedna cyfra (0-9)",
    "email_mx_invalid": "Domena e-mail prawdopodobnie nie odbiera wiadomości.",
    "pw_hibp_warning": "⚠️ To hasło pojawiło się w {n} wyciekach danych.",
    "pw_hibp_ok": "✓ Hasło jest bezpieczne.",
    "pw_hibp_checking": "Sprawdzanie bezpieczeństwa hasła...",
    "invite_code": "Kod Zaproszenia",
    "invite_code_ph": "Wprowadź kod zaproszenia",
    "invite_required": "Kod zaproszenia jest wymagany do rejestracji.",
    "invite_invalid": "Nieprawidłowy lub użyty kod.",
    "demo_notice": "⏱ To jest konto demonstracyjne i zostanie usunięte po {n} godzinie/godzinach.",
    "username": "Nazwa użytkownika",
    "username_ph": "6–8 znaków, tylko a-z",
    "domain": "Domena",
    "domain_ph": "przyklad.pl",
    "welcome_desc": "Witamy w panelu sterowania hostingiem internetowym. Zaloguj się na swoje konto, aby zarządzać witrynami, plikami, bazami danych, pocztą e-mail i wieloma innymi usługami.",
    "welcome_subdesc": "Tutaj można skonfigurować domeny, adresy e-mail i przekierowania.",
    "language": "Język",
    "cookie_text": "Używamy essential cookies w celach bezpieczeństwa (CSRF, sesja). Kontynuując, zgadzasz się na użycie plików cookie.",
    "cookie_accept": "Zaakceptuj i kontynuuj",
    "a11y_title": "Dostępność",
    "a11y_font_size": "Rozmiar czcionki",
    "a11y_high_contrast": "Wysoki kontrast",
    "a11y_grayscale": "Odcienie szarości",
    "a11y_reduce_motion": "Redukuj ruch"
  },
  "tr": {
    "name": "Türkçe",
    "subtitle": "web kontrol paneli",
    "email": "E-posta Adresi",
    "email_ph": "user@example.com",
    "password": "Şifre",
    "password_ph": "Min. 8 kar.",
    "confirm": "Doğrula",
    "confirm_ph": "Tekrar et",
    "register": "Kayıt Ol",
    "already_registered": "Zaten kayıtlı mısınız?",
    "to_login": "Giriş Yap",
    "to_panel": "Panele Git",
    "pw_hint": "A-Z, a-z, 0-9",
    "pw_weak": "Zayıf",
    "pw_medium": "Orta",
    "pw_strong": "Güçlü",
    "please_wait": "Lütfen bekleyin...",
    "success_heading": "Hesap Oluşturuldu!",
    "generate": "Oluştur",
    "maintenance_heading": "Bakım Modu",
    "maintenance_text": "Yeni kayıtlar bakım nedeniyle geçici olarak duraklatılmıştır.",
    "tos_prefix": "Kabul ediyorum:",
    "tos_link": "Hizmet Şartları",
    "tos_and": "ve",
    "privacy_link": "Gizlilik Politikası",
    "did_you_mean": "Bunu mu demek istediniz",
    "setup_2fa": "İki Faktörlü Doğrulamayı (2FA) etkinleştirmenizi öneririz.",
    "copy_pw": "Kopyala",
    "need_help": "Yardıma mı ihtiyacınız var?",
    "contact_support": "Destek ile İletişime Geç",
    "forgot_password": "Şifremi unuttum?",
    "pw_req_length": "En az {n} karakter",
    "pw_req_upper": "Bir büyük harf (A-Z)",
    "pw_req_lower": "Bir küçük harf (a-z)",
    "pw_req_number": "Bir rakam (0-9)",
    "email_mx_invalid": "E-posta alanı ileti kabul etmiyor gibi görünüyor.",
    "pw_hibp_warning": "⚠️ Bu şifre {n} veri sızıntısında bulundu.",
    "pw_hibp_ok": "✓ Şifre güvenli.",
    "pw_hibp_checking": "Şifre güvenliği kontrol ediliyor...",
    "invite_code": "Davet Kodu",
    "invite_code_ph": "Davet kodunuzu girin",
    "invite_required": "Kayıt için davet kodu gereklidir.",
    "invite_invalid": "Geçersiz veya kullanılmış kod.",
    "demo_notice": "⏱ Bu bir demo hesabıdır ve {n} saat sonra otomatik olarak silinecektir.",
    "username": "Kullanıcı Adı",
    "username_ph": "6–8 karakter, yalnızca a-z",
    "domain": "Alan Adı (Domain)",
    "domain_ph": "ornek.com",
    "welcome_desc": "Web barındırma kontrol paneline hoş geldiniz. Web sitelerinizi, dosyalarınızı, veritabanlarınızı, e-postalarınızı ve diğer birçok hizmeti yönetmek için hesabınıza giriş yapın.",
    "welcome_subdesc": "Burada alan adları, e-postalar ve yönlendirmeler yapılandırılabilir.",
    "language": "Dil",
    "cookie_text": "Güvenlik için (CSRF, oturum) gerekli çerezleri kullanıyoruz. Devam ederek çerez kullanımını kabul etmiş olursunuz.",
    "cookie_accept": "Kabul Et ve Devam Et",
    "a11y_title": "Erişilebilirlik",
    "a11y_font_size": "Yazı Boyutu",
    "a11y_high_contrast": "Yüksek Karşıtlık",
    "a11y_grayscale": "Gri Tonlamalı",
    "a11y_reduce_motion": "Hareketi Azalt"
  },
  "is": {
    "name": "Íslenska",
    "subtitle": "vefstjórnarborð",
    "email": "Netfang",
    "email_ph": "user@example.com",
    "password": "Lykilorð",
    "password_ph": "Lágm. 8 stafir",
    "confirm": "Staðfesta",
    "confirm_ph": "Endurtaka",
    "register": "Skrá",
    "already_registered": "Ertu þegar skráður?",
    "to_login": "Innskráning",
    "to_panel": "Á stjórnborð",
    "pw_hint": "A-Z, a-z, 0-9",
    "pw_weak": "Veikt",
    "pw_medium": "Miðlungs",
    "pw_strong": "Sterkt",
    "please_wait": "Vinsamlegast bíðið...",
    "success_heading": "Reikningur búinn til!",
    "generate": "Búa til",
    "maintenance_heading": "Viðhaldshamur",
    "maintenance_text": "Nýskráningar eru tímabundið hlé vegna viðhalds.",
    "tos_prefix": "Ég samþykki",
    "tos_link": "Þjónustuskilmála",
    "tos_and": "og",
    "privacy_link": "Persónuverndarstefnu",
    "did_you_mean": "Áttirðu við",
    "setup_2fa": "Við mælum með því að virkja tvíþætta auðkenningu (2FA).",
    "copy_pw": "Afrita",
    "need_help": "Þarftu hjálp?",
    "contact_support": "Hafa samband við þjónustuver",
    "forgot_password": "Gleymt lykilorð?",
    "pw_req_length": "Að minnsta kosti {n} stafir",
    "pw_req_upper": "Einn stór stafur (A-Z)",
    "pw_req_lower": "Einn lítill stafur (a-z)",
    "pw_req_number": "Ein tala (0-9)",
    "email_mx_invalid": "Netfangið virðist ekki taka við pósti.",
    "pw_hibp_warning": "⚠️ Þetta lykilorð fannst í {n} gagnalekum.",
    "pw_hibp_ok": "✓ Lykilorð er öruggt.",
    "pw_hibp_checking": "Athugar öryggi lykilorðs...",
    "invite_code": "Boðskóði",
    "invite_code_ph": "Sláðu inn kóða",
    "invite_required": "Boðskóði er nauðsynlegur.",
    "invite_invalid": "Ógildur eða notaður kóði.",
    "demo_notice": "⏱ Þetta er prufureikningur og verður eytt eftir {n} klst.",
    "username": "Notendanafn",
    "username_ph": "6–8 stafir, aðeins a-z",
    "domain": "Lén",
    "domain_ph": "dæmi.is",
    "welcome_desc": "Velkomin í stjórnborð vefhýsingar. Skráðu þig inn á aðganginn þinn til að stjórna vefsvæðum, skrám, gagnagrunnum, tölvupósti og mörgum öðrum þjónustum.",
    "welcome_subdesc": "Hér er hægt að stilla lén, tölvupóst og áframsendingar.",
    "language": "Tungumál",
    "cookie_text": "Við notum nauðsynlegar vefkökur fyrir öryggi (CSRF, lotu). Með því að halda áfram samþykkir þú kökunotkun okkar.",
    "cookie_accept": "Samþykkja og halda áfram",
    "a11y_title": "Aðgengi",
    "a11y_font_size": "Leturstærð",
    "a11y_high_contrast": "Háar mótsetningar",
    "a11y_grayscale": "Grátónar",
    "a11y_reduce_motion": "Draga úr hreyfingu"
  },
  "no": {
    "name": "Norsk",
    "subtitle": "web kontrollpanel",
    "email": "E-postadresse",
    "email_ph": "user@example.com",
    "password": "Passord",
    "password_ph": "Min. 8 tegn",
    "confirm": "Bekreft",
    "confirm_ph": "Gjenta",
    "register": "Registrer",
    "already_registered": "Allerede registrert?",
    "to_login": "Log inn",
    "to_panel": "Til Panel",
    "pw_hint": "A-Z, a-z, 0-9",
    "pw_weak": "Svakt",
    "pw_medium": "Middels",
    "pw_strong": "Sterkt",
    "please_wait": "Vennligst vent...",
    "success_heading": "Konto Opprettet!",
    "generate": "Generer",
    "maintenance_heading": "Vedlikehold",
    "maintenance_text": "Nye registreringer er midlertidig stanset på grunn av vedlikehold.",
    "tos_prefix": "Jeg godtar",
    "tos_link": "Tjenestevilkårene",
    "tos_and": "og",
    "privacy_link": "Personvernerklæringen",
    "did_you_mean": "Mente du",
    "setup_2fa": "Vi anbefaler å aktivere totrinnskontroll (2FA).",
    "copy_pw": "Kopier",
    "need_help": "Trenger du hjelp?",
    "contact_support": "Kontakt kundeservice",
    "forgot_password": "Glemt passord?",
    "pw_req_length": "Minst {n} tegn",
    "pw_req_upper": "En stor bokstav (A-Z)",
    "pw_req_lower": "En liten bokstav (a-z)",
    "pw_req_number": "Et tall (0-9)",
    "email_mx_invalid": "E-postdomenet mottar ikke e-post.",
    "pw_hibp_warning": "⚠️ Dette passordet dukket opp i {n} datalekkasjer.",
    "pw_hibp_ok": "✓ Passordet er trygt.",
    "pw_hibp_checking": "Sjekker passordsikkerhet...",
    "invite_code": "Invitasjonskode",
    "invite_code_ph": "Skriv inn kode",
    "invite_required": "En invitasjonskode kreves.",
    "invite_invalid": "Ugyldig eller brukt kode.",
    "demo_notice": "⏱ Dette er en demokonto og vil bli slettet om {n} time(r).",
    "username": "Brukernavn",
    "username_ph": "6–8 tegn, kun a-z",
    "domain": "Domene",
    "domain_ph": "eksempel.no",
    "welcome_desc": "Velkommen til kontrollpanelet for webhotell. Logg inn på kontoen din for å administrere nettsteder, filer, databaser, e-post og mange andre tjenester.",
    "welcome_subdesc": "Her kan du konfigurere domener, e-post og omdirigeringer.",
    "language": "Språk",
    "cookie_text": "Vi bruker nødvendige informasjonskapsler for sikkerhet (CSRF, sesjon). Ved å fortsette godtar du vår bruk av informasjonskapsler.",
    "cookie_accept": "Godta og fortsett",
    "a11y_title": "Tilgjengelighet",
    "a11y_font_size": "Skriftstørrelse",
    "a11y_high_contrast": "Høy kontrast",
    "a11y_grayscale": "Gråtoner",
    "a11y_reduce_motion": "Redusere bevegelse"
  },
  "sv": {
    "name": "Svenska",
    "subtitle": "webbkontrollpanel",
    "email": "E-postadress",
    "email_ph": "user@example.com",
    "password": "Lösenord",
    "password_ph": "Minst 8 tecken",
    "confirm": "Bekräfta",
    "confirm_ph": "Upprepa",
    "register": "Registrera",
    "already_registered": "Redan registrerad?",
    "to_login": "Logga in",
    "to_panel": "Till Panelen",
    "pw_hint": "A-Z, a-z, 0-9",
    "pw_weak": "Svagt",
    "pw_medium": "Medel",
    "pw_strong": "Starkt",
    "please_wait": "Vänta...",
    "success_heading": "Konto Skapat!",
    "generate": "Generera",
    "maintenance_heading": "Underhållsläge",
    "maintenance_text": "Nya registreringar är tillfälligt pausade på grund av underhåll.",
    "tos_prefix": "Jag godkänner",
    "tos_link": "Användarvillkoren",
    "tos_and": "och",
    "privacy_link": "Integritetspolicyn",
    "did_you_mean": "Menade du",
    "setup_2fa": "Vi rekommenderar att aktivera tvåfaktorsautentisering (2FA).",
    "copy_pw": "Kopiera",
    "need_help": "Behöver du hjälp?",
    "contact_support": "Kontakta supporten",
    "forgot_password": "Glömt lösenord?",
    "pw_req_length": "Minst {n} tecken",
    "pw_req_upper": "En stor bokstav (A-Z)",
    "pw_req_lower": "En liten bokstav (a-z)",
    "pw_req_number": "En siffra (0-9)",
    "email_mx_invalid": "E-postdomänen verkar inte ta emot meddelanden.",
    "pw_hibp_warning": "⚠️ Detta lösenord hittades i {n} dataläckor.",
    "pw_hibp_ok": "✓ Lösenordet är säkert.",
    "pw_hibp_checking": "Kontrollerar lösenordets säkerhet...",
    "invite_code": "Inbjudningskod",
    "invite_code_ph": "Ange kod",
    "invite_required": "Inbjudningskod krävs för att registrera sig.",
    "invite_invalid": "Ogiltig eller använd inbjudningskod.",
    "demo_notice": "⏱ Detta är ett demokonto och raderas automatiskt om {n} timme(r).",
    "username": "Användarnamn",
    "username_ph": "6–8 tecken, endast a-z",
    "domain": "Domän",
    "domain_ph": "exempel.se",
    "welcome_desc": "Välkommen till kontrollpanelen för webbhotell. Logga in på ditt konto för att hantera dina webbplatser, filer, databaser, e-postmeddelanden och många andra tjänster.",
    "welcome_subdesc": "Här kan du konfigurera domäner, e-post och omdirigeringar.",
    "language": "Språk",
    "cookie_text": "Vi använder nödvändiga kakor för säkerhet (CSRF, session). Genom att fortsätta godkänner du vår användning av kakor.",
    "cookie_accept": "Godkänn och fortsätt",
    "a11y_title": "Tillgänglighet",
    "a11y_font_size": "Textstorlek",
    "a11y_high_contrast": "Hög kontrast",
    "a11y_grayscale": "Gråskala",
    "a11y_reduce_motion": "Minska rörelse"
  },
  "fi": {
    "name": "Suomi",
    "subtitle": "verkkohallintapaneeli",
    "email": "Sähköpostiosoite",
    "email_ph": "user@example.com",
    "password": "Salasana",
    "password_ph": "Väh. 8 merkkiä",
    "confirm": "Vahvista",
    "confirm_ph": "Toista",
    "register": "Rekisteröidy",
    "already_registered": "Jo rekisteröitynyt?",
    "to_login": "Kirjaudu",
    "to_panel": "Paneeliin",
    "pw_hint": "A-Z, a-z, 0-9",
    "pw_weak": "Heikko",
    "pw_medium": "Keskitaso",
    "pw_strong": "Vahva",
    "please_wait": "Odota...",
    "success_heading": "Tili Luotu!",
    "generate": "Luo salasana",
    "maintenance_heading": "Huoltokatko",
    "maintenance_text": "Uudet rekisteröinnit on väliaikaisesti keskeytetty huollon vuoksi.",
    "tos_prefix": "Hyväksyn",
    "tos_link": "Käyttöehdot",
    "tos_and": "ja",
    "privacy_link": "Tietosuojakäytännön",
    "did_you_mean": "Tarkoititko",
    "setup_2fa": "Suosittelemme kaksivaiheisen tunnistautumisen (2FA) käyttöönottoa.",
    "copy_pw": "Kopioi",
    "need_help": "Tarvitsetko apua?",
    "contact_support": "Ota yhteyttä tukeen",
    "forgot_password": "Salasana unohtunut?",
    "pw_req_length": "Vähintään {n} merkkiä",
    "pw_req_upper": "Yksi iso kirjain (A-Z)",
    "pw_req_lower": "Yksi pieni kirjain (a-z)",
    "pw_req_number": "Yksi numero (0-9)",
    "email_mx_invalid": "Sähköpostin verkkotunnus ei näytä vastaanottavan postia.",
    "pw_hibp_warning": "⚠️ Tämä salasana löytyi {n} tietovuodosta.",
    "pw_hibp_ok": "✓ Salasana on turvallinen.",
    "pw_hibp_checking": "Tarkistetaan salasanan turvallisuutta...",
    "invite_code": "Kutsukoodi",
    "invite_code_ph": "Syötä koodi",
    "invite_required": "Rekisteröitymiseen tarvitaan kutsukoodi.",
    "invite_invalid": "Virheellinen tai jo käytetty koodi.",
    "demo_notice": "⏱ Tämä on demotili ja poistetaan {n} tunnin kuluttua.",
    "username": "Käyttäjätunnus",
    "username_ph": "6–8 merkkiä, vain a-z",
    "domain": "Verkkotunnus",
    "domain_ph": "esimerkki.fi",
    "welcome_desc": "Tervetuloa web-hotellin hallintapaneeliin. Kirjaudu tilillesi hallitaksesi verkkosivustoja, tiedostoja, tietokantoja, sähköposteja ja monia muita palveluita.",
    "welcome_subdesc": "Täällä voit määrittää verkkotunnuksia, sähköposteja ja uudelleenohjauksia.",
    "language": "Kieli",
    "cookie_text": "Käytämme välttämättömiä evästeitä turvallisuuden takaamiseksi (CSRF, istunto). Jatkamalla hyväksyt evästeiden käytön.",
    "cookie_accept": "Hyväksy ja jatka",
    "a11y_title": "Esteettömyys",
    "a11y_font_size": "Fonttikoko",
    "a11y_high_contrast": "Korkea kontrasti",
    "a11y_grayscale": "Harmaasävy",
    "a11y_reduce_motion": "Vähennä liikettä"
  },
  "ru": {
    "name": "Русский",
    "subtitle": "панель управления",
    "email": "Адрес электронной почты",
    "email_ph": "user@example.com",
    "password": "Пароль",
    "password_ph": "Мин. 8 симв.",
    "confirm": "Подтвердить",
    "confirm_ph": "Повторить",
    "register": "Зарегистрироваться",
    "already_registered": "Уже зарегистрированы?",
    "to_login": "Войти",
    "to_panel": "В Панель",
    "pw_hint": "A-Z, a-z, 0-9",
    "pw_weak": "Слабый",
    "pw_medium": "Средний",
    "pw_strong": "Надежный",
    "please_wait": "Пожалуйста, подождите...",
    "success_heading": "Аккаунт создан!",
    "generate": "Сгенерировать",
    "maintenance_heading": "Режим обслуживания",
    "maintenance_text": "Новые регистрации временно приостановлены.",
    "tos_prefix": "Я согласен с",
    "tos_link": "Условиями обслуживания",
    "tos_and": "и",
    "privacy_link": "Политикой конфиденциальности",
    "did_you_mean": "Вы имели в виду",
    "setup_2fa": "Мы рекомендуем включить двухфакторную аутентификацию (2FA).",
    "copy_pw": "Копировать",
    "need_help": "Нужна помощь?",
    "contact_support": "Связаться с поддержкой",
    "forgot_password": "Забыли пароль?",
    "pw_req_length": "Не менее {n} символов",
    "pw_req_upper": "Одна заглавная буква (A-Z)",
    "pw_req_lower": "Одна строчная буква (a-z)",
    "pw_req_number": "Одна цифра (0-9)",
    "email_mx_invalid": "Домен электронной почты не принимает письма.",
    "pw_hibp_warning": "⚠️ Этот пароль был найден в {n} утечках данных.",
    "pw_hibp_ok": "✓ Пароль надежен.",
    "pw_hibp_checking": "Проверка безопасности пароля...",
    "invite_code": "Код приглашения",
    "invite_code_ph": "Введите код",
    "invite_required": "Для регистрации требуется код приглашения.",
    "invite_invalid": "Недействительный или использованный код.",
    "demo_notice": "⏱ Это демо-аккаунт, он будет удален через {n} час(ов).",
    "username": "Имя пользователя",
    "username_ph": "6–8 символов, только a-z",
    "domain": "Домен",
    "domain_ph": "example.ru",
    "welcome_desc": "Добро пожаловать в панель управления веб-хостингом. Войдите в свой аккаунт, чтобы управлять сайтами, файлами, базами данных, электронной почтой и многими другими службами.",
    "welcome_subdesc": "Здесь можно настроить домены, электронную почту и перенаправления.",
    "language": "Язык",
    "cookie_text": "Мы используем основные файлы cookie для безопасности (CSRF, сессия). Продолжая, вы соглашаетесь с использованием cookie.",
    "cookie_accept": "Принять и продолжить",
    "a11y_title": "Доступность",
    "a11y_font_size": "Размер шрифта",
    "a11y_high_contrast": "Высокая контрастность",
    "a11y_grayscale": "Оттенки серого",
    "a11y_reduce_motion": "Уменьшить движение"
  },
  "ko": {
    "name": "한국어",
    "subtitle": "웹 제어 패널",
    "email": "이메일 주소",
    "email_ph": "user@example.com",
    "password": "비밀번호",
    "password_ph": "최소 8자",
    "confirm": "확인",
    "confirm_ph": "비밀번호 반복",
    "register": "등록",
    "already_registered": "이미 등록하셨나요?",
    "to_login": "로그인",
    "to_panel": "패널로 이동",
    "pw_hint": "A-Z, a-z, 0-9",
    "pw_weak": "약함",
    "pw_medium": "보통",
    "pw_strong": "강함",
    "please_wait": "잠시만 기다려주세요...",
    "success_heading": "계정이 생성되었습니다!",
    "generate": "생성",
    "maintenance_heading": "유지보수 모드",
    "maintenance_text": "유지보수로 인해 신규 가입이 일시 중단되었습니다.",
    "tos_prefix": "본인은",
    "tos_link": "서비스 약관",
    "tos_and": "및",
    "privacy_link": "개인정보 보호정책",
    "did_you_mean": "다음을 찾으시나요?",
    "setup_2fa": "초대를 수락한 후 2단계 인증(2FA)을 활성화하는 것을 권장합니다.",
    "copy_pw": "복사",
    "need_help": "도움이 필요하신가요?",
    "contact_support": "고객 지원 문의",
    "forgot_password": "비밀번호를 잊으셨나요?",
    "pw_req_length": "최소 {n}자",
    "pw_req_upper": "대문자 1개 이상(A-Z)",
    "pw_req_lower": "소문자 1개 이상(a-z)",
    "pw_req_number": "숫자 1개 이상(0-9)",
    "email_mx_invalid": "이메일 도메인이 메일을 수신할 수 없습니다.",
    "pw_hibp_warning": "⚠️ 이 비밀번호는 {n}번의 데이터 유출에서 발견되었습니다.",
    "pw_hibp_ok": "✓ 안전한 비밀번호입니다.",
    "pw_hibp_checking": "비밀번호 안전성 검사 중...",
    "invite_code": "초대 코드",
    "invite_code_ph": "코드를 입력하세요",
    "invite_required": "가입하려면 초대 코드가 필요합니다.",
    "invite_invalid": "유효하지 않거나 이미 사용된 코드입니다.",
    "demo_notice": "⏱ 이 계정은 데모 계정이며 {n}시간 후에 삭제됩니다.",
    "username": "사용자 이름",
    "username_ph": "6–8자, a-z만 가능",
    "domain": "도메인",
    "domain_ph": "example.co.kr",
    "welcome_desc": "웹 호스팅 제어판에 오신 것을 환영합니다. 계정에 로그인하여 웹사이트, 파일, 데이터베이스, 이메일 및 기타 다양한 서비스를 관리하세요.",
    "welcome_subdesc": "여기에서 도메인, 이메일 및 리디렉션을 구성할 수 있습니다.",
    "language": "언어",
    "cookie_text": "보안(CSRF, 세션)을 위해 필수 쿠키를 사용합니다. 계속 진행하면 쿠키 사용에 동의하는 것으로 간주됩니다.",
    "cookie_accept": "동의 및 계속",
    "a11y_title": "접근성",
    "a11y_font_size": "글꼴 크기",
    "a11y_high_contrast": "고대비",
    "a11y_grayscale": "흑백",
    "a11y_reduce_motion": "동작 줄이기"
  },
  "zh": {
    "name": "中文",
    "subtitle": "网络控制面板",
    "email": "电子邮件地址",
    "email_ph": "user@example.com",
    "password": "密码",
    "password_ph": "至少8个字符",
    "confirm": "确认密码",
    "confirm_ph": "重复密码",
    "register": "注册",
    "already_registered": "已经注册？",
    "to_login": "登录",
    "to_panel": "前往控制面板",
    "pw_hint": "A-Z, a-z, 0-9",
    "pw_weak": "弱",
    "pw_medium": "中",
    "pw_strong": "强",
    "please_wait": "请稍候...",
    "success_heading": "帐户已创建！",
    "generate": "生成",
    "maintenance_heading": "维护模式",
    "maintenance_text": "由于系统维护，新用户注册已暂停。",
    "tos_prefix": "我同意",
    "tos_link": "服务条款",
    "tos_and": "和",
    "privacy_link": "隐私政策",
    "did_you_mean": "您是不是要找",
    "setup_2fa": "我们建议您在接受邀请后启用双因素身份验证 (2FA)。",
    "copy_pw": "复制",
    "need_help": "需要帮助？",
    "contact_support": "联系支持团队",
    "forgot_password": "忘记密码？",
    "pw_req_length": "至少 {n} 个字符",
    "pw_req_upper": "一个大写字母 (A-Z)",
    "pw_req_lower": "一个小写字母 (a-z)",
    "pw_req_number": "一个数字 (0-9)",
    "email_mx_invalid": "该电子邮件域似乎无法接收邮件。",
    "pw_hibp_warning": "⚠️ 此密码已在 {n} 次数据泄露中出现。",
    "pw_hibp_ok": "✓ 密码安全。",
    "pw_hibp_checking": "正在检查密码安全性...",
    "invite_code": "邀请码",
    "invite_code_ph": "输入邀请码",
    "invite_required": "注册需要邀请码。",
    "invite_invalid": "邀请码无效或已使用。",
    "demo_notice": "⏱ 这是一个演示帐户，将在 {n} 小时后自动删除。",
    "username": "用户名",
    "username_ph": "6–8 个字符，仅限 a-z",
    "domain": "域名",
    "domain_ph": "example.cn",
    "welcome_desc": "欢迎使用虚拟主机控制面板。登录您的帐户以管理您的网站、文件、数据库、电子邮件和许多其他服务。",
    "welcome_subdesc": "在此处可以配置域名、电子邮件和重定向。",
    "language": "语言",
    "cookie_text": "我们使用必要的 Cookie 来保证安全（CSRF、会话）。继续操作即表示您同意我们使用 Cookie。",
    "cookie_accept": "接受并继续",
    "a11y_title": "无障碍",
    "a11y_font_size": "字号",
    "a11y_high_contrast": "高对比度",
    "a11y_grayscale": "灰度",
    "a11y_reduce_motion": "减弱动态效果"
  }
};




    const langDropdown = document.getElementById('langDropdown');
    const langBtn = document.getElementById('langBtn');

    // ── Password Generator ─────────────────────────────────────────────────────
    const generatePwBtn = document.getElementById('generatePwBtn');
    if (generatePwBtn) generatePwBtn.addEventListener('click', generatePassword);

    function generatePassword() {
      const chars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!@#$%^&*";
      let pwd = "";
      pwd += "ABCDEFGHIJKLMNOPQRSTUVWXYZ"[Math.floor(Math.random() * 26)];
      pwd += "abcdefghijklmnopqrstuvwxyz"[Math.floor(Math.random() * 26)];
      pwd += "0123456789"[Math.floor(Math.random() * 10)];
      for (let i = 0; i < 9; i++) pwd += chars[Math.floor(Math.random() * chars.length)];
      pwd = pwd.split('').sort(() => 0.5 - Math.random()).join('');

      const p1 = document.getElementById('passwd');
      const p2 = document.getElementById('passwd2');
      p1.value = pwd;
      p2.value = pwd;

      // Briefly show password so user can see what was generated
      p1.type = 'text'; p2.type = 'text';
      // Update eye button icons
      document.querySelectorAll('.eye-btn').forEach(btn => {
        btn.querySelector('.show-icon').style.display = 'none';
        btn.querySelector('.hide-icon').style.display = 'block';
      });
      p1.dispatchEvent(new Event('input'));

      // Show copy button
      const copyBtn = document.getElementById('copyPwBtn');
      if (copyBtn) copyBtn.style.display = 'flex';

      setTimeout(() => {
        p1.type = 'password'; p2.type = 'password';
        document.querySelectorAll('.eye-btn').forEach(btn => {
          btn.querySelector('.show-icon').style.display = 'block';
          btn.querySelector('.hide-icon').style.display = 'none';
        });
      }, 4000);
    }

    // ── Eye Toggle (Password Visibility) ──────────────────────────────────────
    document.querySelectorAll('.eye-btn').forEach(btn => {
      btn.addEventListener('click', function () {
        const targetId = this.dataset.target;
        const input = document.getElementById(targetId);
        if (!input) return;
        const isHidden = input.type === 'password';
        input.type = isHidden ? 'text' : 'password';
        this.querySelector('.show-icon').style.display = isHidden ? 'none' : 'block';
        this.querySelector('.hide-icon').style.display = isHidden ? 'block' : 'none';
      });
    });

    // ── Copy Password Button ───────────────────────────────────────────────────
    const copyPwBtn = document.getElementById('copyPwBtn');
    if (copyPwBtn) {
      copyPwBtn.addEventListener('click', function () {
        const pwEl = document.getElementById('passwd');
        const pw = pwEl ? pwEl.value : '';
        if (!pw) return;
        navigator.clipboard.writeText(pw).then(() => {
          this.classList.add('copied');
          const label = this.querySelector('#copyPwLabel');
          const origText = label.textContent;
          label.textContent = '✓';
          setTimeout(() => {
            this.classList.remove('copied');
            label.textContent = origText;
          }, 2000);
        });
      });
    }

    // Show copy button when user types password manually
    if (pwInput) {
      pwInput.addEventListener('input', function () {
        const copyBtn = document.getElementById('copyPwBtn');
        if (copyBtn) copyBtn.style.display = this.value ? 'flex' : 'none';
      });
    }

    let currentLang = 'en';
    function setLanguage(langCode) {
      currentLang = langCode;
      const dict = I18N[langCode] || I18N['en'];
      localStorage.setItem('cwp_lang', langCode);
      const langLabel = document.getElementById('currentLangLabel');
      if (langLabel) langLabel.textContent = dict.name;

      const isRtl = ['ar', 'he', 'fa'].includes(langCode);
      document.documentElement.dir = isRtl ? 'rtl' : 'ltr';
      document.documentElement.lang = langCode;
      document.body.classList.toggle('rtl', isRtl);

      document.querySelectorAll('[data-i18n]').forEach(el => {
        const key = el.dataset.i18n;
        if (dict[key]) {
          let text = dict[key];
          if (key === 'demo_notice' && el.dataset.i18nDemoHours) {
            text = text.replace('{n}', el.dataset.i18nDemoHours);
          }
          el.textContent = text;
        }
      });

      document.querySelectorAll('[data-i18n-ph]').forEach(el => {
        const key = el.dataset.i18nPh;
        if (dict[key]) el.placeholder = dict[key];
      });

      document.querySelectorAll('[data-i18n-min]').forEach(el => {
        const key = el.dataset.i18nMin;
        const checklist = document.getElementById('pwChecklist');
        const minLen = checklist ? checklist.dataset.min : 8;
        if (dict[key]) el.textContent = dict[key].replace('{n}', minLen);
      });

      document.querySelectorAll('.lang-item').forEach(btn => {
        btn.classList.toggle('active', btn.dataset.lang === langCode);
      });
    }

    if (langDropdown && langBtn) {
      Object.keys(I18N).forEach(code => {
        const item = document.createElement('button');
        item.type = 'button';
        item.className = 'lang-item';
        item.dataset.lang = code;
        item.textContent = I18N[code].name;
        item.addEventListener('click', () => {
          setLanguage(code);
          langDropdown.classList.remove('show');
        });
        langDropdown.appendChild(item);
      });

      langBtn.addEventListener('click', (e) => {
        e.stopPropagation();
        langDropdown.classList.toggle('show');
      });

      document.addEventListener('click', (e) => {
        const langWrap = document.getElementById('langWrap');
        if (langWrap && !langWrap.contains(e.target)) {
          langDropdown.classList.remove('show');
        }
      });

      // Init language from localStorage or browser settings
      const savedLang = localStorage.getItem('cwp_lang') || navigator.language.slice(0, 2);
      setLanguage(I18N[savedLang] ? savedLang : 'en');
    }

    // ── Client-Side Validation & Submit Spinner ───────────────────────────────
    const regForm = document.getElementById('regForm');
    if (regForm) {
      regForm.addEventListener('submit', function (e) {
        const username = document.getElementById('username').value.trim();
        const email = document.getElementById('email').value.trim();
        const domain = document.getElementById('domain').value.trim();
        const pw = document.getElementById('passwd').value;
        const pw2 = document.getElementById('passwd2').value;

        if (!/^[a-z]{6,8}$/.test(username)) {
          e.preventDefault();
          alert('Username: 6–8 lowercase letters only (a-z). No digits or special characters allowed (CWP requirement).');
          return;
        }
        if (!email.includes('@')) {
          e.preventDefault();
          alert('Please enter a valid email address.');
          return;
        }
        if (!domain.match(/^[a-z0-9][a-z0-9\-\.]+\.[a-z]{2,}$/i)) {
          e.preventDefault();
          alert('Please enter a valid domain (e.g. example.com).');
          return;
        }
        if (pw.length < <?= PASSWD_MIN_LENGTH ?>) {
          e.preventDefault();
          alert('Password must be at least <?= PASSWD_MIN_LENGTH ?> characters long.');
          return;
        }
        <?php if (PASSWD_REQUIRE_COMPLEXITY): ?>
          if (!/[A-Z]/.test(pw) || !/[a-z]/.test(pw) || !/[0-9]/.test(pw)) {
            e.preventDefault();
            alert('Password must contain at least one uppercase letter, one lowercase letter, and one number.');
            return;
          }
        <?php endif; ?>
        if (pw !== pw2) {
          e.preventDefault();
          alert('Passwords do not match.');
          return;
        }

        const btn = document.getElementById('submitBtn');
        const spinner = document.getElementById('spinner');
        const label = document.getElementById('submitLabel');
        if (spinner) spinner.style.display = 'block';
        const curLang = localStorage.getItem('cwp_lang') || 'en';
        if (label) label.textContent = (I18N[curLang] || I18N['en']).please_wait || 'Please wait...';
        setTimeout(() => { if (btn) btn.disabled = true; }, 10);
      });
    }

    // ── Hide Preloader after page load ────────────────────────────────────────
    window.addEventListener('load', () => {
      const preloader = document.getElementById('preloader');
      if (preloader) {
        preloader.classList.add('hidden');
        // Remove from DOM after transition to free resources
        preloader.addEventListener('transitionend', () => preloader.remove(), { once: true });
      }
    });

    // ── Email Typo Detection ──────────────────────────────────────────────────
    const emailInput = document.getElementById('email');
    const emailSuggestion = document.getElementById('emailSuggestion');
    const emailSuggestionLink = document.getElementById('emailSuggestionLink');

    if (emailInput && emailSuggestion && emailSuggestionLink) {
      const commonDomains = [
        'gmail.com', 'yahoo.com', 'hotmail.com', 'outlook.com', 'aol.com', 'icloud.com', 'me.com', 'mac.com',
        'gmx.de', 'gmx.net', 'gmx.at', 'gmx.ch', 'web.de', 't-online.de', 'freenet.de', 'posteo.de', 'mailbox.org',
        'yandex.ru', 'mail.ru', 'inbox.ru', 'bk.ru', 'list.ru', 'rambler.ru',
        'proton.me', 'protonmail.com', 'tuta.com', 'tutamail.com',
        'live.com', 'msn.com', 'zoho.com'
      ];

      function calculateDistance(a, b) {
        if (a.length === 0) return b.length;
        if (b.length === 0) return a.length;
        const matrix = [];
        for (let i = 0; i <= b.length; i++) matrix[i] = [i];
        for (let j = 0; j <= a.length; j++) matrix[0][j] = j;
        for (let i = 1; i <= b.length; i++) {
          for (let j = 1; j <= a.length; j++) {
            if (b.charAt(i - 1) === a.charAt(j - 1)) {
              matrix[i][j] = matrix[i - 1][j - 1];
            } else {
              matrix[i][j] = Math.min(matrix[i - 1][j - 1] + 1, Math.min(matrix[i][j - 1] + 1, matrix[i - 1][j] + 1));
            }
          }
        }
        return matrix[b.length][a.length];
      }

      emailInput.addEventListener('blur', function () {
        const val = this.value.trim().toLowerCase();
        const parts = val.split('@');
        if (parts.length === 2 && parts[1].length > 0) {
          const user = parts[0];
          const domain = parts[1];
          let bestMatch = null;
          let minDistance = 3;

          if (commonDomains.includes(domain)) {
            emailSuggestion.style.display = 'none';
            return;
          }

          for (const cd of commonDomains) {
            const d = calculateDistance(domain, cd);
            if (d < minDistance) {
              minDistance = d;
              bestMatch = cd;
            }
          }

          if (bestMatch && bestMatch !== domain) {
            const suggestedEmail = user + '@' + bestMatch;
            emailSuggestionLink.textContent = suggestedEmail;
            emailSuggestion.style.display = 'block';

            emailSuggestionLink.onclick = function (e) {
              e.preventDefault();
              emailInput.value = suggestedEmail;
              emailSuggestion.style.display = 'none';
              emailInput.focus();
            };
          } else {
            emailSuggestion.style.display = 'none';
          }
        } else {
          emailSuggestion.style.display = 'none';
        }
      });
    }

    // Close help menu on outside click
    window.addEventListener('click', function (e) {
      const hm = document.getElementById('helpMenu');
      if (hm && hm.classList.contains('show') && !e.target.closest('#helpFabWrap')) {
        hm.classList.remove('show');
      }
    });

    // Help FAB toggle
    const helpFabBtn = document.getElementById('helpFabBtn');
    if (helpFabBtn) {
      helpFabBtn.addEventListener('click', function (e) {
        e.stopPropagation();
        document.getElementById('helpMenu').classList.toggle('show');
      });
    }

    // ── Password Checklist ──────────────────────────────────────────────────
    (function() {
      const checklist = document.getElementById('pwChecklist');
      if (!checklist) return;

      const minLen     = parseInt(checklist.dataset.min, 10) || 8;
      const complexity = checklist.dataset.complexity === '1';
      const pwInput    = document.getElementById('passwd');
      if (!pwInput) return;

      const chkLength = document.getElementById('chk-length');
      const chkUpper  = document.getElementById('chk-upper');
      const chkLower  = document.getElementById('chk-lower');
      const chkNumber = document.getElementById('chk-number');

      function setCheck(el, ok) {
        if (!el) return;
        el.classList.toggle('ok', ok);
        el.querySelector('.check-icon').textContent = ok ? '✓' : '';
      }

      function updateChecklist() {
        const val = pwInput.value;
        setCheck(chkLength, val.length >= minLen);
        if (complexity) {
          setCheck(chkUpper,  /[A-Z]/.test(val));
          setCheck(chkLower,  /[a-z]/.test(val));
          setCheck(chkNumber, /[0-9]/.test(val));
        }
        // Update i18n placeholder for min-length text
        if (chkLength) {
          const span = chkLength.querySelector('[data-i18n-min]');
          if (span) {
            const key = span.dataset.i18nMin;
            const lang = I18N[currentLang] || I18N['en'] || {};
            const tpl  = lang[key] || `At least ${minLen} characters`;
            span.textContent = tpl.replace('{n}', minLen);
          }
        }
      }

      pwInput.addEventListener('input', updateChecklist);
      updateChecklist();
    })();

    // ── HaveIBeenPwned Check ────────────────────────────────────────────────
    <?php if (defined('ENABLE_HIBP_CHECK') && ENABLE_HIBP_CHECK): ?>
    (function() {
      const pwInput    = document.getElementById('passwd');
      const hibpStatus = document.getElementById('hibpStatus');
      const form       = document.getElementById('regForm');
      if (!pwInput || !hibpStatus) return;

      const blockOnBreach = <?= defined('HIBP_BLOCK_ON_BREACH') && HIBP_BLOCK_ON_BREACH ? 'true' : 'false' ?>;
      let hibpTimer = null;
      let lastBreach = false;

      // Compute SHA-1 using Web Crypto API (no external lib needed)
      async function sha1(str) {
        const buf  = new TextEncoder().encode(str);
        const hash = await crypto.subtle.digest('SHA-1', buf);
        return Array.from(new Uint8Array(hash)).map(b => b.toString(16).padStart(2, '0')).join('').toUpperCase();
      }

      async function checkHibp(password) {
        if (password.length < 4) {
          hibpStatus.className = 'hibp-status';
          lastBreach = false;
          return;
        }

        const lang = I18N[currentLang] || I18N['en'] || {};
        hibpStatus.className = 'hibp-status checking';
        hibpStatus.textContent = lang.pw_hibp_checking || 'Checking password security...';

        try {
          const hash   = await sha1(password);
          const prefix = hash.substring(0, 5);
          const suffix = hash.substring(5);

          const resp = await fetch(`https://api.pwnedpasswords.com/range/${prefix}`, {
            headers: { 'Add-Padding': 'true' }
          });
          if (!resp.ok) throw new Error('HIBP API error');

          const text = await resp.text();
          let count  = 0;
          for (const line of text.split('\n')) {
            const [s, c] = line.trim().split(':');
            if (s && s.toUpperCase() === suffix) {
              count = parseInt(c, 10) || 1;
              break;
            }
          }

          if (count > 0) {
            lastBreach = true;
            hibpStatus.className = 'hibp-status warning';
            const tpl = lang.pw_hibp_warning || '⚠️ This password appeared in {n} data breach(es).';
            hibpStatus.textContent = tpl.replace('{n}', count.toLocaleString());
          } else {
            lastBreach = false;
            hibpStatus.className = 'hibp-status ok';
            hibpStatus.textContent = lang.pw_hibp_ok || '✓ Password not found in known data breaches.';
          }
        } catch (e) {
          // Fail-silent: do not block on API unavailability
          hibpStatus.className = 'hibp-status';
          lastBreach = false;
        }
      }

      pwInput.addEventListener('input', function() {
        clearTimeout(hibpTimer);
        hibpTimer = setTimeout(() => checkHibp(pwInput.value), 800);
      });

      // Block form submission if breach found and HIBP_BLOCK_ON_BREACH is enabled
      if (blockOnBreach && form) {
        form.addEventListener('submit', function(e) {
          if (lastBreach) {
            e.preventDefault();
            const lang = I18N[currentLang] || I18N['en'] || {};
            hibpStatus.className = 'hibp-status warning';
            hibpStatus.textContent = lang.pw_hibp_warning
              ? lang.pw_hibp_warning.replace('{n}', '?')
              : '⚠️ Please choose a different password.';
            pwInput.focus();
          }
        }, true);
      }
    })();
    <?php endif; ?>

  </script>

  <?php if (defined('COOKIE_BANNER_ENABLED') && COOKIE_BANNER_ENABLED): ?>
  <script>
    // ── Cookie Consent Banner ──────────────────────────────────────────────────
    (function () {
      const banner = document.getElementById('cookieBanner');
      if (!banner) return;
      const COOKIE_KEY = 'cwp_cookie_consent';

      if (localStorage.getItem(COOKIE_KEY) !== '1') {
        // Slide in after a short delay so the page settles first
        setTimeout(() => banner.classList.add('visible'), 400);
      }

      const acceptBtn = document.getElementById('cookieAcceptBtn');
      if (acceptBtn) {
        acceptBtn.addEventListener('click', function () {
          localStorage.setItem(COOKIE_KEY, '1');
          banner.classList.remove('visible');
          banner.addEventListener('transitionend', () => banner.remove(), { once: true });
        });
      }
    })();
  </script>
  <?php endif; ?>

  <?php if (defined('ACCESSIBILITY_WIDGET_ENABLED') && ACCESSIBILITY_WIDGET_ENABLED): ?>
  <script>
    // ── Accessibility Widget ───────────────────────────────────────────────────
    (function () {
      const toggleBtn  = document.getElementById('a11yToggleBtn');
      const panel      = document.getElementById('a11yPanel');
      const fontDecBtn = document.getElementById('a11yFontDec');
      const fontIncBtn = document.getElementById('a11yFontInc');
      const fontLabel  = document.getElementById('a11yFontSize');
      const contrastCb = document.getElementById('a11yContrast');
      const grayscaleCb = document.getElementById('a11yGrayscale');
      const motionCb   = document.getElementById('a11yMotion');

      const STORE = 'cwp_a11y';
      let state = { font: 100, contrast: false, grayscale: false, motion: false };

      try {
        const saved = JSON.parse(localStorage.getItem(STORE) || 'null');
        if (saved) state = { ...state, ...saved };
      } catch (e) {}

      function save() {
        try { localStorage.setItem(STORE, JSON.stringify(state)); } catch (e) {}
      }

      function applyAll() {
        document.documentElement.style.fontSize = state.font + '%';
        fontLabel.textContent = state.font + '%';
        document.documentElement.classList.toggle('a11y-contrast', state.contrast);
        document.documentElement.classList.toggle('a11y-grayscale', state.grayscale);
        document.documentElement.classList.toggle('a11y-motion', state.motion);
        contrastCb.checked  = state.contrast;
        grayscaleCb.checked = state.grayscale;
        motionCb.checked    = state.motion;
      }

      // Inject global a11y CSS rules once
      if (!document.getElementById('a11y-rules')) {
        const style = document.createElement('style');
        style.id = 'a11y-rules';
        style.textContent = [
          '.a11y-contrast { filter: contrast(1.6) brightness(1.05); }',
          '.a11y-grayscale { filter: grayscale(1); }',
          '.a11y-contrast.a11y-grayscale { filter: contrast(1.6) brightness(1.05) grayscale(1); }',
          '.a11y-motion *, .a11y-motion *::before, .a11y-motion *::after { animation-duration: 0.001ms !important; transition-duration: 0.001ms !important; }'
        ].join('\n');
        document.head.appendChild(style);
      }

      applyAll();

      // Toggle panel
      toggleBtn.addEventListener('click', function (e) {
        e.stopPropagation();
        const open = panel.classList.toggle('open');
        toggleBtn.setAttribute('aria-expanded', open ? 'true' : 'false');
      });

      // Close on outside click
      document.addEventListener('click', function (e) {
        const widget = document.getElementById('a11yWidget');
        if (widget && !widget.contains(e.target)) {
          panel.classList.remove('open');
          toggleBtn.setAttribute('aria-expanded', 'false');
        }
      });

      // Font size
      fontDecBtn.addEventListener('click', function () {
        state.font = Math.max(80, state.font - 10);
        applyAll(); save();
      });
      fontIncBtn.addEventListener('click', function () {
        state.font = Math.min(150, state.font + 10);
        applyAll(); save();
      });

      // Toggles
      contrastCb.addEventListener('change', function () {
        state.contrast = this.checked;
        applyAll(); save();
      });
      grayscaleCb.addEventListener('change', function () {
        state.grayscale = this.checked;
        applyAll(); save();
      });
      motionCb.addEventListener('change', function () {
        state.motion = this.checked;
        applyAll(); save();
      });
    })();
  </script>
  <?php endif; ?>
</body>

</html>