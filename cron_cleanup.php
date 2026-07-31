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

/**
 * Demo Mode Account Cleanup Script (Cronjob)
 * --------------------------------------------------
 * Deletes expired demo CWP accounts created by CW-Register via the CWP REST API (action=del).
 *
 * Setup (add to crontab on your server):
 *   crontab -e
 *   Add the following line (runs every 30 minutes):
 *   (star)/30 * * * * php /home/YOUR_CWP_USER/public_html/cron_cleanup.php >> /dev/null 2>&1
 *   (Replace "(star)" with an asterisk)
 */

// Prevent unauthorized direct HTTP access unless running via CLI or with valid CLI context
if (php_sapi_name() !== 'cli' && !defined('CRON_ALLOWED')) {
    header('HTTP/1.1 403 Forbidden');
    echo "Access denied. This script is intended to be run via command line (CLI cronjob).\n";
    exit(1);
}

// Set maximum execution time for batch account deletions
@set_time_limit(300);

// Load main configuration
$configPath = __DIR__ . '/config.php';
if (!is_file($configPath)) {
    echo "[" . date('Y-m-d H:i:s') . "] ERROR: Configuration file not found at $configPath\n";
    exit(1);
}
require_once $configPath;

// Check if Demo Mode is enabled
if (!defined('DEMO_MODE') || !DEMO_MODE) {
    echo "[" . date('Y-m-d H:i:s') . "] DEMO MODE IS DISABLED in config.php. Exiting.\n";
    exit(0);
}

$dataFile = defined('DEMO_ACCOUNTS_FILE') ? DEMO_ACCOUNTS_FILE : (__DIR__ . '/data/demo_accounts.json');

if (!is_file($dataFile)) {
    echo "[" . date('Y-m-d H:i:s') . "] No demo accounts file found ($dataFile). Nothing to clean up.\n";
    exit(0);
}

$raw      = file_get_contents($dataFile);
$accounts = json_decode((string) $raw, true);

if (!is_array($accounts) || empty($accounts)) {
    echo "[" . date('Y-m-d H:i:s') . "] Demo accounts list is empty. Nothing to clean up.\n";
    exit(0);
}

$now          = time();
$deletedCount = 0;
$keptCount    = 0;

echo "[" . date('Y-m-d H:i:s') . "] Starting demo accounts cleanup scan (" . count($accounts) . " accounts tracked)...\n";

foreach ($accounts as $username => $info) {
    $deleteAfter = (int) ($info['delete_after'] ?? 0);

    if ($now >= $deleteAfter) {
        echo "[" . date('Y-m-d H:i:s') . "] Account '$username' expired (Created: " . date('Y-m-d H:i:s', $info['created_at'] ?? 0) . "). Terminating via CWP API...\n";

        // Build CWP REST API delete request
        $rawHost   = CWP_HOST;
        if (!preg_match('#^https?://#i', $rawHost)) {
            $rawHost = 'https://' . $rawHost;
        }
        $hostClean = preg_replace('#^https?://#i', '', rtrim($rawHost, '/'));
        $apiPort   = defined('CWP_API_PORT') ? CWP_API_PORT : 2304;
        $url       = 'https://' . $hostClean . ':' . $apiPort . '/v1/account';

        $payload = http_build_query([
            'key'    => CWP_API_KEY,
            'action' => 'del',
            'user'   => $username,
        ]);

        $ch = curl_init($url);
        $curlOpts = [
            CURLOPT_POST           => true,
            CURLOPT_POSTFIELDS     => $payload,
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_SSL_VERIFYPEER => CWP_SSL_VERIFY,
            CURLOPT_SSL_VERIFYHOST => CWP_SSL_VERIFY ? 2 : 0,
            CURLOPT_CONNECTTIMEOUT => 10,
            CURLOPT_TIMEOUT        => 90,
            CURLOPT_HTTPHEADER     => ['Content-Type: application/x-www-form-urlencoded'],
        ];
        curl_setopt_array($ch, $curlOpts);
        $response = curl_exec($ch);
        $httpCode = curl_getinfo($ch, CURLINFO_HTTP_CODE);
        $errno    = curl_errno($ch);
        $errStr   = curl_error($ch);
        curl_close($ch);

        if ($errno) {
            echo "[" . date('Y-m-d H:i:s') . "] ERROR: cURL error for '$username': $errStr\n";
            continue;
        }

        // CWP returns JSON: {"status": "OK", "msj": "..."} or {"status": "Error", "msj": "..."}
        $parsed  = json_decode((string) $response, true);
        $status  = strtolower($parsed['status'] ?? '');
        $msg     = $parsed['msj'] ?? $parsed['message'] ?? "HTTP $httpCode";

        // Consider it a success if API reports OK, or if the user no longer exists
        $isOk = ($status === 'ok' || $status === 'success')
            || (is_string($response) && (
                stripos($response, 'deleted') !== false
                || stripos($response, 'not exist') !== false
                || stripos($response, 'does not exist') !== false
            ));

        if ($isOk) {
            echo "[" . date('Y-m-d H:i:s') . "] SUCCESS: Account '$username' deleted from CWP ($msg).\n";
            unset($accounts[$username]);
            $deletedCount++;

            if (function_exists('auditLog')) {
                auditLog($username, $info['email'] ?? '', $info['domain'] ?? '', 'demo_cleanup', 'account_terminated');
            }
        } else {
            echo "[" . date('Y-m-d H:i:s') . "] ERROR: Failed to delete account '$username' from CWP: $msg (HTTP $httpCode)\n";
        }
    } else {
        $remainingMin = ceil(($deleteAfter - $now) / 60);
        echo "[" . date('Y-m-d H:i:s') . "] Account '$username' active ($remainingMin minutes remaining).\n";
        $keptCount++;
    }
}

// Save updated accounts list
file_put_contents($dataFile, json_encode($accounts, JSON_PRETTY_PRINT), LOCK_EX);

echo "[" . date('Y-m-d H:i:s') . "] Cleanup complete. Deleted: $deletedCount account(s), Active: $keptCount account(s).\n";
