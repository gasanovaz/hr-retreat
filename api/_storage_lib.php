<?php
/**
 * Общая серверная библиотека HR-ретрита (evitchak.ru):
 * хранение заявок/платежей в РФ (152-ФЗ), прайс, SMTP-уведомления и загрузка секретов касс.
 */
declare(strict_types=1);

if (PHP_SAPI !== 'cli' && realpath((string)($_SERVER['SCRIPT_FILENAME'] ?? '')) === __FILE__) {
    http_response_code(403);
    exit;
}

function ev_clean_line($val): string
{
    return trim(preg_replace('/[\r\n]+/', ' ', (string)$val) ?? '');
}

function ev_msk_now(): DateTimeImmutable
{
    return new DateTimeImmutable('now', new DateTimeZone('Europe/Moscow'));
}

function ev_active_price_rub(?DateTimeImmutable $now = null): int
{
    $now = $now ?? ev_msk_now();
    $tz = new DateTimeZone('Europe/Moscow');
    $earlyDeadline = new DateTimeImmutable('2026-12-06 23:59:59', $tz);
    if ($now <= $earlyDeadline) {
        return 50000;
    }
    $midDeadline = new DateTimeImmutable('2026-12-20 23:59:59', $tz);
    if ($now <= $midDeadline) {
        return 63000;
    }
    return 75000;
}

/** Закрытие онлайн-оплаты 4-го потока с 13 января 2027 00:00:00 МСК (край оплаты — 12 января 2027 23:59:59 МСК). */
function ev_payment_is_closed(?DateTimeImmutable $now = null): bool
{
    $now = $now ?? ev_msk_now();
    $tz = new DateTimeZone('Europe/Moscow');
    $cutoff = new DateTimeImmutable('2027-01-12 23:59:59', $tz);
    return $now > $cutoff;
}

/** Временное закрытие анкеты /waitlist/ (302 -> https://evitchak.ru/). Для повторного открытия поменять на false. */
function ev_waitlist_is_closed(): bool
{
    return true;
}

function ev_candidate_dirs(): array
{
    return [
        dirname(__DIR__, 2) . '/private_leads',
        __DIR__ . '/.leads_storage',
        rtrim(sys_get_temp_dir(), '/\\') . '/evitchak_leads',
    ];
}

function ev_append_jsonl(string $filename, array $record): array
{
    $jsonLine = json_encode($record, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
    if ($jsonLine === false) {
        return ['ok' => false, 'location' => '', 'path' => ''];
    }
    $jsonLine .= PHP_EOL;

    foreach (ev_candidate_dirs() as $dir) {
        if (!is_dir($dir)) {
            @mkdir($dir, 0750, true);
        }
        if (is_dir($dir) && is_writable($dir)) {
            $targetPath = $dir . '/' . $filename;
            $written = @file_put_contents($targetPath, $jsonLine, FILE_APPEND | LOCK_EX);
            if ($written !== false && $written > 0) {
                @chmod($targetPath, 0640);
                return ['ok' => true, 'location' => basename($dir), 'path' => $targetPath];
            }
        }
    }
    return ['ok' => false, 'location' => '', 'path' => ''];
}

function ev_read_jsonl(string $filename): array
{
    $rows = [];
    foreach (ev_candidate_dirs() as $dir) {
        $path = $dir . '/' . $filename;
        if (!is_file($path) || !is_readable($path)) {
            continue;
        }
        $fp = @fopen($path, 'rb');
        if (!$fp) {
            continue;
        }
        @flock($fp, LOCK_SH);
        while (($line = fgets($fp)) !== false) {
            $trimmed = trim($line);
            if ($trimmed === '') {
                continue;
            }
            $decoded = json_decode($trimmed, true);
            if (is_array($decoded)) {
                $rows[] = $decoded;
            }
        }
        @flock($fp, LOCK_UN);
        fclose($fp);
    }
    return $rows;
}

function ev_find_lead(string $leadId): ?array
{
    $leadId = trim($leadId);
    if ($leadId === '') {
        return null;
    }
    $leads = ev_read_jsonl('hr_retreat_leads.jsonl');
    for ($i = count($leads) - 1; $i >= 0; $i--) {
        if (($leads[$i]['leadId'] ?? '') === $leadId) {
            return $leads[$i];
        }
    }
    return null;
}

function ev_payment_state_map(): array
{
    $events = ev_read_jsonl('hr_retreat_payments.jsonl');
    $byLead = [];
    $byRobokassaInv = [];
    $byYookassaId = [];

    foreach ($events as $ev) {
        $leadId = (string)($ev['leadId'] ?? '');
        $status = (string)($ev['status'] ?? '');
        $provider = (string)($ev['provider'] ?? '');
        $invId = (int)($ev['robokassaInvId'] ?? 0);
        $ykId = (string)($ev['yookassaPaymentId'] ?? '');

        if ($invId > 0) {
            $prevInv = $byRobokassaInv[$invId] ?? [];
            $isAlreadyPaid = (($prevInv['status'] ?? '') === 'paid');
            $byRobokassaInv[$invId] = array_merge($prevInv, $ev);
            if ($isAlreadyPaid && $status !== 'paid') {
                $byRobokassaInv[$invId]['status'] = 'paid';
            }
        }
        if ($ykId !== '') {
            $prevYk = $byYookassaId[$ykId] ?? [];
            $isAlreadyPaid = (($prevYk['status'] ?? '') === 'paid');
            $byYookassaId[$ykId] = array_merge($prevYk, $ev);
            if ($isAlreadyPaid && $status !== 'paid') {
                $byYookassaId[$ykId]['status'] = 'paid';
            }
        }
        if ($leadId !== '') {
            $prev = $byLead[$leadId] ?? [];
            $isAlreadyPaid = (($prev['status'] ?? '') === 'paid');
            $merged = array_merge($prev, [
                'status' => $status ?: ($prev['status'] ?? 'pending'),
                'provider' => $provider ?: ($prev['provider'] ?? ''),
                'paymentId' => $ykId !== '' ? $ykId : ($invId > 0 ? (string)$invId : ($prev['paymentId'] ?? '')),
                'amountRub' => $ev['amountRub'] ?? ($prev['amountRub'] ?? 0),
                'updatedAt' => $ev['ts'] ?? ($prev['updatedAt'] ?? ''),
                'paidAt' => ($status === 'paid' ? ($ev['ts'] ?? '') : ($prev['paidAt'] ?? '')),
            ]);
            if ($isAlreadyPaid && $status !== 'paid') {
                $merged['status'] = 'paid';
            }
            $byLead[$leadId] = $merged;
        }
    }

    return [
        'byLead' => $byLead,
        'byRobokassaInv' => $byRobokassaInv,
        'byYookassaId' => $byYookassaId,
    ];
}

function ev_normalize_ru_phone(string $raw): string
{
    $digits = preg_replace('/\D+/', '', $raw) ?? '';
    if (strlen($digits) === 10 && $digits[0] === '9') {
        return '7' . $digits;
    }
    if (strlen($digits) === 11) {
        if ($digits[0] === '8') {
            return '7' . substr($digits, 1);
        }
        if ($digits[0] === '7') {
            return $digits;
        }
    }
    return '';
}

function ev_load_smtp_config(): array
{
    $cfg = [
        'host' => 'smtp.timeweb.ru',
        'port' => 465,
        'user' => 'no-reply@evitchak.ru',
        'pass' => getenv('TIMEWEB_SMTP_PASS') ?: '',
        'to'   => 'hr.retrit@yandex.ru',
    ];
    $secretFile = __DIR__ . '/.smtp_secret.php';
    if (is_file($secretFile)) {
        $loaded = @include $secretFile;
        if (is_array($loaded)) {
            $cfg = array_merge($cfg, $loaded);
        }
    }
    return $cfg;
}

function ev_send_to_email(string $toEmail, string $subjectRaw, string $bodyText, string $replyTo = ''): array
{
    $toValid = filter_var(trim($toEmail), FILTER_VALIDATE_EMAIL) ? trim($toEmail) : '';
    if ($toValid === '') {
        return ['sent' => false, 'method' => 'invalid_email', 'error' => 'Invalid recipient email'];
    }

    $cfg = ev_load_smtp_config();
    $subjectClean = ev_clean_line($subjectRaw);
    $subjectEncoded = '=?UTF-8?B?' . base64_encode($subjectClean) . '?=';
    $replyValid = filter_var(trim($replyTo), FILTER_VALIDATE_EMAIL) ? trim($replyTo) : '';
    $bodyNormalized = str_replace("\n", "\r\n", str_replace(["\r\n", "\r"], "\n", $bodyText));

    $sendSmtp = static function (array $smtp, string $rcptTo, string $subjHeader, string $body, string $reply): array {
        $pass = (string)($smtp['pass'] ?? '');
        if ($pass === '') {
            return ['ok' => false, 'error' => 'SMTP password not configured'];
        }
        $host = (string)$smtp['host'];
        $port = (int)$smtp['port'];
        $user = (string)$smtp['user'];

        $ctx = stream_context_create([
            'ssl' => [
                'verify_peer' => true,
                'verify_peer_name' => true,
                'peer_name' => $host,
            ],
        ]);
        $sock = @stream_socket_client("ssl://{$host}:{$port}", $errno, $errstr, 8, STREAM_CLIENT_CONNECT, $ctx);
        if (!$sock) {
            return ['ok' => false, 'error' => "SMTP connect failed: {$errno} {$errstr}"];
        }
        stream_set_timeout($sock, 8);

        $readResp = static function ($fp): array {
            $lines = '';
            $code = 0;
            while (!feof($fp)) {
                $line = fgets($fp, 512);
                if ($line === false) {
                    break;
                }
                $lines .= $line;
                if (strlen($line) >= 4 && $line[3] === ' ') {
                    $code = (int)substr($line, 0, 3);
                    break;
                }
            }
            return [$code, trim($lines)];
        };
        $cmd = static function ($fp, string $command, int $expected) use ($readResp): array {
            fwrite($fp, $command . "\r\n");
            [$code, $resp] = $readResp($fp);
            return [$code === $expected, $code, $resp];
        };

        try {
            [$greet, $greetMsg] = $readResp($sock);
            if ($greet !== 220) {
                return ['ok' => false, 'error' => "SMTP greet {$greet}: {$greetMsg}"];
            }
            $ehloHost = preg_replace('/[^a-zA-Z0-9.-]/', '', (string)($_SERVER['HTTP_HOST'] ?? 'evitchak.ru')) ?: 'evitchak.ru';
            [$ok, $c, $m] = $cmd($sock, "EHLO {$ehloHost}", 250);
            if (!$ok) return ['ok' => false, 'error' => "EHLO {$c}: {$m}"];
            [$ok, $c, $m] = $cmd($sock, 'AUTH LOGIN', 334);
            if (!$ok) return ['ok' => false, 'error' => "AUTH {$c}: {$m}"];
            [$ok, $c, $m] = $cmd($sock, base64_encode($user), 334);
            if (!$ok) return ['ok' => false, 'error' => "USER {$c}: {$m}"];
            [$ok, $c, $m] = $cmd($sock, base64_encode($pass), 235);
            if (!$ok) return ['ok' => false, 'error' => "PASS {$c}"];
            [$ok, $c, $m] = $cmd($sock, "MAIL FROM:<{$user}>", 250);
            if (!$ok) return ['ok' => false, 'error' => "MAIL FROM {$c}: {$m}"];
            [$ok, $c, $m] = $cmd($sock, "RCPT TO:<{$rcptTo}>", 250);
            if (!$ok) return ['ok' => false, 'error' => "RCPT TO {$c}: {$m}"];
            [$ok, $c, $m] = $cmd($sock, 'DATA', 354);
            if (!$ok) return ['ok' => false, 'error' => "DATA {$c}: {$m}"];

            $fromName = '=?UTF-8?B?' . base64_encode('Школа Елены Витчак') . '?=';
            $userDomain = (strpos($user, '@') !== false) ? substr(strrchr($user, '@'), 1) : 'evitchak.ru';
            $msgId = '<' . bin2hex(random_bytes(8)) . '@' . $userDomain . '>';
            $headers = [
                'Date: ' . date('r'),
                "From: {$fromName} <{$user}>",
                "To: <{$rcptTo}>",
                "Subject: {$subjHeader}",
                "Message-ID: {$msgId}",
                'MIME-Version: 1.0',
                'Content-Type: text/plain; charset=UTF-8',
                'Content-Transfer-Encoding: base64',
            ];
            if ($reply !== '') {
                $headers[] = "Reply-To: <{$reply}>";
            }
            $payload = implode("\r\n", $headers) . "\r\n\r\n" . chunk_split(base64_encode($body)) . "\r\n.";
            fwrite($sock, $payload . "\r\n");
            [$dataCode, $dataMsg] = $readResp($sock);
            @fwrite($sock, "QUIT\r\n");
            return $dataCode === 250
                ? ['ok' => true, 'error' => '']
                : ['ok' => false, 'error' => "DATA END {$dataCode}: {$dataMsg}"];
        } finally {
            @fclose($sock);
        }
    };

    $smtpRes = $sendSmtp($cfg, $toValid, $subjectEncoded, $bodyNormalized, $replyValid);
    if (!empty($smtpRes['ok'])) {
        return ['sent' => true, 'method' => 'smtp', 'error' => ''];
    }

    $fallbackFrom = !empty($cfg['user']) ? (string)$cfg['user'] : 'no-reply@evitchak.ru';
    $fallbackHeaders = 'From: =?UTF-8?B?' . base64_encode('Школа Елены Витчак') . "?= <{$fallbackFrom}>\r\n"
        . ($replyValid !== '' ? "Reply-To: {$replyValid}\r\n" : '')
        . "MIME-Version: 1.0\r\n"
        . "Content-Type: text/plain; charset=utf-8\r\n";
    $mailSent = @mail($toValid, $subjectEncoded, $bodyNormalized, $fallbackHeaders, "-f{$fallbackFrom}");
    return [
        'sent' => (bool)$mailSent,
        'method' => $mailSent ? 'sendmail' : 'none',
        'error' => $mailSent ? '' : (string)($smtpRes['error'] ?? 'mail() failed'),
    ];
}

function ev_send_email(string $subjectRaw, string $bodyText, string $replyTo = ''): array
{
    $cfg = ev_load_smtp_config();
    return ev_send_to_email((string)$cfg['to'], $subjectRaw, $bodyText, $replyTo);
}

function ev_lead_email(array $lead): string
{
    $email = trim((string)($lead['email'] ?? ''));
    if ($email !== '' && filter_var($email, FILTER_VALIDATE_EMAIL)) {
        return $email;
    }
    $contact = trim((string)($lead['contact'] ?? ''));
    if ($contact !== '' && filter_var($contact, FILTER_VALIDATE_EMAIL)) {
        return $contact;
    }
    return '';
}

function ev_paid_confirm_template(): array
{
    return [
        'campaignId' => 'payment_confirmed_v1',
        'subject' => 'Оплата получена · «HR-Ретрит: следующий уровень» — Школа Елены Витчак',
        'body' => "Добрый день!\n\n"
            . "Оплата получена. Благодарим Вас за проявленный интерес к интенсиву «HR-Ретрит: следующий уровень» Школы Елены Витчак! Дальнейшие инструкции и приглашение в закрытое сообщество будут направлены позже. До встречи на Ретрите!\n\n"
            . "С уважением,\n"
            . "Команда Елены Витчак\n"
            . "hr.retrit@yandex.ru",
    ];
}

function ev_client_email_state(): array
{
    $events = ev_read_jsonl('hr_retreat_client_emails.jsonl');
    $byLead = [];
    $byEmail = [];
    $campaigns = [];
    foreach ($events as $ev) {
        $cid = trim((string)($ev['campaignId'] ?? ''));
        $lid = trim((string)($ev['leadId'] ?? ''));
        $em = strtolower(trim((string)($ev['email'] ?? '')));
        if ($cid === '') {
            continue;
        }
        if (!isset($campaigns[$cid])) {
            $campaigns[$cid] = [
                'campaignId' => $cid,
                'subject' => (string)($ev['subject'] ?? ''),
                'sentCount' => 0,
                'errCount' => 0,
                'lastTs' => (string)($ev['ts'] ?? ''),
            ];
        }
        if (!empty($ev['ts'])) {
            $campaigns[$cid]['lastTs'] = (string)$ev['ts'];
        }
        if (!empty($ev['sent'])) {
            $campaigns[$cid]['sentCount']++;
            if ($lid !== '') {
                $byLead[$lid][$cid] = $ev;
            }
            if ($em !== '') {
                $byEmail[$em][$cid] = $ev;
            }
        } else {
            $campaigns[$cid]['errCount']++;
        }
    }
    return [
        'byLead' => $byLead,
        'byEmail' => $byEmail,
        'campaigns' => $campaigns,
    ];
}

function ev_send_campaign_email_once(array $lead, string $campaignId, string $subject, string $bodyText, string $trigger = 'auto', ?array &$stateCache = null): array
{
    $leadId = trim((string)($lead['leadId'] ?? ''));
    $toEmail = ev_lead_email($lead);
    if ($toEmail === '') {
        return ['sent' => false, 'skipped' => 'no_email', 'email' => '', 'method' => '', 'error' => ''];
    }
    $emailKey = strtolower($toEmail);
    if ($stateCache === null) {
        $stateCache = ev_client_email_state();
    }
    if (($leadId !== '' && isset($stateCache['byLead'][$leadId][$campaignId]))
        || isset($stateCache['byEmail'][$emailKey][$campaignId])) {
        return ['sent' => false, 'skipped' => 'already_sent', 'email' => $toEmail, 'method' => '', 'error' => ''];
    }

    $cfg = ev_load_smtp_config();
    $replyTo = trim((string)($cfg['to'] ?? ''));
    if ($replyTo === '') {
        $replyTo = trim((string)($cfg['user'] ?? ''));
    }

    $res = ev_send_to_email($toEmail, $subject, $bodyText, $replyTo);
    $rec = [
        'ts' => ev_msk_now()->format(DATE_ATOM),
        'leadId' => $leadId,
        'email' => $toEmail,
        'campaignId' => $campaignId,
        'subject' => ev_clean_line($subject),
        'trigger' => $trigger,
        'sent' => !empty($res['sent']),
        'method' => (string)($res['method'] ?? ''),
        'error' => (string)($res['error'] ?? ''),
    ];
    ev_append_jsonl('hr_retreat_client_emails.jsonl', $rec);

    if (!empty($res['sent'])) {
        if ($leadId !== '') {
            $stateCache['byLead'][$leadId][$campaignId] = $rec;
        }
        $stateCache['byEmail'][$emailKey][$campaignId] = $rec;
    }

    return [
        'sent' => !empty($res['sent']),
        'skipped' => '',
        'email' => $toEmail,
        'method' => (string)($res['method'] ?? ''),
        'error' => (string)($res['error'] ?? ''),
    ];
}

function ev_send_payment_confirmation_once(array $lead, string $trigger = 'auto', ?array &$stateCache = null): array
{
    $tpl = ev_paid_confirm_template();
    return ev_send_campaign_email_once($lead, $tpl['campaignId'], $tpl['subject'], $tpl['body'], $trigger, $stateCache);
}

function ev_load_payment_config(): array
{
    $cfg = [
        'yookassa' => [
            'shopId' => '',
            'secretKey' => '',
            'taxSystemCode' => 2, // 2 = УСН Доходы
        ],
        'robokassa' => [
            'merchantLogin' => '',
            'password1' => '',
            'password2' => '',
            'hashAlgo' => 'sha256',
            'testMode' => false,
            'sno' => 'usn_income',
            'sendReceipt' => true,
        ],
    ];
    $secretFile = __DIR__ . '/.payment_secret.php';
    if (is_file($secretFile)) {
        $loaded = @include $secretFile;
        if (is_array($loaded)) {
            if (is_array($loaded['yookassa'] ?? null)) {
                $cfg['yookassa'] = array_merge($cfg['yookassa'], $loaded['yookassa']);
            }
            if (is_array($loaded['robokassa'] ?? null)) {
                $cfg['robokassa'] = array_merge($cfg['robokassa'], $loaded['robokassa']);
            }
        }
    }

    $cfg['yookassa']['enabled'] = (
        trim((string)$cfg['yookassa']['shopId']) !== '' &&
        trim((string)$cfg['yookassa']['secretKey']) !== ''
    );
    $cfg['robokassa']['enabled'] = (
        trim((string)$cfg['robokassa']['merchantLogin']) !== '' &&
        trim((string)$cfg['robokassa']['password1']) !== '' &&
        trim((string)$cfg['robokassa']['password2']) !== ''
    );
    return $cfg;
}

function ev_http_json(string $url, string $method, array $headers = [], ?string $body = null, ?string $basicAuth = null): array
{
    if (function_exists('curl_init')) {
        $ch = curl_init($url);
        $hdrList = $headers;
        if ($basicAuth !== null && $basicAuth !== '') {
            curl_setopt($ch, CURLOPT_USERPWD, $basicAuth);
        }
        curl_setopt_array($ch, [
            CURLOPT_CUSTOMREQUEST => strtoupper($method),
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_TIMEOUT => 12,
            CURLOPT_CONNECTTIMEOUT => 5,
            CURLOPT_SSL_VERIFYPEER => true,
            CURLOPT_SSL_VERIFYHOST => 2,
            CURLOPT_HTTPHEADER => $hdrList,
        ]);
        if ($body !== null) {
            curl_setopt($ch, CURLOPT_POSTFIELDS, $body);
        }
        $respBody = curl_exec($ch);
        $httpCode = (int)curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        $err = curl_error($ch);
        curl_close($ch);
        return [
            'status' => $httpCode,
            'raw' => is_string($respBody) ? $respBody : '',
            'json' => is_string($respBody) ? (json_decode($respBody, true) ?: null) : null,
            'error' => $err,
        ];
    }

    $hdrLines = $headers;
    if ($basicAuth !== null && $basicAuth !== '') {
        $hdrLines[] = 'Authorization: Basic ' . base64_encode($basicAuth);
    }
    $ctx = stream_context_create([
        'http' => [
            'method' => strtoupper($method),
            'header' => implode("\r\n", $hdrLines),
            'content' => $body ?? '',
            'timeout' => 12,
            'ignore_errors' => true,
        ],
        'ssl' => [
            'verify_peer' => true,
            'verify_peer_name' => true,
        ],
    ]);
    $respBody = @file_get_contents($url, false, $ctx);
    $httpCode = 0;
    foreach (($http_response_header ?? []) as $h) {
        if (preg_match('#^HTTP/\S+\s+(\d{3})#', $h, $m)) {
            $httpCode = (int)$m[1];
            break;
        }
    }
    return [
        'status' => $httpCode,
        'raw' => is_string($respBody) ? $respBody : '',
        'json' => is_string($respBody) ? (json_decode($respBody, true) ?: null) : null,
        'error' => $respBody === false ? 'HTTP stream request failed' : '',
    ];
}
