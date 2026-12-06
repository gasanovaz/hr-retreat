<?php
/**
 * Точка входа страницы /waitlist/ (HR-ретрит Елены Витчак).
 * Когда ev_waitlist_is_closed() === true, выполняет временный редирект 302 на основной сайт
 * с сохранением UTM-меток и без кэширования в браузере (форму index.html не удаляем — откроется в 1 клик).
 */
declare(strict_types=1);

require_once dirname(__DIR__) . '/api/_storage_lib.php';

if (ev_waitlist_is_closed()) {
    $qs = trim((string)($_SERVER['QUERY_STRING'] ?? ''));
    $qs = str_replace(["\r", "\n", "\0"], '', $qs);
    $target = 'https://evitchak.ru/' . ($qs !== '' ? ('?' . $qs) : '');
    $targetEsc = htmlspecialchars($target, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');

    header('Cache-Control: no-store, no-cache, must-revalidate, max-age=0');
    header('Pragma: no-cache');
    header('Expires: 0');
    header('X-Robots-Tag: noindex, nofollow');
    header('Location: ' . $target, true, 302);
    header('Content-Type: text/html; charset=utf-8');
    echo '<!doctype html><html lang="ru"><head><meta charset="utf-8"><meta name="robots" content="noindex,nofollow"><meta http-equiv="refresh" content="0;url=' . $targetEsc . '"><title>Переход на сайт курса · evitchak.ru</title></head><body><p>Лист ожидания закрыт. Переходим на <a href="' . $targetEsc . '">основной сайт программы</a>…</p></body></html>';
    exit;
}

header('Content-Type: text/html; charset=utf-8');
$htmlFile = __DIR__ . '/index.html';
if (is_file($htmlFile)) {
    readfile($htmlFile);
    exit;
}

http_response_code(404);
echo 'Not found';
