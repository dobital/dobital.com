<?php
/**
 * Kontaktformular von dobital.com: schickt Anfragen per E-Mail an info@dobital.com.
 *
 * Es wird nichts gespeichert: Die Angaben werden nur geprüft und als E-Mail weitergeleitet.
 * Läuft ab PHP 7.4 auf jedem Webspace, der die PHP-Funktion mail() anbietet.
 */

declare(strict_types=1);

// Empfänger der Kontaktanfragen
const MAIL_TO = 'info@dobital.com';

// Absender der E-Mail. Muss eine Adresse der eigenen Domain sein, sonst landet die
// Mail wegen SPF/DMARC oft im Spam. Die Adresse des Besuchers steht im Reply-To.
const MAIL_FROM = 'info@dobital.com';
const MAIL_FROM_NAME = 'Dobital Website';

const MAX_NAME_LENGTH = 100;
const MAX_MESSAGE_LENGTH = 5000;

// Anfragen per JavaScript (fetch) bekommen JSON, normale Formular-Posts eine HTML-Seite.
$isAjax = ($_SERVER['HTTP_X_REQUESTED_WITH'] ?? '') === 'fetch';

function respond(bool $ok, string $message, int $status, bool $isAjax): void
{
    http_response_code($status);

    if ($isAjax) {
        header('Content-Type: application/json; charset=utf-8');
        echo json_encode(['ok' => $ok, 'message' => $message], JSON_UNESCAPED_UNICODE);
        exit;
    }

    header('Content-Type: text/html; charset=utf-8');
    $text = htmlspecialchars($message, ENT_QUOTES, 'UTF-8');
    $class = $ok ? 'success' : 'error';
    echo <<<HTML
<!DOCTYPE html>
<html lang="de">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <meta name="robots" content="noindex">
    <title>Kontakt - Dobital</title>
    <link rel="stylesheet" href="style.css">
</head>
<body>
<main class="legal-page">
    <h1>Kontakt</h1>
    <p class="form-status {$class}">{$text}</p>
    <p><a href="index.html#contact">Zurück zur Website</a></p>
</main>
</body>
</html>
HTML;
    exit;
}

if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') {
    header('Allow: POST');
    respond(false, 'Ungültige Anfrage.', 405, $isAjax);
}

$successMessage = 'Vielen Dank! Ihre Nachricht wurde gesendet. Wir melden uns so bald wie möglich.';

// Honeypot: Das Feld "website" ist für Menschen unsichtbar und bleibt leer.
// Füllt ein Bot es aus, tun wir so, als hätte alles geklappt, und verschicken nichts.
if (trim((string) ($_POST['website'] ?? '')) !== '') {
    respond(true, $successMessage, 200, $isAjax);
}

$name = trim((string) ($_POST['name'] ?? ''));
$email = trim((string) ($_POST['email'] ?? ''));
$message = trim((string) ($_POST['message'] ?? ''));

if ($name === '' || $email === '' || $message === '') {
    respond(false, 'Bitte füllen Sie alle Felder aus.', 422, $isAjax);
}

// filter_var lässt keine Zeilenumbrüche zu, damit ist die Adresse sicher für den Reply-To-Header.
if (filter_var($email, FILTER_VALIDATE_EMAIL) === false) {
    respond(false, 'Bitte geben Sie eine gültige E-Mail-Adresse an.', 422, $isAjax);
}

// Längen in Bytes (strlen), damit kein mbstring-Modul nötig ist; UTF-8 bekommt etwas Puffer.
if (strlen($name) > MAX_NAME_LENGTH * 4 || strlen($message) > MAX_MESSAGE_LENGTH * 4) {
    respond(false, 'Ihre Angaben sind zu lang. Bitte kürzen Sie die Nachricht.', 422, $isAjax);
}

if (preg_match('//u', $name . $message) !== 1) {
    respond(false, 'Ihre Nachricht enthält ungültige Zeichen.', 422, $isAjax);
}

// Zeilenumbrüche im Namen entfernen: Er landet im Betreff (Schutz vor Header-Injection).
$name = preg_replace('/[\r\n\t]+/', ' ', $name);

$subject = 'Kontaktanfrage über dobital.com von ' . $name;
$encodedSubject = '=?UTF-8?B?' . base64_encode($subject) . '?=';

$body = "Neue Nachricht über das Kontaktformular auf dobital.com\n\n"
    . "Name: {$name}\n"
    . "E-Mail: {$email}\n\n"
    . "Nachricht:\n{$message}\n";

$headers = [
    'From: ' . MAIL_FROM_NAME . ' <' . MAIL_FROM . '>',
    'Reply-To: ' . $email,
    'MIME-Version: 1.0',
    'Content-Type: text/plain; charset=UTF-8',
    'Content-Transfer-Encoding: 8bit',
];

$sent = mail(MAIL_TO, $encodedSubject, $body, implode("\r\n", $headers), '-f' . MAIL_FROM);

if (!$sent) {
    respond(
        false,
        'Die Nachricht konnte leider nicht gesendet werden. Bitte schreiben Sie uns direkt an ' . MAIL_TO . '.',
        500,
        $isAjax
    );
}

respond(true, $successMessage, 200, $isAjax);
