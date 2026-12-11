<?php
declare(strict_types=1);
namespace SLS\MassNotify;

/** The public page contains navigation only. Every settings request goes to FreePBX. */
final class AdminWorkspace
{
    private const CONFIG = '/etc/apache2/conf-available/sls-mass-notify.conf';
    private const ALIAS = 'AliasMatch "^/sll-admin/?$" "/var/www/html/mass-notify/index.php"';
    private const SECTIONS = [
        'general' => ['General settings', 'slsmassnotifyserver_other'],
        'announce' => ['Announcements', 'slsmassnotifyserver&view=compose'],
        'logs' => ['Notification logs', 'slsmassnotifyserver'],
        'scheduling' => ['Scheduling', 'slsmassnotifyserver_scheduling'],
        'paging' => ['Dial-in paging', 'slsmassnotifyserver_paging'],
        'locations' => ['Locations and audiences', 'slsmassnotifyserver_locations'],
        'incidents' => ['Incidents and drills', 'slsmassnotifyserver_incidents'],
        'automations' => ['Triggers and actions', 'slsmassnotifyserver_automations'],
        'weather' => ['Weather alerts', 'slsmassnotifyserver_nws'],
        'lightning' => ['Lightning alerts', 'slsmassnotifyserver_lightning'],
        'operators' => ['Operator access', 'slsmassnotifyserver_operators'],
        'enterprise' => ['Enterprise Labs', 'slsmassnotifyserver_enterprise'],
        'help' => ['Help', 'slsmassnotifyserver_help'],
    ];

    public static function enabled(): bool
    {
        $body = @file_get_contents(self::CONFIG, false, null, 0, 16385);
        return is_string($body) && strlen($body) <= 16384 && in_array(self::ALIAS, explode("\n", $body), true);
    }

    public static function render(): void
    {
        header('Cache-Control: private, no-store');
        header('X-Content-Type-Options: nosniff');
        header('X-Frame-Options: DENY');
        header('Referrer-Policy: same-origin');
        $nonce = base64_encode(random_bytes(18));
        header("Content-Security-Policy: default-src 'none'; style-src 'nonce-$nonce'; script-src 'nonce-$nonce'; frame-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'");
        if (!self::enabled()) { http_response_code(404); return; }
        if (!in_array($_SERVER['REQUEST_METHOD'] ?? '', ['GET', 'HEAD'], true)) {
            header('Allow: GET, HEAD'); http_response_code(405); return;
        }
        if (!in_array(strtolower((string)($_SERVER['HTTPS'] ?? '')), ['on', '1'], true)) {
            http_response_code(403); echo 'Open SLL administration over HTTPS.'; return;
        }
        $section = $_GET['section'] ?? 'general';
        if (!is_string($section) || !isset(self::SECTIONS[$section]) || array_diff(array_keys($_GET), ['section'])) {
            http_response_code(404); return;
        }
        header('Content-Type: text/html; charset=UTF-8');
        if ($_SERVER['REQUEST_METHOD'] === 'HEAD') { return; }
        [$label, $display] = self::SECTIONS[$section];
        $url = '/admin/config.php?display=' . htmlspecialchars($display, ENT_QUOTES, 'UTF-8');
        ?>
<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title><?= $label ?> · SLL Mass Notify</title>
<meta name="application-name" content="SLL Mass Notify Admin">
<style nonce="<?= $nonce ?>">
*{box-sizing:border-box}body{margin:0;background:#f5f7f9;color:#202e3d;font:16px system-ui,sans-serif}
header{padding:.85rem 1.25rem;background:#182c43;color:white;display:flex;align-items:center;justify-content:space-between;gap:1rem}
header strong{font-size:1.1rem}header a{color:white}main{display:grid;grid-template-columns:minmax(12rem,15rem) 1fr;min-height:calc(100dvh - 3.4rem)}
nav{padding:.8rem;border-right:1px solid #ccd7e2}nav a{display:block;padding:.55rem .65rem;border-radius:.3rem;text-decoration:none;color:inherit}
nav a:hover,nav a:focus-visible{background:#e1eaf0}nav a[aria-current]{background:#dae8f8;color:#143c67;font-weight:650}
iframe{width:100%;height:calc(100dvh - 3.4rem);min-height:23rem;border:0;background:white}a:focus-visible{outline:3px solid #267db8;outline-offset:2px}
@media(max-width:760px){header{padding:.75rem;font-size:.9rem}main{display:block}nav{display:flex;overflow-x:auto;gap:.25rem;border:0}
nav a{flex:none}iframe{height:calc(100dvh - 7.5rem)}}
</style></head><body>
<header><strong>SLL Mass Notify</strong><a href="<?= $url ?>">Open this section in FreePBX</a></header>
<main><nav aria-label="SLL administration">
<?php foreach (self::SECTIONS as $key => [$name]): ?>
<a href="/sll-admin?section=<?= $key ?>"<?= $section === $key ? ' aria-current="page"' : '' ?>><?= $name ?></a>
<?php endforeach; ?>
</nav><iframe id="sll-admin-panel" title="<?= $label ?>" src="<?= $url ?>"></iframe></main>
<script nonce="<?= $nonce ?>">
const panel = document.getElementById('sll-admin-panel');
function showSettings() {
    const doc = panel.contentDocument;
    if (!doc || doc.location.pathname !== '/admin/config.php' ||
        !doc.querySelector('[name="slsmassnotifyserver_csrf"], .sls-hero')) return;
    for (const section of doc.querySelectorAll('.freepbx-navbar, #fpbxsearch, #footer')) section.hidden = true;
}
panel.addEventListener('load', showSettings);
showSettings();
</script>
</body></html>
        <?php
    }
}
