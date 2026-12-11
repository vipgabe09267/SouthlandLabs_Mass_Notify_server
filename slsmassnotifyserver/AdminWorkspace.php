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
* { box-sizing: border-box; }
body { margin: 0; height: 100vh; height: 100dvh; display: flex; flex-direction: column; background: #fff; color: #213449; font: 1rem/1.45 system-ui, sans-serif; }
header { flex: none; display: flex; align-items: center; justify-content: space-between; gap: 1rem; padding: .5rem 1.25rem; background: #182c43; color: #fff; }
header strong { font-size: 1.1rem; line-height: 1.25; }
header a { display: inline-flex; align-items: center; min-height: 2.75rem; color: inherit; font-size: .875rem; text-underline-offset: .2em; }
.skip { position: absolute; left: .75rem; top: .5rem; transform: translateY(-160%); z-index: 2; padding: .5rem .8rem; background: #fff; color: #143c67; }
.skip:focus { transform: none; }
main { display: grid; grid-template-columns: minmax(13rem, 15.5rem) minmax(0, 1fr); flex: 1; min-height: 0; }
nav { min-height: 0; display: flex; flex-direction: column; background: #f4f7fa; border-right: 1px solid #cbd6e1; }
.nav-label { margin: 1.15rem 1.25rem .45rem; font-size: .8rem; font-weight: 700; color: #4c5e70; }
#sll-sections { overflow-y: auto; padding: .25rem .65rem .75rem; overscroll-behavior: contain; }
nav a { display: flex; align-items: center; min-height: 2.75rem; padding: .45rem .7rem; border-inline-start: .22rem solid transparent; border-radius: .25rem; text-decoration: none; color: inherit; }
nav a:hover { background: #e4ecf3; }
nav a[aria-current] { background: #dceaf6; border-inline-start-color: #216794; color: #153e63; font-weight: 700; }
iframe { display: block; width: 100%; height: 100%; min-height: 0; border: 0; background: #fff; }
a:focus-visible, button:focus-visible, iframe:focus-visible { outline: 3px solid #1677a9; outline-offset: -3px; }
header a:focus-visible { outline-color: #bce7ff; }
@media (max-width: 760px) {
    header { padding: .35rem .85rem; }
    header a { text-align: end; }
    main { grid-template-columns: minmax(0, 1fr); grid-template-rows: auto minmax(0, 1fr); }
    nav { border: 0; border-bottom: 1px solid #cbd6e1; }
    .nav-label { margin: .5rem .9rem .1rem; }
    #sll-sections { max-height: 35vh; max-height: 35dvh; }
    nav[data-mobile] .nav-label { display: none; }
    #sll-section-toggle { align-items: center; gap: .5rem; min-height: 3rem; padding: .55rem .9rem; border: 0; background: transparent; color: #213449; font: inherit; text-align: start; cursor: pointer; }
    #sll-section-toggle:not([hidden]) { display: flex; }
    #sll-section-toggle span { font-size: .8rem; color: #4c5e70; }
    #sll-section-toggle::after { content: ''; width: .55rem; height: .55rem; margin-inline-start: auto; flex: none; border: solid currentColor; border-width: 0 2px 2px 0; transform: rotate(45deg); }
    #sll-section-toggle[aria-expanded="true"]::after { transform: rotate(225deg); }
}
</style></head><body>
<a class="skip" href="#sll-admin-panel">Skip to <?= $label ?></a>
<header><strong>SLL Mass Notify</strong><a href="<?= $url ?>">Open this section in FreePBX</a></header>
<main><nav aria-label="SLL administration">
<div class="nav-label">Sections</div>
<button hidden type="button" id="sll-section-toggle" aria-controls="sll-sections" aria-expanded="false"><span>Sections</span><strong><?= $label ?></strong></button>
<div id="sll-sections">
<?php foreach (self::SECTIONS as $key => [$name]): ?>
<a href="/sll-admin?section=<?= $key ?>"<?= $section === $key ? ' aria-current="page"' : '' ?>><?= $name ?></a>
<?php endforeach; ?>
</div></nav><iframe id="sll-admin-panel" title="<?= $label ?>" tabindex="0" src="<?= $url ?>"></iframe></main>
<script nonce="<?= $nonce ?>">
const panel = document.getElementById('sll-admin-panel');
const toggle = document.getElementById('sll-section-toggle');
const sections = document.getElementById('sll-sections');
const mobile = window.matchMedia('(max-width: 760px)');
function showSections(open) {
    toggle.setAttribute('aria-expanded', String(open));
    sections.hidden = !open;
    if (open) {
        const current = sections.querySelector('[aria-current]').getBoundingClientRect();
        const list = sections.getBoundingClientRect();
        if (current.bottom > list.bottom) sections.scrollTop += current.bottom - list.bottom;
        else if (current.top < list.top) sections.scrollTop += current.top - list.top;
    }
}
function sizeNavigation() {
    toggle.parentElement.toggleAttribute('data-mobile', mobile.matches);
    toggle.hidden = !mobile.matches;
    showSections(!mobile.matches);
}
toggle.addEventListener('click', () => showSections(sections.hidden));
toggle.parentElement.addEventListener('keydown', event => {
    if (event.key === 'Escape' && mobile.matches && !sections.hidden) {
        showSections(false);
        toggle.focus();
    }
});
mobile.addEventListener('change', sizeNavigation);
sizeNavigation();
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
