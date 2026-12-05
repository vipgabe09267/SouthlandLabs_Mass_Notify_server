<?php
declare(strict_types=1);

if (!function_exists('_')) {
    function _(string $value): string
    {
        return $value;
    }
}

function load_view(string $path, array $data): string
{
    $GLOBALS['dashboard_fixture_view'] = [$path, $data];
    if (!empty($data['setup_complete'])) {
        // The fixture module class lives in tools. Use the packaged partials.
        $views = dirname(__DIR__) . '/slsmassnotifyserver/views/';
        $data['recipient_selection_view'] = $views . 'recipient_selection.php';
        $data['system_recording_options_view'] = $views . 'system_recording_options.php';
        extract($data, EXTR_SKIP);
        ob_start();
        include $path;
        return ob_get_clean();
    }
    return 'fixture-dashboard-view';
}

final class DashboardModuleFixture
{
    public bool $allowed = true;
    public bool $configured = false;

    public function operatorPageAllowed(string $page): bool
    {
        if ($page !== 'slsmassnotifyserver') {
            throw new RuntimeException('Dashboard checked an unexpected permission.');
        }
        return $this->allowed;
    }

    public function isSetupWizardComplete(): bool
    {
        return $this->configured;
    }

    public function getSetupRequiredMessage(): string
    {
        return 'Setup required';
    }

    public function getSetupWizardModalHtml(bool $dashboard): string
    {
        return $dashboard ? '<div>fixture modal</div>' : '';
    }

    public function getCsrfToken(): string
    {
        return str_repeat('a', 64);
    }

    public function __call(string $method, array $arguments)
    {
        if ($this->configured) {
            return $method === 'getSipNotifyTargets' ? [['extension' => '1234', 'name' => 'Fixture handset']] : [];
        }
        throw new RuntimeException('Incomplete setup invoked expensive dashboard method: ' . $method);
    }
}

final class FreePBX
{
    public static DashboardModuleFixture $module;

    public static function Slsmassnotifyserver(): DashboardModuleFixture
    {
        return self::$module;
    }
}

final class DashboardUserFixture
{
    public function __construct(private bool $canUseModule) {}

    public function checkSection(string $name): bool
    {
        if ($name !== 'slsmassnotifyserver') {
            throw new RuntimeException('Dashboard did not check the permission used by the native page.');
        }
        return $this->canUseModule;
    }
}

require dirname(__DIR__) . '/slsmassnotifyserver/dashboard/sections/SlsMassNotifyAnnouncement.class.php';

use FreePBX\modules\Dashboard\Sections\SlsMassNotifyAnnouncement;

FreePBX::$module = new DashboardModuleFixture();
$section = new SlsMassNotifyAnnouncement();
$definitions = $section->getSections(null);
if (($definitions[0]['section'] ?? null) !== 'sls_mass_notify_announcement'
    || ($definitions[0]['order'] ?? null) !== '50') {
    throw new RuntimeException('Dashboard section metadata did not tolerate a missing order map.');
}
if ($section->getContent('unrelated') !== '' || isset($GLOBALS['dashboard_fixture_view'])) {
    throw new RuntimeException('Dashboard rendered content for an unrelated section.');
}
foreach ([null, new DashboardUserFixture(false)] as $user) {
    $_SESSION['AMP_user'] = $user;
    $denied = $section->getContent('sls_mass_notify_announcement');
    if (!str_contains($denied, 'sls-dashboard-access-restricted') || !str_contains($denied, '/mass-notify/')
        || isset($GLOBALS['dashboard_fixture_view'])) {
        throw new RuntimeException('Missing native page access exposed announcement controls.');
    }
}
$_SESSION['AMP_user'] = new DashboardUserFixture(true);
$rendered = $section->getContent('sls_mass_notify_announcement');
$view = $GLOBALS['dashboard_fixture_view'] ?? null;
if ($rendered !== 'fixture-dashboard-view' || !is_array($view)) {
    throw new RuntimeException('Dashboard setup-required view was not rendered.');
}
$data = $view[1];
foreach ([
    'announcement_targets',
    'announcement_group_targets',
    'announcement_desktop_clients',
    'outbound_voice_recipients',
    'announcement_email_recipients',
    'announcement_sms_recipients',
    'announcement_webhooks',
    'announcement_groups',
    'source_picker_choices',
    'announcement_tones',
    'available_system_sounds',
    'recording_catalogue',
] as $field) {
    if (($data[$field] ?? null) !== []) {
        throw new RuntimeException('Incomplete setup populated dashboard field: ' . $field);
    }
}
FreePBX::$module->configured = true;
$html = $section->getContent('sls_mass_notify_announcement');
$document = new DOMDocument();
$document->loadHTML($html, LIBXML_NONET | LIBXML_NOERROR | LIBXML_NOWARNING);
$form = $document->getElementById('dashboard-sls-mass-notify-announcement-form');
if (!$form || $form->getAttribute('action') !== 'config.php?display=slsmassnotifyserver'
    || !str_contains($form->textContent, 'Fixture handset')) {
    throw new RuntimeException('Authorized configured Dashboard did not render its target and send form.');
}
FreePBX::$module->allowed = false;
unset($GLOBALS['dashboard_fixture_view']);
$denied = $section->getContent('sls_mass_notify_announcement');
if (!str_contains($denied, '/mass-notify/') || isset($GLOBALS['dashboard_fixture_view'])) {
    throw new RuntimeException('Restricted dashboard access did not use the operator portal notice.');
}

echo "Dashboard section: native session, page permission, operator policy, incomplete setup and configured composer passed.\n";
