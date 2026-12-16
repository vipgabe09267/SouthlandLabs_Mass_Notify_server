<?php
declare(strict_types=1);
if (getenv('SLS_TEST_NAMESPACE') !== 'entered' || readlink('/proc/self/ns/mnt') === getenv('SLS_TEST_PARENT_MOUNT_NS')) exit(2);
if (!interface_exists('BMO')) { interface BMO {} }
require dirname(__DIR__).'/slsmassnotifyserver/Slsmassnotifyserver.class.php';
$reflection = new ReflectionClass(FreePBX\modules\Slsmassnotifyserver::class);
$module = $reflection->newInstanceWithoutConstructor();
$validate = $reflection->getMethod('validateNativeBackupConfig');
$types = $reflection->getMethod('validateConfigValueTypes');
$settings = ['enabled'=>'0','setup'=>['completed'=>'1'],
    'ami'=>['username'=>'slsmassnotify','password'=>bin2hex(random_bytes(16)),'host'=>'127.0.0.1','port'=>5038],
    'control_api'=>['enabled'=>'0','api_key'=>bin2hex(random_bytes(16))],
    'sipnotify'=>[],'desktop_clients'=>[],'announcement_groups'=>[],'scheduled_announcements'=>[],
    'discord_webhooks'=>[],'generic_webhooks'=>[]];
$settings['operator_access'] = \SLS\MassNotify\OperatorAccess::normalize([]);
$settings['automations'] = \SLS\MassNotify\AutomationConfig::normalize([]);
$bad = 0;
$cases = [['operator_access'], ['automations'], ['operator_access','automations'], ['unknown_section']];
foreach ($cases as $keys) {
    [$active, $pending] = \SLS\MassNotify\ImmediateSettings::prepare($settings, $settings, $keys);
    foreach ([$active, $pending] as $config) {
        $expected = $keys !== ['unknown_section'];
        $accept = true;
        try { $validate->invoke($module, json_encode($config, JSON_THROW_ON_ERROR)); }
        catch (Throwable $e) { $accept = false; if (!str_contains($e->getMessage(), 'unknown section')) throw $e; }
        $typeOkay = !str_contains(implode(' ', $types->invoke($module, $config)), 'unknown section');
        if ($expected !== $accept || $expected !== $typeOkay) ++$bad;
        echo implode(',', $keys).' accepted='.(int)$accept.' schema='.(int)$typeOkay.' expected='.(int)$expected.PHP_EOL;
    }
}
exit($bad === 0 ? 0 : 1);
