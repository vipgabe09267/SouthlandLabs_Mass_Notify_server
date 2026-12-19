<?php

declare(strict_types=1);

if (!interface_exists('BMO')) {
	interface BMO {}
}
if (!function_exists('load_view')) {
	function load_view($path, array $variables = []): string
	{
		return '';
	}
}
if (!function_exists('_')) {
	function _($value)
	{
		return $value;
	}
}

date_default_timezone_set('UTC');
require_once dirname(__DIR__) . '/slsmassnotifyserver/Slsmassnotifyserver.class.php';

function xweather_usage_fail(string $message): void
{
	fwrite(STDERR, $message . PHP_EOL);
	exit(1);
}

$reflection = new ReflectionClass(\FreePBX\modules\Slsmassnotifyserver::class);
$fixture = $reflection->newInstanceWithoutConstructor();
$method = $reflection->getMethod('buildXweatherApiUsageSummary');
$method->setAccessible(true);
$now = strtotime('Sat, 22 Aug 2026 00:00:00 GMT');
$settings = ['xweather' => ['query_interval_minutes' => 5]];

$expired = $method->invoke($fixture, [
	'xweather_rate_limit_period' => 15000,
	'xweather_rate_remaining_period' => 14084,
	'xweather_rate_reset_period' => 'Mon, 17 Aug 2026 00:00:00 GMT',
	'xweather_rate_observed_at' => '2026-08-12T15:30:00+00:00',
	'xweather_last_query_cost_tokens' => 10,
], $settings, $now);
if (($expired['period_state'] ?? '') !== 'expired'
	|| ($expired['snapshot_current'] ?? true) !== false
	|| ($expired['used'] ?? 0) !== 916
	|| !array_key_exists('estimated_days_remaining', $expired)
	|| $expired['estimated_days_remaining'] !== null
	|| ($expired['observed_at_formatted'] ?? '') === ''
	|| ($expired['reset_at_formatted'] ?? '') === '') {
	xweather_usage_fail('An expired Xweather snapshot was still presented as current.');
}

$current = $method->invoke($fixture, [
	'xweather_rate_limit_period' => 15000,
	'xweather_rate_remaining_period' => 14990,
	'xweather_rate_reset_period' => 'Thu, 17 Sep 2026 00:00:00 GMT',
	'xweather_rate_reset_epoch' => strtotime('Thu, 17 Sep 2026 00:00:00 GMT'),
	'xweather_rate_observed_at' => '2026-08-21T23:00:00+00:00',
	'xweather_last_query_cost_tokens' => 10,
], $settings, $now);
if (($current['period_state'] ?? '') !== 'current'
	|| ($current['snapshot_current'] ?? false) !== true
	|| ($current['snapshot_age_seconds'] ?? 0) !== 3600
	|| ($current['estimated_days_remaining'] ?? null) !== 4.2) {
	xweather_usage_fail('A current Xweather snapshot did not retain its deterministic usage metadata.');
}
$tempest = $method->invoke($fixture, [
	'xweather_rate_limit_period' => 15000,
	'xweather_rate_remaining_period' => 14990,
	'xweather_rate_reset_epoch' => strtotime('Thu, 17 Sep 2026 00:00:00 GMT'),
	'xweather_rate_observed_at' => '2026-08-21T23:00:00+00:00',
	'xweather_last_query_cost_tokens' => 10,
], ['xweather'=>['provider'=>'tempest','adaptive_free_tier'=>'0','query_interval_minutes'=>10]], $now);
if (($tempest['interval_minutes'] ?? 0) !== 10 || ($tempest['max_queries_per_day'] ?? 0) !== 144
	|| ($tempest['estimated_tokens_per_day'] ?? 0) !== 1440 || ($tempest['estimated_days_remaining'] ?? null) !== 10.4) {
	xweather_usage_fail('A non-Xweather provider was incorrectly costed at the Xweather four-minute ceiling.');
}

// A saved continuous interval must not set the deadline in storm mode.
$intervals = [
	['xweather', '1', 1, 4], ['xweather', '1', 4, 4],
	['tempest', '1', 1, 5], ['meteomatics', '1', 10, 5],
	['xweather', '0', 1, 1], ['xweather', '0', 10, 4],
	['tempest', '0', 10, 10], ['meteomatics', '0', 2, 2],
];
foreach ($intervals as [$provider, $adaptive, $saved, $effective]) {
	$policy = ['provider'=>$provider, 'adaptive_free_tier'=>$adaptive, 'query_interval_minutes'=>$saved];
	$usage = $method->invoke($fixture, [], ['xweather'=>$policy], $now);
	if ($usage['interval_minutes'] !== $effective || $usage['max_queries_per_day'] !== (int)ceil(1440 / $effective)) {
		xweather_usage_fail("Wrong usage estimate for $provider adaptive=$adaptive saved=$saved.");
	}
}
$warning = $reflection->getMethod('lightningPollWarning');
foreach ($intervals as [$provider, $adaptive, $saved, $effective]) {
	$policy = ['provider'=>$provider, 'adaptive_free_tier'=>$adaptive, 'query_interval_minutes'=>$saved];
	$deadline = 60 * $effective + 120;
	foreach ([null, 'Area'] as $area) {
		foreach ([0, 181, 201, $deadline - 1, $deadline, $deadline + 1, 421, 901] as $age) {
			$row = ['last_xweather_poll_at'=>gmdate('c', $now - $age), 'last_xweather_poll_status'=>'ok'];
			$message = $warning->invoke($fixture, $policy, $row, $now, $provider, $area);
			if ($age > $deadline ? !str_contains((string)$message, 'stale') : $message !== null) {
				xweather_usage_fail("Wrong dashboard warning for $provider at $age seconds, adaptive=$adaptive saved=$saved.");
			}
		}
	}
}
foreach ([null, 'Area'] as $area) {
	foreach (['standby', 'ok', 'gate_unavailable', 'fallback_exhausted', 'fault', 'quota_guard'] as $state) {
		$row = ['last_xweather_poll_at'=>gmdate('c', $now), 'last_xweather_poll_status'=>$state,
			'last_xweather_poll_message'=>'Fixture status'];
		$message = $warning->invoke($fixture, [], $row, $now, 'Xweather', $area);
		if (in_array($state, ['standby', 'ok'], true) ? $message !== null : !str_contains((string)$message, 'Fixture status')) {
			xweather_usage_fail("Wrong health for recent $state.");
		}
	}
	if (!str_contains((string)$warning->invoke($fixture, [], [], $now, 'Xweather', $area), 'has not reported')) {
		xweather_usage_fail('Missing poll history appeared healthy.');
	}
}

$unknown = $method->invoke($fixture, [
	'xweather_rate_limit_period' => 15000,
	'xweather_rate_remaining_period' => 14000,
	'xweather_rate_reset_period' => 'invalid reset value',
], $settings, $now);
if (($unknown['period_state'] ?? '') !== 'unknown' || ($unknown['snapshot_current'] ?? true) !== false) {
	xweather_usage_fail('An unparseable Xweather period was labeled current.');
}

$unavailable = $method->invoke($fixture, [], $settings, $now);
if (($unavailable['period_state'] ?? '') !== 'unavailable' || ($unavailable['snapshot_current'] ?? true) !== false) {
	xweather_usage_fail('Missing Xweather counters were not labeled unavailable.');
}

echo "Xweather account-period usage regressions passed.\n";
