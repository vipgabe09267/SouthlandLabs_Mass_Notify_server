<?php
// SLL Mass Notify Server by the Southland Labs
$settings = is_array($settings ?? null) ? $settings : [];
$deploymentProfile = (($settings['deployment_profile'] ?? 'standard') === 'lite') ? 'lite' : 'standard';
$liteMode = $deploymentProfile === 'lite';
$saveResult = $save_result ?? null;
$extensions = is_array($available_extensions ?? null) ? $available_extensions : [];
$desktopClients = array_values(array_filter((array)($available_desktop_clients ?? []), 'is_array'));
$voices = is_array($available_voices ?? null) ? $available_voices : [];
$setup = is_array($settings['setup'] ?? null) ? $settings['setup'] : [];
$criticalEvents = is_array($settings['quiet_critical_events'] ?? null) ? $settings['quiet_critical_events'] : [];
$selectedRecipients = array_fill_keys((array)($settings['alert_recipients'] ?? []), true);
$xweather = is_array($settings['xweather'] ?? null) ? $settings['xweather'] : [];
$setupWeatherZones = is_array($settings['nws_zones'] ?? null) ? $settings['nws_zones'] : [];
$setupPrimaryWeatherZone = is_array($setupWeatherZones[0] ?? null) ? $setupWeatherZones[0] : [];
$selectedWeatherDesktops = array_fill_keys((array)($setupPrimaryWeatherZone['desktop_clients'] ?? []), true);
$selectedWeatherEmails = implode("\n", (array)($setupPrimaryWeatherZone['email_recipients'] ?? []));
$setupAdaptiveZone = (string)($xweather['adaptive_nws_zone_id'] ?? ($setupWeatherZones[0]['id'] ?? ''));
$lightningRecipients = array_fill_keys((array)($xweather['recipients'] ?? []), true);
$setupTones = is_array($available_tones ?? null) ? $available_tones : [];
$setupSystemSounds = is_array($available_system_sounds ?? null) ? $available_system_sounds : [];
$dismissible = !empty($dismissible);
$weatherSetupEnabled = (($settings['enabled'] ?? '0') === '1');
$lightningSetupEnabled = (($xweather['enabled'] ?? '0') === '1');
$setupAddress = \FreePBX\modules\SlsAdvertisedAddress::fields($settings);
?>
<style>
	.sls-setup-backdrop {
		position: fixed;
		z-index: 1040;
		top: 0;
		right: 0;
		bottom: 0;
		left: 0;
		background: rgba(17, 24, 39, 0.72);
	}
	.sls-setup-modal-shell {
		position: fixed;
		z-index: 1050;
		top: 20px;
		right: 20px;
		bottom: 20px;
		left: 20px;
		overflow: auto;
	}
	.sls-setup-modal-dialog {
		max-width: 1100px;
		margin: 0 auto;
		background: #fff;
		border-radius: 6px;
		box-shadow: 0 18px 48px rgba(0, 0, 0, 0.35);
	}
	.sls-setup-modal-content {
		padding: 20px;
	}
	.sls-setup-section { margin:22px 0; padding:18px; border:1px solid #d9e2ec; border-radius:10px; background:#f8fafc; }
	.sls-setup-section h3 { margin:0 0 6px; }
	.sls-setup-enable-row { max-width:360px; margin-top:14px; }
	.sls-setup-option-details { margin-top:14px; padding-top:16px; border-top:1px solid #d9e2ec; }
	.sls-setup-option-details[hidden], [data-sls-setup-integration][hidden] { display:none !important; }
	.sls-setup-modal-content .checkbox > label,
	.sls-setup-modal-content label.checkbox-inline { display:inline-flex; align-items:flex-start; gap:8px; padding-left:0; line-height:1.35; }
	.sls-setup-modal-content .checkbox input[type="checkbox"],
	.sls-setup-modal-content label.checkbox-inline input[type="checkbox"] { position:static; flex:0 0 auto; margin:2px 0 0 !important; }
	.sls-setup-modal-content label.checkbox-inline { margin:0 14px 8px 0; }
	.sls-setup-toggle { position:relative; display:inline-block; width:48px; height:26px; vertical-align:middle; margin-right:8px; }
	.sls-setup-toggle input { opacity:0; width:0; height:0; }
	.sls-setup-toggle span { position:absolute; inset:0; border-radius:26px; background:#cbd5e1; cursor:pointer; transition:.2s; }
	.sls-setup-toggle span:before { content:""; position:absolute; width:20px; height:20px; left:3px; top:3px; border-radius:50%; background:#fff; transition:.2s; }
	.sls-setup-toggle input:checked + span { background:#6d28d9; }
	.sls-setup-toggle input:checked + span:before { transform:translateX(22px); }
	.sls-setup-adaptive-card { border:1px solid #86efac; border-radius:8px; padding:12px 14px; background:#ecfdf5; color:#166534; transition:background-color .2s,border-color .2s,color .2s; }
	.sls-setup-adaptive-card.is-disabled { border-color:#fca5a5; background:#fef2f2; color:#991b1b; }
	.sls-setup-adaptive-card .sls-setup-toggle { margin-bottom:0; }
	.sls-setup-adaptive-card .sls-setup-toggle input:checked + span { background:#16a34a; }
	.sls-setup-adaptive-state { display:inline-flex; align-items:center; gap:7px; vertical-align:middle; }
	.sls-setup-adaptive-copy { display:block; margin:8px 0 0; color:inherit; }
	@media (max-width: 767px) {
		.sls-setup-modal-shell {
			top: 8px;
			right: 8px;
			bottom: 8px;
			left: 8px;
		}
		.sls-setup-modal-content {
			padding: 12px 15px;
		}
	}
</style>
<div class="sls-setup-backdrop"></div>
<div class="sls-setup-modal-shell" role="dialog" aria-modal="true">
<div class="sls-setup-modal-dialog">
<div class="container-fluid sls-setup-modal-content">
	<?php if ($dismissible) { ?>
		<button type="button" class="close sls-setup-dismiss" aria-label="<?php echo htmlspecialchars(_('Close setup wizard')); ?>" style="font-size: 30px; opacity: .75;">
			<span aria-hidden="true">&times;</span>
		</button>
	<?php } ?>
	<?php echo load_view(__DIR__ . '/hero.php', ['hero_image' => $hero_image ?? '']); ?>
	<div class="row">
		<div class="col-sm-12">
			<h2><i class="fa fa-magic text-primary" aria-hidden="true"></i> <?php echo _('Setup Wizard'); ?></h2>
			<p class="text-muted">
				<?php echo _('Thank you for installing the SLL Mass Notify Server. Complete this wizard before using the Mass Notifications module.'); ?>
			</p>
			<p>
				<a href="<?php echo htmlspecialchars($project_url ?? 'https://southlandlabs.dev/projects'); ?>" target="_blank" rel="noopener"><?php echo _('Project'); ?></a>
				|
				<a href="<?php echo htmlspecialchars($discord_url ?? 'https://southlandlabs.dev/discord'); ?>" target="_blank" rel="noopener"><?php echo _('Discord'); ?></a>
				|
				<a href="<?php echo htmlspecialchars($github_url ?? 'https://github.com/vipgabe09267/SouthlandLabs_Mass_Notify_server'); ?>" target="_blank" rel="noopener"><?php echo _('GitHub'); ?></a>
			</p>

			<?php if (is_array($saveResult)) { ?>
				<div class="alert alert-<?php echo !empty($saveResult['success']) ? 'success' : 'warning'; ?>">
					<?php echo htmlspecialchars($saveResult['message']); ?>
					<?php if (!empty($saveResult['errors'])) { ?>
						<ul>
							<?php foreach ($saveResult['errors'] as $error) { ?>
								<li><?php echo htmlspecialchars($error); ?></li>
							<?php } ?>
						</ul>
					<?php } ?>
				</div>
			<?php } ?>

			<?php if (!empty($setup['completed'])) { ?>
				<div class="alert alert-success"><?php echo _('Setup is already complete. You can rerun this wizard to update first-run choices.'); ?></div>
			<?php } else { ?>
				<div class="alert alert-danger">
					<strong><?php echo _('Warning'); ?>:</strong>
					<?php echo _('This project is still beta software and is not production ready. Use it at your own risk.'); ?>
				</div>
			<?php } ?>

				<form method="post" action="config.php?display=slsmassnotifyserver">
					<input type="hidden" name="sls_setup_form_present" value="1">
					<input type="hidden" name="slsmassnotifyserver_action" value="save_setup_wizard">
					<input type="hidden" name="slsmassnotifyserver_csrf" value="<?php echo htmlspecialchars((string)($csrf_token ?? '')); ?>">

				<h3><i class="fa fa-check-square-o text-success" aria-hidden="true"></i> <?php echo _('Required Acknowledgements'); ?></h3>
				<div class="checkbox">
					<label>
						<input type="checkbox" name="beta_agree" value="1" <?php echo !empty($setup['beta_accepted']) ? 'checked' : ''; ?>>
						<?php echo _('I understand this beta is non-production-ready and I use it at my own risk.'); ?>
					</label>
				</div>
				<div class="panel panel-default">
					<div class="panel-heading"><?php echo _('AGPL-3.0 License Notice'); ?></div>
					<div class="panel-body" style="max-height: 180px; overflow: auto;">
						<p><?php echo _('SLL Mass Notify Server is intended to be licensed under the GNU Affero General Public License version 3. Network users must be able to receive the corresponding source code under the AGPL terms.'); ?></p>
						<p><a href="https://www.gnu.org/licenses/agpl-3.0.html" target="_blank" rel="noopener"><?php echo _('Read the AGPL-3.0 license'); ?></a></p>
					</div>
				</div>
				<div class="checkbox">
					<label>
						<input type="checkbox" name="agpl_agree" value="1" <?php echo !empty($setup['agpl_accepted']) ? 'checked' : ''; ?>>
						<?php echo _('I accept the AGPL-3.0 license notice.'); ?>
					</label>
				</div>
				<div class="panel panel-default">
					<div class="panel-heading"><?php echo _('EULA'); ?></div>
					<pre style="max-height: 220px; overflow: auto; white-space: pre-wrap;"><?php echo htmlspecialchars((string)($eula_text ?? '')); ?></pre>
				</div>
				<div class="checkbox">
					<label>
						<input type="checkbox" name="eula_agree" value="1" <?php echo !empty($setup['eula_accepted']) ? 'checked' : ''; ?>>
						<?php echo _('I have read and accept the EULA.'); ?>
					</label>
				</div>

<?php require __DIR__ . '/setup_weather.php'; ?>

<?php require __DIR__ . '/setup_lightning.php'; ?>

<?php require __DIR__ . '/setup_delivery.php'; ?>

<?php require __DIR__ . '/setup_audio.php'; ?>
				<section class="sls-setup-section" aria-labelledby="sls-setup-capacity-title">
					<div class="form-group"><label for="sls-setup-timezone"><i class="fa fa-clock-o" aria-hidden="true"></i> <?php echo _('PBX timezone'); ?></label>
					<select class="form-control" id="sls-setup-timezone" name="pbx_timezone">
					<?php $selectedTimezone = ($settings['pbx_timezone'] ?? '') ?: ($pbx_timezone ?? date_default_timezone_get()); foreach (\DateTimeZone::listIdentifiers(\DateTimeZone::ALL_WITH_BC) as $zone) { ?><option value="<?php echo htmlspecialchars($zone, ENT_QUOTES, 'UTF-8'); ?>" <?php echo $zone === $selectedTimezone ? 'selected' : ''; ?>><?php echo htmlspecialchars($zone, ENT_QUOTES, 'UTF-8'); ?></option><?php } ?>
					</select><p class="help-block"><?php echo _('A timezone change is applied by protected maintenance when notifications are idle. Review scheduled times and quiet hours after changing it.'); ?></p></div>
					<h3 id="sls-setup-capacity-title"><i class="fa fa-server text-primary" aria-hidden="true"></i> <?php echo _('Device capacity'); ?></h3>
					<?php if ($liteMode) { ?><div class="alert alert-info"><i class="fa fa-leaf" aria-hidden="true"></i> <strong><?php echo _('Lite mode'); ?></strong> <?php echo _('The signed installer selected the 2 GiB profile. It supports at most 25 desktops and 25 phone contacts and uses reduced speech and live-stream concurrency. Enterprise Labs and enterprise SSO are unavailable; saved Enterprise configuration is retained.'); ?></div><?php } ?>
					<p class="help-block"><?php echo _('New installations start with 25 desktops and 25 simultaneous phone contacts. Increasing either limit requires sufficient CPU, RAM and dedicated SLL free space; setup rejects increases the PBX cannot support. An extension with multiple registered phones uses multiple phone slots.'); ?></p>
					<div class="row">
						<div class="col-sm-6 form-group"><label for="sls-setup-desktop-capacity"><?php echo _('Desktop capacity'); ?></label><input id="sls-setup-desktop-capacity" class="form-control" name="desktop_client_limit" type="number" min="1" max="<?php echo $liteMode ? 25 : 1000; ?>" step="1" required value="<?php echo (int)($settings['desktop_client_limit'] ?? 25); ?>"></div>
						<div class="col-sm-6 form-group"><label for="sls-setup-phone-capacity"><?php echo _('Simultaneous phone contacts'); ?></label><input id="sls-setup-phone-capacity" class="form-control" name="phone_device_limit" type="number" min="1" max="<?php echo $liteMode ? 25 : 1000; ?>" step="1" required value="<?php echo (int)($settings['phone_device_limit'] ?? 25); ?>"></div>
						<p class="help-block col-sm-12"><?php echo $liteMode ? _('Lite mode requires no more than 25 detected phone contacts. Use Standard mode for a larger PBX.') : _('On a new installation, phone capacity starts at 25 or the detected internal phone count rounded up to the next 50, whichever is higher. You can adjust it here; increases require sufficient resources.'); ?></p>
					</div>
				</section>
				<section class="sls-setup-section" aria-labelledby="sls-setup-next-title">
					<h3 id="sls-setup-next-title"><i class="fa fa-sliders text-primary" aria-hidden="true"></i> <?php echo _('After setup'); ?></h3>
					<div class="row">
						<div class="col-sm-6"><h4><i class="fa fa-phone" aria-hidden="true"></i> <?php echo _('Dial-in paging'); ?> <?php include __DIR__ . '/labs.php'; ?></h4><p><?php echo _('Use the Paging tab to configure one dial-in extension and up to ten groups, each with authorized internal callers, recipients, saved phone text and its own PIN. New group PINs are randomly generated and required by default. Optional external IVR access requires each group’s approved caller-number list and always requires its PIN. Save group stores the configuration; Apply Config prepares speech and activates the menu.'); ?></p></div>
						<div class="col-sm-6"><h4><i class="fa fa-address-book-o" aria-hidden="true"></i> <?php echo _('Recipients and integrations'); ?></h4><p><?php echo _('Locations and Audiences manages saved external phone, email and SMS recipients and device groups. General Settings manages desktop credentials, providers, webhook destinations and API permissions in categorized sections. External calling uses configured FreePBX routes or a selected trunk. Email uses the PBX mail service. SMS needs a configured Twilio, Telnyx or BulkVS account, recipient consent and sending limits. Enable and test each service before relying on it.'); ?></p></div>
						<div class="col-sm-6"><h4><i class="fa fa-shield" aria-hidden="true"></i> <?php echo _('Operators and triggers'); ?> <?php include __DIR__ . '/labs.php'; ?></h4><p><?php echo _('Operator Access manages scoped PBX roles and dedicated portal accounts with passwords and authenticators. The separate portal is disabled until an administrator enables it. Operators can send permitted alerts, manage schedules and record roll call. Triggers and Actions connects authorized panic sources, emergency-call observations, signed sensors and trusted CAP feeds to reviewed messages or actions. New integrations start disabled.'); ?></p></div>
						<div class="col-sm-6"><h4><i class="fa fa-calendar" aria-hidden="true"></i> <?php echo _('Schedules and incidents'); ?></h4><p><?php echo _('Scheduling manages one-time, repeating and weekday calendars with holidays, late starts and reviewed date imports. General Settings includes deployment readiness checks. Incidents manages templates, updates, all-clear and operator roll call. A desktop receipt confirms software delivery; it does not mean a person read or acknowledged the message. Incident templates also support reviewed resource links and manually reviewed language variants. Reviewed English, Spanish, French, German and Portuguese variants can use matching installed speech voices.'); ?></p></div>
						<div class="col-sm-6"><h4><i class="fa fa-map-marker" aria-hidden="true"></i> <?php echo _('Locations and audiences'); ?></h4><p><?php echo _('After setup, organize saved recipients into sites, buildings, floors and rooms. Review a location’s audience or add reviewed coordinates and select a geographic area. Missing and stale positions are listed before saving. Apply Config to activate the group. Location edits do not change existing groups or queued alerts.'); ?></p></div>
						<div class="col-sm-6"><h4><i class="fa fa-shield" aria-hidden="true"></i> <?php echo _('Maintenance and media access'); ?></h4><p><?php echo _('General Settings provides encrypted configuration exports, signed update policy, and optional network restrictions and download expiry for generated phone images and XML. Media restrictions and automatic installation are off by default. Check deployment readiness and perform a limited recipient test after setup.'); ?></p></div>
					</div>
				</section>
				<input type="hidden" name="sls_setup_form_complete" value="1">
				<hr>
				<button type="submit" class="btn btn-primary"><?php echo _('Complete Setup'); ?></button>
			</form>
		</div>
	</div>
</div>
</div>
</div>
<script>
(function() {
	var addressToggle = document.getElementById('sls-setup-address-change');
	var addressPorts = document.getElementById('sls-setup-ports');
	var addressHost = document.getElementById('sls-setup-host');
	var addressPreview = document.getElementById('sls-setup-address-preview');
	var setupForm = addressHost && addressHost.form;
	var imageScheme = setupForm && setupForm.querySelector('[name="sipnotify_media_scheme"]');
	var savedPreview = addressPreview ? addressPreview.textContent : '';
	function renderSetupAddress() {
		if (!addressToggle || !addressPorts || !addressHost || !addressPreview) { return; }
		var enabled = addressToggle.checked;
		addressHost.disabled = !enabled;
		addressHost.required = enabled;
		addressPorts.disabled = !enabled;
		addressPorts.hidden = !enabled;
		addressToggle.setAttribute('aria-expanded', enabled ? 'true' : 'false');
		if (!enabled) {
			addressHost.value = addressHost.defaultValue;
			addressPorts.querySelectorAll('input').forEach(function (port) { port.value = port.defaultValue; });
			addressPreview.textContent = savedPreview;
			return;
		}
		function address(kind, scheme, path) {
			var port = document.getElementById('sls-setup-port-' + kind).value;
			return scheme + '://' + addressHost.value.trim().toLowerCase() + (port === (scheme === 'https' ? '443' : '80') ? '' : ':' + port) + path;
		}
		addressPreview.textContent = <?php echo json_encode(_('Desktop API:')); ?> + ' ' + address('api', 'https', '/api/sipnotify')
			+ '\n' + <?php echo json_encode(_('Control API:')); ?> + ' ' + address('control', 'https', '/api/sls-mass-notify')
			+ '\n' + <?php echo json_encode(_('Phone images:')); ?> + ' ' + address('media', imageScheme ? imageScheme.value : 'http', '/sls_mass_notify');
	}
	if (setupForm) {
		setupForm.addEventListener('input', renderSetupAddress);
		setupForm.addEventListener('change', renderSetupAddress);
	}
	renderSetupAddress();
	var weatherSelect = document.getElementById('sls-setup-weather-enabled');
	var weatherDetails = document.getElementById('sls-setup-weather-details');
	var lightningSelect = document.getElementById('sls-setup-lightning-enabled');
	var lightningDetails = document.getElementById('sls-setup-lightning-details');
	var adaptive = document.getElementById('sls-setup-adaptive');
	var card = document.getElementById('sls-setup-adaptive-card');
	var shield = document.getElementById('sls-setup-adaptive-shield');
	var label = document.getElementById('sls-setup-adaptive-label');
	var zone = document.getElementById('sls-setup-adaptive-zone');
	function setFieldsEnabled(root, enabled) {
		if (!root) { return; }
		Array.prototype.forEach.call(root.querySelectorAll('input, select, textarea, button'), function(field) {
			field.disabled = !enabled || field.getAttribute('data-sls-permanent-disabled') === '1';
		});
	}
	function renderOptionalSection(select, details) {
		if (!select || !details) { return false; }
		var enabled = select.value === '1';
		details.hidden = !enabled;
		select.setAttribute('aria-expanded', enabled ? 'true' : 'false');
		setFieldsEnabled(details, enabled);
		return enabled;
	}
	function renderWeatherState() {
		var enabled = renderOptionalSection(weatherSelect, weatherDetails);
		Array.prototype.forEach.call(document.querySelectorAll('[data-sls-setup-integration="weather"]'), function(profile) {
			profile.hidden = !enabled;
			setFieldsEnabled(profile, enabled);
		});
	}
	function renderAdaptiveState() {
		if (!adaptive || !card) { return; }
		var enabled = !!(lightningSelect && lightningSelect.value === '1' && adaptive.checked);
		card.classList.toggle('is-enabled', enabled);
		card.classList.toggle('is-disabled', !enabled);
		if (shield) { shield.className = 'fa fa-shield ' + (enabled ? 'text-success' : 'text-danger'); }
		if (label) { label.textContent = enabled ? <?php echo json_encode(_('Adaptive protection enabled')); ?> : <?php echo json_encode(_('Adaptive protection disabled')); ?>; }
		// The server selects the first newly configured Weather zone when this is blank.
		if (zone) { zone.required = false; }
	}
	function renderLightningState() {
		renderOptionalSection(lightningSelect, lightningDetails);
		renderAdaptiveState();
	}
	if (weatherSelect) { weatherSelect.addEventListener('change', renderWeatherState); }
	if (lightningSelect) { lightningSelect.addEventListener('change', renderLightningState); }
	if (adaptive) {
		adaptive.addEventListener('change', renderAdaptiveState);
	}
	renderWeatherState();
	renderLightningState();
}());
</script>
<?php if ($dismissible) { ?>
<script>
(function() {
	var dismiss = document.querySelector('.sls-setup-dismiss');
	if (!dismiss) {
		return;
	}
	dismiss.addEventListener('click', function() {
		var backdrop = document.querySelector('.sls-setup-backdrop');
		var shell = document.querySelector('.sls-setup-modal-shell');
		if (backdrop) {
			backdrop.style.display = 'none';
		}
		if (shell) {
			shell.style.display = 'none';
		}
	});
}());
</script>
<?php } ?>

<script>(function(){var select=document.getElementById("sls-setup-lightning-provider");if(select)select.addEventListener("change",function(){this.closest("form").querySelectorAll('[name="xweather[client_id]"],[name="xweather[client_secret]"]').forEach(function(input){input.value="";});});})();</script>

<script>
(function(){
    var provider=document.getElementById('sls-setup-lightning-provider');
    var period=document.querySelector('[name="xweather[query_interval_minutes]"]');
    if(!provider||!period)return;
    function limits(){
        var maximum=provider.value==='xweather'?4:10;
        Array.from(period.options).forEach(function(option){option.disabled=Number(option.value)>maximum;option.hidden=option.disabled;});
        if(Number(period.value)>maximum)period.value=String(maximum);
    }
    provider.addEventListener('change',limits);limits();
})();
</script>
