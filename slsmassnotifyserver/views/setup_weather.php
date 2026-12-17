<?php
// Included by the setup form with normalized settings and choice lists.
if (!isset($settings, $setup, $liteMode)) { return; }
?>
				<section class="sls-setup-section" aria-labelledby="sls-setup-weather-title">
				<h3 id="sls-setup-weather-title"><i class="fa fa-cloud text-primary" aria-hidden="true"></i> <?php echo _('Weather Alerts'); ?></h3>
				<p class="help-block"><?php echo _('Optional. Supports United States locations and zones through the U.S. National Weather Service weather.gov API only.'); ?></p>
				<div class="sls-setup-enable-row form-group">
					<label for="sls-setup-weather-enabled"><?php echo _('Set up Weather Alerts now?'); ?></label>
					<select class="form-control" id="sls-setup-weather-enabled" name="enabled">
						<option value="0" <?php echo !$weatherSetupEnabled ? 'selected' : ''; ?>><?php echo _('No'); ?></option>
						<option value="1" <?php echo $weatherSetupEnabled ? 'selected' : ''; ?>><?php echo _('Yes'); ?></option>
					</select>
				</div>
				<div id="sls-setup-weather-details" class="sls-setup-option-details" <?php echo !$weatherSetupEnabled ? 'hidden' : ''; ?>>
				<div class="row">
					<div class="col-md-3">
						<div class="form-group">
							<label><?php echo _('NWS Zone/County'); ?></label>
							<input class="form-control" name="nws_zone" value="<?php echo htmlspecialchars($settings['nws_zone'] ?? ''); ?>" placeholder="TXZ163">
							<p class="help-block"><?php echo _('Open the official zone maps, choose your state, and find the three-digit number covering your location. Enter your state abbreviation, Z, and that number; for example, Texas zone 163 is TXZ163.'); ?> <a href="https://www.weather.gov/pimar/PubZone" target="_blank" rel="noopener noreferrer"><?php echo _('Open official NWS zone maps'); ?> <i class="fa fa-external-link" aria-hidden="true"></i></a></p>
						</div>
					</div>
					<div class="col-md-6">
						<div class="form-group">
							<label><?php echo _('NWS API Base URL'); ?></label>
							<input class="form-control" name="nws_api_base_url" value="https://api.weather.gov" readonly aria-readonly="true">
							<p class="help-block"><?php echo _('Weather Alerts uses only the official U.S. weather.gov API endpoint.'); ?></p>
						</div>
					</div>
				</div>
				<div class="form-group">
					<label><?php echo _('NWS Recipient Extensions'); ?></label>
					<div class="row">
						<?php foreach ($extensions as $target) { ?>
							<div class="col-sm-3">
								<label class="checkbox-inline">
									<input type="checkbox" name="alert_recipients[]" value="<?php echo htmlspecialchars($target['extension']); ?>" <?php echo isset($selectedRecipients[$target['extension']]) ? 'checked' : ''; ?>>
									<?php echo htmlspecialchars($target['extension']); ?>
									<?php if (($target['name'] ?? '') !== '') { echo ' - ' . htmlspecialchars($target['name']); } ?>
								</label>
							</div>
						<?php } ?>
					</div>
				</div>
				<div class="form-group">
					<label><?php echo _('NWS Desktop Clients'); ?></label>
					<div class="row">
							<?php foreach ($desktopClients as $desktopClient) { $desktopUsername = (string)($desktopClient['username'] ?? ''); $desktopEnabled = !empty($desktopClient['enabled']); $desktopClientId = trim((string)($desktopClient['client_id'] ?? '')); $desktopName = trim((string)($desktopClient['name'] ?? '')); $desktopIdentity = $desktopName !== '' && $desktopName !== $desktopUsername ? $desktopName . ' — ' . $desktopUsername : $desktopUsername; if ($desktopClientId !== '') { $desktopIdentity .= ' · ' . _('client ID') . ' ' . $desktopClientId; } ?>
								<div class="col-sm-4"><label class="checkbox-inline"><input type="checkbox" name="nws_desktop_clients[]" value="<?php echo htmlspecialchars($desktopUsername); ?>" <?php echo isset($selectedWeatherDesktops[$desktopUsername]) ? 'checked' : ''; ?> <?php echo !$desktopEnabled ? 'disabled data-sls-permanent-disabled="1"' : ''; ?>> <?php echo htmlspecialchars($desktopIdentity); ?> <span class="text-muted"><?php echo $desktopEnabled ? _('enabled') : _('disabled'); ?></span></label></div>
						<?php } ?>
						<?php if (empty($desktopClients)) { ?><div class="col-xs-12 text-muted"><?php echo _('Desktop clients can be added later from General Settings.'); ?></div><?php } ?>
					</div>
					<p class="help-block"><?php echo _('Select at least one phone extension or desktop client for the first weather zone.'); ?></p>
				</div>
				<div class="form-group">
					<label for="sls-setup-weather-email"><?php echo _('Zone Email Recipients'); ?></label>
					<textarea class="form-control" id="sls-setup-weather-email" name="nws_email_recipients" rows="2" maxlength="4096" placeholder="weather-team@example.com"><?php echo htmlspecialchars($selectedWeatherEmails); ?></textarea>
					<p class="help-block"><?php echo _('Optional. Only live alerts from this zone use these addresses. Up to 50 unique addresses are allowed. Manual tests do not send email.'); ?></p>
				</div>
				<div class="row">
					<div class="col-md-3">
						<label><?php echo _('Quiet Hours'); ?></label>
						<select class="form-control" name="quiet_hours_enabled">
							<option value="0" <?php echo empty($settings['quiet_hours_enabled']) ? 'selected' : ''; ?>><?php echo _('Disabled'); ?></option>
							<option value="1" <?php echo !empty($settings['quiet_hours_enabled']) ? 'selected' : ''; ?>><?php echo _('Enabled'); ?></option>
						</select>
					</div>
					<div class="col-md-3">
						<label><?php echo _('Start'); ?></label>
						<input class="form-control" type="time" min="00:00" step="3600" name="quiet_hours_start" value="<?php echo htmlspecialchars($settings['quiet_hours_start'] ?? '21:00'); ?>">
					</div>
					<div class="col-md-3">
						<label><?php echo _('End'); ?></label>
						<input class="form-control" type="time" min="00:00" step="3600" name="quiet_hours_end" value="<?php echo htmlspecialchars($settings['quiet_hours_end'] ?? '06:00'); ?>">
					</div>
					<div class="col-md-3">
						<label><?php echo _('Critical Bypass Events'); ?></label>
						<input class="form-control" name="quiet_critical_events[]" value="<?php echo htmlspecialchars(implode(', ', $criticalEvents)); ?>">
						<p class="help-block"><?php echo _('Comma-separated event names are accepted.'); ?></p>
					</div>
				</div>
				</div>
				</section>
