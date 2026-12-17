<?php
// Included by the setup form with normalized settings and choice lists.
if (!isset($settings, $setup, $liteMode)) { return; }
?>
				<h3><i class="fa fa-key text-muted" aria-hidden="true"></i> <?php echo _('Remote API'); ?></h3>
				<div class="form-group">
					<label for="sls-setup-host"><i class="fa fa-globe text-primary" aria-hidden="true"></i> <?php echo _('Desktop app and API hostname'); ?></label>
					<input id="sls-setup-host" name="advertised_pbx_host" class="form-control" maxlength="253" value="<?php echo htmlspecialchars($setupAddress['host'], ENT_QUOTES, 'UTF-8'); ?>" disabled>
					<p class="help-block"><?php echo _('Enter the HTTPS hostname used by the desktop app. SLL also uses it for API links and phone images. This leaves SIP registration unchanged.'); ?></p>
					<label class="checkbox-inline"><input id="sls-setup-address-change" name="sls_address_change" type="checkbox" value="1" aria-controls="sls-setup-ports"> <?php echo _('Set hostname or forwarded ports'); ?></label>
					<fieldset id="sls-setup-ports" disabled hidden>
						<div class="row">
							<?php foreach (['api'=>_('Desktop HTTPS port'), 'control'=>_('Control API HTTPS port'), 'media'=>_('Phone image port')] as $kind=>$label) { ?>
							<div class="col-sm-4 form-group"><label for="sls-setup-port-<?php echo $kind; ?>"><?php echo $label; ?></label><input id="sls-setup-port-<?php echo $kind; ?>" class="form-control" name="advertised_<?php echo $kind; ?>_port" type="number" min="1" max="65535" step="1" required value="<?php echo (int)$setupAddress[$kind.'_port']; ?>"></div>
							<?php } ?>
						</div>
						<p class="help-block"><?php echo _('Enter the external ports your clients use. HTTPS normally uses 443; HTTP phone images normally use 80. Router forwarding and proxy ports may differ from the PBX listener. SLL saves the advertised URLs without changing the firewall, router, DNS or certificates.'); ?></p>
					</fieldset>
					<div id="sls-setup-address-preview" class="well well-sm" style="white-space:pre-line;overflow-wrap:anywhere" aria-live="polite"><?php echo htmlspecialchars(_('Desktop API:').' '.($settings['sipnotify']['base_url'] ?? '')."\n"._('Control API:').' '.($settings['control_api']['base_url'] ?? ''), ENT_QUOTES, 'UTF-8'); ?></div>
				</div>
				<div class="form-group">
					<label><?php echo _('Phone Image Transport'); ?></label>
					<select class="form-control" name="sipnotify_media_scheme" aria-label="<?php echo htmlspecialchars(_('Phone Image Transport'), ENT_QUOTES, 'UTF-8'); ?>">
						<option value="http" <?php echo (($settings['sipnotify']['media_scheme'] ?? 'https') === 'http') ? 'selected' : ''; ?>><?php echo _('HTTP - Legacy phone compatibility'); ?></option>
						<option value="https" <?php echo (($settings['sipnotify']['media_scheme'] ?? 'https') === 'https') ? 'selected' : ''; ?>><?php echo _('HTTPS - Requires phone-compatible certificate and TLS'); ?></option>
					</select>
					<p class="help-block"><?php echo _('This affects generated phone image files only. Control and desktop API authentication remain HTTPS.'); ?></p>
				</div>
				<div class="form-group">
					<label><?php echo _('Enable Control API'); ?></label>
					<select class="form-control" name="control_api_enabled" aria-label="<?php echo htmlspecialchars(_('Enable Control API'), ENT_QUOTES, 'UTF-8'); ?>">
						<option value="0" <?php echo empty($settings['control_api']['enabled']) ? 'selected' : ''; ?>><?php echo _('No'); ?></option>
						<option value="1" <?php echo !empty($settings['control_api']['enabled']) ? 'selected' : ''; ?>><?php echo _('Yes'); ?></option>
					</select>
					<p class="help-block"><?php echo htmlspecialchars($settings['control_api']['base_url'] ?? ''); ?></p>
				</div>

				<h3><i class="fa fa-phone text-primary" aria-hidden="true"></i> <?php echo _('SIP NOTIFY Phones'); ?></h3>
				<p class="help-block"><?php echo _('Phone notifications are sent directly through Asterisk/PJSIP to registered extensions. The sender detects common phone vendors from registered contacts. Manual format overrides can be added later in General Settings if an endpoint is unknown or needs a forced format.'); ?></p>
