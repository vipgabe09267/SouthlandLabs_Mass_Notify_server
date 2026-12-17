<?php
// Included by the setup form with normalized settings and choice lists.
if (!isset($settings, $setup, $liteMode)) { return; }
?>
				<h3><i class="fa fa-volume-up text-success" aria-hidden="true"></i> <?php echo _('Audio Profiles and TTS'); ?></h3>
				<div class="alert alert-info"><i class="fa fa-random" aria-hidden="true"></i> <?php echo _('Regular paging, Weather Alerts, and Lightning Alerts use independent tones and volume settings. The installer includes the recommended default sounds for all three profiles.'); ?></div>
				<?php
				$selectedSetupVoices = [(string)($settings['announcement_piper_voice'] ?? ''), (string)($settings['nws_piper_voice'] ?? '')];
				$missingVoices = array_filter($voices, static function ($voice) use ($selectedSetupVoices) {
					return empty($voice['available']) && (empty($voice['optional']) || in_array((string)($voice['path'] ?? ''), $selectedSetupVoices, true));
				});
				if (!empty($missingVoices)) { ?>
					<div class="alert alert-warning">
						<?php echo _('A required or selected speech voice is unavailable. Install the missing voice files or select an installed voice before using TTS.'); ?>
					</div>
				<?php } ?>
				<?php $audioProfiles = [
					[
						'title' => _('Regular Paging'), 'icon' => 'fa-bullhorn text-primary',
						'integration' => 'general',
						'opening_field' => 'opening_tone', 'closing_field' => 'closing_tone',
						'opening_default' => 'opening_Paging_Tone_Opening', 'closing_default' => 'closing_Paging_Tone_Closing',
						'volume_field' => 'announcement_tts_volume', 'volume_default' => 25,
						'voice_field' => 'announcement_piper_voice', 'voice_label' => _('Announcement Voice'), 'voice_default' => 'en_US-lessac-low.onnx',
						'help' => _('Bundled paging opening and closing tones; volume applies to tones and spoken announcements.'),
					],
					[
						'title' => _('Weather Alerts'), 'icon' => 'fa-cloud text-info',
						'integration' => 'weather',
						'opening_field' => 'nws_opening_tone', 'closing_field' => 'nws_closing_tone',
						'opening_default' => 'opening_NWS_alert', 'closing_default' => '',
						'volume_field' => 'nws_tts_volume', 'volume_default' => 25,
						'voice_field' => 'nws_piper_voice', 'voice_label' => _('Weather Voice'), 'voice_default' => 'en_US-amy-low.onnx',
						'help' => _('Bundled NWS_alert.wav opening tone with no closing tone by default.'),
					],
				]; ?>
				<div class="row">
				<?php foreach ($audioProfiles as $profile) { ?>
					<div class="col-md-6" data-sls-setup-integration="<?php echo htmlspecialchars($profile['integration']); ?>" <?php echo $profile['integration'] === 'weather' && !$weatherSetupEnabled ? 'hidden' : ''; ?>><div class="panel panel-default"><div class="panel-heading"><strong><i class="fa <?php echo $profile['icon']; ?>" aria-hidden="true"></i> <?php echo $profile['title']; ?></strong></div><div class="panel-body">
						<p class="text-muted"><?php echo $profile['help']; ?></p>
						<div class="row">
						<?php foreach (['opening' => _('Opening Tone'), 'closing' => _('Closing Tone')] as $side => $label) { $field = $profile[$side . '_field']; $defaultTone = $profile[$side . '_default']; $selectedTone = (string)($settings[$field] ?? $defaultTone); ?>
							<div class="col-sm-6"><div class="form-group"><label for="sls-setup-tone-<?php echo htmlspecialchars($field, ENT_QUOTES); ?>"><?php echo $label; ?></label><select id="sls-setup-tone-<?php echo htmlspecialchars($field, ENT_QUOTES); ?>" class="form-control" name="<?php echo htmlspecialchars($field); ?>"><option value="" <?php echo $selectedTone === '' ? 'selected' : ''; ?>><?php echo _('None'); ?></option><optgroup label="<?php echo htmlspecialchars(_('Mass Notify tones')); ?>"><?php foreach ($setupTones as $tone) { ?><option value="<?php echo htmlspecialchars($tone); ?>" <?php echo $selectedTone === $tone ? 'selected' : ''; ?>><?php echo htmlspecialchars(str_replace('_', ' ', $tone) . ($tone === $defaultTone ? ' (' . _('default') . ')' : '')); ?></option><?php } ?></optgroup><?php if ($setupSystemSounds) { ?><optgroup label="<?php echo htmlspecialchars(_('FreePBX System Recordings')); ?>"><?php foreach ($setupSystemSounds as $sound) { ?><option value="<?php echo htmlspecialchars($sound['value']); ?>"><?php echo htmlspecialchars($sound['label']); ?></option><?php } ?></optgroup><?php } ?></select></div></div>
						<?php } ?>
						</div>
						<div class="row"><div class="col-sm-7"><div class="form-group"><label><?php echo $profile['voice_label']; ?></label><select class="form-control" name="<?php echo htmlspecialchars($profile['voice_field']); ?>" aria-label="<?php echo htmlspecialchars($profile['voice_label'], ENT_QUOTES, 'UTF-8'); ?>"><?php foreach ($voices as $voice) { ?><option value="<?php echo htmlspecialchars($voice['path']); ?>" <?php echo (($settings[$profile['voice_field']] ?? '') === $voice['path']) ? 'selected' : ''; ?>><?php echo htmlspecialchars($voice['name'] . (basename($voice['path']) === $profile['voice_default'] ? ' (' . _('default') . ')' : '')); ?></option><?php } ?></select></div></div><div class="col-sm-5"><div class="form-group"><label><?php echo _('Volume'); ?></label><div class="input-group"><input class="form-control" name="<?php echo htmlspecialchars($profile['volume_field']); ?>" aria-label="<?php echo htmlspecialchars($profile['title'] . ' - ' . _('Volume'), ENT_QUOTES, 'UTF-8'); ?>" type="number" min="1" max="200" value="<?php echo (int)($settings[$profile['volume_field']] ?? $profile['volume_default']); ?>"><span class="input-group-addon">%</span></div></div></div></div>
					</div></div></div>
				<?php } ?>
				</div>
				<div class="row">
					<div class="col-md-6">
						<label><?php echo _('TTS Max Seconds'); ?></label>
						<input class="form-control" name="tts_max_seconds" aria-label="<?php echo htmlspecialchars(_('TTS Max Seconds'), ENT_QUOTES, 'UTF-8'); ?>" type="number" min="1" max="600" value="<?php echo (int)($settings['tts_max_seconds'] ?? 30); ?>">
						<p class="help-block"><?php echo _('Speech longer than this limit is rejected with its measured duration. It is never silently cut short.'); ?></p>
					</div>
					<div class="col-md-6">
						<label><?php echo _('Notification Log Retention Days'); ?></label>
						<input class="form-control" name="log_retention_days" aria-label="<?php echo htmlspecialchars(_('Notification Log Retention Days'), ENT_QUOTES, 'UTF-8'); ?>" type="number" min="1" max="365" value="<?php echo (int)($settings['log_retention_days'] ?? 90); ?>">
					</div>
				</div>
