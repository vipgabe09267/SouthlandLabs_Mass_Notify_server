<?php
declare(strict_types=1);

namespace FreePBX\modules\Dashboard\Sections;

class SlsMassNotifyAnnouncement
{
	public $rawname = 'SlsMassNotifyAnnouncement';

	private function dashboardEnabled(): bool
	{
		$file = '/var/www/html/admin/modules/slsmassnotifyserver/AdminWorkspace.php';
		if (!is_file($file)) { return true; }
		require_once $file;
		// Dashboard and the module are replaced separately during upgrades and recovery.
		if (!method_exists(\SLS\MassNotify\AdminWorkspace::class, 'dashboardEnabled')) {
			return !\SLS\MassNotify\AdminWorkspace::enabled();
		}
		return \SLS\MassNotify\AdminWorkspace::dashboardEnabled();
	}

	public function getSections($order)
	{
		if (!$this->dashboardEnabled()) { return []; }
		$order = is_array($order) ? $order : [];
		return [[
			'title' => _('SLL Mass Notify Server Announcements'),
			'group' => _('Announcements'),
			'width' => '550px',
			'order' => $order['sls_mass_notify_announcement'] ?? '50',
			'section' => 'sls_mass_notify_announcement',
		]];
	}

	public function getContent($section)
	{
		if ($section !== 'sls_mass_notify_announcement') {
			return '';
		}
		if (!$this->dashboardEnabled()) { return '<a href="/sll-admin?section=announce">Open SLL announcements</a>'; }
		return $this->renderComposer();
	}

	public function renderComposer()
	{
		try {
			// Dashboard authorizes its own section. The composer reads recipients
			// from, and submits to, a separately permissioned FreePBX page.
			$user = $_SESSION['AMP_user'] ?? null;
			if (!is_object($user) || !method_exists($user, 'checkSection') || !$user->checkSection('slsmassnotifyserver')) {
				return '<div class="alert alert-info sls-dashboard-access-restricted">'
					. _('The Dashboard composer requires FreePBX access to the SLL Notification Logs page.')
					. ' <a href="/mass-notify/" target="_blank" rel="noopener noreferrer">'
					. _('Open SLL Operations') . '</a></div>';
			}
			$module = \FreePBX::Slsmassnotifyserver();
			if (!$module->operatorPageAllowed('slsmassnotifyserver')) {
				return '<div class="alert alert-info">Use <a href="/mass-notify/" target="_blank" rel="noopener noreferrer">SLL Operations</a> for your assigned sites and audiences.</div>';
			}
			$setupComplete = $module->isSetupWizardComplete();
			$moduleDirectory = dirname((new \ReflectionClass($module))->getFileName());
			$data = [
				'recipient_selection_view' => $moduleDirectory . '/views/recipient_selection.php',
				'setup_complete' => $setupComplete,
				'setup_required_message' => $module->getSetupRequiredMessage(),
				'setup_modal' => $setupComplete ? '' : $module->getSetupWizardModalHtml(true),
				'announcement_targets' => [],
				'announcement_group_targets' => [],
				'announcement_desktop_clients' => [],
				'outbound_voice_recipients' => [],
				'announcement_email_recipients' => [],
				'announcement_sms_recipients' => [],
				'announcement_webhooks' => [],
				'announcement_groups' => [],
				'source_picker_choices' => [],
				'announcement_cooldown_remaining' => 0,
				'announcement_state' => [],
				'announcement_tones' => [],
				'available_system_sounds' => [],
				'recording_catalogue' => [],
				'system_recording_options_view' => $moduleDirectory . '/views/system_recording_options.php',
				'csrf_token' => $module->getCsrfToken(),
			];
			if ($setupComplete) {
				$data = array_replace($data, [
					'announcement_targets' => $module->getSipNotifyTargets(),
					'announcement_group_targets' => $module->getAllPjsipExtensions(),
					'announcement_desktop_clients' => $module->getDesktopClients(),
					'outbound_voice_recipients' => $module->getOutboundVoiceRecipients(),
					'announcement_email_recipients' => $module->getAnnouncementEmailRecipients(),
					'announcement_sms_recipients' => $module->getAnnouncementSmsRecipients(),
					'announcement_webhooks' => $module->getAnnouncementWebhookDestinations(),
					'announcement_groups' => $module->getAnnouncementGroups(),
					'source_picker_choices' => $module->getAudiencePickerChoices(),
					'announcement_cooldown_remaining' => $module->getCooldownState()['announcement']['remaining'] ?? 0,
					'announcement_state' => $module->getAnnouncementDashboardState(),
					'announcement_tones' => $module->getAvailableTones(),
					'available_system_sounds' => $module->getAvailableSystemSounds(),
					'recording_catalogue' => method_exists($module, 'getSystemRecordingCatalogue')
						? $module->getSystemRecordingCatalogue('', 0, 500)
						: [],
				]);
			}
			return load_view(
				dirname(__DIR__) . '/views/sections/sls-mass-notify-announcement.php',
				$data
			);
		} catch (\Throwable $e) {
			return '<div class="alert alert-warning">'
				. htmlspecialchars(
					_('Unable to load SLL Mass Notify Server announcement controls.'),
					ENT_QUOTES | ENT_SUBSTITUTE,
					'UTF-8'
				)
				. '</div>';
		}
	}
}
