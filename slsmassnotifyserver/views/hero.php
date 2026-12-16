<?php
declare(strict_types=1);
// SLL Mass Notify Server
$heroImage = is_string($hero_image ?? null) ? $hero_image : '';
?>
<style>
/* FreePBX's table layout otherwise grows to a child table's minimum width. */
#page_body { display:block; }
/* Keep native FreePBX heading overrides legible on SLL cards. */
#page_body .sls-setup-section > h3, #page_body .sls-inc-card > h2,
#page_body .sls-inc-heading > h2, #page_body .sls-settings-heading,
#page_body .sls-manager-card > h4, #page_body .sls-schedule-panel-head h3,
#page_body .sls-card-header h3 { color:#34495e; }
#page_body .sls-paging-enable .text-muted { color:#515e69; }
#page_body #sls-test-submit { color:#fff; background:#175b48; border-color:#175b48; }
#page_body #sls-test-submit:focus-visible { outline:3px solid #17699c; outline-offset:3px; }
.sll-workspace .sls-hero { display:none; }
.sll-workspace #page_body { padding-top:12px; }
.sll-workspace #page_body h1 { color:#183e39; font-size:25px; line-height:1.3; }
.sll-workspace #page_body h1 > .fa { color:#0c6758; font-size:.85em; }
.sll-workspace .sls-settings-intro { display:none; }
.sll-workspace #sls-settings-navigation { gap:4px; padding:6px; border-color:#dce7e3; background:#f6f9f8; }
.sll-workspace #sls-settings-navigation button { min-height:44px; padding:8px 10px; }
.sll-workspace #sls-settings-navigation button[aria-selected=true] { background:#dcf6ed; border-color:#b5decf; color:#075947; }
.sll-workspace #sls-general-settings .sls-settings-heading { color:#183e39; font-size:20px; font-weight:600; }
.sll-workspace #sls-general-settings .sls-settings-heading > .fa { color:#0c6758; }
.sll-workspace #sls-settings-administration .btn-primary { background:#0c6758; border-color:#0c6758; color:white; }
.sll-workspace #sls-settings-administration .btn-primary:hover { background:#0a5448; }
@media(max-width:600px) {
    .sll-workspace #sls-settings-navigation button { padding:7px 6px; gap:5px; }
    .sll-workspace #sls-general-settings .sls-settings-section { padding-inline:12px; }
}
.sls-hero { display:flex;align-items:center;justify-content:space-between;gap:12px;padding:9px 13px;margin-bottom:16px;border:1px solid var(--sls-border,#dfe5ec);border-radius:8px;background:var(--sls-surface,#fff);color:var(--sls-text,#263246);box-shadow:0 1px 4px rgba(15,23,42,.05); }
@media(max-width:767px) { .sls-hero { flex-direction:column;align-items:stretch; } .sls-hero > div { justify-content:flex-start !important; } }
</style>
<div class="sls-hero">
	<a href="https://southlandlabs.dev" target="_blank" rel="noopener noreferrer" style="display:flex;align-items:center;gap:12px;min-width:0;text-decoration:none;">
		<img src="<?php echo htmlspecialchars($heroImage, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8'); ?>" alt="<?php echo _('Southland Labs'); ?>" style="width:52px;height:52px;object-fit:contain;flex:0 0 52px;">
		<span style="min-width:0;">
			<span style="display:block;font-size:16px;font-weight:700;line-height:1.2;color:var(--sls-text,#1f2937);"><?php echo _('SLL Mass Notify Server'); ?></span>
			<span class="text-muted" style="display:block;font-size:12px;line-height:1.35;margin-top:3px;"><?php echo _('Southland Labs · FreePBX alert delivery and system status'); ?></span>
		</span>
	</a>
	<div style="display:flex;gap:7px;flex-wrap:wrap;justify-content:flex-end;">
		<a class="btn btn-default btn-xs" href="https://southlandlabs.dev" target="_blank" rel="noopener noreferrer"><i class="fa fa-globe" aria-hidden="true"></i> <?php echo _('Website'); ?></a>
		<a class="btn btn-primary btn-xs" href="https://southlandlabs.dev/discord" target="_blank" rel="noopener noreferrer"><i class="fa fa-comments" aria-hidden="true"></i> <?php echo _('Discord'); ?></a>
	</div>
</div>
