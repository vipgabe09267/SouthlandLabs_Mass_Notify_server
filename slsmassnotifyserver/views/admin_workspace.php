<?php
// General Settings owns this view. Never derive destinations from forwarded headers.
$workspace = is_array($admin_workspace ?? null) ? $admin_workspace : [];
$adminEscape = static fn($value): string => htmlspecialchars((string)$value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
$adminModes = ['freepbx'=>_('FreePBX only'), 'dedicated'=>_('Dedicated page only'), 'both'=>_('Both')];
$adminStates = ['not_installed'=>_('Not installed'), 'unavailable'=>_('Needs attention'),
    'paused'=>_('Paused'), 'available'=>_('Available')];
$installedMode = $workspace['mode'] ?? 'freepbx';
$pageState = $workspace['state'] ?? 'not_installed';
$nativeReady = ($workspace['framework'] ?? '') === '17.0.35' && ($workspace['dashboard'] ?? '') === '17.0.5';
$suggestedMode = $nativeReady ? $installedMode : 'dedicated';
$releaseVersion = preg_match('/^\d+\.\d+\.\d+(?:-beta)?$/D', (string)($package_version ?? '')) ? $package_version : '<version>';
?>
<style>
#sls-settings-administration{color:#213449;line-height:1.55;overflow-wrap:anywhere}
#sls-settings-administration .sls-admin-intro{display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap;padding:18px 0 14px;border-bottom:1px solid #dfe5ec;margin-bottom:18px}
#sls-settings-administration h3,#sls-settings-administration h4{margin:0 0 6px;font-weight:600;line-height:1.3}
#sls-settings-administration h3{font-size:21px;color:#183e39}
#sls-settings-administration h4{font-size:16px;color:#213449}
#sls-settings-administration p{margin:0 0 8px;max-width:82ch}
#sls-settings-administration :where(p:last-child,dl){margin-bottom:0}
#sls-settings-administration .sls-admin-description{color:#475569}
#sls-settings-administration .sls-admin-grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));column-gap:24px;row-gap:12px}
#sls-settings-administration .sls-admin-state{display:flex;gap:12px;align-items:center;flex-wrap:wrap;margin:0 0 8px}
#sls-settings-administration .sls-admin-state h4{margin:0}
#sls-settings-administration .sls-admin-route{display:flex;gap:6px 14px;flex-wrap:wrap;align-items:center;margin:0 0 6px}
#sls-settings-administration .sls-admin-route button{padding:5px 12px}
#sls-admin-check-result[data-result="verified"]{color:#166534}
#sls-admin-check-result[data-result="failed"]{color:#92400e}
#sls-admin-check-result:empty{margin:0}
#sls-settings-administration .sls-admin-state strong{color:#475569;font-size:13px;border-radius:5px;padding:3px 9px;background:#f0f3f5}
#sls-settings-administration .sls-admin-state [data-state="available"]{color:#115840;background:#e0f5eb}
#sls-settings-administration .sls-admin-state [data-state="unavailable"],#sls-settings-administration .sls-admin-state [data-state="paused"]{color:#854612;background:#fff1d9}
#sls-settings-administration .sls-admin-fields{margin:18px 0 14px;max-width:780px}
#sls-settings-administration .sls-admin-fields>div{min-width:0}
#sls-settings-administration label{display:block;font-size:14px;font-weight:600;margin-bottom:6px}
#sls-settings-administration select{display:block;width:100%;max-width:100%;font-size:14px;min-height:40px;line-height:1.4}
#sls-settings-administration .btn{min-height:40px;display:inline-flex;align-items:center;gap:8px;padding:9px 15px;white-space:normal;text-align:start}
#sls-settings-administration .sls-admin-save{display:flex;align-items:center;flex-wrap:wrap;gap:12px;margin-top:16px}
#sls-settings-administration details{border-top:1px solid #dfe5ec;margin-top:22px}
#sls-settings-administration summary{cursor:pointer;font-size:15px;font-weight:600;color:#0c6758;padding:16px 0 8px}
#sls-settings-administration details select{max-width:360px;margin:6px 0 12px}
#sls-admin-command{display:block;padding:12px;background:#182c43;color:white;white-space:pre-wrap;overflow-wrap:anywhere;font-size:13px;user-select:all;max-width:100%;margin:8px 0 14px}
#sls-admin-command span{white-space:nowrap}
#sls-settings-administration :focus-visible{outline:3px solid #216794;outline-offset:3px}
@media(max-width:700px){#sls-settings-administration .sls-admin-grid{grid-template-columns:minmax(0,1fr)}
#sls-settings-administration .btn,#sls-settings-administration select{min-height:44px}
#sls-settings-administration .sls-admin-state{gap:6px 10px}
</style>
<section class="sls-settings-section" id="sls-settings-administration" data-settings-section="administration" aria-labelledby="sls-settings-tab-administration">
    <div class="sls-admin-intro">
        <div>
            <h3><?= _('Administration') ?></h3>
            <p><strong><?= $adminEscape($adminModes[$installedMode]) ?></strong> · <?= $installedMode === 'dedicated'
                ? _('Dashboard announcements are hidden.') : _('Announcements stay on the FreePBX Dashboard.') ?></p>
        </div>
        <?php if ($pageState === 'available'): ?>
            <a class="btn btn-primary" id="sls-admin-open" href="/sll-admin" target="_blank" rel="noopener noreferrer"><?= _('Open /sll-admin') ?> <i class="fa fa-external-link" aria-hidden="true"></i></a>
        <?php endif; ?>
    </div>
    <?php if (is_array($admin_workspace_result ?? null)): ?>
        <div role="status" class="alert alert-<?= !empty($admin_workspace_result['success']) ? 'success' : 'warning' ?>"><?= $adminEscape($admin_workspace_result['message'] ?? '') ?></div>
    <?php endif; ?>
    <div class="sls-admin-state">
        <h4><?= _('Dedicated page') ?></h4>
        <strong data-state="<?= $adminEscape($pageState) ?>"><?= $adminEscape($adminStates[$pageState]) ?></strong>
    </div>
    <?php if ($pageState !== 'not_installed'): ?>
        <div class="sls-admin-route">
            <span><span data-admin-origin></span>/sll-admin</span>
            <?php if (in_array($pageState, ['available', 'paused'], true)): ?>
                <button type="button" id="sls-admin-check" class="btn btn-default" aria-controls="sls-admin-check-result"><?= _('Check page') ?></button>
            <?php endif; ?>
        </div>
        <p id="sls-admin-check-result" role="status" aria-live="polite"></p>
    <?php endif; ?>
    <?php if ($pageState !== 'not_installed'): ?>
        <p class="sls-admin-description"><?= _('Use your FreePBX sign-in over HTTPS. Both views share permissions, settings and history.') ?></p>
    <?php endif; ?>
    <?php if ($pageState === 'not_installed'): ?>
        <p><?= _('Choose Dedicated page only or Both in the signed installer to add /sll-admin.') ?></p>
    <?php elseif ($pageState === 'unavailable'): ?>
        <p class="alert alert-warning"><?= _('The page or its saved settings could not be verified. Use General Settings in FreePBX. Preserve admin-workspace.json and check the matching signed installer files before repair.') ?></p>
    <?php elseif (empty($workspace['can_manage'])): ?>
        <p><?= _('Sign in over HTTPS as a full FreePBX administrator to manage availability and the start page.') ?></p>
    <?php else: ?>
        <form method="post" id="sls-admin-page-form">
            <input type="hidden" name="slsmassnotifyserver_action" value="manage_admin_workspace">
            <input type="hidden" name="slsmassnotifyserver_csrf" value="<?= $adminEscape($csrfToken) ?>">
            <input type="hidden" name="workspace_revision" value="<?= $adminEscape($workspace['revision']) ?>">
            <div class="sls-admin-grid sls-admin-fields">
                <div>
                    <label for="sls-admin-access"><?= _('Page access') ?></label>
                    <select id="sls-admin-access" name="workspace_access" class="form-control" aria-describedby="sls-admin-recovery">
                        <option value="open" <?= $pageState==='available' ? 'selected' : '' ?>><?= _('Allow FreePBX sign-in') ?></option>
                        <option value="paused" <?= $pageState==='paused' ? 'selected' : '' ?>><?= _('Pause access') ?></option>
                    </select>
                </div>
                <div>
                    <label for="sls-admin-start"><?= _('Start page') ?></label>
                    <select id="sls-admin-start" name="workspace_start" class="form-control">
                        <?php foreach ($workspace['sections'] as $name => $title): ?>
                            <option value="<?= $adminEscape($name) ?>" <?= $workspace['start']===$name ? 'selected' : '' ?>><?= $adminEscape($title) ?></option>
                        <?php endforeach; ?>
                    </select>
                </div>
            </div>
            <p id="sls-admin-recovery" class="sls-admin-description"><?= _('Pausing blocks new visits. Existing sessions stay signed in. Resume access in') ?>
                <a href="/admin/config.php?display=slsmassnotifyserver_other#settings-administration" target="_top"><?= _('FreePBX settings') ?></a>.</p>
            <div class="sls-admin-save">
                <button type="submit" class="btn btn-primary"><?= _('Save page settings') ?></button>
                <span class="sls-admin-description" id="sls-admin-save-hint" role="status"><?= _('Applies on the next visit.') ?></span>
            </div>
        </form>
    <?php endif; ?>
    <details <?= $pageState === 'not_installed' ? 'open' : '' ?>>
        <summary><?= _('Change installation mode') ?></summary>
        <p><?= _('Installed versions') ?> · Framework <?= $adminEscape($workspace['framework'] ?? _('unknown')) ?> · Dashboard <?= $adminEscape($workspace['dashboard'] ?? _('unknown')) ?></p>
        <p><?= $nativeReady ? _('This version pair supports all three choices.')
            : _('FreePBX only and Both require Framework 17.0.35 with Dashboard 17.0.5. Check available updates in Module Admin. Keep newer releases installed.') ?>
            <a href="/admin/config.php?display=modules" target="_top"><?= _('Module Admin') ?></a></p>
        <label for="sls-admin-install-mode"><?= _('Show installer command for') ?></label>
        <select id="sls-admin-install-mode" class="form-control">
        <?php foreach ($adminModes as $name=>$label): ?>
            <option value="<?= $name ?>" <?= $suggestedMode===$name ? 'selected' : '' ?> <?= !$nativeReady && $name!=='dedicated' ? 'disabled' : '' ?>><?= $adminEscape($label) ?></option>
        <?php endforeach; ?>
        </select>
        <p data-admin-effect="freepbx"><?= _('Keep the Dashboard widget and remove the optional page and route.') ?></p>
        <p data-admin-effect="dedicated"><?= _('Install /sll-admin and hide the Dashboard widget. FreePBX still handles sign-in and permissions.') ?></p>
        <p data-admin-effect="both"><?= _('Keep Dashboard announcements and install /sll-admin alongside FreePBX.') ?></p>
        <p class="sls-admin-description"><?= _('For a published release, verify the bootstrap and run this command as root during maintenance. For a private build, use its signed offline installer.') ?></p>
        <code id="sls-admin-command" tabindex="0">bash ./sls-bootstrap.sh <?= $adminEscape($releaseVersion) ?> <span>--upgrade</span> <span>--admin-ui</span> <span data-install-choice><?= $suggestedMode ?></span></code>
        <p class="sls-admin-description"><?= _('The installer rechecks compatibility. Dedicated page only and Both need HTTPS plus FreePBX database or User Manager authentication.') ?></p>
    </details>
</section>
<script>
(function(){
    function init() {
        const root=document.getElementById('sls-settings-administration');
        if(!root || root.dataset.ready) return;
        root.dataset.ready='1';
        document.querySelectorAll('[data-admin-origin]').forEach(node=>{node.textContent=window.location.origin;});
        const open=root.querySelector('#sls-admin-open');
        if(open && location.protocol!=='https:') open.replaceWith(document.createTextNode('Open FreePBX over HTTPS to use this page.'));
        const check=root.querySelector('#sls-admin-check');
        if(check && location.protocol!=='https:') check.remove();
        if(check) check.addEventListener('click',async()=>{
            const result=root.querySelector('#sls-admin-check-result');
            const paused=root.querySelector('.sls-admin-state [data-state]').dataset.state==='paused';
            check.disabled=true;
            result.dataset.result='checking';
            result.textContent='Checking /sll-admin on this site…';
            try{
                const response=await fetch('/sll-admin',{method:'HEAD',mode:'same-origin',credentials:'same-origin',
                    redirect:'error',cache:'no-store',signal:AbortSignal.timeout(8000)});
                if(response.status!==(paused?403:200) || response.headers.get('X-SLL-Admin')!==(paused?'paused':'ready')) {
                    throw new Error('Unexpected response');
                }
                result.dataset.result='verified';
                result.textContent=paused?'Pause confirmed. New visits are blocked.':'Page reachable. FreePBX sign-in is required for settings.';
            }catch(error){
                result.dataset.result='failed';
                result.textContent='Could not verify /sll-admin. Refresh FreePBX, then check that this HTTPS site forwards the page and its response headers.';
            }finally{
                check.disabled=false;
            }
        });
        const mode=root.querySelector('#sls-admin-install-mode');
        function showCommand(){
            root.querySelector('[data-install-choice]').textContent=mode.value;
            root.querySelectorAll('[data-admin-effect]').forEach(node=>{node.hidden=node.dataset.adminEffect!==mode.value;});
        }
        mode.addEventListener('change',showCommand);
        showCommand();
        const page=root.querySelector('#sls-admin-page-form');
        if(!page)return;
        const hint=page.querySelector('#sls-admin-save-hint'), note=hint.textContent;
        let dirty=false;
        page.addEventListener('change',()=>{
            dirty=Array.from(page.querySelectorAll('select')).some(select=>!select.selectedOptions[0].defaultSelected);
            hint.textContent=dirty?'Page settings have unsaved changes.':note;
        });
        window.addEventListener('beforeunload',event=>{if(dirty){event.preventDefault();event.returnValue='';}});
        page.addEventListener('submit',event=>{
            const general=document.getElementById('sls-general-settings');
            if(general && ['unsaved','editor'].includes(general.dataset.saveState)){
                if(!window.confirm('Discard other unsaved General Settings and save the page settings only?')){event.preventDefault();return;}
                window.SlsSaveState.set(general,'active');
            }
            dirty=false;
        });
    }
    if(document.readyState==='loading')document.addEventListener('DOMContentLoaded',init);else init();
})();
</script>
