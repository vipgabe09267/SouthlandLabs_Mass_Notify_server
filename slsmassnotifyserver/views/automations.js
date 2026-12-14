(function () {
    'use strict';
    const root = document.getElementById('sls-automations');
    if (!root) return;
    const data = JSON.parse(document.getElementById('sls-auto-data').textContent);
    const el = name => document.getElementById('sls-auto-' + name);
    const make = (tag, text, style) => { const n = document.createElement(tag); if (text !== undefined) n.textContent = text; if (style) n.className = style; return n; };
    const clone = value => JSON.parse(JSON.stringify(value));
    const types = {panic: 'Panic identity · signed API', sensor: 'Sensor · signed JSON', cap: 'Trusted CAP 1.2 feed', emergency_call: 'Emergency-call observation', brightsign_udp: 'BrightSign · UDP presentation event', patlite_nhv: 'PATLITE NHV / NHB · signal tower', script: 'Approved local script'};
    let state = data.state, draft = null, category = '', dirty = false, busy = false;
    function status(message, ok) {
        const notice = el('status');
        notice.textContent = message; notice.className = 'alert ' + (ok ? 'alert-success' : 'alert-danger');
        notice.hidden = false; notice.focus({preventScroll:true}); notice.scrollIntoView({block:'start'});
    }
    const endpoint = id => '/api/sls-mass-notify/trigger.php?rule_id=' + encodeURIComponent(id);
    function clearEnrollment() {
        el('secret').value = ''; el('secret').type = 'password'; el('endpoint').value = '';
        el('enrollment').hidden = true; el('reveal').textContent = 'Show';
        el('reveal').setAttribute('aria-pressed','false'); el('copy-status').textContent = '';
    }
    el('dismiss').addEventListener('click', clearEnrollment);
    window.addEventListener('pagehide', clearEnrollment);
    el('reveal').addEventListener('click', () => {
        const reveal = el('secret').type === 'password';
        el('secret').type = reveal ? 'text' : 'password';
        el('reveal').textContent = reveal ? 'Hide' : 'Show';
        el('reveal').setAttribute('aria-pressed', String(reveal));
    });
    el('copy').addEventListener('click', async () => {
        try {
            await navigator.clipboard.writeText(el('secret').value);
            el('copy-status').textContent = 'Copied. Clear the clipboard after enrollment.';
        } catch { el('copy-status').textContent = 'Clipboard unavailable. Use Show and copy the secret manually.'; }
    });
    function routeSummary(item) {
        if (item.kind === 'script') return item.execution_mode === 'trusted' ? 'Trusted PBX account' : 'Restricted execution';
        if (item.host) return item.host + ' · port ' + item.port + (item.clear ? ' · Clear tower' : '');
        const routes = [];
        if (item.dial_extension) routes.push('Dial ' + item.dial_extension);
        if (item.location_id) routes.push(state.locations.find(row => row.id === item.location_id)?.name || 'Missing location');
        if (item.template_id) routes.push(state.templates.find(row => row.id === item.template_id)?.name || 'Missing template');
        for (const id of item.action_ids || []) routes.push(state.config.actions.find(row => row.id === id)?.name || 'Missing action');
        return routes.join(' · ');
    }
    function leave() { return !dirty || window.confirm('Discard your unsaved trigger/action changes?'); }
    function display() {
        el('pending').hidden = !state.pending;
        for (const key of ['rules', 'actions']) {
            const list = el(key); list.replaceChildren();
            for (const item of state.config[key]) {
                const row = make('div', undefined, 'sls-auto-item'), body = make('div'), edit = make('button', 'View / Edit', 'btn btn-default btn-sm');
                const label = item.enabled ? (state.pending ? 'Enabled after apply' : 'Enabled') : (state.pending ? 'Disabled after apply' : 'Disabled');
                body.append(make('strong', item.name), make('span',label,'sls-auto-state'+(item.enabled ? ' is-on' : '')),
                    make('p', types[item.kind]), make('p', routeSummary(item),'sls-auto-routing'));
                edit.setAttribute('aria-label','Edit ' + item.name);
                edit.type = 'button'; edit.addEventListener('click', () => { if (leave()) open(key, item); }); row.append(body, edit); list.append(row);
            }
            if (!list.children.length) list.append(make('p', key === 'rules' ? 'No triggers configured. Add a source when you are ready.' : 'No device or script actions configured.', 'sls-auto-empty'));
        }
        const history = el('history'); history.replaceChildren();
        if (state.storage_error) history.append(make('p', state.storage_error, 'alert alert-warning'));
        for (const health of Object.values(state.source_health || {})) { if (!health.ok) history.append(make('p', health.detail, 'alert alert-warning')); }
        for (const event of state.history) {
            const card = make('div', undefined, 'sls-auto-item'), body = make('div');
            const receipt = event.results.announcement;
            const stateText = event.state === 'complete' && receipt ? 'Processed' : event.state;
            body.append(make('strong', event.rule_name),make('span',event.is_test?'Test':'Live','sls-auto-state'),
                make('p', new Date(event.created_at * 1000).toLocaleString() + ' · ' + stateText));
            if (event.error) body.append(make('p',event.error));
            for (const [key, result] of Object.entries(event.results)) {
                const line = make('div', undefined, 'sls-auto-result');
                const labels = {queued:'Queued for delivery',awaiting_approval:'Awaiting approval',not_submitted:'Not submitted',uncertain:'Unconfirmed. Check history before retrying.'};
                const name = key === 'announcement' ? 'Announcement' : (state.config.actions.find(action => action.id === key)?.name || (key.startsWith('act_')?'Previous action':'Worker'));
                line.append(make('p', name + ' · ' + (result.detail || labels[result.state] || result.message || result.state || 'Result recorded')));
                const incident = result.incident_id || result.incident?.id || result.id;
                if (typeof incident === 'string' && /^inc_[a-f0-9]{32}$/.test(incident)) {
                    const link = make('a', 'Open incident delivery details'); link.href = 'config.php?display=slsmassnotifyserver_incidents&incident_id=' + encodeURIComponent(incident); line.append(link);
                }
                body.append(line);
            }
            card.append(body); history.append(card);
        }
        if (!history.children.length) history.append(make('p', 'No trigger activity recorded.', 'sls-auto-empty'));
    }
    function field(key, label, help, options = {}) {
        const wrap = make('div', undefined, 'form-group' + (options.wide ? ' sls-auto-wide' : ''));
        const caption = make('label', label), control = make(options.choices ? 'select' : options.multiline ? 'textarea' : 'input', undefined, 'form-control');
        control.id = 'sls-auto-input-' + key; caption.htmlFor = control.id;
        if (options.choices) { for (const [value, text] of options.choices) { const option = make('option', text); option.value = value; control.append(option); } }
        else {
            if (options.multiline) control.rows = 3;
            else control.type = options.type || 'text';
            control.maxLength = options.max || 512;
            control.autocomplete = 'off';
        }
        if (options.type === 'number') { control.min = options.min; control.max = options.max; control.step = 1; }
        control.value = draft[key] ?? ''; control.required = options.required !== false;
        if (options.pattern) control.pattern = options.pattern;
        control.addEventListener('input', () => { draft[key] = options.type === 'number' ? Number(control.value) : control.value; dirty = true; });
        if (options.change) control.addEventListener('change', options.change);
        wrap.append(caption, control);
        if (help) { const tip = make('p', help, 'help-block'); tip.id = control.id + '-help'; control.setAttribute('aria-describedby', tip.id); wrap.append(tip); }
        el('fields').append(wrap); return control;
    }
    function check(key, label, help) {
        const wrap = make('div', undefined, 'form-group sls-auto-wide'), caption = make('label', undefined, 'sls-location-check'), control = make('input');
        control.type = 'checkbox'; control.id = 'sls-auto-input-' + key; control.checked = draft[key] === true;
        control.addEventListener('change', () => { draft[key] = control.checked; dirty = true; });
        caption.append(control, make('span', label)); wrap.append(caption);
        if (help) {
            const tip = make('p', help, 'help-block'); tip.id = control.id + '-help';
            control.setAttribute('aria-describedby',tip.id); wrap.append(tip);
        }
        el('fields').append(wrap); return control;
    }
    function heading(label) { el('fields').append(make('h3',label,'sls-auto-wide sls-auto-section')); }
    function configure() {
        el('fields').replaceChildren();
        const route = el('route');
        route.replaceChildren(); route.hidden = !draft.id;
        if (draft.id) {
            route.append(make('strong',category === 'rules' ? 'Trigger ID' : 'Action ID'),make('code',draft.id));
            if (draft.enrolled) route.append(make('strong','Signed POST path'),make('code',endpoint(draft.id)));
        }
        field('name', 'Name', 'Use a recognizable source or action name.', {max:80});
        field('kind', category === 'rules' ? 'Source type' : 'Action type', '', {choices:Object.entries(types).filter(([key]) => (category === 'rules') === ['panic','sensor','cap','emergency_call'].includes(key)), change:() => {
            const next = defaults(category, draft.kind); draft = {...next, id:draft.id, name:draft.name, enabled:false}; dirty = true; configure();
        }});
        check('enabled', 'Enable after Apply Config', 'Check routing and device settings before enabling.');
        if (category === 'rules') {
            const previous = state.config.rules.find(item => item.id === draft.id);
            if (previous?.enrolled && previous.kind !== draft.kind) {
                el('fields').append(make('p','Changing the source type revokes the previous enrollment after Apply Config. A new signed source will need a new secret.','sls-auto-wide alert alert-warning'));
            }
            heading('Routing');
            const location = field('location_id', 'Assigned location', 'Required for panic and emergency-call sources.', {required:['panic','emergency_call'].includes(draft.kind), choices:[['','No assigned location'], ...state.locations.map(item => [item.id,item.name])]});
            field('template_id', 'Incident template', 'The template defines the message and all phone, desktop, SMS, email and webhook recipients. Create or edit it in Incidents and Drills.', {required:false, choices:[['','Actions only'], ...state.templates.map(item => [item.id,item.name])], change:() => { draft.fields = {}; configure(); }});
            const bindings = [];
            for (const item of state.templates.find(item => item.id === draft.template_id)?.fields || []) {
                const key = 'binding_' + item.key; draft[key] = draft.fields[item.key] ?? '';
                const names = ['@location','@event','@message'];
                if (['panic','emergency_call'].includes(draft.kind)) names.push('@caller (phone only)');
                bindings.push(field(key, item.label, 'Use fixed text or ' + names.join(', ') + '. The value must fit 120 characters after substitution.', {max:120}));
            }
            const actions = make('div', undefined, 'form-group sls-auto-wide'); actions.append(make('label', 'Additional actions'));
            const choices = make('div', undefined, 'sls-auto-checks');
            for (const action of state.config.actions) {
                const label = make('label', undefined, 'sls-location-check'), input = make('input'); input.type = 'checkbox'; input.checked = draft.action_ids.includes(action.id);
                input.addEventListener('change', () => { draft.action_ids = input.checked ? [...draft.action_ids,action.id] : draft.action_ids.filter(id => id !== action.id); dirty = true; }); label.append(input,make('span', action.name + (action.enabled ? '' : ' (disabled)'))); choices.append(label);
            }
            actions.append(choices, make('p', state.config.actions.length ? 'Select only the explicit device/script actions this source may run.' : 'Save an action first to assign it here. A template can be used on its own.', 'help-block')); el('fields').append(actions);
            heading('Source settings');
            if (['sensor','cap'].includes(draft.kind)) field('event','Exact event name','Only this exact source event name activates the rule.',{max:80});
            if (draft.kind === 'cap') {
                field('feed_url','Trusted CAP URL','Public HTTPS on port 443; direct CAP 1.2 or inline CAP Atom feed. Redirects and private addresses are rejected.',{max:2048});
                field('sender','Trusted CAP sender','Must exactly match the CAP sender field. Feed wording never changes recipients or severity.',{max:200});
                field('language','CAP language','Use a language tag such as en, en-US or es. Matching source text includes instructions and affected areas; SLL does not translate it.',{max:35});
            }
            if (draft.kind === 'emergency_call') {
                field('callers_text','Authorized internal callers','Comma-separated existing PJSIP extensions. Assign callers at one reviewed location.',{max:2100});
                field('numbers_text','Designated dialled numbers','Exact numbers to observe, separated by commas. Observation does not change call routing.',{max:2100});
            }
            if (draft.kind === 'panic') {
                const dial = field('dial_extension','Phone activation extension (optional)','Use an unused internal number. Press 1 during or after the prompt to send. Hang up before pressing 1 to cancel.',{max:20,required:false,pattern:'[0-9]{1,20}'});
                const callers = field('callers_text','Authorized phone extensions','Enter existing PJSIP extensions, separated by commas. Required for phone activation.',{max:2100,required:!!dial.value});
                dial.addEventListener('input', () => { callers.required = !!dial.value; });
                field('confirmation_prompt','Spoken confirmation','Generated with the selected announcement TTS voice during Apply Config. Explain the purpose and ask the caller to press 1. These calls create real alerts.',{max:300,wide:true,multiline:true});
            }
            const checkBindings = () => {
                for (const input of bindings) {
                    const name = input.value.trim();
                    let reason = '';
                    if (name === '@caller' && draft.kind !== 'emergency_call' && !(draft.kind === 'panic' && draft.dial_extension)) {
                        reason = 'Set a phone activation extension or replace @caller. Signed requests have no phone caller.';
                    } else if (name === '@location' && !location.value) {
                        reason = 'Choose a location or replace @location with fixed text.';
                    } else if (name.startsWith('@') && !['@caller','@location','@event','@message'].includes(name)) {
                        reason = 'Choose one of the source values shown below this field.';
                    } else if (name.includes('{{') || name.includes('}}')) {
                        reason = 'Enter plain text or one source value.';
                    }
                    input.setCustomValidity(reason);
                }
            };
            for (const input of [location, ...bindings, el('input-dial_extension')]) input?.addEventListener('input',checkBindings);
            checkBindings();
            if (draft.enrolled) check('rotate_secret','Rotate enrollment secret','The replacement appears once after saving and takes effect with Apply Config. Existing enrollment then stops working.');
            if (draft.kind !== 'emergency_call') check('allow_tests','Accept explicit test events','Test events use this rule’s real configured recipients and actions. Test only with an approved test audience.');
            heading('Timing');
            field('max_age_seconds','Maximum event age (seconds)','Expired events are rejected. The deadline also applies to queued work.',{type:'number',min:draft.kind==='cap'?300:30,max:600});
            field('cooldown_seconds','Minimum interval (seconds)','Limits repeated activation from this one source; duplicate event IDs remain idempotent.',{type:'number',min:10,max:3600});
        } else if (draft.kind === 'script') {
            if(!draft.execution_mode)draft.execution_mode='restricted';
            const boundary = field('execution_mode','Execution boundary','Restricted scripts need bubblewrap and user namespaces. Trusted scripts have the PBX runtime account’s permissions.',{wide:true,choices:[['restricted','Restricted filesystem and network'],['trusted','Trusted PBX runtime account']]});
            const warning = make('p','Bubblewrap is unavailable. Restricted actions will fail until the sandbox is installed and verified.','sls-auto-wide alert alert-warning');
            const modeWarning = () => { warning.hidden = state.restricted_runtime !== false || boundary.value !== 'restricted'; };
            el('fields').append(warning); modeWarning();
            const path = field('path','Absolute script path','Use a root-owned .sh or .js file and protected parent directories. Scripts receive event JSON on standard input and have 10 seconds to finish.',{max:512,wide:true});
            const approval = check('approve_script','I reviewed and approve this script and its execution mode','SLL records the exact file fingerprint. Approve again if the file or execution mode changes.');
            const previous = state.config.actions.find(row => row.id === draft.id);
            const requireApproval = () => {
                approval.checked = draft.approve_script = false;
                approval.required = previous?.path !== path.value || previous?.execution_mode !== boundary.value;
                modeWarning();
            };
            boundary.addEventListener('change',requireApproval);
            path.addEventListener('input',requireApproval); requireApproval();
        } else {
            field('host','Device IPv4 address','Private unicast address on your managed device network.',{max:15});
            field('port','Port','Match the receiver configuration.',{type:'number',min:1,max:65535});
            if (draft.kind === 'brightsign_udp') field('message','Presentation event','The exact UDP event string configured in BrightAuthor. Receiving this string must select the intended presentation state.',{max:128,wide:true});
            else {
                field('scheme','Device protocol','HTTPS verifies the tower certificate. Use HTTP only where the local device network policy permits it.',{choices:[['https','HTTPS'],['http','HTTP'] ]});
                field('led','Five LED states','Red, amber, green, blue, white. Use 0 for off, 1 for steady or 2 for flashing.',{max:5,pattern:'[012]{5}'});
                check('clear','Clear the tower instead','Sends the explicit clear command. It does not infer an incident all-clear or restore a previous state.');
            }
        }
    }
    function defaults(key, kind) {
        const common = {id:'',name:'',enabled:false,kind:kind || (key === 'rules' ? 'panic' : 'brightsign_udp')};
        if (key === 'rules') return {...common,location_id:'',template_id:'',fields:{},action_ids:[],allow_tests:false,max_age_seconds:300,cooldown_seconds:60,event:'',sender:'',language:'en',feed_url:'',callers_text:'',numbers_text:'',dial_extension:'',confirmation_prompt:'Emergency alert activation. Press one to send the configured alert. Hang up to cancel.'};
        return common.kind === 'script' ? {...common,path:'',sha256:''} : {...common,host:'',port:common.kind === 'brightsign_udp' ? 5000 : 443,message:'',scheme:'https',led:'10000',clear:false};
    }
    function open(key, item) {
        clearEnrollment(); el('status').hidden = true;
        category = key; draft = item ? clone(item) : defaults(key); dirty = false;
        if (['emergency_call','panic'].includes(draft.kind)) { draft.callers_text = (draft.callers || []).join(', '); if (draft.kind === 'emergency_call') draft.numbers_text = draft.numbers.join(', '); }
        el('title').textContent = (draft.id ? 'Edit ' : 'Add ') + (key === 'rules' ? 'trigger' : 'action'); el('remove').hidden = !draft.id;
        el('editor').hidden = false; configure(); el('editor').scrollIntoView({behavior:'smooth',block:'start'}); el('fields').querySelector('input').focus({preventScroll:true});
    }
    function payload() {
        const item = {id:draft.id,name:draft.name,enabled:draft.enabled,kind:draft.kind};
        const keys = category === 'rules' ? ['location_id','template_id','action_ids','allow_tests','max_age_seconds','cooldown_seconds'] : [];
        if (category === 'rules') {
            item.fields = {};
            for (const field of state.templates.find(t => t.id === draft.template_id)?.fields || []) item.fields[field.key] = draft['binding_' + field.key] ?? '';
            if (['sensor','cap'].includes(draft.kind)) keys.push('event');
            if (draft.kind === 'cap') keys.push('feed_url','sender','language');
            if (draft.kind === 'panic') { keys.push('dial_extension','confirmation_prompt'); item.callers=draft.callers_text.split(',').map(v=>v.trim()).filter(Boolean); }
            if (draft.kind === 'emergency_call') { for (const key of ['callers','numbers']) item[key] = draft[key + '_text'].split(',').map(v => v.trim()).filter(Boolean); }
        } else if (draft.kind === 'script') keys.push('path','sha256','execution_mode');
        else { keys.push('host','port'); keys.push(...(draft.kind === 'brightsign_udp' ? ['message'] : ['scheme','led','clear'])); }
        for (const key of keys) item[key] = draft[key];
        return {revision:state.revision,kind:category,item,rotate_secret:draft.rotate_secret === true,approve_script:draft.approve_script === true};
    }
    async function save(remove) {
        if (busy) return;
        busy = true; root.setAttribute('aria-busy','true');
        const controls = [...root.querySelectorAll('button,input,select,textarea')], disabled = controls.map(control => control.disabled);
        controls.forEach(control => { control.disabled = true; });
        const controller = new AbortController(), timer = window.setTimeout(() => controller.abort(), 20000);
        try {
            const body = new URLSearchParams({slsmassnotifyserver_csrf:data.csrf,payload:JSON.stringify({...payload(),remove})});
            const response = await fetch('config.php?display=slsmassnotifyserver_automations',{method:'POST',credentials:'same-origin',cache:'no-store',redirect:'manual',headers:{'Content-Type':'application/x-www-form-urlencoded','Accept':'application/json'},body,signal:controller.signal});
            const result = await response.json().catch(error => {
                if (error.name === 'AbortError') throw error;
                throw new Error('Save unconfirmed. Sign in if needed and reload saved settings before retrying.');
            });
            if (!response.ok || !result || result.success !== true || !result.state?.revision) throw new Error(result?.message || 'Settings save did not confirm completion. Reload before retrying.');
            state = result.state; dirty = false; draft = null; el('editor').hidden = true;
            el('secret').value = result.enrollment_secret || ''; el('enrollment').hidden = !result.enrollment_secret;
            if (result.enrollment_secret) el('endpoint').value = endpoint(result.id);
            display(); status(result.message,true);
        } catch (error) { status(error.name === 'AbortError' || error instanceof TypeError
            ? 'The PBX did not confirm the change within 20 seconds. Reload saved settings before retrying; do not assume the save failed.' : error.message,false); }
        finally {
            window.clearTimeout(timer); busy = false; root.removeAttribute('aria-busy');
            controls.forEach((control,index) => { if (control.isConnected) control.disabled = disabled[index]; });
        }
    }
    root.querySelectorAll('[data-auto-add]').forEach(button => button.addEventListener('click', () => { if (leave()) open(button.dataset.autoAdd); }));
    el('editor').addEventListener('submit', event => { event.preventDefault(); save(false); });
    el('close').addEventListener('click', () => { if (leave()) { dirty = false; draft = null; el('editor').hidden = true; } });
    el('remove').addEventListener('click', () => { if (window.confirm('Remove this saved item? Existing delivery history is retained.')) save(true); });
    window.addEventListener('beforeunload', event => { if (dirty) { event.preventDefault(); event.returnValue = ''; } });
    display();
}());
