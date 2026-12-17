(() => {
  'use strict';
  const danger = document.getElementById('sls-labs-danger');
  if (!danger) return;
  const data = JSON.parse(document.getElementById('sls-labs-danger-data').textContent);
  const find = id => danger.querySelector(`#sls-labs-danger-${id}`);
  const agree = find('agree'), accept = find('accept'), cancel = find('cancel');
  const pageAccess = allowed => {
    if (data.selectors) document.querySelectorAll(data.selectors).forEach(panel => { panel.inert = !allowed; });
  };
  pageAccess(data.acknowledged || !data.automatic);
  const post = async (action, input) => {
    const body = new URLSearchParams({ slsmassnotifyserver_action: 'enterprise_labs', slsmassnotifyserver_csrf: data.csrf,
      payload: JSON.stringify({ action, input }) });
    const signal = AbortSignal.timeout(20000);
    try {
      const response = await fetch(data.endpoint, { method: 'POST', body, credentials: 'same-origin', cache: 'no-store', headers: { Accept: 'application/json' }, signal });
      const retry = 'FreePBX did not confirm the warning. Check your sign-in and reload this page.';
      if (!/^application\/json(?:\s*;|$)/i.test(response.headers.get('content-type') || '')) {
        throw new Error(retry);
      }
      let result;
      try { result = await response.json(); } catch { throw new Error(retry); }
      if (!result || typeof result !== 'object' || Array.isArray(result)) throw new Error('The PBX did not return a valid warning response. Reload before enabling the feature.');
      if (!response.ok || result.success !== true) throw new Error(result.message || 'The warning could not be saved. Reload before enabling this feature.');
      return result;
    } catch (error) {
      if (signal.aborted) throw new Error('Warning acceptance was not confirmed within 20 seconds. Reload this page before enabling the feature.');
      throw error;
    }
  };
  const waitForBetaNotice = () => {
    if (window.SlsBetaNoticeReady) return window.SlsBetaNoticeReady;
    if (!document.getElementById('sls-beta-notice-template')) return Promise.resolve();
    return new Promise(resolve => document.addEventListener('sls-beta-notice-acknowledged', resolve, { once: true }));
  };
  let pending;
  const acknowledge = () => {
    if (data.acknowledged) return Promise.resolve(true);
    if (!pending) pending = waitForBetaNotice().then(showWarning).finally(() => { pending = null; });
    return pending;
  };
  async function showWarning() {
    const feature = data.feature, challenge = await post('danger_begin', { feature });
    if (challenge.acknowledged === true) { data.acknowledged = true; pageAccess(true); if (data.reload_on_accept) window.location.reload(); return true; }
    if (challenge.feature !== feature || challenge.delay_seconds !== 5 ||
        !/^[a-f0-9]{64}$/.test(challenge.challenge) ||
        ![challenge.title, challenge.body, challenge.agreement].every(text => typeof text === 'string' && text.trim())) {
      throw new Error('FreePBX could not prepare the warning. Reload the page to try again.');
    }
    find('title').textContent = challenge.title;
    find('body').textContent = challenge.body;
    find('agreement').textContent = challenge.agreement;
    const error = find('error'), countdown = find('countdown');
    error.hidden = true; agree.checked = false; agree.disabled = true; accept.disabled = true;
    countdown.textContent = '(5s)';
    danger.showModal();
    let remaining = challenge.delay_seconds * 1000;
    let lastTick = performance.now();
    const resetTick = () => { lastTick = performance.now(); };
    document.addEventListener('visibilitychange', resetTick);
    window.addEventListener('focus', resetTick);
    window.addEventListener('blur', resetTick);
    const stopReading = () => {
      clearInterval(timer);
      document.removeEventListener('visibilitychange', resetTick);
      window.removeEventListener('focus', resetTick);
      window.removeEventListener('blur', resetTick);
    };
    const timer = setInterval(() => {
      const now = performance.now();
      if (document.visibilityState === 'visible' && document.hasFocus() && danger.open) {
        remaining = Math.max(0, remaining - (now - lastTick));
      }
      lastTick = now;
      countdown.textContent = remaining ? '(' + Math.ceil(remaining / 1000) + 's)' : '';
      if (!remaining) { agree.disabled = false; stopReading(); }
    }, 100);
    return await new Promise(resolve => {
      const cleanup = result => {
        stopReading(); agree.onchange = null; accept.onclick = null; cancel.onclick = null;
        danger.oncancel = null; danger.onclose = null;
        pageAccess(result || !data.automatic); danger.close(); resolve(result);
        if (!result) window.location.replace('config.php?display=index');
        else if (data.reload_on_accept) window.location.reload();
      };
      agree.onchange = () => { accept.disabled = !agree.checked || remaining > 0; };
      cancel.onclick = () => cleanup(false);
      danger.oncancel = event => { event.preventDefault(); cleanup(false); };
      danger.onclose = () => cleanup(false);
      accept.onclick = async () => {
        if (!agree.checked || agree.disabled || remaining > 0) return;
        accept.disabled = true; cancel.disabled = true; agree.disabled = true;
        try { await post('danger_accept', { feature, challenge: challenge.challenge, agree: true }); data.acknowledged = true; cleanup(true); }
        catch (failure) { error.textContent = failure.message; error.hidden = false; agree.disabled = false; accept.disabled = !agree.checked; }
        finally { cancel.disabled = false; }
      };
    });
  }
  window.SlsLabsSafety = { acknowledge };
  if (data.automatic) acknowledge().catch(() => { window.location.replace('config.php?display=index'); });
})();
