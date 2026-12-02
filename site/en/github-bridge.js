(() => {
  'use strict';
  const config = window.AIZHI_GITHUB;
  if (!config) return;
  const encoder = new TextEncoder();
  const decoder = new TextDecoder();
  const root = `https://api.github.com/repos/${config.repository}`;
  const prefix = `aizhi-actions-en:${config.repository}:`;
  let token = '';
  let authorization;
  const jobs = new Map();
  const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));
  const b64 = bytes => btoa(Array.from(bytes, value => String.fromCharCode(value)).join(''));
  const unb64 = value => Uint8Array.from(atob(value), character => character.charCodeAt(0));

  async function api(path, options = {}) {
    if (!token) await authorize();
    const response = await fetch(root + path, {
      ...options,
      headers: { Accept: 'application/vnd.github+json', Authorization: `Bearer ${token}`,
        'X-GitHub-Api-Version': '2022-11-28', ...options.headers },
      signal: AbortSignal.timeout(25000)
    });
    if (response.status === 401) {
      token = '';
      throw new Error('GitHub authorisation has expired. Connect again to continue.');
    }
    if (response.status === 403) throw new Error('GitHub access is denied or the rate limit was reached. Check Actions and Contents permissions.');
    return response;
  }

  function authorize() {
    if (authorization) return authorization;
    authorization = new Promise((resolve, reject) => {
      const panel = document.createElement('dialog');
      panel.style.cssText = 'max-width:460px;width:90%;padding:24px;border:1px solid #46575A;border-radius:8px;line-height:1.8;color:#1C2A2D;background:#F7F8F4';
      panel.innerHTML = '<form><h2 style="margin-top:0">Connect to the GitHub assessment environment</h2><p>GitHub Actions runs the diagnosis. Your token lets this page start tasks and read results. It is held only in this page and must be entered again after a refresh. You do not need a model API key.</p><p><a href="https://github.com/settings/personal-access-tokens/new?name=Aizhi-v3-review&amp;target_name=RonaldLu30&amp;contents=write&amp;actions=write" target="_blank" rel="noopener noreferrer" style="color:#2C5A5E;font-weight:600;text-decoration:underline">Create a GitHub token ↗</a></p><p style="font-size:13px">Select only the private repository <b>aizhi-enterprise-diagnosis</b>. Grant read and write access to Actions and Contents. If your collaborator account cannot select it, you can <a href="https://github.com/settings/tokens/new?description=Aizhi-v3-review&amp;scopes=repo" target="_blank" rel="noopener noreferrer" style="color:#2C5A5E;text-decoration:underline">create a classic token</a>, select the repo scope and revoke it after review. Both methods require existing write access to the repository.</p><label>Repository access token<input type="password" required autocomplete="off" style="display:block;width:100%;padding:10px;margin:8px 0 16px"></label><p role="status"></p><button type="button" data-cancel>Cancel</button> <button type="submit">Connect and continue</button></form>';
      document.body.append(panel);
      const close = () => { panel.close(); panel.remove(); };
      const cancel = () => { close(); reject(new Error('Not connected to GitHub. Your answers are saved.')); };
      panel.addEventListener('cancel', event => { event.preventDefault(); cancel(); });
      panel.querySelector('[data-cancel]').onclick = cancel;
      panel.querySelector('form').onsubmit = async event => {
        event.preventDefault();
        const input = panel.querySelector('input');
        const candidate = input.value.trim();
        const button = panel.querySelector('[type=submit]');
        button.disabled = true;
        try {
          const response = await fetch(root, { headers: { Authorization: `Bearer ${candidate}`, Accept: 'application/vnd.github+json' }, signal: AbortSignal.timeout(20000) });
          if (!response.ok) throw new Error('Cannot access the repository. Check your account and token.');
          const repository = await response.json();
          if (!repository.permissions?.push) throw new Error('An account with write access to this repository is required.');
          token = candidate;
          input.value = '';
          close();
          resolve();
        } catch (error) {
          panel.querySelector('[role=status]').textContent = error.message;
          button.disabled = false;
        }
      };
      panel.showModal();
    }).finally(() => { authorization = null; });
    return authorization;
  }

  function status(message) {
    let banner = document.getElementById('github-status');
    if (!banner) {
      banner = document.createElement('div');
      banner.id = 'github-status';
      banner.setAttribute('role', 'status');
      banner.style.cssText = 'position:fixed;bottom:8px;left:50%;transform:translateX(-50%);width:min(94%,560px);background:#1C2A2D;color:white;padding:10px 14px;border-radius:6px;z-index:65;font:13px/1.5 sans-serif';
      document.body.append(banner);
    }
    banner.textContent = message;
  }

  async function encryptRequest(value) {
    const resultKey = crypto.getRandomValues(new Uint8Array(32));
    const inputKey = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt']);
    const publicKey = await crypto.subtle.importKey('spki', unb64(config.publicKey), { name: 'RSA-OAEP', hash: 'SHA-256' }, false, ['encrypt']);
    const plain = encoder.encode(JSON.stringify({ ...value, result_key: b64(resultKey) }));
    const compressed = new Uint8Array(await new Response(new Blob([plain]).stream().pipeThrough(new CompressionStream('gzip'))).arrayBuffer());
    const nonce = crypto.getRandomValues(new Uint8Array(12));
    const ciphertext = await crypto.subtle.encrypt({ name: 'AES-GCM', iv: nonce }, inputKey, compressed);
    const wrapped = await crypto.subtle.encrypt({ name: 'RSA-OAEP' }, publicKey, await crypto.subtle.exportKey('raw', inputKey));
    return { envelope: JSON.stringify({ key: b64(new Uint8Array(wrapped)), iv: b64(nonce), data: b64(new Uint8Array(ciphertext)) }), resultKey: b64(resultKey) };
  }

  async function read(job) {
    const response = await api(`/contents/jobs/${job.id}.json?ref=${config.resultBranch}&t=${Date.now()}`);
    if (response.status === 404) return null;
    if (!response.ok) throw new Error('Could not read task results. Try continuing shortly.');
    const file = await response.json();
    const envelope = JSON.parse(decoder.decode(unb64(file.content.replace(/\s/g, ''))));
    const key = await crypto.subtle.importKey('raw', unb64(job.key), 'AES-GCM', false, ['decrypt']);
    const decoded = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64(envelope.iv) }, key, unb64(envelope.data));
    const result = JSON.parse(decoder.decode(decoded));
    if (result.session && job.sessionId) localStorage.setItem(prefix + 'session:' + job.sessionId, JSON.stringify(result.session));
    return result;
  }

  async function launch(path, payload, onStart) {
    await authorizeIfNeeded();
    const id = crypto.randomUUID();
    const sessionId = payload.session_id || '';
    const session = sessionId ? JSON.parse(localStorage.getItem(prefix + 'session:' + sessionId) || '{}') : {};
    const encrypted = await encryptRequest({ path, payload, session });
    if (encoder.encode(encrypted.envelope).length > 60000) throw new Error('This request exceeds the GitHub workflow input limit. Shorten the input and retry.');
    const job = { id, key: encrypted.resultKey, sessionId, created: Date.now() };
    const response = await api(`/actions/workflows/diagnosis.yml/dispatches`, { method: 'POST', body: JSON.stringify({ ref: config.ref, inputs: { job_id: id, envelope: encrypted.envelope } }) });
    if (response.status !== 204) throw new Error('Could not start the task. Check that the workflow is enabled and your token has Actions read/write access.');
    localStorage.setItem(prefix + 'job:' + id, JSON.stringify(job));
    jobs.set(id, job);
    if (onStart) onStart(id);
    return job;
  }

  async function authorizeIfNeeded() { if (!token) await authorize(); }

  async function wait(path, payload, onProgress, deadlineMs, existingId, onStart) {
    await authorizeIfNeeded();
    let job = existingId && (jobs.get(existingId) || JSON.parse(localStorage.getItem(prefix + 'job:' + existingId) || 'null'));
    if (!job) job = await launch(path, typeof payload === 'function' ? payload() : payload, onStart);
    const deadline = Date.now() + Math.max(deadlineMs || 0, 30 * 60 * 1000);
    let lastRead = 0;
    let checks = 0;
    while (Date.now() < deadline) {
      status('GitHub is queuing or processing this task. This usually takes a few minutes. Your answers are saved on this device.');
      try {
        const result = await read(job);
        lastRead = Date.now();
        if (result) {
          if (onProgress && (result.progress || result.base_result)) onProgress(result.progress, result);
          if (result.status === 'done') {
            status(result.result?.ok ? 'This round is ready. Continue the questions or view your report.' : 'This round could not finish. Your answers are saved; follow the message shown.');
            return result.result;
          }
        }
        if (++checks % 5 === 0) {
          const runsResponse = await api('/actions/workflows/diagnosis.yml/runs?event=workflow_dispatch&per_page=30');
          if (runsResponse.ok) {
            const runs = await runsResponse.json();
            const run = runs.workflow_runs.find(item => item.display_title === `diagnosis-${job.id}`);
            if (run?.status === 'completed' && run.conclusion !== 'success') {
              const failure = new Error('The GitHub workflow stopped. Check the failed run in Actions; your answers are saved.');
              failure.terminal = true;
              throw failure;
            }
          }
        }
      } catch (error) {
        if (error.terminal || !token || /permission|access|rate limit/i.test(error.message)) throw error;
        status('Connection interrupted. Waiting for the same saved task.');
      }
      if (!lastRead || Date.now() - lastRead > 60000) status('Cannot read the GitHub task right now. Your answers are saved. Check your connection.');
      await sleep(12000);
    }
    throw new Error('The GitHub task is still queued or running. Progress is saved. Continue waiting or check the Actions page.');
  }

  async function request(path, options = {}) {
    if (path.startsWith('/api/peer')) return new Response(JSON.stringify({ ok: true, total: 0 }), { status: 200 });
    if (path === '/api/track') {
      const payload = JSON.parse(options.body || '{}');
      if (payload.stage === 'consult') {
        const result = await wait(path, payload);
        if (!result.ok) throw new Error(result.msg || 'The contact request could not be saved.');
      }
      return new Response(JSON.stringify({ ok: true, local_only: payload.stage !== 'consult' }), { status: 200 });
    }
    if (path === '/api/score') {
      const result = await wait(path, JSON.parse(options.body || '{}'));
      return new Response(JSON.stringify(result), { status: 200 });
    }
    throw new Error('This endpoint is not connected to GitHub Actions.');
  }
  window.ActionsBridge = { wait, request, authorize };
})();
