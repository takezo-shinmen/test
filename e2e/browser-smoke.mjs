// Real-browser smoke test using system Chrome + DevTools Protocol (no extra npm deps).
// Exercises register, login, send with attachment, reply, delete and logout in Chrome.
// Run after `cd frontend && npm run build`: node e2e/browser-smoke.mjs
import { spawn } from 'node:child_process';
import { mkdtempSync, rmSync, mkdirSync, existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import net from 'node:net';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const PY = process.env.QMAIL_PYTHON || (process.platform === 'win32'
  ? path.join(ROOT, 'backend', '.venv', 'Scripts', 'python.exe')
  : path.join(ROOT, 'backend', '.venv', 'bin', 'python'));
const chromeCandidates = [
  process.env.CHROME_PATH,
  'C:/Program Files/Google/Chrome/Application/chrome.exe',
  'C:/Program Files (x86)/Google/Chrome/Application/chrome.exe',
  '/usr/bin/google-chrome',
  '/usr/bin/chromium',
  '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
].filter(Boolean);
const CHROME = chromeCandidates.find((p) => existsSync(p)) || chromeCandidates[0];
const tmp = mkdtempSync(path.join(tmpdir(), 'qmail-browser-'));

function freePort() {
  return new Promise((resolve, reject) => {
    const s = net.createServer();
    s.on('error', reject);
    s.listen(0, '127.0.0.1', () => {
      const port = s.address().port;
      s.close(() => resolve(port));
    });
  });
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

class Page {
  constructor(wsUrl, name) {
    this.wsUrl = wsUrl;
    this.name = name;
    this.id = 0;
    this.pending = new Map();
    this.errors = [];
  }
  async connect() {
    this.ws = new WebSocket(this.wsUrl);
    await new Promise((resolve, reject) => {
      this.ws.addEventListener('open', resolve, { once: true });
      this.ws.addEventListener('error', reject, { once: true });
    });
    this.ws.addEventListener('message', (ev) => {
      const msg = JSON.parse(ev.data);
      if (msg.id && this.pending.has(msg.id)) {
        const { resolve, reject } = this.pending.get(msg.id);
        this.pending.delete(msg.id);
        if (msg.error) reject(new Error(JSON.stringify(msg.error)));
        else resolve(msg.result);
      } else if (msg.method === 'Runtime.exceptionThrown') {
        this.errors.push(JSON.stringify(msg.params.exceptionDetails));
      }
    });
    await this.send('Runtime.enable');
    await this.send('Page.enable');
  }
  send(method, params = {}) {
    const id = ++this.id;
    return new Promise((resolve, reject) => {
      this.pending.set(id, { resolve, reject });
      this.ws.send(JSON.stringify({ id, method, params }));
      setTimeout(() => {
        if (this.pending.has(id)) {
          this.pending.delete(id);
          reject(new Error(`CDP timeout ${method}`));
        }
      }, 30000);
    });
  }
  async eval(expression, awaitPromise = true) {
    const r = await this.send('Runtime.evaluate', {
      expression, awaitPromise, returnByValue: true, userGesture: true,
    });
    if (r.exceptionDetails) {
      throw new Error(`${this.name} eval failed: ${JSON.stringify(r.exceptionDetails)}`);
    }
    return r.result.value;
  }
  async waitFor(desc, predicateExpr, timeout = 30000) {
    const end = Date.now() + timeout;
    let last;
    while (Date.now() < end) {
      try {
        last = await this.eval(`(() => { try { return (${predicateExpr}); } catch (e) { return 'ERR:' + e.message; } })()`);
        if (last) return last;
      } catch (e) {
        last = e.message;
      }
      await sleep(150);
    }
    throw new Error(`${this.name}: timed out waiting for ${desc}; last=${JSON.stringify(last)}`);
  }
  async goto(url) {
    await this.send('Page.navigate', { url });
    await this.waitFor('document ready', `document.readyState === 'complete' && location.href.startsWith(${JSON.stringify(url)})`, 15000);
  }
  async clickText(text, exact = false) {
    const r = await this.eval(`(() => {
      const els = [...document.querySelectorAll('button, [role=button], span, div')];
      const el = els.find(e => {
        const t = (e.innerText || e.textContent || '').trim();
        return ${exact ? `t === ${JSON.stringify(text)}` : `t.includes(${JSON.stringify(text)})`};
      });
      if (!el) return 'missing';
      el.click();
      return 'ok';
    })()`);
    if (r !== 'ok') throw new Error(`${this.name}: clickText missing ${text}`);
  }
  async clickSelector(selector) {
    const r = await this.eval(`(() => {
      const el = document.querySelector(${JSON.stringify(selector)});
      if (!el) return 'missing';
      el.click();
      return 'ok';
    })()`);
    if (r !== 'ok') throw new Error(`${this.name}: clickSelector missing ${selector}`);
  }
  async setValue(selector, value) {
    const r = await this.eval(`(() => {
      const el = document.querySelector(${JSON.stringify(selector)});
      if (!el) return 'missing';
      const proto = el.tagName === 'TEXTAREA' ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype;
      const setter = Object.getOwnPropertyDescriptor(proto, 'value').set;
      setter.call(el, ${JSON.stringify(value)});
      el.dispatchEvent(new Event('input', { bubbles: true }));
      return el.value;
    })()`);
    if (r !== value) throw new Error(`${this.name}: setValue failed for ${selector}: ${r}`);
  }
  async attachFile(name, text) {
    const r = await this.eval(`(() => {
      const el = document.querySelector('input[type=file]');
      if (!el) return 'missing';
      const dt = new DataTransfer();
      dt.items.add(new File([${JSON.stringify(text)}], ${JSON.stringify(name)}, { type: 'text/plain' }));
      el.files = dt.files;
      el.dispatchEvent(new Event('change', { bubbles: true }));
      return el.files.length;
    })()`);
    if (r !== 1) throw new Error(`${this.name}: attachFile failed ${r}`);
  }
  close() { try { this.ws.close(); } catch {} }
}

async function launchChrome(name, debugPort) {
  const profile = path.join(tmp, `profile-${name}`);
  mkdirSync(profile, { recursive: true });
  const proc = spawn(CHROME, [
    '--headless=new', '--disable-gpu', '--no-sandbox', '--no-first-run',
    '--disable-background-networking', '--disable-extensions', '--disable-sync',
    `--remote-debugging-port=${debugPort}`, `--user-data-dir=${profile}`,
    '--window-size=1400,1000', 'about:blank',
  ], { stdio: ['ignore', 'pipe', 'pipe'] });
  let logs = '';
  proc.stdout.on('data', (d) => { logs += d; });
  proc.stderr.on('data', (d) => { logs += d; });
  const end = Date.now() + 20000;
  let target = null;
  while (Date.now() < end) {
    try {
      const list = await fetch(`http://127.0.0.1:${debugPort}/json/list`).then((r) => r.json());
      target = list.find((t) => t.type === 'page');
      if (target && target.webSocketDebuggerUrl) break;
    } catch {}
    await sleep(200);
  }
  if (!target) throw new Error(`Chrome ${name} did not start: ${logs.slice(-1000)}`);
  const page = new Page(target.webSocketDebuggerUrl, name);
  await page.connect();
  page.proc = proc;
  return page;
}

async function registerUser(page, origin, username, password, host) {
  await page.goto(origin);
  await page.waitFor('landing button', `!!document.querySelector('.init-btn')`);
  await page.clickSelector('.init-btn');
  await page.waitFor('login page', `!!document.querySelector('#email')`, 10000);
  await page.clickText('Forge Identity', true);
  await page.waitFor('register form', `!!document.querySelector('#username')`);
  await page.setValue('#username', username);
  await page.setValue('#password', password);
  await page.clickSelector('form[aria-label="Register form"] button[type=submit]');
  await page.waitFor('recovery key screen', `!!document.querySelector('[data-testid="recovery-key"]')`, 60000);
  const recovery = await page.eval(`document.querySelector('[data-testid="recovery-key"]').textContent.trim()`);
  if (!/^[0-9a-f]{64}$/i.test(recovery) && !/^[A-Za-z0-9+/=_-]{32,}$/.test(recovery))
    throw new Error(`${page.name}: bad recovery key ${recovery}`);
  const btn = await page.eval(`(() => {
    const b = [...document.querySelectorAll('button')].find(x => x.textContent.includes('I saved my recovery key'));
    if (!b) return 'missing'; b.click(); return 'ok';
  })()`);
  if (btn !== 'ok') throw new Error('missing saved recovery button');
  await page.waitFor('mailbox', `!!document.querySelector('.compose-btn')`, 15000);
  return recovery;
}

async function sync(page, categoryLabel) {
  await page.waitFor('mailbox ready', `!!document.querySelector('.compose-btn')`);
  if (categoryLabel) {
    const r = await page.eval(`(() => {
      const b = [...document.querySelectorAll('.nav-btn')].find(x => (x.innerText || '').trim().includes(${JSON.stringify(categoryLabel)}));
      if (!b) return 'missing'; b.click(); return 'ok';
    })()`);
    if (r !== 'ok') throw new Error(`${page.name}: nav category missing ${categoryLabel}`);
  }
  // Sync button requires the user menu open? Use the 15s polling or open menu; easiest wait for auto-sync if needed.
  // Click sync button directly if present.
  const hasSync = await page.eval(`!!document.querySelector('button[aria-label="Sync emails"]')`);
  if (hasSync) {
    await page.clickSelector('button[aria-label="Sync emails"]');
  } else {
    // open account menu to expose sync button
    const opened = await page.eval(`(() => {
      const btn = document.querySelector('.account-trigger, .user-trigger, header button');
      if (!btn) return 'no-trigger'; btn.click(); return 'ok';
    })()`);
    if (opened === 'ok') {
      await page.waitFor('sync button', `!!document.querySelector('button[aria-label="Sync emails"]')`, 5000).catch(() => {});
    }
    const has2 = await page.eval(`!!document.querySelector('button[aria-label="Sync emails"]')`);
    if (has2) await page.clickSelector('button[aria-label="Sync emails"]');
  }
}

async function waitForRow(page, subject, categoryLabel, timeout = 30000) {
  await sync(page, categoryLabel);
  await page.waitFor(`row ${subject}`, `[...document.querySelectorAll('[role=option]')].some(e => (e.textContent || '').includes(${JSON.stringify(subject)}))`, timeout);
}

async function openRow(page, subject) {
  const r = await page.eval(`(() => {
    const el = [...document.querySelectorAll('[role=option]')].find(e => (e.textContent || '').includes(${JSON.stringify(subject)}));
    if (!el) return 'missing'; el.click(); return 'ok';
  })()`);
  if (r !== 'ok') throw new Error(`${page.name}: row missing ${subject}`);
  await page.waitFor('detail open', `!!document.querySelector('.detail')`);
}

const results = [];
const mark = (name, detail = '') => {
  results.push(`${name}${detail ? ' - ' + detail : ''}`);
  console.log(`PASS  ${name}${detail ? ' - ' + detail : ''}`);
};

const port = await freePort();
const origin = `http://localhost:${port}`;
const domain = `localhost:${port}`;
const env = {
  ...process.env,
  QMAIL_ENV: 'development',
  QMAIL_DOMAIN: domain,
  QMAIL_DB_PATH: path.join(tmp, 'browser.db'),
  QMAIL_IPFS_PROVIDER: 'mock',
  QMAIL_POW_DIFFICULTY: '4',
  QMAIL_SERVER_SECRET: 'browser-test-secret',
  QMAIL_WEB_DIR: path.join(ROOT, 'frontend', 'dist'),
  QMAIL_AUTO_CREATE_SCHEMA: '1',
  QMAIL_PROXY_ALLOW_PRIVATE: '1',
};
const backend = spawn(PY, ['-m', 'uvicorn', 'app.main:app', '--host', '127.0.0.1', '--port', String(port)], {
  cwd: path.join(ROOT, 'backend'), env, stdio: ['ignore', 'pipe', 'pipe'],
});
let backendLog = '';
backend.stdout.on('data', (d) => { backendLog += d; });
backend.stderr.on('data', (d) => { backendLog += d; });

let alicePage, bobPage;
try {
  const ready = Date.now() + 30000;
  let up = false;
  while (Date.now() < ready) {
    if (backend.exitCode !== null) throw new Error(`backend exited: ${backendLog}`);
    try {
      const r = await fetch(`${origin}/api/info`);
      if (r.ok) { up = true; break; }
    } catch {}
    await sleep(200);
  }
  if (!up) throw new Error(`backend not ready: ${backendLog}`);

  const chromePortA = await freePort();
  const chromePortB = await freePort();
  [alicePage, bobPage] = await Promise.all([
    launchChrome('alice', chromePortA),
    launchChrome('bob', chromePortB),
  ]);

  const aliceAddr = `alice@${domain}`;
  const bobAddr = `bob@${domain}`;
  const password = 'CorrectHorseBattery123!';

  const aliceRecovery = await registerUser(alicePage, origin, 'alice', password, domain);
  mark('register alice in real Chrome', aliceAddr);
  const bobRecovery = await registerUser(bobPage, origin, 'bob', password, domain);
  mark('register bob in real Chrome', bobAddr);

  // Alice composes and sends with an attachment.
  await alicePage.clickSelector('button[aria-label="Compose new email"]');
  await alicePage.waitFor('compose modal', `!!document.querySelector('.compose-modal')`);
  await alicePage.setValue('input[aria-label="Recipients"]', bobAddr);
  await alicePage.setValue('input[aria-label="Email subject"]', 'Browser test');
  await alicePage.setValue('textarea[aria-label="Email body"]', 'Hello from a real Chrome browser');
  await alicePage.attachFile('hello.txt', 'real browser attachment payload');
  await alicePage.waitFor('attachment listed', `document.body.innerText.includes('hello.txt')`);
  await alicePage.clickSelector('.compose-actions .btn-prime');
  await alicePage.waitFor('compose closed after send', `!document.querySelector('.compose-modal')`, 60000);
  mark('send message + attachment in real Chrome', 'Browser test');

  // Bob logs in? Bob is already registered and in mailbox. Refresh inbox/requests.
  await waitForRow(bobPage, 'Browser test', 'Requests');
  mark('recipient sees message in Requests');
  await openRow(bobPage, 'Browser test');
  await sleep(300);
  const detailText = await bobPage.eval(`document.querySelector('.detail').innerText`);
  if (!detailText.includes('Hello from a real Chrome browser')) throw new Error('body not shown');
  if (!detailText.toLowerCase().includes('hello.txt')) throw new Error('attachment not shown: ' + JSON.stringify(detailText));
  if (!detailText.includes('Post-Quantum Encrypted & Signature Verified')) throw new Error('not verified badge');
  mark('attachment decrypted and displayed in detail', 'hello.txt');
  const deliveredBody = await bobPage.eval(`document.querySelector('.detail').innerText`);
  // Sender may be in Requests; reply to Alice.
  await bobPage.clickSelector('button[aria-label="Reply to email"]');
  await bobPage.waitFor('reply compose', `!!document.querySelector('.compose-modal')`);
  const replyTo = await bobPage.eval(`document.querySelector('input[aria-label="Recipients"]').value`);
  const replySubject = await bobPage.eval(`document.querySelector('input[aria-label="Email subject"]').value`);
  if (!replyTo.includes(aliceAddr)) throw new Error(`reply recipient wrong: ${replyTo}`);
  if (!replySubject.startsWith('Re:')) throw new Error(`reply subject wrong: ${replySubject}`);
  await bobPage.setValue('textarea[aria-label="Email body"]', 'Reply from Bob in Chrome');
  await bobPage.clickSelector('.compose-actions .btn-prime');
  await bobPage.waitFor('reply sent', `!document.querySelector('.compose-modal')`, 60000);
  mark('reply sent from real Chrome', replySubject);

  await waitForRow(alicePage, 'Re: Browser test', 'Inbox');
  await openRow(alicePage, 'Re: Browser test');
  const replyText = await alicePage.eval(`document.querySelector('.detail').innerText`);
  if (!replyText.includes('Reply from Bob in Chrome')) throw new Error('reply body missing');
  mark('reply received and displayed on original sender', 'Re: Browser test');

  // Delete the received reply (accept confirm dialog).
  await alicePage.eval(`window.confirm = () => true`);
  await alicePage.clickSelector('button[aria-label="Delete email"]');
  await alicePage.waitFor('detail closed after delete', `!document.querySelector('.detail')`, 15000);
  await alicePage.waitFor('row gone after delete', `![...document.querySelectorAll('[role=option]')].some(e => (e.textContent || '').includes('Re: Browser test'))`, 15000);
  mark('delete email from real Chrome UI');

  // Explicit logout + login with the registered password in the real browser.
  await alicePage.clickSelector('.account-trigger');
  await alicePage.waitFor('account dropdown', `!!document.querySelector('.account-dropdown')`);
  await alicePage.clickSelector('button.dropdown-action.danger');
  await alicePage.waitFor('landing after logout', `!!document.querySelector('.init-btn')`, 15000);
  await alicePage.clickSelector('.init-btn');
  await alicePage.waitFor('login form', `!!document.querySelector('#email')`, 10000);
  await alicePage.setValue('#email', aliceAddr);
  await alicePage.setValue('#password', password);
  await alicePage.clickSelector('form[aria-label="Login form"] button[type=submit]');
  await alicePage.waitFor('mailbox after login', `!!document.querySelector('.compose-btn')`, 60000);
  await waitForRow(alicePage, 'Browser test', 'Sent');
  mark('login with existing account in real Chrome', aliceAddr);

  if (alicePage.errors.length) throw new Error(`alice page exceptions: ${alicePage.errors.join(' | ')}`);
  if (bobPage.errors.length) throw new Error(`bob page exceptions: ${bobPage.errors.join(' | ')}`);
  mark('no uncaught page exceptions');
} catch (e) {
  console.error('FAIL', e && e.stack ? e.stack : e);
  console.error('backend log tail:', backendLog.slice(-3000));
  if (alicePage) console.error('alice page errors:', alicePage.errors);
  if (bobPage) console.error('bob page errors:', bobPage.errors);
  process.exitCode = 1;
} finally {
  alicePage?.close();
  bobPage?.close();
  if (alicePage?.proc) alicePage.proc.kill();
  if (bobPage?.proc) bobPage.proc.kill();
  backend.kill();
  await sleep(500);
  try { rmSync(tmp, { recursive: true, force: true }); } catch {}
}
