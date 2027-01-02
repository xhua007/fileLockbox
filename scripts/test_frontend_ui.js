#!/usr/bin/env node
/**
 * FileLocker 前端零依赖自动化渲染与交互回归测试
 * 通过 Node vm + 轻量 DOM 沙盒直接执行 src/app.js，捕获诸如未声明变量 (ReferenceError)、
 * 异步渲染崩溃导致的空白页、列表/网格/虚拟文件夹/回收站/预览轮播交互故障。
 */
'use strict';

const fs = require('fs');
const path = require('path');
const vm = require('vm');
const assert = require('assert');

const ROOT_DIR = path.resolve(__dirname, '..');
const HTML_PATH = path.join(ROOT_DIR, 'src', 'index.html');
const APP_JS_PATH = path.join(ROOT_DIR, 'src', 'app.js');

const htmlSource = fs.readFileSync(HTML_PATH, 'utf8');
const appSource = fs.readFileSync(APP_JS_PATH, 'utf8');

function toCamel(s) {
  return s.replace(/-([a-z])/g, (_, ch) => ch.toUpperCase());
}

function parseCompoundSelector(part) {
  let tag = null;
  let id = null;
  const classes = [];
  const attrs = [];
  let rest = part.trim();

  const tagMatch = rest.match(/^[a-zA-Z0-9_-]+/);
  if (tagMatch) {
    tag = tagMatch[0].toUpperCase();
    rest = rest.slice(tagMatch[0].length);
  }
  while (rest.length > 0) {
    if (rest[0] === '#') {
      const m = rest.match(/^#([a-zA-Z0-9_-]+)/);
      if (!m) break;
      id = m[1];
      rest = rest.slice(m[0].length);
    } else if (rest[0] === '.') {
      const m = rest.match(/^\.([a-zA-Z0-9_-]+)/);
      if (!m) break;
      classes.push(m[1]);
      rest = rest.slice(m[0].length);
    } else if (rest[0] === '[') {
      const m = rest.match(/^\[([a-zA-Z0-9_-]+)(?:="([^"]*)")?\]/);
      if (!m) break;
      attrs.push({ name: m[1], value: m[2] });
      rest = rest.slice(m[0].length);
    } else {
      break;
    }
  }
  return { tag, id, classes, attrs };
}

function matchSimple(node, parsed) {
  if (!node || node.nodeType !== 1) return false;
  if (parsed.tag && node.tagName !== parsed.tag) return false;
  if (parsed.id && node.id !== parsed.id) return false;
  for (const c of parsed.classes) {
    if (!node.classList.contains(c)) return false;
  }
  for (const a of parsed.attrs) {
    const val = node.getAttribute(a.name);
    if (a.value === undefined ? val === null : val !== a.value) return false;
  }
  return true;
}

function matchSelector(node, selector) {
  const parts = selector.trim().split(/\s+/).map(parseCompoundSelector);
  if (parts.length === 0) return false;
  if (!matchSimple(node, parts[parts.length - 1])) return false;
  let cur = node.parentNode;
  for (let i = parts.length - 2; i >= 0; i--) {
    while (cur && !matchSimple(cur, parts[i])) {
      cur = cur.parentNode;
    }
    if (!cur) return false;
    cur = cur.parentNode;
  }
  return true;
}

async function createHarness() {
  const pendingTimers = [];
  const runtimeErrors = [];
  const docListeners = new Map();
  const winListeners = new Map();
  const ipcCalls = [];
  const registeredEvents = new Map();

  function createElement(tag) {
    const isText = tag === '#text';
    const classSet = new Set();
    const attrMap = new Map();
    const listeners = new Map();
    const children = [];

    const styleObj = {
      _css: '',
      display: '',
      opacity: '',
      transform: '',
      width: '',
      left: '',
      top: '',
      color: '',
      set cssText(v) {
        this._css = String(v || '');
        const m = this._css.match(/display\s*:\s*([^;]+)/i);
        if (m) this.display = m[1].trim();
        else if (!this._css.includes('display')) this.display = '';
      },
      get cssText() { return this._css; }
    };

    const node = {
      nodeType: isText ? 3 : 1,
      tagName: isText ? '#TEXT' : String(tag).toUpperCase(),
      nodeValue: '',
      parentNode: null,
      children,
      value: '',
      checked: false,
      disabled: false,
      src: '',
      alt: '',
      title: '',
      clientHeight: 600,
      scrollTop: 0,
      dataset: {},
      style: styleObj,
      get isConnected() {
        let cur = this;
        while (cur) {
          if (cur === doc.body || cur === doc.documentElement) return true;
          cur = cur.parentNode;
        }
        return false;
      },
      get id() { return attrMap.get('id') || ''; },
      set id(v) { attrMap.set('id', String(v)); },
      get className() { return Array.from(classSet).join(' '); },
      set className(v) {
        classSet.clear();
        String(v || '').split(/\s+/).filter(Boolean).forEach(c => classSet.add(c));
      },
      classList: {
        add: (...cs) => cs.forEach(c => classSet.add(c)),
        remove: (...cs) => cs.forEach(c => classSet.delete(c)),
        contains: (c) => classSet.has(c),
        toggle: (c, force) => {
          if (force === undefined ? !classSet.has(c) : !!force) {
            classSet.add(c);
            return true;
          }
          classSet.delete(c);
          return false;
        }
      },
      get textContent() {
        if (isText) return this.nodeValue;
        return children.map(c => c.textContent).join('');
      },
      set textContent(v) {
        if (isText) {
          this.nodeValue = String(v ?? '');
        } else {
          children.forEach(c => { c.parentNode = null; });
          children.length = 0;
          if (v !== '' && v != null) {
            this.appendChild(doc.createTextNode(String(v)));
          }
        }
      },
      set innerHTML(v) {
        children.forEach(c => { c.parentNode = null; });
        children.length = 0;
        if (v && typeof v === 'string' && !v.trim().startsWith('<')) {
          this.appendChild(doc.createTextNode(v));
        }
      },
      get innerHTML() { return ''; },
      setAttribute(k, v) {
        const key = String(k);
        const val = String(v);
        attrMap.set(key, val);
        if (key === 'class') this.className = val;
        else if (key === 'id') attrMap.set('id', val);
        else if (key === 'value') this.value = val;
        else if (key === 'title' || key === 'src' || key === 'alt' || key === 'placeholder' || key === 'type') this[key] = val;
        else if (key.startsWith('data-')) this.dataset[toCamel(key.slice(5))] = val;
      },
      getAttribute(k) {
        if (k === 'id') return attrMap.has('id') ? attrMap.get('id') : null;
        if (k === 'class') return this.className;
        if (k.startsWith('data-')) {
          const dk = toCamel(k.slice(5));
          return dk in this.dataset ? this.dataset[dk] : null;
        }
        return attrMap.has(k) ? attrMap.get(k) : null;
      },
      appendChild(ch) {
        if (!ch) return ch;
        if (ch.parentNode && Array.isArray(ch.parentNode.children)) {
          const idx = ch.parentNode.children.indexOf(ch);
          if (idx !== -1) ch.parentNode.children.splice(idx, 1);
        }
        ch.parentNode = this;
        children.push(ch);
        return ch;
      },
      append(...chs) { chs.forEach(c => this.appendChild(c)); },
      prepend(...chs) {
        for (let i = chs.length - 1; i >= 0; i--) {
          const ch = chs[i];
          if (!ch) continue;
          ch.parentNode = this;
          children.unshift(ch);
        }
      },
      remove() {
        if (!this.parentNode) return;
        const idx = this.parentNode.children.indexOf(this);
        if (idx !== -1) this.parentNode.children.splice(idx, 1);
        this.parentNode = null;
      },
      addEventListener(ev, fn) {
        if (!listeners.has(ev)) listeners.set(ev, []);
        listeners.get(ev).push(fn);
      },
      removeEventListener(ev, fn) {
        const arr = listeners.get(ev);
        if (arr) listeners.set(ev, arr.filter(x => x !== fn));
      },
      dispatchEvent(evObj) {
        const arr = (listeners.get(evObj.type) || []).slice();
        for (const fn of arr) fn(evObj);
      },
      click() {
        this.dispatchEvent({ type: 'click', target: this, currentTarget: this, stopPropagation() {}, preventDefault() {} });
      },
      closest(sel) {
        let cur = this;
        while (cur && cur.nodeType === 1) {
          if (matchSelector(cur, sel)) return cur;
          cur = cur.parentNode;
        }
        return null;
      },
      querySelector(sel) { return this.querySelectorAll(sel)[0] || null; },
      querySelectorAll(sel) {
        const out = [];
        const parts = sel.split(',').map(s => s.trim()).filter(Boolean);
        function walk(n) {
          for (const ch of n.children) {
            if (ch.nodeType === 1) {
              if (parts.some(p => matchSelector(ch, p))) out.push(ch);
              walk(ch);
            }
          }
        }
        walk(this);
        return out;
      },
      focus() {},
      select() {},
      setSelectionRange() {},
      contains(target) {
        let cur = target;
        while (cur) {
          if (cur === this) return true;
          cur = cur.parentNode;
        }
        return false;
      }
    };
    return node;
  }

  const doc = {
    documentElement: null,
    body: null,
    activeElement: null,
    createElement: (t) => createElement(t),
    createTextNode: (t) => {
      const n = createElement('#text');
      n.nodeValue = String(t ?? '');
      return n;
    },
    querySelector: (s) => doc.body.querySelector(s),
    querySelectorAll: (s) => doc.body.querySelectorAll(s),
    addEventListener(ev, fn) {
      if (!docListeners.has(ev)) docListeners.set(ev, []);
      docListeners.get(ev).push(fn);
    },
    removeEventListener(ev, fn) {
      const arr = docListeners.get(ev);
      if (arr) docListeners.set(ev, arr.filter(x => x !== fn));
    },
    dispatchEvent(evObj) {
      const arr = (docListeners.get(evObj.type) || []).slice();
      for (const fn of arr) fn(evObj);
    }
  };
  doc.documentElement = createElement('html');
  doc.body = createElement('body');
  doc.documentElement.appendChild(doc.body);
  doc.activeElement = doc.body;

  // 从 src/index.html 真实提取静态骨架元素和菜单 action 节点
  const staticIds = new Set();
  for (const m of htmlSource.matchAll(/id="([^"]+)"/g)) {
    staticIds.add(m[1]);
  }
  const idEls = new Map();
  for (const id of staticIds) {
    const el = createElement('div');
    el.id = id;
    if (id === 'operationProgressCard' || id === 'dropOverlay' || id === 'privacyOverlay') {
      el.classList.add('hidden');
    }
    idEls.set(id, el);
    doc.body.appendChild(el);
  }
  // 提取 #contextMenu 菜单项（兼容多行及任意属性顺序）
  const ctxStart = htmlSource.indexOf('id="contextMenu"');
  if (ctxStart !== -1 && idEls.has('contextMenu')) {
    const endGear = htmlSource.indexOf('id="gearMenu"', ctxStart);
    const ctxSlice = endGear !== -1 ? htmlSource.slice(ctxStart, endGear) : htmlSource.slice(ctxStart, ctxStart + 1500);
    for (const m of ctxSlice.matchAll(/<div[^>]*data-action="([^"]+)"[^>]*>/g)) {
      const clsMatch = m[0].match(/class="([^"]+)"/);
      const item = createElement('div');
      item.className = clsMatch ? clsMatch[1] : 'context-menu-item';
      item.setAttribute('data-action', m[1]);
      idEls.get('contextMenu').appendChild(item);
    }
  }
  // 提取 #gearMenu 菜单项
  const gearStart = htmlSource.indexOf('id="gearMenu"');
  if (gearStart !== -1 && idEls.has('gearMenu')) {
    const endAdd = htmlSource.indexOf('id="addMenu"', gearStart);
    const gearSlice = endAdd !== -1 ? htmlSource.slice(gearStart, endAdd) : htmlSource.slice(gearStart, gearStart + 2500);
    for (const m of gearSlice.matchAll(/<div[^>]*data-action="([^"]+)"[^>]*>/g)) {
      if (!m[0].includes('dropdown-item')) continue;
      const idMatch = m[0].match(/id="([^"]+)"/);
      const item = (idMatch && idEls.get(idMatch[1])) || createElement('div');
      item.className = 'dropdown-item';
      item.setAttribute('data-action', m[1]);
      idEls.get('gearMenu').appendChild(item);
    }
  }

  let nextTimerId = 1;
  const mockIntersectionObservers = [];
  class MockIntersectionObserver {
    constructor(cb) {
      this.cb = cb;
      this.targets = [];
      mockIntersectionObservers.push(this);
    }
    observe(target) { this.targets.push(target); }
    unobserve(target) { this.targets = this.targets.filter(t => t !== target); }
    disconnect() { this.targets = []; }
    triggerAll() {
      const items = this.targets.map(target => ({ target, isIntersecting: true }));
      if (items.length > 0) this.cb(items, this);
    }
  }

  const sandbox = {
    console,
    Math,
    Date,
    Set,
    Map,
    Array,
    Object,
    JSON,
    Promise,
    Error,
    Number,
    String,
    Boolean,
    RegExp,
    Intl,
    encodeURIComponent,
    decodeURIComponent,
    parseInt,
    parseFloat,
    isNaN,
    IntersectionObserver: MockIntersectionObserver,
    document: doc,
    setTimeout(fn, delay) {
      const id = nextTimerId++;
      // 0ms / 渲染队列捕获后统一 flush，立即捕捉回调内部的未捕获异常
      if (!delay || delay <= 20) {
        pendingTimers.push({ id, fn });
      }
      return id;
    },
    clearTimeout(id) {
      const idx = pendingTimers.findIndex(t => t.id === id);
      if (idx !== -1) pendingTimers.splice(idx, 1);
    },
    setInterval() { return nextTimerId++; },
    clearInterval() {},
    requestAnimationFrame(fn) {
      const id = nextTimerId++;
      pendingTimers.push({ id, fn });
      return id;
    },
    localStorage: {
      _map: new Map(),
      getItem(k) { return this._map.has(k) ? this._map.get(k) : null; },
      setItem(k, v) { this._map.set(k, String(v)); }
    },
    navigator: { platform: 'MacIntel', clipboard: { writeText: async () => {} } },
    window: null,
  };

  let mockEntries = [];
  let customInvoke = null;
  let callbackSeq = 1;

  sandbox.window = {
    innerWidth: 1280,
    innerHeight: 800,
    addEventListener(ev, fn) {
      if (!winListeners.has(ev)) winListeners.set(ev, []);
      winListeners.get(ev).push(fn);
    },
    __TAURI_INTERNALS__: {
      transformCallback: () => callbackSeq++,
      invoke: async (cmd, args) => {
        ipcCalls.push({ cmd, args });
        if (cmd === 'plugin:event|listen') {
          registeredEvents.set(args.event, true);
          return callbackSeq++;
        }
        if (customInvoke) {
          const res = await customInvoke(cmd, args);
          if (res !== undefined) return res;
        }
        if (cmd === 'list_vaults') return [{ id: 'default', name: '默认保险箱', exists: true, is_unlocked: true }];
        if (cmd === 'get_current_vault') return { id: 'default', name: '默认保险箱', exists: true, is_unlocked: true };
        if (cmd === 'vault_exists') return true;
        if (cmd === 'get_auto_lock_minutes') return 5;
        if (cmd === 'list_entries') return mockEntries;
        if (cmd === 'read_entry_thumbnail') {
          const item = mockEntries.find(e => e.id === (args && args.id));
          if (item && /\.(jpg|jpeg|png|heic)$/i.test(item.name)) {
            return 'data:image/jpeg;base64,AQID';
          }
          return null;
        }
        if (cmd === 'read_entry_preview') {
          const item = mockEntries.find(e => e.id === (args && args.id));
          if (item && /\.(mp4|mov)$/i.test(item.name)) {
            return { kind: 'video', name: item.name, mime_type: 'video/mp4', data_base64: null, text_content: null, stream_url: `http://127.0.0.1:49999/stream/${item.id}?token=tok`, size: item.size };
          }
          if (item && /\.(csv)$/i.test(item.name)) {
            return { kind: 'text', name: item.name, mime_type: 'text/plain', data_base64: null, text_content: 'col1,col2\nval1,val2', stream_url: null, size: item.size };
          }
          if (item && /\.(md|markdown)$/i.test(item.name)) {
            return { kind: 'text', name: item.name, mime_type: 'text/plain', data_base64: null, text_content: '# Heading\n\n- item **bold** `code`\n\n> quote', stream_url: null, size: item.size };
          }
          if (item && /\.(jpg|jpeg|png)$/i.test(item.name)) {
            return { kind: 'image', name: item.name, mime_type: 'image/jpeg', data_base64: 'AQID', stream_url: null };
          }
          return { kind: 'text', name: item ? item.name : 'file.txt', text_content: 'preview text', mime_type: 'text/plain', data_base64: '', stream_url: null };
        }
        return null;
      }
    }
  };

  vm.createContext(sandbox);
  vm.runInContext(appSource, sandbox, { filename: 'src/app.js' });
  const appState = vm.runInContext('state', sandbox);
  // 等待 app.js 末尾自动触发的异步 init() 完成，避免测试中途被 init() 覆盖 state
  await new Promise(r => setTimeout(r, 10));
  pendingTimers.length = 0;
  runtimeErrors.length = 0;

  function flushTimers() {
    let guard = 0;
    while (pendingTimers.length > 0 && guard < 100) {
      guard++;
      const batch = pendingTimers.splice(0, pendingTimers.length);
      for (const t of batch) {
        try {
          t.fn();
        } catch (err) {
          runtimeErrors.push(err);
        }
      }
    }
    if (runtimeErrors.length > 0) {
      const first = runtimeErrors.shift();
      throw first;
    }
  }

  return {
    sandbox,
    state: appState,
    doc,
    idEls,
    ipcCalls,
    docListeners,
    mockIntersectionObservers,
    setEntries(list) { mockEntries = list; appState.entries = list; },
    setInvokeHandler(fn) { customInvoke = fn; },
    flushTimers,
  };
}

async function runTests() {
  // ---- Test 1: Setup 与 Unlock 页面及恢复码流程 ----
  {
    const h = await createHarness();
    const s = h.state;
    s.currentVault = { id: 'default', name: '默认保险箱', exists: false, is_unlocked: false };
    s.vaults = [s.currentVault];
    s.screen = 'setup';
    h.sandbox.render();
    h.flushTimers();
    assert(h.doc.querySelector('#app').textContent.includes('创建并解锁'), 'Setup 页应正常渲染');

    s.currentVault.exists = true;
    s.hasSavedPassword = true;
    s.biometricsAvailable = true;
    s.biometricsEnabled = true;
    s.screen = 'unlock';
    h.ipcCalls.length = 0;
    let rejectUnlock = null;
    h.setInvokeHandler(async (cmd) => {
      if (cmd === 'unlock') {
        return await new Promise((_, rej) => { rejectUnlock = rej; });
      }
      return null;
    });
    h.sandbox.render();
    h.flushTimers();
    assert(h.doc.querySelector('#app').textContent.includes('解锁'), 'Unlock 页应正常渲染');
    assert(
      !h.ipcCalls.some(c => c.cmd === 'unlock_with_biometrics' || c.cmd === 'unlock_with_keychain'),
      '进入解锁页绝不能自动触发 Touch ID 或钥匙串解锁弹窗，必须等待用户手动点击'
    );

    // 验证悬浮卡片布局、点缀结构、密码显隐与解锁 loading 态
    const authContainer = h.doc.querySelector('.auth-container');
    assert(authContainer && h.doc.querySelector('.auth-card'), 'Unlock 应渲染悬浮卡片');
    assert(!h.doc.querySelector('.auth-style-switcher') && !h.doc.querySelector('.auth-minimal-badges'), '应仅保留悬浮卡片，不渲染风格切换器与极简微胶囊');
    assert(h.doc.querySelector('.auth-showcase') && h.doc.querySelectorAll('.auth-feature-item').length === 3, '悬浮卡片应渲染左侧安全特性展示栏');
    assert(h.doc.querySelector('.auth-brand-corner') && h.doc.querySelector('.auth-footer-note'), '认证舞台应包含左上品牌标识与底部加密提示脚注');
    assert(!h.doc.querySelector('#app').textContent.includes('零知识'), '首页展示文案应使用通俗表达而非“零知识”术语');
    assert(h.doc.querySelector('#app').textContent.includes('纯本地离线加密'), '解锁页应展示通俗的纯本地离线加密说明');
    assert(h.doc.querySelector('.auth-input-wrap .auth-input-icon'), '密码框左侧应渲染安全锁定图标');
    const pwdInput = h.doc.querySelector('#app input.form-input');
    const eyeBtn = h.doc.querySelector('#app .pwd-eye-btn');
    const unlockBtn = h.doc.querySelector('#app button.btn-primary');
    assert(eyeBtn, '解锁输入框应渲染显隐密码切换按钮');
    assert.strictEqual(pwdInput.type, 'password', '密码输入框初始应为隐藏态');
    eyeBtn.click();
    assert.strictEqual(pwdInput.type, 'text', '点击眼睛按钮应切换为明文可见态');
    eyeBtn.click();
    assert.strictEqual(pwdInput.type, 'password', '再次点击眼睛按钮应恢复隐藏态');

    pwdInput.value = 'wrong-pass';
    unlockBtn.click();
    assert(unlockBtn.classList.contains('is-loading') && unlockBtn.disabled, '点击解锁应立即激活按钮 loading 态');
    assert(eyeBtn.disabled, '解锁期间显隐密码按钮应同步禁用');
    assert(unlockBtn.querySelector('.apple-spinner'), 'loading 态应渲染 .apple-spinner 指示器');
    assert(pwdInput.disabled, '解锁期间密码输入框应临时禁用');
    await new Promise(r => setTimeout(r, 10));
    h.flushTimers();
    await new Promise(r => setTimeout(r, 10));
    assert(typeof rejectUnlock === 'function', '等待重绘帧后应发起 unlock 调用');
    rejectUnlock('密码错误');
    await new Promise(r => setTimeout(r, 10));
    h.flushTimers();
    assert(!unlockBtn.classList.contains('is-loading') && !unlockBtn.disabled, '密码错误后按钮应恢复可点击');
    assert.strictEqual(pwdInput.disabled, false, '密码错误后输入框应恢复可输入');
    assert.strictEqual(eyeBtn.disabled, false, '密码错误后显隐密码按钮应恢复可点击');

    s.screen = 'recovery-flow';
    h.sandbox.render();
    h.flushTimers();
    assert(h.doc.querySelector('#app').textContent.includes('使用恢复码重置'), 'Recovery 找回密码页应正常渲染');
    assert(h.doc.querySelector('.auth-container[data-tauri-drag-region]'), '认证页面应挂载 Tauri 原生窗口拖拽属性 data-tauri-drag-region');
    console.log('✅ Test 1: Setup / Unlock (含异步 Loading 态) / Recover 页面渲染正常');
  }

  // ---- Test 2: 主界面列表视图（根目录隔离 + 大数据量虚拟列表分支） ----
  {
    const h = await createHarness();
    const s = h.state;
    s.currentVault = { id: 'default', name: '默认保险箱', exists: true, is_unlocked: true };
    s.vaults = [s.currentVault];
    s.screen = 'main';
    s.viewMode = 'list';
    s.currentTab = 'files';
    s.currentFolderId = null;

    h.setEntries([
      { id: 'v1', name: '证件照', kind: 'vdir', size: 0, cipher_path: '', added_at: 1700000001000, parent_id: null, is_deleted: false, tags: [] },
      { id: 'f1', name: '开户行信息.txt', kind: 'file', size: 155, cipher_path: 'a.enc', added_at: 1700000002000, parent_id: null, is_deleted: false, tags: ['银行'] },
      { id: 'f2', name: 'passport.jpg', kind: 'file', size: 2048, cipher_path: 'b.enc', added_at: 1700000003000, parent_id: 'v1', is_deleted: false, tags: [] },
      { id: 'd1', name: 'trashed.txt', kind: 'file', size: 64, cipher_path: 'c.enc', added_at: 1700000004000, deleted_at: 1700000005000, parent_id: null, is_deleted: true, tags: [] },
    ]);

    h.sandbox.render();
    h.flushTimers();

    const listEl = h.doc.querySelector('#listContainer');
    assert(listEl, '应存在 #listContainer');
    assert(h.doc.querySelector('.sidebar-top-drag[data-tauri-drag-region]'), '主界面边栏顶部应支持 Tauri 原生拖拽');
    assert(h.doc.querySelector('.topbar[data-tauri-drag-region]'), '主界面顶栏应支持 Tauri 原生拖拽');
    assert(h.doc.querySelector('.topbar-spacer[data-tauri-drag-region]'), '主界面顶栏应包含弹性可拖拽留白');
    assert(h.doc.querySelectorAll('.topbar .toolbar-sep').length >= 3, 'Finder 顶栏应通过竖分割线分隔功能组');
    assert(h.doc.querySelector('#sortBtn') && h.doc.querySelector('#lockBtn') && h.doc.querySelector('#lockMoreBtn'), '顶栏应渲染排序菜单按钮与分组锁定按钮');
    assert(h.doc.querySelector('#gearBtn') && h.doc.querySelector('#addBtn') && h.doc.querySelector('#webdavBtn') && h.doc.querySelector('#countLabel'), '顶栏核心锚点 ID 应完整保留');
    assert(h.doc.querySelectorAll('.topbar button').every(b => !(b.style.cssText || '').includes('danger') && !(b.getAttribute('title') || '').includes('紧急防窥')), '顶栏常态下不应保留突兀的大红色紧急锁屏按钮');

    // 验证排序下拉菜单切换 sortBy / sortAsc 与锁定菜单入口
    h.doc.querySelector('#sortBtn').click();
    const sortMenu = h.doc.querySelector('#sortMenu');
    assert(sortMenu.classList.contains('visible'), '点击 #sortBtn 应展开排序菜单');
    const sortItems = sortMenu.querySelectorAll('.dropdown-item');
    assert.strictEqual(sortItems.length, 5, '排序菜单应包含 3 种字段与 2 种顺序选项');
    sortItems[2].click(); // 按大小排序
    h.flushTimers();
    assert.strictEqual(s.sortBy, 'size', '点击按大小排序应更新 state.sortBy');
    assert(!h.doc.querySelector('#sortMenu').classList.contains('visible'), '选中排序项后应关闭菜单');

    h.doc.querySelector('#lockMoreBtn').click();
    const lockMenu = h.doc.querySelector('#lockMenu');
    assert(lockMenu.classList.contains('visible'), '点击锁定下拉箭头应展开更多锁定菜单');
    assert(lockMenu.textContent.includes('紧急防窥锁屏'), '更多锁定菜单应收纳紧急防窥锁屏入口');
    h.sandbox.hideAllMenus();

    const rows = listEl.querySelectorAll('.file-item');
    assert.strictEqual(rows.length, 2, '根目录列表只应渲染 2 个直接子项（v1 与 f1），过滤掉子目录文件与回收站条目');
    assert(rows.some(r => r.dataset.id === 'v1') && rows.some(r => r.dataset.id === 'f1'), '渲染的条目 ID 应准确');

    // 大数据量虚拟列表分支（>35 项）
    const many = [];
    for (let i = 0; i < 50; i++) {
      many.push({ id: `m_${i}`, name: `file_${i}.txt`, kind: 'file', size: 100, cipher_path: `m_${i}.enc`, added_at: 1700000000000 + i, parent_id: null, is_deleted: false, tags: [] });
    }
    h.setEntries(many);
    h.sandbox.render();
    h.flushTimers();
    const listEl2 = h.doc.querySelector('#listContainer');
    assert(listEl2.querySelector('.virtual-spacer'), '超过 35 项时应启用虚拟列表渲染');
    assert(listEl2.querySelectorAll('.file-item').length > 0, '虚拟列表窗口内必须渲染可见行');
    console.log('✅ Test 2: 主界面列表视图（根目录隔离 & 虚拟滚动）渲染正常');
  }

  // ---- Test 3: 相册网格视图 + 内存缩略图懒加载与锁屏彻底清理 ----
  {
    const h = await createHarness();
    const s = h.state;
    s.currentVault = { id: 'default', name: '默认保险箱', exists: true, is_unlocked: true };
    s.vaults = [s.currentVault];
    s.screen = 'main';
    s.viewMode = 'grid';
    s.currentTab = 'files';
    s.currentFolderId = null;

    h.setEntries([
      { id: 'v1', name: '旅游相册', kind: 'vdir', size: 0, cipher_path: '', added_at: 1700000001000, parent_id: null, is_deleted: false, tags: [] },
      { id: 'p1', name: 'photo1.jpg', kind: 'file', size: 2048, cipher_path: 'p1.enc', added_at: 1700000002000, parent_id: null, is_deleted: false, tags: [] },
      { id: 'p2', name: 'id_front.png', kind: 'file', size: 4096, cipher_path: 'p2.enc', added_at: 1700000003000, parent_id: 'v1', is_deleted: false, tags: [] },
    ]);

    h.sandbox.render();
    h.flushTimers();

    const listEl = h.doc.querySelector('#listContainer');
    const cards = listEl.querySelectorAll('.grid-card');
    assert.strictEqual(cards.length, 2, '相册网格应渲染根目录 2 张卡片');
    const badge = cards.find(c => c.dataset.id === 'v1').querySelector('.grid-folder-badge');
    assert(badge && badge.textContent.includes('1 项'), '虚拟文件夹卡片应显示子项数');

    // 触发 IntersectionObserver 懒加载缩略图
    h.mockIntersectionObservers.forEach(obs => obs.triggerAll());
    await new Promise(r => setTimeout(r, 15));
    assert(s.thumbCache.has('p1'), '图片卡片应通过内存预览填充 thumbCache');

    // 触发锁屏并断言隐私状态与缩略图缓存清零
    await h.sandbox.doLock();
    h.flushTimers();
    assert.strictEqual(s.thumbCache.size, 0, '锁定后 thumbCache 必须立即清零');
    assert.strictEqual(s.currentFolderId, null, '锁定后应重置当前目录指针');
    assert.strictEqual(s.screen, 'unlock', '锁定后应切回解锁页');
    console.log('✅ Test 3: 相册网格视图、懒加载缩略图与锁屏清零正常');
  }

  // ---- Test 4: 多级虚拟目录进出、面包屑、空目录、搜索与回收站回归 ----
  {
    const h = await createHarness();
    const s = h.state;
    s.currentVault = { id: 'default', name: '默认保险箱', exists: true, is_unlocked: true };
    s.vaults = [s.currentVault];
    s.screen = 'main';
    s.viewMode = 'list';

    h.setEntries([
      { id: 'v1', name: '一级目录', kind: 'vdir', size: 0, cipher_path: '', added_at: 1700000001000, parent_id: null, is_deleted: false, tags: [] },
      { id: 'v2', name: '空子目录', kind: 'vdir', size: 0, cipher_path: '', added_at: 1700000002000, parent_id: 'v1', is_deleted: false, tags: [] },
      { id: 'f_nested', name: 'nested.txt', kind: 'file', size: 120, cipher_path: 'fn.enc', added_at: 1700000003000, parent_id: 'v1', is_deleted: false, tags: ['关键'] },
      { id: 'd1', name: 'trash_item.txt', kind: 'file', size: 80, cipher_path: 'd1.enc', added_at: 1700000004000, deleted_at: 1700000005000, parent_id: null, is_deleted: true, tags: [] },
    ]);

    // 进入 v1
    s.currentFolderId = 'v1';
    h.sandbox.render();
    h.flushTimers();
    const crumbs = h.doc.querySelectorAll('.breadcrumb-bar .crumb-item');
    assert.strictEqual(crumbs.length, 2, '进入二级目录时面包屑应有 2 个节点');
    assert.strictEqual(h.doc.querySelectorAll('#listContainer .file-item').length, 2, 'v1 内应显示 v2 与 f_nested');

    // 进入空子目录 v2
    s.currentFolderId = 'v2';
    h.sandbox.render();
    h.flushTimers();
    const emptyBox = h.doc.querySelector('#listContainer .empty-state');
    assert(emptyBox && emptyBox.textContent.includes('当前虚拟文件夹为空'), '空目录应展示空状态提示');

    // 全局搜索跨目录匹配 & 无结果分支
    s.searchQuery = 'nested';
    h.sandbox.render();
    h.flushTimers();
    assert.strictEqual(h.doc.querySelectorAll('#listContainer .file-item').length, 1, '搜索关键字应跨目录命中 nested.txt');

    s.searchQuery = 'definitely_not_found_xyz';
    h.sandbox.render();
    h.flushTimers();
    assert(h.doc.querySelector('#listContainer .no-results'), '无匹配应展示 .no-results');

    // 验证 Apple Finder 边栏筛选与标签联动（含「其他」排除文件夹、计数一致性与子目录切换清空面包屑）
    assert(h.doc.querySelector('.main-shell'), '应存在 .main-shell 分栏外壳');
    assert(h.doc.querySelector('#sidebar'), '应存在 Finder 左侧边栏 #sidebar');
    s.searchQuery = '';
    // 先模拟停留在子目录 v1 中，再点击左侧「其他」与「文档」验证不会残留子目录面包屑且绝不把 vdir 归入其他
    s.currentFolderId = 'v1';
    h.setEntries([
      { id: 'v1', name: '未命名文件夹', kind: 'vdir', size: 0, cipher_path: '', added_at: 1700000001000, parent_id: null, is_deleted: false, tags: [] },
      { id: 'v2', name: '空子目录', kind: 'vdir', size: 0, cipher_path: '', added_at: 1700000002000, parent_id: 'v1', is_deleted: false, tags: [] },
      { id: 'f_nested', name: 'nested.txt', kind: 'file', size: 120, cipher_path: 'fn.enc', added_at: 1700000003000, parent_id: 'v1', is_deleted: false, tags: ['关键'] },
      { id: 'f_zip', name: 'bundle.zip', kind: 'file', size: 200, cipher_path: 'fz.enc', added_at: 1700000003500, parent_id: 'v1', is_deleted: false, tags: [] },
      { id: 'f_ext', name: 'ext.vsix', kind: 'file', size: 300, cipher_path: 'fe.enc', added_at: 1700000003800, parent_id: 'v1', is_deleted: false, tags: [] },
      { id: 'd1', name: 'trash_item.txt', kind: 'file', size: 80, cipher_path: 'd1.enc', added_at: 1700000004000, deleted_at: 1700000005000, parent_id: null, is_deleted: true, tags: [] },
    ]);
    h.sandbox.render();
    h.flushTimers();
    const allBadge = h.doc.querySelector('#sidebar .sidebar-item[data-filter-type="all"] .sidebar-item-badge');
    const docBadge = h.doc.querySelector('#sidebar .sidebar-item[data-filter-type="document"] .sidebar-item-badge');
    const otherBadge = h.doc.querySelector('#sidebar .sidebar-item[data-filter-type="other"] .sidebar-item-badge');
    assert.strictEqual(allBadge.textContent, '3', '全部文件徽章应只统计 3 个真实文件，等于各子分类数量之和，不把虚拟文件夹算入');
    assert.strictEqual(docBadge.textContent, '1', '文档徽章应为 1');
    assert.strictEqual(otherBadge.textContent, '2', '其他徽章应为 2（绝不把 vdir 文件夹归入其他）');
    assert(h.doc.querySelector('.status-bar').textContent.includes('全库共 3 个文件 · 2 个文件夹'), '底部状态栏应清晰展示全库文件与文件夹明细');

    const otherFilterBtn = h.doc.querySelector('#sidebar .sidebar-item[data-filter-type="other"]');
    otherFilterBtn.click();
    h.flushTimers();
    assert.strictEqual(s.filterType, 'other', '点击其他分类应更新 filterType');
    assert.strictEqual(s.currentFolderId, null, '点击左侧分类筛选应重置当前子目录指针，避免顶栏与面包屑显示残留文件夹');
    assert.strictEqual(h.doc.querySelector('.breadcrumb-bar').style.display, 'none', '跨目录分类筛选态应隐藏子目录面包屑');
    const otherRows = h.doc.querySelectorAll('#listContainer .file-item');
    assert.strictEqual(otherRows.length, 2, '其他分类结果应只包含 bundle.zip 与 ext.vsix，不包含 vdir 文件夹');
    assert(otherRows.every(r => r.dataset.id !== 'v1' && r.dataset.id !== 'v2'), '其他分类绝不能混入任何虚拟文件夹');

    const docFilterBtn = h.doc.querySelector('#sidebar .sidebar-item[data-filter-type="document"]');
    assert(docFilterBtn, '边栏应渲染文档分类过滤项');
    docFilterBtn.click();
    h.flushTimers();
    assert.strictEqual(s.filterType, 'document', '点击边栏文档分类应更新 filterType');
    assert.strictEqual(h.doc.querySelectorAll('#listContainer .file-item').length, 1, '筛选文档后应命中 nested.txt');

    const tagBtn = h.doc.querySelector('#sidebar .sidebar-item[data-filter-tag="关键"]');
    assert(tagBtn, '边栏应渲染自定义标签 #关键');
    tagBtn.click();
    h.flushTimers();
    assert.strictEqual(s.filterTag, '关键', '点击标签应激活 filterTag');
    assert.strictEqual(h.doc.querySelectorAll('#listContainer .file-item').length, 1, '按标签筛选应命中 nested.txt');

    // 通过边栏切到回收站（含内容与空回收站分支 —— 曾因漏定义 isTrash 导致列表空白）
    const sidebarTrashBtn = h.doc.querySelector('#sidebar .sidebar-item[data-tab="trash"]');
    assert(sidebarTrashBtn, '边栏底部应存在回收站入口');
    sidebarTrashBtn.click();
    h.flushTimers();
    assert.strictEqual(s.currentTab, 'trash', '点击边栏回收站应切换到 trash');
    assert.strictEqual(h.doc.querySelectorAll('#listContainer .file-item').length, 1, '非空回收站应渲染 d1');

    h.setEntries([]);
    h.sandbox.render();
    h.flushTimers();
    assert(h.doc.querySelector('#listContainer .empty-state').textContent.includes('回收站为空'), '空回收站应展示空状态');
    console.log('✅ Test 4: Finder 边栏筛选、多级虚拟目录、面包屑、空态、搜索及回收站切换回归正常');
  }

  // ---- Test 5: 虚拟文件夹创建/移动弹窗与上下文菜单权限控制 ----
  {
    const h = await createHarness();
    const s = h.state;
    s.currentVault = { id: 'default', name: '默认保险箱', exists: true, is_unlocked: true };
    s.vaults = [s.currentVault];
    s.screen = 'main';
    s.currentFolderId = 'v1';

    h.setEntries([
      { id: 'v1', name: '主目录', kind: 'vdir', size: 0, cipher_path: '', added_at: 1, parent_id: null, is_deleted: false, tags: [] },
      { id: 'v_child', name: '不能成为自己子目标的子目录', kind: 'vdir', size: 0, cipher_path: '', added_at: 2, parent_id: 'v1', is_deleted: false, tags: [] },
      { id: 'v_other', name: '有效目标目录', kind: 'vdir', size: 0, cipher_path: '', added_at: 3, parent_id: null, is_deleted: false, tags: [] },
      { id: 'f1', name: 'secret.txt', kind: 'file', size: 10, cipher_path: 'x.enc', added_at: 4, parent_id: 'v1', is_deleted: false, tags: [] },
    ]);
    h.setInvokeHandler(async (cmd, args) => {
      if (cmd === 'create_virtual_folder') {
        return { id: 'v_new', name: args.name, kind: 'vdir', size: 0, cipher_path: '', added_at: 5, parent_id: args.parentId, is_deleted: false, tags: [] };
      }
      if (cmd === 'move_entries_to_folder') return null;
      return undefined;
    });

    // 新建文件夹弹窗
    h.sandbox.showCreateFolderModal();
    h.flushTimers();
    const input = h.doc.querySelector('#modalOverlay input.form-input');
    input.value = '发票归档';
    const btns = h.doc.querySelectorAll('#modalOverlay button');
    btns[btns.length - 1].click();
    await new Promise(r => setTimeout(r, 15));
    const createCall = h.ipcCalls.find(c => c.cmd === 'create_virtual_folder');
    assert(createCall && createCall.args.parentId === 'v1' && createCall.args.name === '发票归档', '创建文件夹应传递当前目录 parentId');

    // 移动弹窗：移动 v1 时，不能在列表里出现 v_child
    h.sandbox.showMoveFolderModal(['v1']);
    h.flushTimers();
    const moveModalText = h.doc.querySelector('#modalOverlay').textContent;
    assert(!moveModalText.includes('不能成为自己子目标的子目录'), '移动弹窗必须过滤被移动文件夹的后代节点');
    assert(moveModalText.includes('有效目标目录'), '移动弹窗应列出可选的外部文件夹');
    h.sandbox.closeModal();

    // 上下文菜单对 vdir 隐藏 open/edit/preview
    s.contextMenuTargetId = 'v1';
    h.sandbox.showContextMenu(100, 100);
    const ctxPreview = h.doc.querySelector('#contextMenu [data-action="preview"]');
    const ctxMove = h.doc.querySelector('#contextMenu [data-action="move"]');
    assert.strictEqual(ctxPreview.style.display, 'none', 'vdir 上下文菜单应隐藏无痕预览');
    assert.strictEqual(ctxMove.style.display, '', 'vdir 上下文菜单应保留移动到文件夹');

    // addFilesByPaths 应写入当前所在目录且进度浮窗能自愈关闭
    await h.sandbox.addFilesByPaths(['/tmp/a.txt']);
    const addCall = h.ipcCalls.find(c => c.cmd === 'add_files');
    assert(addCall && addCall.args.parentId === 'v1' && addCall.args.expandDirs === true, '导入文件应传当前目录 ID 与目录展开标记');
    console.log('✅ Test 5: 建目录/移动弹窗、上下文菜单显隐与当前目录导入正常');
  }

  // ---- Test 6: 预览左右切换、图片缩放/旋转与清理监听 ----
  {
    const h = await createHarness();
    const s = h.state;
    s.currentVault = { id: 'default', name: '默认保险箱', exists: true, is_unlocked: true };
    s.vaults = [s.currentVault];
    s.screen = 'main';
    s.currentFolderId = null;

    h.setEntries([
      { id: 'v1', name: '相册目录', kind: 'vdir', size: 0, cipher_path: '', added_at: 1, parent_id: null, is_deleted: false, tags: [] },
      { id: 'p1', name: 'one.jpg', kind: 'file', size: 100, cipher_path: '1.enc', added_at: 3, parent_id: null, is_deleted: false, tags: [] },
      { id: 'p2', name: 'two.jpg', kind: 'file', size: 200, cipher_path: '2.enc', added_at: 2, parent_id: null, is_deleted: false, tags: [] },
    ]);
    h.sandbox.applyFilterAndSort();
    // filteredEntries 中应排除 vdir，按顺序为 p1, p2
    await h.sandbox.previewOrOpenEntry(s.entries[1]);
    h.flushTimers();

    const counter = h.doc.querySelector('#modalOverlay .preview-counter');
    assert(counter && counter.textContent === '1 / 2', '预览头部计数器应跳过目录并显示 1 / 2');

    // 缩放与旋转
    const zoomInBtn = h.doc.querySelectorAll('#modalOverlay button').find(b => b.title === '放大 (+)');
    const rotBtn = h.doc.querySelectorAll('#modalOverlay button').find(b => b.title.includes('顺时针旋转'));
    assert(zoomInBtn && rotBtn, '图片预览应展示缩放与旋转控件');
    zoomInBtn.click();
    rotBtn.click();
    const imgEl = h.doc.querySelector('#modalOverlay .preview-img');
    assert(imgEl.style.transform.includes('scale(1.25)') && imgEl.style.transform.includes('rotate(90deg)'), '图片缩放旋转 transform 应生效');

    // 按方向右箭头切换到下一张
    h.doc.dispatchEvent({ type: 'keydown', key: 'ArrowRight', target: h.doc.body, preventDefault() {} });
    await new Promise(r => setTimeout(r, 15));
    assert.strictEqual(h.doc.querySelector('#modalOverlay .preview-counter').textContent, '2 / 2', '按右方向键应切换到第 2 张');
    assert.strictEqual(h.doc.querySelector('#modalOverlay .preview-title').textContent, 'two.jpg', '切换后标题应更新为 two.jpg');

    // 关闭弹窗清理监听
    assert.strictEqual(typeof s.previewCleanup, 'function', '打开预览时应注册 previewCleanup');
    h.sandbox.closeModal();
    assert.strictEqual(s.previewCleanup, null, '关闭预览模态框必须注销键盘监听并清理 previewCleanup');
    console.log('✅ Test 6: 预览左右切换、图片缩放旋转及清理监听正常');
  }

  // ---- Test 7: 流式视频预览、CSV表格预览、结构化隐私卡片、体检/查重/跨库迁移/备份/审计面板 ----
  {
    const h = await createHarness();
    const s = h.state;
    s.currentVault = { id: 'default', name: '默认保险箱', exists: true, is_unlocked: true };
    s.vaults = [
      s.currentVault,
      { id: 'vault2', name: '隐私备份库', exists: true, is_unlocked: false }
    ];
    s.screen = 'main';
    s.currentFolderId = null;

    h.setEntries([
      { id: 'vid1', name: 'clip.mp4', kind: 'file', size: 1024 * 1024 * 80, cipher_path: 'v.enc', added_at: 10, parent_id: null, is_deleted: false, tags: [] },
      { id: 'csv1', name: 'ledger.csv', kind: 'file', size: 120, cipher_path: 'c.enc', added_at: 9, parent_id: null, is_deleted: false, tags: [] },
      { id: 'jpg1', name: 'pic.jpg', kind: 'file', size: 1000, cipher_path: 'j.enc', added_at: 8, parent_id: null, is_deleted: false, tags: [] },
      { id: 'md1', name: 'readme.md', kind: 'file', size: 90, cipher_path: 'm.enc', added_at: 7, parent_id: null, is_deleted: false, tags: [] },
    ]);
    h.sandbox.applyFilterAndSort();

    h.setInvokeHandler(async (cmd, args) => {
      if (cmd === 'audit_vault_integrity') {
        return { checked_at: 100, total_entries: 4, healthy_entries: 4, missing_thumb_count: 1, issues: [], orphan_files: ['junk.bin'], orphan_bytes: 512 };
      }
      if (cmd === 'analyze_vault_storage') {
        return { total_entries: 4, total_bytes: 8000, categories: [{ category: '图片', count: 1, bytes: 1000 }], top_largest: [s.entries[0]], duplicate_groups: [], total_duplicate_wasted_bytes: 0 };
      }
      if (cmd === 'get_backup_config') {
        return { target_dir: '/tmp/zk_bak', auto_enabled: true, last_backup_at: 1700000000000 };
      }
      if (cmd === 'restore_zero_knowledge_backup') {
        return { id: 'restored_zk', name: '镜像恢复库', exists: true, is_unlocked: false, has_saved_password: false };
      }
      if (cmd === 'list_audit_logs') {
        return [{ id: 'a1', timestamp: 1700000000000, event: 'unlock_failed', severity: 'alert', detail: '模拟异常尝试告警' }];
      }
      if (cmd === 'read_note') {
        return JSON.stringify({ __fl_card_v1: true, template: 'bank', fields: [{ label: '卡号', value: '62220000', secret: true }] });
      }
      if (cmd === 'move_entries_between_vaults') return 1;
      return undefined;
    });

    // 1. 流式视频预览（使用 stream_url 而非 base64）
    await h.sandbox.previewOrOpenEntry(s.entries[0]);
    h.flushTimers();
    const vidEl = h.doc.querySelector('#modalOverlay video');
    assert(vidEl && vidEl.src.startsWith('http://127.0.0.1:'), '视频预览应挂载一次性本地流式 URL');
    h.sandbox.closeModal();

    // 2. CSV 表格化与原文切换预览 + Markdown 富文本排版预览
    await h.sandbox.previewOrOpenEntry(s.entries[1]);
    h.flushTimers();
    assert(h.doc.querySelector('#modalOverlay .preview-table'), 'CSV 文件应渲染为交互式表格');
    const csvToggleBtn = h.doc.querySelectorAll('#modalOverlay button').find(b => b.textContent.includes('CSV 原文'));
    assert(csvToggleBtn, 'CSV 预览应提供表格/原文切换按钮');
    csvToggleBtn.click();
    h.sandbox.closeModal();

    await h.sandbox.previewOrOpenEntry(s.entries[3]);
    h.flushTimers();
    const mdNode = h.doc.querySelector('#modalOverlay .preview-md');
    assert(mdNode && mdNode.textContent.includes('Heading'), 'Markdown 文件应渲染富文本排版');
    h.sandbox.closeModal();

    // 3. 结构化隐私卡片编辑弹窗（openNoteModal 兼容 JSON 卡片）
    h.sandbox.openNoteModal({ id: 'n_card', kind: 'note', name: '银行卡.note' });
    await new Promise(r => setTimeout(r, 15));
    assert(h.doc.querySelectorAll('.card-field-row').length === 1, '结构化卡片应解析出字段行');
    const noteOverlays = h.doc.querySelectorAll('.modal-overlay');
    noteOverlays.forEach(o => o.remove());

    // 4. 体检、空间查重、跨库迁移、密文备份、审计日志弹窗均能正常打开与渲染
    await h.sandbox.showHealthCheckModal();
    assert(h.doc.querySelector('#modalOverlay').textContent.includes('孤立碎片'), '体检弹窗应渲染孤立碎片统计');
    h.sandbox.closeModal();

    await h.sandbox.showStorageAnalysisModal();
    assert(h.doc.querySelector('#modalOverlay').textContent.includes('空间占用分析'), '空间分析弹窗应正常渲染');
    h.sandbox.closeModal();

    h.sandbox.showCrossVaultMoveModal(['jpg1']);
    assert(h.doc.querySelector('#modalOverlay').textContent.includes('跨保险箱零明文迁移'), '跨库迁移弹窗应正常渲染');
    h.sandbox.closeModal();

    await h.sandbox.showZeroKnowledgeBackupModal();
    assert(h.doc.querySelector('#modalOverlay').textContent.includes('密文增量自动备份'), '密文备份弹窗应正常渲染');
    h.sandbox.closeModal();

    await h.sandbox.showAuditLogsModal();
    assert(h.doc.querySelector('#modalOverlay').textContent.includes('模拟异常尝试告警'), '审计日志弹窗应展示告警内容');
    h.sandbox.closeModal();

    // 5. strip-exif 上下文菜单仅在 jpg/png 条目展示
    s.contextMenuTargetId = 'jpg1';
    h.sandbox.showContextMenu(10, 10);
    assert.strictEqual(h.doc.querySelector('#contextMenu [data-action="strip-exif"]').style.display, '', 'JPG 上下文菜单应展示 EXIF 剥离');
    s.contextMenuTargetId = 'csv1';
    h.sandbox.showContextMenu(10, 10);
    assert.strictEqual(h.doc.querySelector('#contextMenu [data-action="strip-exif"]').style.display, 'none', '非图片应隐藏 EXIF 剥离');

    // 6. 从加密备份目录恢复
    await h.sandbox.restoreZeroKnowledgeBackupAction('/tmp/zk_bak');
    assert(h.ipcCalls.some(c => c.cmd === 'restore_zero_knowledge_backup' && c.args.sourceDir === '/tmp/zk_bak'), '加密备份目录恢复应调用正确命令');

    console.log('✅ Test 7: 流式视频/CSV/Markdown预览、隐私卡片、体检/去重/跨库迁移/备份恢复/审计弹窗全部正常');
  }

  // ---- Test 8: Finder快捷键(Space快速预览/方向键/大小写Cmd+A)、批量标签与自毁、压缩统计、备份校验与安全投递箱 ----
  {
    const h = await createHarness();
    const s = h.state;
    s.currentVault = { id: 'default', name: '默认保险箱', exists: true, is_unlocked: true };
    s.vaults = [s.currentVault];
    s.screen = 'main';
    s.currentFolderId = null;
    s.viewMode = 'grid';

    h.setEntries([
      { id: 'v_auto', name: '自动收集箱', kind: 'vdir', size: 0, cipher_path: '', added_at: 20, parent_id: null, is_deleted: false, tags: [] },
      { id: 'f1', name: 'alpha.txt', kind: 'file', size: 50000, cipher_path: 'a.enc', added_at: 19, parent_id: null, is_deleted: false, tags: [] },
      { id: 'f2', name: 'beta.txt', kind: 'file', size: 50000, cipher_path: 'b.enc', added_at: 18, parent_id: null, is_deleted: false, tags: [] },
      { id: 'f3', name: 'gamma.jpg', kind: 'file', size: 20000, cipher_path: 'c.enc', added_at: 17, parent_id: null, is_deleted: false, tags: [] },
    ]);

    h.setInvokeHandler(async (cmd, args) => {
      if (cmd === 'read_entry_preview') {
        return { kind: 'text', name: 'alpha.txt', text_content: 'QUICK_LOOK_CONTENT' };
      }
      if (cmd === 'set_entries_tags') return [];
      if (cmd === 'set_entries_expiration') return [];
      if (cmd === 'analyze_vault_storage') {
        return {
          total_entries: 3,
          total_bytes: 120000,
          total_disk_bytes: 24000,
          categories: [{ category: '文档', count: 2, bytes: 100000 }],
          top_largest: [s.entries[1]],
          duplicate_groups: [],
          total_duplicate_wasted_bytes: 0
        };
      }
      if (cmd === 'get_backup_config') {
        return { target_dir: '/tmp/zk_bak', auto_enabled: true, last_backup_at: 1700000000000 };
      }
      if (cmd === 'verify_zero_knowledge_backup') {
        return {
          valid: true,
          target_dir: '/tmp/zk_bak/FileLocker_Backup_default',
          checked_blobs: 3,
          ok_blobs: 3,
          missing_blobs: 0,
          corrupted_blobs: 0,
          missing_thumbs: 0,
          corrupted_thumbs: 0,
          orphan_blobs: 1,
          pending_sync_count: 0,
          errors: [],
          verified_at: 1700000005000
        };
      }
      if (cmd === 'get_watch_folder_config') {
        return {
          enabled: false,
          folder_path: '/tmp/dropbox_hot',
          target_folder_id: 'v_auto',
          last_scan_at: null,
          is_duress_mode: false,
          folder_exists: true
        };
      }
      if (cmd === 'set_watch_folder_config') {
        return {
          enabled: args.enabled,
          folder_path: args.folderPath,
          target_folder_id: args.targetFolderId,
          last_scan_at: null,
          is_duress_mode: false,
          folder_exists: true
        };
      }
      if (cmd === 'scan_watch_folder_now') {
        return {
          scanned_files: 2,
          imported_count: 1,
          skipped_unstable: 0,
          skipped_ignored: 1,
          errors: [],
          imported_names: ['dropped.txt'],
          scanned_at: 1700000009000
        };
      }
      return undefined;
    });

    h.sandbox.render();

    // 1. 方向键选择导航 + Space 内存快速预览 (不调用 open_entry) + 再次按 Space 关闭
    h.doc.dispatchEvent({ type: 'keydown', key: 'ArrowRight', target: h.doc.body, preventDefault() {} });
    assert.strictEqual(s.selectedIds.size, 1, '未选中时按方向键应选中第 1 项');
    const firstId = Array.from(s.selectedIds)[0];
    assert.strictEqual(firstId, 'v_auto');

    h.doc.dispatchEvent({ type: 'keydown', key: 'ArrowRight', target: h.doc.body, preventDefault() {} });
    assert.strictEqual(Array.from(s.selectedIds)[0], 'f1', '再次按 ArrowRight 应移动到下一个条目 f1');

    h.doc.dispatchEvent({ type: 'keydown', key: ' ', target: h.doc.body, preventDefault() {} });
    await new Promise(r => setTimeout(r, 20));
    h.flushTimers();
    assert(h.ipcCalls.some(c => c.cmd === 'read_entry_preview' && c.args.id === 'f1'), '按 Space 应触发 0 磁盘 Quick Look 预览而非 open_entry');
    assert(!h.ipcCalls.some(c => c.cmd === 'open_entry'), '按 Space 不应落盘调用外部 open_entry');
    assert.strictEqual(s.modalOpen, true, '按 Space 后应打开预览窗');

    h.doc.dispatchEvent({ type: 'keydown', key: ' ', target: h.doc.body, preventDefault() {} });
    assert.strictEqual(s.modalOpen, false, '预览打开后再次按 Space 应关闭 Quick Look');

    // 2. 大写 Cmd+A (CapsLock) 全选 + 批量标签 & 批量自毁动作栏按钮
    h.doc.dispatchEvent({ type: 'keydown', key: 'A', metaKey: true, target: h.doc.body, preventDefault() {} });
    assert.strictEqual(s.selectedIds.size, 4, 'Cmd+A(含大写) 应全选当前视图条目');
    const actionBtns = h.doc.querySelectorAll('.action-bar button');
    const bulkTagBtn = actionBtns.find(b => b.textContent.includes('批量标签'));
    const bulkExpBtn = actionBtns.find(b => b.textContent.includes('设自毁'));
    assert(bulkTagBtn && bulkExpBtn, '多选操作栏应展示「批量标签…」与「设自毁…」按钮');

    bulkTagBtn.click();
    await new Promise(r => setTimeout(r, 15));
    const tagInput = h.doc.querySelector('#modalOverlay input');
    assert(tagInput, '应打开批量标签弹窗');
    tagInput.value = '高敏核心';
    const saveTagBtn = h.doc.querySelectorAll('#modalOverlay button').find(b => b.textContent === '保存');
    saveTagBtn.click();
    await new Promise(r => setTimeout(r, 15));
    const bulkTagCall = h.ipcCalls.find(c => c.cmd === 'set_entries_tags');
    assert(bulkTagCall && bulkTagCall.args.ids.length === 4 && bulkTagCall.args.tags.includes('高敏核心') && bulkTagCall.args.merge === true, '批量标签应调用 set_entries_tags 并保留合并标记');

    bulkExpBtn.click();
    const expPreset = h.doc.querySelectorAll('#modalOverlay button').find(b => b.textContent === '24 小时后');
    assert(expPreset, '批量自毁弹窗应提供预设时长选项');
    expPreset.click();
    const expSaveBtn = h.doc.querySelectorAll('#modalOverlay button').find(b => b.textContent === '确认设置');
    expSaveBtn.click();
    await new Promise(r => setTimeout(r, 15));
    const bulkExpCall = h.ipcCalls.find(c => c.cmd === 'set_entries_expiration');
    assert(bulkExpCall && bulkExpCall.args.ids.length === 4 && typeof bulkExpCall.args.expiresAt === 'number', '批量设自毁应调用 set_entries_expiration');

    // 3. 空间分析应展示智能压缩节省比例
    await h.sandbox.showStorageAnalysisModal();
    assert(h.doc.querySelector('#modalOverlay').textContent.includes('压缩节省 80%'), '空间分析应显示实际磁盘占用与压缩节省比例');
    h.sandbox.closeModal();

    // 4. 密文备份弹窗中的「校验完整性」按钮与报告展示
    await h.sandbox.showZeroKnowledgeBackupModal();
    const verifyBtn = h.doc.querySelector('#verifyBackupBtn');
    assert(verifyBtn, '密文备份弹窗应包含校验完整性按钮');
    verifyBtn.click();
    await new Promise(r => setTimeout(r, 15));
    assert(h.doc.querySelector('#backupVerifyReport').textContent.includes('校验通过：3 / 3'), '校验完成后应展示 AES-GCM 数据块验证摘要');
    h.sandbox.closeModal();

    // 5. 安全投递箱（热文件夹）设置与手动扫描
    await h.sandbox.showWatchFolderModal();
    const scanBtn = h.doc.querySelector('#watchScanNowBtn');
    assert(scanBtn, '安全投递箱弹窗应包含立即扫描导入按钮');
    scanBtn.click();
    await new Promise(r => setTimeout(r, 15));
    assert(h.ipcCalls.some(c => c.cmd === 'scan_watch_folder_now'), '点击立即扫描应触发 scan_watch_folder_now');
    assert(h.doc.querySelector('#watchFolderScanStatus').textContent.includes('新加密导入 1 项'), '扫描后应展示导入结果明细');
    h.sandbox.closeModal();

    console.log('✅ Test 8: Finder快捷键、批量标签/自毁、压缩统计、备份完整性校验及安全投递箱 UI 全部正常');
  }

  // ---- Test 9: 全文OCR搜索、星标/最近、Cmd+I详情备注、批量重命名、水印/PDF、视频缩略图、ZIP预览、版本快照、剪贴板入库 ----
  {
    const h = await createHarness();
    const s = h.state;
    s.currentVault = { id: 'default', name: '默认保险箱', exists: true, is_unlocked: true };
    s.vaults = [s.currentVault];
    s.screen = 'main';
    s.currentFolderId = null;

    h.setEntries([
      { id: 'img1', name: 'id_front.jpg', kind: 'file', size: 2048, cipher_path: 'i1.bin', added_at: 100, last_accessed_at: 500, is_starred: true, memo: '身份证正面', indexed_text: '居民身份证 签发机关 北京市公安局', revisions: [{ rev_id: 'r1', cipher_path: 'rev1.bin', size: 1800, saved_at: 90, note: '旧版' }], is_deleted: false, tags: [] },
      { id: 'img2', name: 'id_back.jpg', kind: 'file', size: 2048, cipher_path: 'i2.bin', added_at: 101, last_accessed_at: 200, is_starred: false, memo: null, indexed_text: null, revisions: [], is_deleted: false, tags: [] },
      { id: 'vid1', name: 'clip.mp4', kind: 'file', size: 4096, cipher_path: 'v1.bin', added_at: 102, last_accessed_at: 900, is_starred: false, memo: null, indexed_text: null, revisions: [], is_deleted: false, tags: [] },
      { id: 'zip1', name: 'docs.zip', kind: 'file', size: 1024, cipher_path: 'z1.bin', added_at: 103, last_accessed_at: 100, is_starred: false, memo: null, indexed_text: null, revisions: [], is_deleted: false, tags: [] },
    ]);

    h.setInvokeHandler(async (cmd, args) => {
      if (cmd === 'read_entry_thumbnail') return 'data:image/jpeg;base64,FAKE_VIDEO_THUMB';
      if (cmd === 'set_entry_memo') return s.entries[0];
      if (cmd === 'set_entries_starred') return [s.entries[1]];
      if (cmd === 'batch_rename_entries') return s.entries;
      if (cmd === 'pick_save_path') return '/tmp/exported_output';
      if (cmd === 'export_image_with_watermark') return null;
      if (cmd === 'export_images_as_pdf') return null;
      if (cmd === 'extract_archive_member') return null;
      if (cmd === 'list_entry_revisions') return s.entries[0].revisions;
      if (cmd === 'restore_entry_revision') return s.entries[0];
      if (cmd === 'rebuild_search_index') return { processed: 3, updated: 2, skipped: 1 };
      if (cmd === 'import_from_clipboard') return { kind: 'note', entry: { id: 'clip_note', name: '剪贴板速记.note', kind: 'note', size: 32, cipher_path: 'cn.bin', added_at: 2000, is_deleted: false, tags: ['剪贴板'] } };
      if (cmd === 'read_entry_preview' && args.id === 'zip1') {
        return {
          id: 'zip1',
          name: 'docs.zip',
          kind: 'archive',
          mime_type: 'application/zip',
          size: 1024,
          archive_entries: [
            { path: 'contract/', name: 'contract', size: 0, compressed_size: 0, is_dir: true, modified: '2027-01-01 10:00' },
            { path: 'contract/nda.pdf', name: 'nda.pdf', size: 500, compressed_size: 250, is_dir: false, modified: '2027-01-01 10:00' }
          ]
        };
      }
      return undefined;
    });

    h.sandbox.render();
    h.flushTimers();

    // 1. 全文 & OCR 搜索命中文案展示 (.search-snippet)
    s.searchQuery = '公安局';
    h.sandbox.applyFilterAndSort();
    assert.strictEqual(s.filteredEntries.length, 1);
    assert.strictEqual(s.filteredEntries[0].id, 'img1', '搜索应通过 OCR indexed_text 命中 img1');
    h.sandbox.renderListInto(h.doc.querySelector('#listContainer'));
    assert(h.doc.querySelector('.search-snippet').textContent.includes('公安局'), '列表行应展示匹配正文摘要');
    s.searchQuery = '';

    // 2. 侧边栏星标收藏与最近访问筛选
    h.doc.querySelector('#sidebar .sidebar-item[data-filter-type="starred"]').click();
    assert.strictEqual(s.filterType, 'starred');
    assert.strictEqual(s.filteredEntries.length, 1, '星标收藏视图仅显示已星标条目');

    h.doc.querySelector('#sidebar .sidebar-item[data-filter-type="recents"]').click();
    assert.strictEqual(s.filterType, 'recents');
    assert.strictEqual(s.filteredEntries[0].id, 'vid1', '最近访问应按 last_accessed_at 倒序排列');
    h.doc.querySelector('#sidebar .sidebar-item[data-filter-type="all"]').click();

    // 3. Cmd+I 详情面板与备注保存
    s.selectedIds.add('img1');
    h.doc.dispatchEvent({ type: 'keydown', key: 'i', metaKey: true, target: h.doc.body, preventDefault() {} });
    assert.strictEqual(s.inspectorOpen, true, 'Cmd+I 应展开右侧详情检查器');
    const memoInput = h.doc.querySelector('#inspectorMemoInput');
    assert(memoInput && memoInput.value === '身份证正面', '详情面板应回显条目备注');
    memoInput.value = '更新后的身份证备注';
    h.doc.querySelector('#saveMemoBtn').click();
    await new Promise(r => setTimeout(r, 15));
    assert(h.ipcCalls.some(c => c.cmd === 'set_entry_memo' && c.args.memo === '更新后的身份证备注'), '点击保存备注应调用 set_entry_memo');

    // 4. 网格视图视频缩略图与视频角标
    s.viewMode = 'grid';
    h.sandbox.render();
    h.flushTimers();
    h.mockIntersectionObservers.forEach(obs => obs.triggerAll());
    await new Promise(r => setTimeout(r, 25));
    assert(h.doc.querySelector('.grid-video-badge'), '视频卡片在相册网格中应渲染视频标识并拉取缩略图');
    assert(h.ipcCalls.some(c => c.cmd === 'read_entry_thumbnail' && c.args.id === 'vid1'), '应拉取视频首帧缩略图');

    // 5. 多选批量重命名 + 水印导出 + 合成 PDF
    s.multiSelectMode = true;
    s.selectedIds.clear();
    s.selectedIds.add('img1');
    s.selectedIds.add('img2');
    h.sandbox.render();
    const actBtns = h.doc.querySelectorAll('.action-bar button');
    const renameBatchBtn = actBtns.find(b => b.textContent.includes('批量重命名'));
    const pdfBtn = actBtns.find(b => b.textContent.includes('合成 PDF'));
    assert(renameBatchBtn && pdfBtn, '选中多张图片时操作栏应显示「批量重命名…」和「合成 PDF…」');

    renameBatchBtn.click();
    h.doc.querySelector('#applyBatchRenameBtn').click();
    await new Promise(r => setTimeout(r, 15));
    assert(h.ipcCalls.some(c => c.cmd === 'batch_rename_entries'), '批量重命名确认后应调用 batch_rename_entries');

    pdfBtn.click();
    h.doc.querySelector('#pdfWatermarkInput').value = '仅供办理租房';
    h.doc.querySelector('#confirmPdfExportBtn').click();
    await new Promise(r => setTimeout(r, 20));
    const pdfCall = h.ipcCalls.find(c => c.cmd === 'export_images_as_pdf');
    assert(pdfCall && pdfCall.args.ids.length === 2 && pdfCall.args.watermarkText === '仅供办理租房', '多图合成 PDF 应带上水印与所选图片 ID');

    h.sandbox.showWatermarkExportModal(s.entries[0]);
    h.doc.querySelector('#confirmWatermarkExportBtn').click();
    await new Promise(r => setTimeout(r, 20));
    assert(h.ipcCalls.some(c => c.cmd === 'export_image_with_watermark' && c.args.id === 'img1'), '单图水印导出应调用 export_image_with_watermark');

    // 6. .zip 压缩包目录树内存预览与单文件按需提取
    await h.sandbox.previewOrOpenEntry(s.entries[3]);
    h.flushTimers();
    const tblText = h.doc.querySelector('#modalOverlay .archive-table').textContent;
    assert(tblText.includes('contract/nda.pdf'), 'ZIP 预览应展示内部目录树与文件');
    const extractBtn = h.doc.querySelectorAll('#modalOverlay button').find(b => b.textContent === '提取…');
    extractBtn.click();
    await new Promise(r => setTimeout(r, 20));
    assert(h.ipcCalls.some(c => c.cmd === 'extract_archive_member' && c.args.memberPath === 'contract/nda.pdf'), '点击提取应调用 extract_archive_member');
    h.sandbox.closeModal();

    // 7. 历史版本快照恢复
    await h.sandbox.showRevisionsModal(s.entries[0]);
    const revRestoreBtn = h.doc.querySelectorAll('#modalOverlay button').find(b => b.textContent === '恢复此版');
    assert(revRestoreBtn, '历史版本弹窗应显示恢复按钮');
    revRestoreBtn.click();
    await new Promise(r => setTimeout(r, 15));
    assert(h.ipcCalls.some(c => c.cmd === 'restore_entry_revision' && c.args.revId === 'r1'), '点击恢复应调用 restore_entry_revision');

    // 8. 构建全文/OCR 索引 + 剪贴板导入
    await h.sandbox.rebuildSearchIndexAction();
    assert(h.doc.querySelector('#modalOverlay').textContent.includes('新增可用文本/OCR 索引 2 项'), 'OCR 重建索引弹窗应显示统计结果');
    h.sandbox.closeModal();

    await h.sandbox.importFromClipboardAction();
    assert(h.ipcCalls.some(c => c.cmd === 'import_from_clipboard'), '剪贴板导入应调用 import_from_clipboard');

    console.log('✅ Test 9: OCR全文搜索、星标/最近、详情备注面板、批量重命名、水印PDF、视频缩略图、ZIP目录预览、版本快照与剪贴板导入全部通过');
  }

  // ---- Test 10: 智能视图、边栏目录树、Cmd+K指令面板、图片局部打码与复制、CSV导入、dHash相似图、双语切换 ----
  {
    const h = await createHarness();
    h.setInvokeHandler(async (cmd, args) => {
      if (cmd === 'pick_paths') return ['/tmp/chrome_passwords.csv'];
      if (cmd === 'pick_save_path') return '/tmp/' + ((args && args.defaultName) || 'redacted.jpg');
      if (cmd === 'import_passwords_csv') {
        return { imported_count: 3, skipped_count: 0, format_detected: 'Chrome / Edge CSV' };
      }
      if (cmd === 'copy_entry_to_clipboard') {
        return args && args.id === 'ppt1' ? 'text' : 'image';
      }
      if (cmd === 'export_redacted_image') return null;
      if (cmd === 'move_entries_to_folder' || cmd === 'move_to_trash') return null;
      if (cmd === 'read_entry_preview') {
        if (args.id === 'img1') {
          return {
            kind: 'image',
            name: 'idcard.png',
            mime_type: 'image/png',
            data_base64: 'iVBORw0KGgo=',
            text_content: null,
            stream_url: null,
            archive_entries: null
          };
        }
        return {
          kind: 'text',
          name: 'roadmap.pptx',
          mime_type: 'text/plain',
          data_base64: null,
          text_content: 'Slide 1\nQ4 Security Roadmap',
          stream_url: null,
          archive_entries: null
        };
      }
      if (cmd === 'analyze_vault_storage') {
        const all = h.state.entries;
        return {
          categories: [{ category: '图片', count: 2, bytes: 8192 }],
          duplicate_groups: [],
          similar_image_groups: [{
            size: 4096,
            hash: 'dhash:00ff112233445566',
            entries: [all[2], all[5]]
          }],
          top_largest: [all[3]],
          total_bytes: 15 * 1024 * 1024 + 16384,
          total_disk_bytes: 15 * 1024 * 1024,
          total_entries: 6,
          total_duplicate_wasted_bytes: 0
        };
      }
      return undefined;
    });
    const s = h.state;
    s.currentVault = { id: 'default', name: '默认保险箱', exists: true, is_unlocked: true };
    s.vaults = [s.currentVault];
    s.screen = 'main';
    s.viewMode = 'list';
    s.currentTab = 'files';
    s.currentFolderId = null;

    h.setEntries([
      { id: 'vroot', name: '财务目录', kind: 'vdir', size: 0, cipher_path: '', added_at: 1700000001000, parent_id: null, is_deleted: false, tags: [] },
      { id: 'vchild', name: '发票归档', kind: 'vdir', size: 0, cipher_path: '', added_at: 1700000002000, parent_id: 'vroot', is_deleted: false, tags: [] },
      { id: 'img1', name: 'idcard.png', kind: 'file', size: 4096, cipher_path: 'i1.enc', added_at: 1700000003000, parent_id: null, is_deleted: false, tags: ['证件'] },
      { id: 'big1', name: '4k_backup.mov', kind: 'file', size: 15 * 1024 * 1024, cipher_path: 'b1.enc', added_at: 1700000004000, parent_id: null, is_deleted: false, tags: [], expires_at: Date.now() + 86400000 },
      { id: 'ppt1', name: 'roadmap.pptx', kind: 'file', size: 8192, cipher_path: 'p1.enc', added_at: 1700000005000, parent_id: 'vchild', is_deleted: false, tags: [], indexed_text: 'Q4 Security Roadmap' },
      { id: 'img_sim2', name: 'idcard_shot2.png', kind: 'file', size: 4096, cipher_path: 'i2.enc', added_at: 1700000006000, parent_id: null, is_deleted: false, tags: ['证件'] }
    ]);

    h.sandbox.render();
    h.flushTimers();

    // 1. 智能整理视图 (未打标签 / 大文件 / 即将自毁)
    h.doc.querySelector('#sidebar .sidebar-item[data-filter-type="untagged"]').click();
    assert.strictEqual(s.filteredEntries.length, 2, '未打标签视图应包含 big1 与 ppt1');
    h.doc.querySelector('#sidebar .sidebar-item[data-filter-type="large"]').click();
    assert.strictEqual(s.filteredEntries.length, 1, '大文件视图应仅过滤出 >10MB 的 big1');
    assert.strictEqual(s.filteredEntries[0].id, 'big1');
    h.doc.querySelector('#sidebar .sidebar-item[data-filter-type="expiring"]').click();
    assert.strictEqual(s.filteredEntries[0].id, 'big1', '即将自毁视图应包含设置过 expires_at 的条目');

    // 2. 边栏可折叠虚拟文件夹树 + 拖拽移入
    h.doc.querySelector('#sidebar .sidebar-item[data-filter-type="all"]').click();
    const vrootRow = h.doc.querySelector('#sidebar .sidebar-tree-row[data-folder-id="vroot"]');
    assert(vrootRow, '边栏文件夹树应渲染顶层目录 vroot');
    assert(!h.doc.querySelector('#sidebar .sidebar-tree-row[data-folder-id="vchild"]'), '未展开时子目录 vchild 应处于折叠隐藏态');
    vrootRow.querySelector('.sidebar-tree-toggle').click();
    const vchildRow = h.doc.querySelector('#sidebar .sidebar-tree-row[data-folder-id="vchild"]');
    assert(vchildRow, '点击展开箭头后应显示子目录 vchild');
    vchildRow.querySelector('.sidebar-tree-btn').click();
    assert.strictEqual(s.currentFolderId, 'vchild', '点击边栏目录节点应切换到该文件夹视图');
    assert.strictEqual(s.filteredEntries[0].id, 'ppt1');

    s.internalDragging = true;
    const vrootAfter = h.doc.querySelector('#sidebar .sidebar-tree-row[data-folder-id="vroot"]');
    vrootAfter.dispatchEvent({ type: 'dragover', preventDefault() {} });
    assert(vrootAfter.classList.contains('drag-target'), '拖拽悬停到边栏文件夹应显示高亮目标样式');
    vrootAfter.dispatchEvent({
      type: 'drop',
      preventDefault() {},
      stopPropagation() {},
      dataTransfer: { getData: () => 'big1' }
    });
    await new Promise(r => setTimeout(r, 15));
    assert(h.ipcCalls.some(c => c.cmd === 'move_entries_to_folder' && c.args.ids[0] === 'big1' && c.args.targetParentId === 'vroot'), '拖拽释放到边栏文件夹应移动文件');
    s.internalDragging = false;

    // 3. Cmd+K Spotlight 全局指令面板 & CSV 密码批量导入
    h.doc.dispatchEvent({ type: 'keydown', key: 'k', metaKey: true, target: h.doc.body, preventDefault() {} });
    assert(h.doc.querySelector('#cmdkModal'), 'Cmd+K 应弹出全局指令面板');
    const cmdkInput = h.doc.querySelector('#cmdkInput');
    cmdkInput.value = 'roadmap';
    cmdkInput.dispatchEvent({ type: 'input', target: cmdkInput });
    assert(h.doc.querySelector('#cmdkList').textContent.includes('roadmap.pptx'), '指令面板搜索应命中 pptx 条目');
    cmdkInput.value = 'csv';
    cmdkInput.dispatchEvent({ type: 'input', target: cmdkInput });
    const csvCmdItem = h.doc.querySelector('#cmdkList [data-cmdk-id="act-csv"]');
    assert(csvCmdItem, '指令面板搜索 csv 应匹配导入动作');
    csvCmdItem.click();
    assert(h.doc.querySelector('#csvImportModal'), '点击指令面板导入项应弹出 CSV 导入弹窗');
    h.doc.querySelector('#pickCsvFileBtn').click();
    await new Promise(r => setTimeout(r, 15));
    assert(h.doc.querySelector('#csvPickedPathLabel').textContent.includes('chrome_passwords.csv'), '选择 CSV 后应显示文件路径');
    h.doc.querySelector('#confirmCsvImportBtn').click();
    await new Promise(r => setTimeout(r, 20));
    assert(h.ipcCalls.some(c => c.cmd === 'import_passwords_csv' && c.args.csvPath === '/tmp/chrome_passwords.csv'), '确认导入应调用 import_passwords_csv');

    // 4. 预览直接复制与交互式局部隐私打码 (mosaic + solid)
    await h.sandbox.previewOrOpenEntry(s.entries[2]);
    h.doc.querySelector('#previewCopyBtn').click();
    await new Promise(r => setTimeout(r, 15));
    assert(h.ipcCalls.some(c => c.cmd === 'copy_entry_to_clipboard' && c.args.id === 'img1' && !c.args.rects), '预览复制应调用 copy_entry_to_clipboard');

    h.doc.querySelector('#previewRedactBtn').click();
    const redactToolbar = h.doc.querySelector('#redactToolbar');
    const redactOverlay = h.doc.querySelector('#redactOverlay');
    assert(redactToolbar.classList.contains('visible'), '点击局部打码应展开打码工具条');
    redactOverlay.dispatchEvent({ type: 'mousedown', clientX: 40, clientY: 30, preventDefault() {} });
    redactOverlay.dispatchEvent({ type: 'mousemove', clientX: 160, clientY: 120 });
    redactOverlay.dispatchEvent({ type: 'mouseup', clientX: 160, clientY: 120 });
    assert.strictEqual(redactOverlay.querySelectorAll('.redact-rect-box').length, 1, '拖动框选后应在浮层上渲染 1 个打码选区');

    h.doc.querySelector('#redactCopyBtn').click();
    await new Promise(r => setTimeout(r, 15));
    const redactCopyCall = h.ipcCalls.find(c => c.cmd === 'copy_entry_to_clipboard' && Array.isArray(c.args.rects) && c.args.rects.length === 1);
    assert(redactCopyCall && redactCopyCall.args.mode === 'mosaic', '复制打码图应携带选区数组与默认马赛克模式');

    const solidModeBtn = Array.from(redactToolbar.querySelectorAll('button')).find(b => b.textContent === '纯黑遮挡');
    solidModeBtn.click();
    h.doc.querySelector('#redactExportBtn').click();
    await new Promise(r => setTimeout(r, 20));
    const exportRedactCall = h.ipcCalls.find(c => c.cmd === 'export_redacted_image');
    assert(exportRedactCall && exportRedactCall.args.mode === 'solid' && exportRedactCall.args.rects.length === 1, '切换纯黑遮挡导出应携带 solid 模式和框选矩形');
    h.sandbox.closeModal();

    // 5. 存储分析相似图片簇展示与一键移入回收站
    await h.sandbox.showStorageAnalysisModal();
    const storageText = h.doc.querySelector('#modalOverlay').textContent;
    assert(storageText.includes('发现 1 组视觉相似图片'), '空间分析弹窗应展示感知哈希相似图分组');
    h.doc.querySelector('#cleanRedundantBtn').click();
    await new Promise(r => setTimeout(r, 15));
    assert(h.ipcCalls.some(c => c.cmd === 'move_to_trash' && c.args.ids.includes('img_sim2')), '点击清理冗余应将相似照片移入回收站');

    // 6. 中英文双语界面切换 (#gearMenu toggle-lang)
    const langMenuBtn = h.doc.querySelector('#gearMenu [data-action="toggle-lang"]');
    h.doc.dispatchEvent({ type: 'click', target: langMenuBtn, preventDefault() {}, stopPropagation() {} });
    h.flushTimers();
    assert.strictEqual(s.lang, 'en', '点击切换语言应更新 state.lang 为 en');
    assert(h.doc.querySelector('#sidebar').textContent.includes('Smart Views') && h.doc.querySelector('#sidebar').textContent.includes('Folders'), '切换英文后边栏导航应实时翻译为英文');
    h.doc.dispatchEvent({ type: 'click', target: langMenuBtn, preventDefault() {}, stopPropagation() {} });
    h.flushTimers();
    assert.strictEqual(s.lang, 'zh-CN', '再次点击应恢复为简体中文');
    assert(h.doc.querySelector('#sidebar').textContent.includes('智能整理'), '恢复简体中文后边栏应重新显示中文标签');

    console.log('✅ Test 10: 智能视图、边栏目录树、Cmd+K指令面板、图片局部打码与复制、CSV导入、dHash相似图及双语切换全部通过');
  }

  // ---- Test 11: TOTP动态口令、快速取用浮窗、口令安全体检、到期提醒、证件A4拼图与PDF水印、自解密HTML、Shamir分片恢复 ----
  {
    const h = await createHarness();
    const soonRemindAt = Date.now() + 5 * 86400 * 1000;
    h.setInvokeHandler(async (cmd, args) => {
      if (cmd === 'pick_save_path') return '/tmp/' + ((args && args.defaultName) || 'export.out');
      if (cmd === 'quick_access_cards') {
        return [{
          id: 'card1',
          name: 'GitHub账号',
          is_starred: true,
          updated_at: Date.now(),
          template: 'account',
          fields: [
            { index: 0, label: '账号', secret: false, preview: 'alice@example.com', is_totp: false },
            { index: 1, label: '登录密码', secret: true, preview: '••••••••', is_totp: false },
            { index: 2, label: 'TOTP 动态密钥', secret: true, preview: '••••••••', is_totp: true }
          ]
        }];
      }
      if (cmd === 'compute_entry_totp' || cmd === 'generate_totp_code') {
        return { code: '287082', remaining_secs: 19, period: 30, digits: 6, issuer: null, account: null };
      }
      if (cmd === 'copy_quick_access_field') return 'TOTP 动态密钥 动态验证码';
      if (cmd === 'copy_sensitive_text') return null;
      if (cmd === 'audit_password_health') {
        return {
          scanned_cards: 2,
          healthy_cards: 0,
          weak_count: 1,
          reused_groups: 1,
          old_count: 1,
          issues: [
            { entry_id: 'card1', entry_name: 'GitHub账号', issue_type: 'weak', severity: 'high', detail: '口令过短' },
            { entry_id: 'card1', entry_name: 'GitHub账号', issue_type: 'reused', severity: 'high', detail: '与 2 处卡片共用口令' }
          ]
        };
      }
      if (cmd === 'read_note') {
        return JSON.stringify({
          __fl_card_v1: true,
          template: 'account',
          fields: [
            { label: '登录账号', value: 'alice@example.com', secret: false },
            { label: 'TOTP 动态密钥', value: 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ', secret: true }
          ]
        });
      }
      if (cmd === 'set_entry_reminder') {
        const idx = h.state.entries.findIndex(e => e.id === args.id);
        if (idx !== -1) {
          h.state.entries[idx] = {
            ...h.state.entries[idx],
            remind_at: args.remindAt,
            remind_days_before: args.daysBefore,
            remind_note: args.remindNote
          };
        }
        return h.state.entries[idx] || null;
      }
      if (cmd === 'export_id_card_a4_collage' || cmd === 'export_pdf_with_watermark' || cmd === 'export_self_decrypting_html') {
        return null;
      }
      if (cmd === 'generate_recovery_shards') {
        return {
          threshold: args.threshold || 2,
          total: args.total || 3,
          shards: [
            'FLSHARD1-2O3-1-AAAAAA-BBBBBB',
            'FLSHARD1-2O3-2-CCCCCC-DDDDDD',
            'FLSHARD1-2O3-3-EEEEEE-FFFFFF'
          ]
        };
      }
      if (cmd === 'recover_password_with_shards') return 'NEW-REC-CODE-2027-XXXX';
      return undefined;
    });

    const s = h.state;
    s.currentVault = { id: 'default', name: '默认保险箱', exists: true, is_unlocked: true };
    s.vaults = [s.currentVault];
    s.screen = 'main';
    s.viewMode = 'list';
    s.currentTab = 'files';
    s.currentFolderId = null;
    s.reminderBannerDismissed = false;

    h.setEntries([
      { id: 'card1', name: 'GitHub账号.note', kind: 'note', size: 220, cipher_path: 'c1.enc', added_at: 1700000001000, parent_id: null, is_deleted: false, tags: [] },
      { id: 'id_f', name: 'id_front.jpg', kind: 'file', size: 4096, cipher_path: 'if.enc', added_at: 1700000002000, parent_id: null, is_deleted: false, tags: ['证件'], remind_at: soonRemindAt, remind_days_before: 30, remind_note: '身份证换领' },
      { id: 'id_b', name: 'id_back.jpg', kind: 'file', size: 4096, cipher_path: 'ib.enc', added_at: 1700000003000, parent_id: null, is_deleted: false, tags: ['证件'] },
      { id: 'pdf1', name: 'lease_contract.pdf', kind: 'file', size: 8192, cipher_path: 'p1.enc', added_at: 1700000004000, parent_id: null, is_deleted: false, tags: [] }
    ]);

    h.sandbox.render();
    h.flushTimers();

    // 1. 到期续期提醒横幅 + 智能视图 + 设置弹窗
    const filterBar = h.doc.querySelector('#filterBar');
    assert(filterBar && filterBar.style.display !== 'none' && filterBar.textContent.includes('到期管家'), '存在即将到期证件时应显示提醒横幅');
    h.doc.querySelector('#viewRemindersBannerBtn').click();
    assert.strictEqual(s.filterType, 'reminders', '点击提醒横幅立即查看应切入到期提醒视图');
    assert.strictEqual(s.filteredEntries.length, 1);

    h.sandbox.showReminderModal(s.entries[3]);
    h.doc.querySelector('#reminderNoteInput').value = '租房合同续签';
    h.doc.querySelector('#saveReminderBtn').click();
    await new Promise(r => setTimeout(r, 15));
    assert(h.ipcCalls.some(c => c.cmd === 'set_entry_reminder' && c.args.id === 'pdf1' && c.args.remindNote === '租房合同续签'), '保存到期提醒应调用 set_entry_reminder');
    h.doc.querySelector('#sidebar .sidebar-item[data-filter-type="all"]').click();

    // 2. 全局快速取用浮窗 (Cmd+Shift+K) 与实时 TOTP 复制
    h.doc.dispatchEvent({ type: 'keydown', key: 'k', metaKey: true, shiftKey: true, target: h.doc.body, preventDefault() {} });
    await new Promise(r => setTimeout(r, 20));
    const qaModal = h.doc.querySelector('#quickAccessModal');
    assert(qaModal, 'Cmd+Shift+K 应打开快速取用浮窗');
    const totpValEl = qaModal.querySelector('.totp-btn .qa-field-val');
    assert(totpValEl && totpValEl.textContent.includes('287 082'), '快速取用卡片应计算并格式化展示实时 6 位 TOTP 动态码');
    qaModal.querySelector('.totp-btn').click();
    await new Promise(r => setTimeout(r, 15));
    assert(h.ipcCalls.some(c => c.cmd === 'copy_quick_access_field' && c.args.id === 'card1' && c.args.fieldIndex === 2), '点击 TOTP 按钮应通过后端安全计算并复制动态验证码');
    h.sandbox.closeModal();

    // 3. 卡片编辑器内置 2FA 实时口令渲染
    h.sandbox.openNoteModal(s.entries[0]);
    await new Promise(r => setTimeout(r, 20));
    const cardTotpPill = h.doc.querySelector('.totp-pill');
    assert(cardTotpPill && cardTotpPill.textContent.includes('287 082'), '卡片编辑窗含 TOTP 字段时应实时渲染 2FA 动态码胶囊');
    h.doc.querySelectorAll('.modal-overlay button').find(b => b.textContent === '取消').click();

    // 4. 离线账号口令安全体检 (#gearMenu password-health)
    const pwHealthMenuBtn = h.doc.querySelector('#gearMenu [data-action="password-health"]');
    h.doc.dispatchEvent({ type: 'click', target: pwHealthMenuBtn, preventDefault() {}, stopPropagation() {} });
    await new Promise(r => setTimeout(r, 20));
    const phModal = h.doc.querySelector('#passwordHealthModal');
    assert(phModal && phModal.textContent.includes('弱口令') && phModal.textContent.includes('密码复用组'), '口令体检弹窗应展示扫描汇总与风险条目');
    h.sandbox.closeModal();

    // 5. 证件正反面标准 A4 拼图导出 + PDF 防篡改栅格化水印 + .html 自解密分享包
    s.multiSelectMode = true;
    s.selectedIds.clear();
    s.selectedIds.add('id_f');
    s.selectedIds.add('id_b');
    h.sandbox.render();
    const collageBtn = h.doc.querySelector('#idCollageActionBtn');
    assert(collageBtn, '选中 2 张图片时操作栏应展示「证件A4拼图…」按钮');
    collageBtn.click();
    h.doc.querySelector('#collageFmtJpgBtn').click();
    h.doc.querySelector('#confirmIdCollageBtn').click();
    await new Promise(r => setTimeout(r, 20));
    const collageCall = h.ipcCalls.find(c => c.cmd === 'export_id_card_a4_collage');
    assert(collageCall && collageCall.args.ids.length === 2 && collageCall.args.outputFormat === 'jpg', '点击证件拼图导出应传入两张图片与输出格式');

    // 验证 PDF 右键菜单放开水印选项且调用 export_pdf_with_watermark
    s.contextMenuTargetId = 'pdf1';
    h.sandbox.showContextMenu(10, 10);
    const pdfWmCtxItem = h.doc.querySelector('#contextMenu [data-action="watermark"]');
    assert(pdfWmCtxItem && pdfWmCtxItem.style.display !== 'none', 'PDF 右键菜单应支持加水印安全导出');
    h.sandbox.showWatermarkExportModal(s.entries[3]);
    h.doc.querySelector('#confirmWatermarkExportBtn').click();
    await new Promise(r => setTimeout(r, 20));
    assert(h.ipcCalls.some(c => c.cmd === 'export_pdf_with_watermark' && c.args.id === 'pdf1'), 'PDF 加水印弹窗确认后应调用 export_pdf_with_watermark');

    // 导出自解密单文件 .html
    h.sandbox.showExportFlockPackModal(['id_f'], '证件分享');
    h.doc.querySelector('#packFormatHtmlBtn').click();
    h.doc.querySelector('#flockPackPwInput').value = 'Share1234';
    h.doc.querySelector('#confirmPackExportBtn').click();
    await new Promise(r => setTimeout(r, 20));
    assert(h.ipcCalls.some(c => c.cmd === 'export_self_decrypting_html' && c.args.password === 'Share1234'), '切换自解密 HTML 格式打包应调用 export_self_decrypting_html');

    // 6. Shamir 2-of-3 恢复分片生成 + 登录恢复页面分片重置流程
    const shamirMenuBtn = h.doc.querySelector('#gearMenu [data-action="shamir-shards"]');
    h.doc.dispatchEvent({ type: 'click', target: shamirMenuBtn, preventDefault() {}, stopPropagation() {} });
    h.doc.querySelector('#generateShardsBtn').click();
    await new Promise(r => setTimeout(r, 20));
    assert.strictEqual(h.doc.querySelectorAll('#shamirShardsResult .shard-box').length, 3, '2-of-3 门限应展示 3 份独立分片');
    h.sandbox.closeModal();

    s.screen = 'recovery-flow';
    s.recoveryStep = 1;
    h.sandbox.render();
    h.doc.querySelector('#recModeShardsBtn').click();
    h.doc.querySelector('#recoveryShardsInput').value = 'FLSHARD1-2O3-1-AAAAAA-BBBBBB\nFLSHARD1-2O3-3-EEEEEE-FFFFFF';
    h.doc.querySelector('#app button.btn-primary').click();
    h.flushTimers();
    assert.strictEqual(s.recoveryStep, 2, '贴入 2 份有效分片后应进入第 2 步重设密码');
    const pwInputs = h.doc.querySelectorAll('#app input.form-input');
    pwInputs[0].value = 'StrongRecovered#2027';
    pwInputs[1].value = 'StrongRecovered#2027';
    h.doc.querySelector('#app button.btn-primary').click();
    h.flushTimers();
    await new Promise(r => setTimeout(r, 20));
    h.flushTimers();
    assert(h.ipcCalls.some(c => c.cmd === 'recover_password_with_shards' && c.args.shards.length === 2), '分片找回密码第 2 步应调用 recover_password_with_shards');

    console.log('✅ Test 11: TOTP动态口令、快速取用浮窗、口令安全体检、到期提醒、证件A4拼图与PDF水印、自解密HTML及Shamir分片恢复全部通过');
  }

  // ---- Test 12: 响应式顶栏溢出收纳 (#moreToolsBtn) 与搜索胶囊展开行为 ----
  {
    const h = await createHarness();
    const s = h.state;
    s.currentVault = { id: 'default', name: '默认保险箱', exists: true, is_unlocked: true };
    s.vaults = [s.currentVault];
    s.screen = 'main';
    h.setEntries([
      { id: 'f1', name: '合同协议.pdf', kind: 'file', size: 1024, cipher_path: 'c.enc', added_at: 1700000001000, parent_id: null, is_deleted: false, tags: [] }
    ]);
    h.sandbox.render();
    h.flushTimers();

    // 1. 精简搜索框占位符防止截断 + 响应式 CSS 断点与底部批量操作栏防换行裁切验证
    const searchInput = h.doc.querySelector('#searchBox .search-input');
    const searchBox = h.doc.querySelector('#searchBox');
    const topbar = h.doc.querySelector('.topbar');
    assert.strictEqual(searchInput.placeholder, '搜索文件…', '搜索框占位符应保持精简文案防止窄栏截断');
    assert(htmlSource.includes('@media (max-width: 1060px)') && htmlSource.includes('@media (max-width: 900px)') && htmlSource.includes('.icon-btn.toolbar-more-btn { display: none; }'), 'index.html 应包含响应式顶栏断点及高优先级隐藏规则');
    assert(htmlSource.includes('.action-bar-count') && htmlSource.includes('white-space: nowrap') && htmlSource.includes('.action-bar-actions') && htmlSource.includes('flex-wrap: wrap'), '底部多选操作栏应防止计数竖排折行并支持按钮优雅折行');

    // 2. 点击搜索按钮 / Cmd+F 展开搜索胶囊，输入有值时保持 has-value，清空失焦后收拢
    h.doc.querySelector('#searchToggleBtn').click();
    assert(searchBox.classList.contains('expanded') && topbar.classList.contains('search-focused'), '点击搜索图标应展开搜索胶囊');
    searchInput.value = '合同';
    searchInput.dispatchEvent({ type: 'input', target: searchInput });
    assert(searchBox.classList.contains('has-value'), '输入关键字后应标记 has-value');
    searchInput.value = '';
    searchInput.dispatchEvent({ type: 'input', target: searchInput });
    searchInput.dispatchEvent({ type: 'blur', target: searchInput });
    assert(!searchBox.classList.contains('expanded') && !searchBox.classList.contains('has-value'), '空搜索框失焦后应自动收起');

    // Cmd+F 展开搜索胶囊
    h.doc.dispatchEvent({ type: 'keydown', key: 'f', metaKey: true, target: h.doc.body, preventDefault() {} });
    assert(searchBox.classList.contains('expanded'), 'Cmd+F 应同步展开搜索框');

    // 3. 溢出菜单 (#moreToolsBtn -> #moreToolsMenu) 正常展开并联动状态，且底部多选栏独立包裹计数防竖排折行
    const moreBtn = h.doc.querySelector('#moreToolsBtn');
    const moreMenu = h.doc.querySelector('#moreToolsMenu');
    assert(moreBtn && moreMenu, '顶栏应包含溢出菜单按钮与浮层');
    assert.strictEqual(h.doc.querySelectorAll('.topbar .toolbar-overflow-item').length, 5, '5 个低频辅助按钮应挂载 .toolbar-overflow-item 供窄屏折叠');
    moreBtn.click();
    assert(moreMenu.classList.contains('visible'), '点击更多按钮应打开溢出工具菜单');
    const menuItems = moreMenu.querySelectorAll('.dropdown-item');
    assert.strictEqual(menuItems.length, 6, '溢出工具菜单应提供 6 项完整折叠入口');
    menuItems[1].click(); // 多选批量管理
    h.flushTimers();
    assert.strictEqual(s.multiSelectMode, true, '从溢出菜单切换多选应生效');
    assert(h.doc.querySelector('#moreToolsBtn').classList.contains('active'), '任一折叠状态开启时更多按钮应保持高亮指示');

    s.selectedIds.add('f1');
    h.sandbox.render();
    h.flushTimers();
    const actCountEl = h.doc.querySelector('.action-bar .action-bar-count');
    const actBtnsWrap = h.doc.querySelector('.action-bar .action-bar-actions');
    assert(actCountEl && actCountEl.textContent === '已选 1 项' && actBtnsWrap, '多选操作栏应独立包装计数标签与自适应折行按钮区');

    console.log('✅ Test 12: 响应式顶栏溢出收纳菜单、搜索胶囊展开/收起及窄屏占位防截断校验全部通过');
  }

  // ---- Test 13: 会话快捷 PIN、自动分类标签、混排 PDF 合订/拆分/加密、扫描增强、离线二维码、内存打印与橡皮筋框选 ----
  {
    const h = await createHarness();
    const s = h.state;
    s.currentVault = { id: 'default', name: '默认保险箱', exists: true, is_unlocked: true };
    s.vaults = [s.currentVault];
    s.screen = 'main';

    let sessionPinActive = false;
    let printCalls = 0;
    h.sandbox.window.print = () => { printCalls++; };

    const sampleEntries = [
      { id: 'pdf1', name: '个人简历.pdf', kind: 'file', size: 20480, cipher_path: 'p1.enc', added_at: 1700000003000, parent_id: null, is_deleted: false, tags: [] },
      { id: 'img1', name: '身份证正面.jpg', kind: 'file', size: 10240, cipher_path: 'i1.enc', added_at: 1700000002000, parent_id: null, is_deleted: false, tags: [] },
      { id: 'note1', name: 'WiFi与密钥.note', kind: 'note', size: 256, cipher_path: 'n1.enc', added_at: 1700000001000, parent_id: null, is_deleted: false, tags: [] }
    ];
    h.setEntries(sampleEntries);

    h.setInvokeHandler(async (cmd, args) => {
      if (cmd === 'has_session_pin') return sessionPinActive;
      if (cmd === 'set_session_pin') { sessionPinActive = true; return null; }
      if (cmd === 'clear_session_pin') { sessionPinActive = false; return null; }
      if (cmd === 'unlock_with_pin') {
        if (args.pin === '258963') return sampleEntries;
        sessionPinActive = false;
        throw 'PIN 码连续输错 3 次，会话快捷 PIN 已自动清除，请使用主密码解锁';
      }
      if (cmd === 'panic_lock') { sessionPinActive = false; return null; }
      if (cmd === 'pick_save_path') return `/tmp/${args.defaultName || 'out.pdf'}`;
      if (cmd === 'auto_tag_entries') {
        sampleEntries[0].tags = ['工作'];
        sampleEntries[1].tags = ['证件'];
        return { updated_count: 2, assigned_tags: 2 };
      }
      if (cmd === 'get_pdf_page_count') return 5;
      if (cmd === 'export_pdf_page_range') return null;
      if (cmd === 'export_mixed_binder_pdf') return null;
      if (cmd === 'export_id_card_a4_collage') return null;
      if (cmd === 'preview_enhanced_scan_image') return 'data:image/jpeg;base64,RU5IQU5DRQ==';
      if (cmd === 'export_enhanced_scan_image') return null;
      if (cmd === 'detect_entry_qr_codes') return ['https://filelocker.local/qr-ok'];
      if (cmd === 'generate_entry_qr_code') return 'data:image/png;base64,UVJQTkc=';
      if (cmd === 'read_note') return 'WiFi: MyNet\nPass: Sec#99';
      return undefined;
    });

    h.sandbox.render();
    h.flushTimers();

    // 1. 会话快捷数字 PIN 设置 -> 锁定后 PIN 解锁UI -> 输错清除 -> 紧急锁屏清除
    const pinMenuBtn = h.doc.querySelector('#gearMenu [data-action="session-pin"]');
    h.doc.dispatchEvent({ type: 'click', target: pinMenuBtn, preventDefault() {}, stopPropagation() {} });
    assert(h.doc.querySelector('#sessionPinModal'), '应打开会话快捷 PIN 设置弹窗');
    h.doc.querySelector('#sessionPinInput').value = '258963';
    h.doc.querySelector('#sessionPinConfirmInput').value = '258963';
    h.doc.querySelector('#saveSessionPinBtn').click();
    await new Promise(r => setTimeout(r, 20));
    assert(s.hasSessionPin === true && h.ipcCalls.some(c => c.cmd === 'set_session_pin' && c.args.pin === '258963'), '应调用 set_session_pin 并激活状态');

    await h.sandbox.doLock();
    h.flushTimers();
    assert.strictEqual(s.screen, 'unlock');
    assert(h.doc.querySelector('#pinUnlockSection'), '存在内存 PIN 时解锁页应展示会话快捷 PIN 解锁框');
    h.doc.querySelector('#pinUnlockInput').value = '258963';
    h.doc.querySelector('#pinUnlockBtn').click();
    await new Promise(r => setTimeout(r, 10));
    h.flushTimers();
    await new Promise(r => setTimeout(r, 20));
    h.flushTimers();
    assert(s.screen === 'main' && h.ipcCalls.some(c => c.cmd === 'unlock_with_pin' && c.args.pin === '258963'), '应支持快捷 PIN 解锁进入主界面');

    await h.sandbox.doPanicLock();
    h.flushTimers();
    assert.strictEqual(s.hasSessionPin, false, '紧急防窥锁屏应同步清除内存快捷 PIN');
    assert(!h.doc.querySelector('#pinUnlockSection'), '紧急锁屏后不应再展示 PIN 解锁框');

    // 回到主界面测其余功能
    h.setEntries(sampleEntries);
    s.screen = 'main';
    s.currentTab = 'files';
    s.filterType = 'untagged';
    h.sandbox.render();
    h.flushTimers();

    // 2. 智能分类打标横幅 (#autoTagBannerBtn)
    const autoTagBtn = h.doc.querySelector('#autoTagBannerBtn');
    assert(autoTagBtn, '未打标签视图应展示一键智能分类打标按钮');
    autoTagBtn.click();
    await new Promise(r => setTimeout(r, 20));
    assert(h.ipcCalls.some(c => c.cmd === 'auto_tag_entries'), '点击应触发 auto_tag_entries 自动分类打标');

    s.filterType = 'all';
    h.sandbox.render();
    h.flushTimers();

    // 3. Shift+Click 范围连选 + Finder 橡皮筋框选 (.marquee-rect)
    const listRows = h.doc.querySelectorAll('#listContainer .file-item');
    listRows[0].dispatchEvent({ type: 'click', target: listRows[0], shiftKey: false, stopPropagation() {}, preventDefault() {} });
    listRows[2].dispatchEvent({ type: 'click', target: listRows[2], shiftKey: true, stopPropagation() {}, preventDefault() {} });
    h.flushTimers();
    assert.strictEqual(s.selectedIds.size, 3, 'Shift+Click 范围选择应连续选中第 1~3 项');

    s.selectedIds.clear();
    h.sandbox.render();
    h.flushTimers();
    const lc = h.doc.querySelector('#listContainer');
    lc.dispatchEvent({ type: 'mousedown', button: 0, clientX: 10, clientY: 10, target: lc, stopPropagation() {}, preventDefault() {} });
    h.doc.dispatchEvent({ type: 'mousemove', clientX: 180, clientY: 180 });
    assert(h.doc.querySelector('#marqueeRect'), '拖拽空白区超出阈值应渲染 .marquee-rect 橡皮筋选择框');
    h.doc.dispatchEvent({ type: 'mouseup', clientX: 180, clientY: 180 });
    h.flushTimers();
    assert(!h.doc.querySelector('#marqueeRect') && s.selectedIds.size === 3, '松开鼠标后应移除橡皮筋矩形并保留框选条目');

    // 4. 混合 PDF + 图片合订排序与原生 PDF 密码加密、PDF 拆分导出、A4 拼图增强
    s.selectedIds = new Set(['pdf1', 'img1']);
    s.multiSelectMode = true;
    h.sandbox.render();
    h.flushTimers();
    const binderBtn = h.doc.querySelector('#mixedBinderActionBtn');
    assert(binderBtn, '选中 PDF 或图片时底部多选栏应出现合订加密 PDF 按钮');
    binderBtn.click();
    assert(h.doc.querySelector('#mixedPdfBinderModal'), '应打开混合 PDF 合订排序弹窗');
    // 将第 2 项 img1 上移到第 1 位
    const moveUpBtn = h.doc.querySelectorAll('#binderOrderList .binder-row')[1].querySelector('button');
    moveUpBtn.click();
    h.doc.querySelector('#binderWatermarkInput').value = '内部合订严禁传播';
    h.doc.querySelector('#binderPdfPasswordInput').value = 'Binder#888';
    h.doc.querySelector('#confirmMixedBinderBtn').click();
    await new Promise(r => setTimeout(r, 20));
    const binderCall = h.ipcCalls.find(c => c.cmd === 'export_mixed_binder_pdf');
    assert(binderCall && binderCall.args.ids[0] === 'img1' && binderCall.args.ids[1] === 'pdf1' && binderCall.args.openPassword === 'Binder#888', '混合合订应尊重拖拽排序并传 PDF 打开密码');

    // PDF 拆分导出弹窗
    s.contextMenuTargetId = 'pdf1';
    h.sandbox.showContextMenu(10, 10);
    const pdfSplitItem = h.doc.querySelector('#contextMenu [data-action="pdf-split"]');
    assert(pdfSplitItem && pdfSplitItem.style.display !== 'none', 'PDF 右键菜单应提供按页拆分导出入口');
    h.doc.dispatchEvent({ type: 'click', target: pdfSplitItem, preventDefault() {}, stopPropagation() {} });
    await new Promise(r => setTimeout(r, 20));
    assert.strictEqual(h.doc.querySelector('#pdfTotalPagesBadge').textContent, '共 5 页', '拆分弹窗应显示解析出的总页数');
    h.doc.querySelector('#pdfSplitRangeInput').value = '1, 3-5';
    h.doc.querySelector('#splitPdfPasswordInput').value = 'Split#123';
    h.doc.querySelector('#confirmPdfSplitBtn').click();
    await new Promise(r => setTimeout(r, 20));
    const splitCall = h.ipcCalls.find(c => c.cmd === 'export_pdf_page_range');
    assert(splitCall && splitCall.args.pageSpec === '1, 3-5' && splitCall.args.openPassword === 'Split#123', 'PDF 拆分导出应传递页码范围与打开密码');

    // 5. 扫描增强、离线二维码识别、便签二维码生成及零落盘直接打印
    await h.sandbox.previewOrOpenEntry(sampleEntries[1]); // 打开 img1 预览
    h.flushTimers();
    const enhanceBtn = h.doc.querySelector('#previewScanEnhanceBtn');
    const qrDetectBtn = h.doc.querySelector('#previewQrDetectBtn');
    const printBtn = h.doc.querySelector('#previewPrintBtn');
    assert(enhanceBtn && qrDetectBtn && printBtn, '图片预览头部应提供扫描增强、识别二维码与纯内存打印按钮');
    enhanceBtn.click();
    await new Promise(r => setTimeout(r, 20));
    assert(h.ipcCalls.some(c => c.cmd === 'preview_enhanced_scan_image' && c.args.mode === 'bw'), '点击扫描增强应调用 preview_enhanced_scan_image');
    assert(h.doc.querySelector('#previewScanExportBtn').style.display !== 'none', '开启扫描增强后应显示导出增强图按钮');

    printBtn.click();
    assert.strictEqual(printCalls, 1, '预览打印按钮应触发纯内存 window.print()');
    assert(h.doc.querySelector('#printStage img'), '打印期间 #printStage 应注入当前解密图片视图且不落盘');

    qrDetectBtn.click();
    await new Promise(r => setTimeout(r, 20));
    assert(h.ipcCalls.some(c => c.cmd === 'detect_entry_qr_codes' && c.args.id === 'img1'), '应调用离线二维码识别接口');
    assert(h.doc.querySelector('#qrDetectModal .shard-code').textContent.includes('qr-ok'), '识别结果应支持安全复制展示');
    h.sandbox.closeModal();

    // 便签二维码生成
    h.sandbox.openNoteModal(sampleEntries[2]);
    await new Promise(r => setTimeout(r, 20));
    h.doc.querySelector('#noteQrGenBtn').click();
    await new Promise(r => setTimeout(r, 20));
    assert(h.ipcCalls.some(c => c.cmd === 'generate_entry_qr_code'), '便签头部二维码按钮应调用 generate_entry_qr_code');
    assert(h.doc.querySelector('#generatedQrImg').src.startsWith('data:image/png;base64,'), '应渲染生成的离线 QR 二维码图像');
    h.sandbox.closeModal();

    // 6. Apple 规范自检：打印样式规则存在且关键菜单无 UI Emoji
    assert(htmlSource.includes('@media print') && htmlSource.includes('.marquee-rect'), 'index.html 应包含 @media print 及 .marquee-rect 样式');
    const menuText = htmlSource.slice(htmlSource.indexOf('id="contextMenu"'), htmlSource.indexOf('id="gearMenu"') + 2500);
    assert(!/[\u{1F300}-\u{1FAFF}]/u.test(menuText), '菜单文案中严禁出现系统 Emoji');

    console.log('✅ Test 13: 5大高价值特性（会话PIN、智能打标、混排/拆分加密PDF、扫描增强、离线二维码、内存打印及框选）全部通过');
  }

  console.log('\n🎉 所有前端 UI 自动化回归测试全部通过 (13/13 组场景)！');
}

runTests().catch(err => {
  console.error('\n❌ 前端 UI 测试失败:', err);
  process.exit(1);
});
