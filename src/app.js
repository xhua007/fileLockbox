'use strict';

// ===== Tauri IPC（不依赖 window.__TAURI__ 全局）=====
const TAURI_INTERNALS = window.__TAURI_INTERNALS__;
const invoke = (cmd, args) => TAURI_INTERNALS.invoke(cmd, args);

async function listen(event, handler) {
  const eventId = await invoke('plugin:event|listen', {
    event,
    target: { kind: 'Any' },
    handler: TAURI_INTERNALS.transformCallback(handler),
  });
  return () => invoke('plugin:event|unlisten', { event, eventId }).catch(() => {});
}

// ===== State =====
const state = {
  screen: 'loading',
  currentVault: null,
  vaults: [],
  entries: [],
  filteredEntries: [],
  selectedIds: new Set(),
  multiSelectMode: false,
  searchQuery: '',
  sortBy: 'time',
  sortAsc: false,
  hasSavedPassword: false,
  hasSessionPin: false,
  lastAnchorId: null,
  autoLockMinutes: 5,
  idleTimer: null,
  lastActivity: Date.now(),
  contextMenuTargetId: null,
  pendingRecoveryCode: '',
  recoveryStep: 1,
  recoveryCodeInput: '',
  recoveryMode: 'code', // 'code' | 'shards'
  recoveryShardsInput: '',
  modalOpen: false,
  lockoutRemaining: 0,
  lockoutInterval: null,
  privacyBlurEnabled: localStorage.getItem('filelocker_privacy_blur') !== 'false',
  privacyScreenProtection: false,
  shredSourceEnabled: true,
  biometricsAvailable: false,
  biometricsEnabled: true,
  activeEdits: new Set(),
  pickingFile: false,
  currentTab: 'files', // 'files' | 'trash'
  filterType: 'all', // 'all' | 'starred' | 'recents' | 'untagged' | 'large' | 'expiring' | 'reminders' | 'note' | 'image' | 'document' | 'media' | 'other'
  filterTag: '',
  reminderBannerDismissed: false,
  trashRetentionDays: 30,
  webdavRunning: false,
  viewMode: localStorage.getItem('filelocker_view_mode') === 'grid' ? 'grid' : 'list',
  inspectorOpen: localStorage.getItem('filelocker_inspector') === 'true',
  pendingTrayAction: null,
  currentFolderId: null,
  expandedFolders: new Set(),
  lang: localStorage.getItem('filelocker_lang') === 'en' ? 'en' : 'zh-CN',
  thumbCache: new Map(), // 纯内存缩略图缓存（锁屏瞬间彻底清零，绝不落盘）
  internalDragging: false,
  stripExifOnImport: false,
};

function hidePrivacyOverlay() {
  const overlay = $('#privacyOverlay');
  if (overlay) overlay.classList.add('hidden');
}

// ===== Utility =====
const $ = s => document.querySelector(s);
const $$ = s => document.querySelectorAll(s);
function el(tag, attrs = {}, children = []) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v === undefined) continue;
    if (k === 'class') e.className = v;
    else if (k === 'style') e.style.cssText = v;
    else if (k.startsWith('on') && typeof v === 'function') e.addEventListener(k.slice(2), v);
    else if (k === 'html') e.innerHTML = v;
    else e.setAttribute(k, v);
  }
  for (const c of [].concat(children)) {
    if (c == null) continue;
    e.appendChild(typeof c === 'string' ? document.createTextNode(c) : c);
  }
  return e;
}

// macOS 平台标识，用于精调红绿灯区留白与原生毛玻璃材质
try {
  if (typeof navigator !== 'undefined' && /Mac/i.test(navigator.platform || '')) {
    document.documentElement.classList.add('is-mac');
  }
} catch {}

const CHEVRON_DOWN_SVG = '<svg width="12" height="12" viewBox="0 0 14 14" fill="none" xmlns="http://www.w3.org/2000/svg"><path d="M3.5 5.25L7 8.75L10.5 5.25" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/></svg>';

// Apple SF Symbols 风格线性矢量图标集 (currentColor 自适应明暗)
const SF_ICON_PATHS = {
  shield: '<path d="M12 2.8L4.8 5.6v5.4c0 4.6 3.1 8.5 7.2 9.9 4.1-1.4 7.2-5.3 7.2-9.9V5.6L12 2.8z"/><path d="M9.5 11.8l1.8 1.8 3.6-3.8"/>',
  lock: '<rect x="5" y="10.5" width="14" height="10.5" rx="2.6"/><path d="M8.2 10.5V7.8a3.8 3.8 0 0 1 7.6 0v2.7"/>',
  unlock: '<rect x="5" y="10.5" width="14" height="10.5" rx="2.6"/><path d="M8.2 10.5V7.8a3.8 3.8 0 0 1 7.3-1.4"/>',
  key: '<circle cx="8" cy="14" r="3.8"/><path d="M10.9 11.5L19.5 3.5"/><path d="M16.5 6.3l2.2 2.2"/><path d="M14.2 8.4l1.8 1.8"/>',
  search: '<circle cx="10.8" cy="10.8" r="6.3"/><path d="M15.4 15.4L20 20"/>',
  plus: '<path d="M12 5v14M5 12h14"/>',
  'folder-plus': '<path d="M3.5 7.2A2.2 2.2 0 0 1 5.7 5h3.5l2 2.2h7.1a2.2 2.2 0 0 1 2.2 2.2v7.8a2.2 2.2 0 0 1-2.2 2.2H5.7a2.2 2.2 0 0 1-2.2-2.2V7.2z"/><path d="M12 10.5v5M9.5 13h5"/>',
  folder: '<path d="M3.5 7.2A2.2 2.2 0 0 1 5.7 5h3.5l2 2.2h7.1a2.2 2.2 0 0 1 2.2 2.2v7.8a2.2 2.2 0 0 1-2.2 2.2H5.7a2.2 2.2 0 0 1-2.2-2.2V7.2z"/>',
  files: '<path d="M6.5 4.5h6.8l4.2 4.2v10.8a1.8 1.8 0 0 1-1.8 1.8H6.5a1.8 1.8 0 0 1-1.8-1.8V6.3a1.8 1.8 0 0 1 1.8-1.8z"/><path d="M13.3 4.5v4.2h4.2"/>',
  note: '<rect x="5" y="3.8" width="14" height="16.4" rx="2.4"/><path d="M8.5 8.5h7M8.5 12.2h7M8.5 15.9h4.5"/>',
  photo: '<rect x="3.8" y="4.8" width="16.4" height="14.4" rx="2.5"/><circle cx="9" cy="9.5" r="1.4"/><path d="M4.5 16.8l4.5-4.4 3.4 3.2 2.8-2.6 4.3 4"/>',
  doc: '<path d="M6.5 3.8h7l4.5 4.5v11.9a1.8 1.8 0 0 1-1.8 1.8H6.5a1.8 1.8 0 0 1-1.8-1.8V5.6a1.8 1.8 0 0 1 1.8-1.8z"/><path d="M13.5 3.8v4.5H18"/><path d="M8.5 12.5h7M8.5 16h5"/>',
  film: '<rect x="3.5" y="5" width="17" height="14" rx="2.4"/><path d="M8 5v14M16 5v14M3.5 9.5h4.5M16 9.5h4.5M3.5 14.5h4.5M16 14.5h4.5"/>',
  box: '<path d="M4 8.5l8-4.5 8 4.5v7.5l-8 4.5-8-4.5V8.5z"/><path d="M4 8.5l8 4.5 8-4.5M12 13v7.5"/>',
  tag: '<path d="M4.5 11.8V5.8A1.3 1.3 0 0 1 5.8 4.5h6l7.5 7.5a1.6 1.6 0 0 1 0 2.3l-5 5a1.6 1.6 0 0 1-2.3 0l-7.5-7.5z"/><circle cx="8.4" cy="8.4" r="1.1"/>',
  trash: '<path d="M4.8 6.8h14.4"/><path d="M9.2 6.8V4.8a1.2 1.2 0 0 1 1.2-1.2h3.2a1.2 1.2 0 0 1 1.2 1.2v2"/><path d="M6.6 6.8l.9 11.8a1.8 1.8 0 0 0 1.8 1.7h5.4a1.8 1.8 0 0 0 1.8-1.7l.9-11.8"/><path d="M10.2 10.5v6M13.8 10.5v6"/>',
  'check-circle': '<circle cx="12" cy="12" r="8.5"/><path d="M8.6 12.2l2.3 2.3 4.6-4.8"/>',
  drive: '<rect x="3.5" y="13.5" width="17" height="6" rx="2.2"/><path d="M5.4 13.5l2-7.4a1.8 1.8 0 0 1 1.7-1.3h5.8a1.8 1.8 0 0 1 1.7 1.3l2 7.4"/><circle cx="16.8" cy="16.5" r="0.9"/>',
  gear: '<circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 0 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 0 1-4 0v-.09a1.65 1.65 0 0 0-1-1.51 1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 0 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 0 1 0-4h.09a1.65 1.65 0 0 0 1.51-1 1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 0 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 0 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 0 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9a1.65 1.65 0 0 0 1.51 1H21a2 2 0 0 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z"/>',
  bolt: '<path d="M13 2.8L5.2 13.5h6.1l-1 7.7L18.8 10.5h-6.1l.3-7.7z"/>',
  list: '<path d="M8.5 6.8h11M8.5 12h11M8.5 17.2h11M4.5 6.8h.5M4.5 12h.5M4.5 17.2h.5"/>',
  grid: '<rect x="4" y="4" width="6.8" height="6.8" rx="1.6"/><rect x="13.2" y="4" width="6.8" height="6.8" rx="1.6"/><rect x="4" y="13.2" width="6.8" height="6.8" rx="1.6"/><rect x="13.2" y="13.2" width="6.8" height="6.8" rx="1.6"/>',
  'arrow-left': '<path d="M15 5.5L8.5 12l6.5 6.5"/>',
  'arrow-up-down': '<path d="M7.5 17.5V6.5M4.5 9.5L7.5 6.5l3 3"/><path d="M16.5 6.5v11M13.5 14.5l3 3 3-3"/>',
  'sort-asc': '<path d="M12 18V6M7.5 10.5L12 6l4.5 4.5"/>',
  'sort-desc': '<path d="M12 6v12M7.5 13.5L12 18l4.5-1.5" style="display:none"/><path d="M12 6v12M7.5 13.5L12 18l4.5-4.5"/>',
  eye: '<path d="M2.5 12s3.5-6 9.5-6 9.5 6 9.5 6-3.5 6-9.5 6-9.5-6-9.5-6z"/><circle cx="12" cy="12" r="2.6"/>',
  'eye-off': '<path d="M17.9 17.9A10.6 10.6 0 0 1 12 18c-6 0-9.5-6-9.5-6a18.2 18.2 0 0 1 4.9-5.8"/><path d="M9.9 6.2A9.2 9.2 0 0 1 12 6c6 0 9.5 6 9.5 6a18.2 18.2 0 0 1-2.1 3.1"/><path d="M14.1 14.1a2.6 2.6 0 1 1-3.7-3.7"/><path d="M3 3l18 18"/>',
  pencil: '<path d="M16.2 4.5l3.3 3.3L8.2 19.1H4.8v-3.4L16.2 4.5z"/>',
  move: '<path d="M4 7.5A2 2 0 0 1 6 5.5h3.5l1.8 2H18a2 2 0 0 1 2 2v7a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2v-9z"/><path d="M10 13h5M13 10.5L15.5 13 13 15.5"/>',
  export: '<path d="M12 15.5V4.5M8 8.5L12 4.5l4 4"/><path d="M5 14.5v3.5a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2v-3.5"/>',
  restore: '<path d="M4.5 9.5A7.5 7.5 0 1 1 6.2 16"/><path d="M4.5 5v4.5H9"/>',
  clock: '<circle cx="12" cy="12" r="8.2"/><path d="M12 7.5v4.8l3.2 1.8"/>',
  clipboard: '<rect x="7" y="4" width="10" height="3.2" rx="1.2"/><path d="M7 5.6H5.8A1.8 1.8 0 0 0 4 7.4v11.8A1.8 1.8 0 0 0 5.8 21h12.4a1.8 1.8 0 0 0 1.8-1.8V7.4a1.8 1.8 0 0 0-1.8-1.8H17"/>',
  fingerprint: '<path d="M6.4 8.8A7.2 7.2 0 0 1 17.6 8.8"/><path d="M4.8 14.5V12a7.2 7.2 0 0 1 14.4 0v2.2"/><path d="M8.4 16.8V12a3.6 3.6 0 0 1 7.2 0v3.2a2.2 2.2 0 0 1-2.2 2.2"/><path d="M12 12.2v6.6"/>',
  pulse: '<path d="M3.5 12h4l2.5-6.5 4 13 2.5-6.5h4"/>',
  chart: '<path d="M5 19V11M12 19V5M19 19v-8"/>',
  cloud: '<path d="M7 18h10.2a3.8 3.8 0 0 0 .6-7.5A5.5 5.5 0 0 0 7.2 8.8 4.2 4.2 0 0 0 7 18z"/>',
  close: '<path d="M18 6L6 18M6 6l12 12"/>',
  refresh: '<path d="M20 11a8 8 0 0 0-14-4.5M4 4.5v4h4"/><path d="M4 13a8 8 0 0 0 14 4.5M20 19.5v-4h-4"/>',
  star: '<polygon points="12 3.2 14.8 8.9 21 9.8 16.5 14.2 17.6 20.4 12 17.4 6.4 20.4 7.5 14.2 3 9.8 9.2 8.9 12 3.2"/>',
  info: '<circle cx="12" cy="12" r="9"/><path d="M12 16v-4.5M12 8.2h.01"/>',
  history: '<path d="M3.8 12a8.2 8.2 0 1 0 2.3-5.7"/><path d="M3.8 4.2v3.6h3.6"/><path d="M12 7.8v4.5l3 1.8"/>',
  stamp: '<rect x="4" y="4" width="16" height="16" rx="2.5"/><path d="M7.5 14.5l9-5M8.5 9.5h.01M15.5 14.5h.01"/>',
  play: '<circle cx="12" cy="12" r="8.5"/><polygon points="10.2 8.5 16.2 12 10.2 15.5 10.2 8.5" fill="currentColor" stroke="none"/>',
  copy: '<rect x="8.5" y="8.5" width="11" height="11.5" rx="2"/><path d="M5.5 15.5H5A1.5 1.5 0 0 1 3.5 14V5A1.5 1.5 0 0 1 5 3.5h9A1.5 1.5 0 0 1 15.5 5v.5"/>',
  command: '<path d="M8 8V6a2 2 0 1 0-2 2h12a2 2 0 1 0-2-2v12a2 2 0 1 0 2-2H6a2 2 0 1 0 2 2V8z"/>',
  redact: '<rect x="3.5" y="4.5" width="17" height="15" rx="2.4"/><path d="M8.5 9.5h3v3h-3zM12.5 9.5h3v3h-3zM8.5 13.5h3v2.5h-3z"/>',
  'chevron-right': '<path d="M9.5 6.5l5.5 5.5-5.5 5.5"/>',
  bell: '<path d="M6.2 14.5v-3.8a5.8 5.8 0 0 1 11.6 0v3.8l1.6 2.5H4.6l1.6-2.5z"/><path d="M10 19.2a2.2 2.2 0 0 0 4 0"/>',
  ellipsis: '<circle cx="5.5" cy="12" r="1.4" fill="currentColor" stroke="none"/><circle cx="12" cy="12" r="1.4" fill="currentColor" stroke="none"/><circle cx="18.5" cy="12" r="1.4" fill="currentColor" stroke="none"/>',
  qr: '<rect x="4" y="4" width="6.5" height="6.5" rx="1"/><rect x="13.5" y="4" width="6.5" height="6.5" rx="1"/><rect x="4" y="13.5" width="6.5" height="6.5" rx="1"/><path d="M14 14h2v2h-2zM18 14h2v2h-2zM14 18h2v2h-2zM18 18h2v2h-2z"/>',
  printer: '<path d="M7 8V4h10v4"/><rect x="4" y="8" width="16" height="8" rx="2"/><rect x="7" y="14" width="10" height="6" rx="1"/>',
  scissors: '<circle cx="6.5" cy="7.5" r="2.5"/><circle cx="6.5" cy="16.5" r="2.5"/><path d="M8.6 9.1L19 17M8.6 14.9L19 7"/>',
  sparkles: '<path d="M12 3l1.6 4.4L18 9l-4.4 1.6L12 15l-1.6-4.4L6 9l4.4-1.6L12 3z"/><path d="M19 15l.8 2.2L22 18l-2.2.8L19 21l-.8-2.2L16 18l2.2-.8L19 15z"/>',
  layers: '<polygon points="12 3.5 3.5 8 12 12.5 20.5 8 12 3.5"/><path d="M3.5 12l8.5 4.5 8.5-4.5"/><path d="M3.5 16l8.5 4.5 8.5-4.5"/>'
};

const I18N_EN = {
  '资料库': 'Library',
  '全部文件': 'All Files',
  '星标收藏': 'Starred',
  '最近访问': 'Recents',
  '机密便签': 'Notes',
  '图片': 'Photos',
  '文档': 'Documents',
  '音视频': 'Media',
  '其他': 'Other',
  '智能整理': 'Smart Views',
  '未打标签': 'Untagged',
  '大文件 (>10MB)': 'Large (>10MB)',
  '即将自毁': 'Expiring Soon',
  '到期提醒': 'Reminders',
  '快速取用': 'Quick Access',
  '账号口令安全体检…': 'Password Health Audit…',
  '设置到期续期提醒…': 'Set Expiry Reminder…',
  '文件夹': 'Folders',
  '标签': 'Tags',
  '回收站': 'Trash',
  '根目录': 'Root',
  '添加': 'Add',
  '锁定': 'Lock',
  '清空回收站': 'Empty Trash',
  '搜索文件…': 'Search…',
  '搜索文件或正文…': 'Search files or text…',
  '搜索文件名、正文或 OCR 文字…': 'Search files, text, or OCR…',
  'AES-256-GCM 本地离线加密': 'AES-256-GCM Local Offline Encryption',
  '解锁': 'Unlock',
  '输入密码': 'Enter password',
  '记住密码': 'Remember password',
  '解锁保险箱': 'Unlock Vault',
  '初始化保险箱': 'Initialize Vault',
  '创建并解锁': 'Create & Unlock',
  '快速指令面板 (⌘K)': 'Command Palette (⌘K)',
  '无痕预览': 'Quick Look',
  '复制到剪贴板（30s防窥）': 'Copy to Clipboard (30s Auto-Clear)',
  '原地编辑（自动同步）': 'Edit In Place (Auto-Sync)',
  '在系统应用中打开…': 'Open in Default App…',
  '重命名…': 'Rename…',
  '移动到文件夹…': 'Move to Folder…',
  '迁移到其他保险箱…': 'Move to Another Vault…',
  '抹除 EXIF 隐私': 'Strip EXIF Metadata',
  '编辑标签…': 'Edit Tags…',
  '历史版本快照…': 'Version History…',
  '设置限时自毁…': 'Set Self-Destruct…',
  '局部打码导出…': 'Redact & Export…',
  '扫描件锐化增强…': 'Scan Enhancement…',
  '识别图中二维码…': 'Read QR Code…',
  '生成离线二维码…': 'Generate QR Code…',
  'PDF 按页拆分导出…': 'Split PDF Pages…',
  '按规则自动分类打标…': 'Auto-Tag Assets…',
  '会话快捷数字 PIN 解锁…': 'Session Quick PIN…',
  '加水印安全导出…': 'Watermark Export…',
  '合成为 PDF 导出…': 'Export as PDF…',
  '打包为 .flock 分享包…': 'Pack as .flock…',
  '导出…': 'Export…',
  '还原到原位置': 'Restore',
  '删除': 'Delete',
  '新建虚拟文件夹…': 'New Virtual Folder…',
  '添加文件…': 'Add Files…',
  '添加文件夹（展开目录树）…': 'Add Folder (Tree)…',
  '新建机密便签 / 卡片…': 'New Secure Note / Card…',
  '从剪贴板加密存入': 'Import from Clipboard',
  '从浏览器 CSV 导入密码卡片…': 'Import Passwords from CSV…',
  '打开 / 导入 .flock 加密包…': 'Open / Import .flock Pack…',
  '复制': 'Copy',
  '局部打码': 'Redact'
};

function t(zhText) {
  return state.lang === 'en' ? (I18N_EN[zhText] || zhText) : zhText;
}

function localizeStaticMenus() {
  const langItem = $('#gearLangItem');
  if (langItem) {
    langItem.textContent = state.lang === 'en'
      ? 'Language: English (Switch to 简体中文)'
      : '界面语言：简体中文 / English';
  }
  for (const sel of ['#addMenu .dropdown-item', '#contextMenu .context-menu-item']) {
    $$(sel).forEach(node => {
      if (!node.dataset.zhText) node.dataset.zhText = node.textContent;
      if (node.dataset.action === 'star') return;
      node.textContent = t(node.dataset.zhText);
    });
  }
}

function toggleLanguage() {
  state.lang = state.lang === 'en' ? 'zh-CN' : 'en';
  localStorage.setItem('filelocker_lang', state.lang);
  localizeStaticMenus();
  render();
  showToast(state.lang === 'en' ? 'Switched interface language to English' : '已切换界面语言为简体中文');
}

function sfIcon(name, size = 16, strokeWidth = 1.7) {
  const path = SF_ICON_PATHS[name] || SF_ICON_PATHS.files;
  return `<svg width="${size}" height="${size}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="${strokeWidth}" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${path}</svg>`;
}

function modalTitle(text, iconName = null, danger = false, style = '') {
  const children = [];
  if (iconName) {
    children.push(el('span', {
      class: 'modal-title-icon' + (danger ? ' danger' : ''),
      html: sfIcon(iconName, 14, 1.9)
    }));
  }
  children.push(el('span', {}, text));
  const attrs = { class: 'modal-title' };
  if (style) attrs.style = style;
  return el('div', attrs, children);
}

function waitNextPaint() {
  return new Promise(resolve => {
    if (typeof requestAnimationFrame === 'function') {
      requestAnimationFrame(() => setTimeout(resolve, 0));
    } else {
      setTimeout(resolve, 0);
    }
  });
}

function setButtonLoading(btn, loading, loadingText = '处理中…', restoreContent = '', inputs = []) {
  for (const inp of inputs) {
    if (inp) inp.disabled = !!loading;
  }
  if (!btn) return;
  if (loading) {
    btn.classList.add('is-loading');
    btn.disabled = true;
    btn.innerHTML = '';
    btn.append(
      el('span', { class: 'apple-spinner', 'aria-hidden': 'true' }),
      el('span', {}, loadingText)
    );
  } else {
    btn.classList.remove('is-loading');
    btn.disabled = false;
    btn.innerHTML = '';
    for (const c of [].concat(restoreContent)) {
      if (c == null) continue;
      btn.appendChild(typeof c === 'string' ? document.createTextNode(c) : c);
    }
  }
}

// 认证页 macOS 轻磨砂质感徽章 SVG（渐层玻璃底 + SF 线性图标，细腻聚焦不抢主按钮）
function authBadgeSvg(kind = 'lock') {
  const themes = {
    lock: { top: 'rgba(0, 122, 255, 0.16)', bottom: 'rgba(0, 122, 255, 0.05)', stroke: 'rgba(0, 122, 255, 0.24)', iconColor: 'var(--primary)', icon: SF_ICON_PATHS.lock },
    unlock: { top: 'rgba(0, 122, 255, 0.16)', bottom: 'rgba(0, 122, 255, 0.05)', stroke: 'rgba(0, 122, 255, 0.24)', iconColor: 'var(--primary)', icon: SF_ICON_PATHS.lock },
    shield: { top: 'rgba(52, 199, 89, 0.18)', bottom: 'rgba(52, 199, 89, 0.06)', stroke: 'rgba(52, 199, 89, 0.28)', iconColor: '#34C759', icon: SF_ICON_PATHS.shield },
    key: { top: 'rgba(175, 82, 222, 0.18)', bottom: 'rgba(175, 82, 222, 0.06)', stroke: 'rgba(175, 82, 222, 0.28)', iconColor: '#AF52DE', icon: SF_ICON_PATHS.key },
    success: { top: 'rgba(52, 199, 89, 0.18)', bottom: 'rgba(52, 199, 89, 0.06)', stroke: 'rgba(52, 199, 89, 0.28)', iconColor: '#34C759', icon: SF_ICON_PATHS['check-circle'] }
  };
  const key = themes[kind] ? kind : 'lock';
  const t = themes[key];
  const gradId = `fl-badge-grad-${key}`;
  return `<svg width="54" height="54" viewBox="0 0 54 54" fill="none" xmlns="http://www.w3.org/2000/svg" style="display:block;margin:0 auto;"><defs><linearGradient id="${gradId}" x1="27" y1="2" x2="27" y2="52" gradientUnits="userSpaceOnUse"><stop offset="0" stop-color="${t.top}"/><stop offset="1" stop-color="${t.bottom}"/></linearGradient></defs><rect x="2" y="2" width="50" height="50" rx="14.5" fill="url(#${gradId})" stroke="${t.stroke}" stroke-width="1"/><g transform="translate(14.5,14.5) scale(1.04)" stroke="${t.iconColor}" stroke-width="1.85" stroke-linecap="round" stroke-linejoin="round" fill="none">${t.icon}</g></svg>`;
}

// 苹果 Finder / Notes 风格精致文件图标 SVG
function fileTypeArtwork(entry, size = 24) {
  const isVdir = entry.kind === 'vdir';
  const isFolder = entry.kind === 'folder';
  const isNote = entry.kind === 'note';
  if (isVdir) {
    return `<svg width="${size}" height="${size}" viewBox="0 0 48 48" fill="none" aria-hidden="true"><path d="M5 12.5C5 10.0147 7.01472 8 9.5 8H17.8C19.1 8 20.3 8.6 21.1 9.6L23 12H38.5C40.9853 12 43 14.0147 43 16.5V35.5C43 37.9853 40.9853 40 38.5 40H9.5C7.01472 40 5 37.9853 5 35.5V12.5Z" fill="#5AC8FA"/><path d="M5 17C5 15.3431 6.34315 14 8 14H40C41.6569 14 43 15.3431 43 17V35.5C43 37.9853 40.9853 40 38.5 40H9.5C7.01472 40 5 37.9853 5 35.5V17Z" fill="#70D7FF"/><path d="M5 17C5 15.3431 6.34315 14 8 14H40C41.6569 14 43 15.3431 43 17V18.2C43 16.5431 41.6569 15.2 40 15.2H8C6.34315 15.2 5 16.5431 5 18.2V17Z" fill="rgba(255,255,255,0.42)"/></svg>`;
  }
  if (isFolder) {
    return `<svg width="${size}" height="${size}" viewBox="0 0 48 48" fill="none" aria-hidden="true"><path d="M5 12.5C5 10.0147 7.01472 8 9.5 8H17.8C19.1 8 20.3 8.6 21.1 9.6L23 12H38.5C40.9853 12 43 14.0147 43 16.5V35.5C43 37.9853 40.9853 40 38.5 40H9.5C7.01472 40 5 37.9853 5 35.5V12.5Z" fill="#5856D6"/><path d="M5 17C5 15.3431 6.34315 14 8 14H40C41.6569 14 43 15.3431 43 17V35.5C43 37.9853 40.9853 40 38.5 40H9.5C7.01472 40 5 37.9853 5 35.5V17Z" fill="#7D7AFF"/><rect x="17" y="22" width="14" height="10" rx="2" stroke="#FFFFFF" stroke-width="2" fill="none"/></svg>`;
  }
  if (isNote) {
    return `<svg width="${size}" height="${size}" viewBox="0 0 48 48" fill="none" aria-hidden="true"><rect x="8" y="6" width="32" height="36" rx="7" fill="#FFFFFF" stroke="rgba(0,0,0,0.08)" stroke-width="1.2"/><path d="M8 13C8 9.13401 11.134 6 15 6H33C36.866 6 40 9.13401 40 13V15H8V13Z" fill="#FFCC00"/><line x1="14" y1="22" x2="34" y2="22" stroke="rgba(0,0,0,0.16)" stroke-width="2" stroke-linecap="round"/><line x1="14" y1="28" x2="34" y2="28" stroke="rgba(0,0,0,0.12)" stroke-width="2" stroke-linecap="round"/><line x1="14" y1="34" x2="26" y2="34" stroke="rgba(0,0,0,0.12)" stroke-width="2" stroke-linecap="round"/></svg>`;
  }
  const cat = getCategory(entry);
  let accent = '#8E8E93';
  let tag = 'FILE';
  if (cat === '图片') { accent = '#34C759'; tag = 'IMG'; }
  else if (cat === '文档') { accent = '#007AFF'; tag = (entry.name || '').split('.').pop().slice(0, 4).toUpperCase() || 'DOC'; }
  else if (cat === '视频') { accent = '#AF52DE'; tag = 'VID'; }
  else if (cat === '音频') { accent = '#FF2D55'; tag = 'AUD'; }
  else if (cat === '代码') { accent = '#FF9500'; tag = 'CODE'; }
  else if (cat === '压缩包') { accent = '#8E8E93'; tag = 'ZIP'; }
  return `<svg width="${size}" height="${size}" viewBox="0 0 48 48" fill="none" aria-hidden="true"><path d="M10 8C10 5.79086 11.7909 4 14 4H29L38 13V40C38 42.2091 36.2091 44 34 44H14C11.7909 44 10 42.2091 10 40V8Z" fill="#FFFFFF" stroke="rgba(0,0,0,0.1)" stroke-width="1.2"/><path d="M29 4L38 13H31.5C30.1193 13 29 11.8807 29 10.5V4Z" fill="#E5E5EA"/><rect x="14" y="25" width="20" height="10" rx="3" fill="${accent}"/><text x="24" y="32.2" text-anchor="middle" fill="#FFFFFF" font-size="7.5" font-weight="700" font-family="-apple-system,sans-serif">${tag}</text></svg>`;
}

function getCurrentVaultName(fallback = '默认保险箱') {
  return state.currentVault ? state.currentVault.name : fallback;
}

function createVaultPill(opts = {}) {
  const vaultName = getCurrentVaultName(opts.defaultName || '默认保险箱');
  const attrs = {
    class: 'vault-pill' + (opts.class ? ' ' + opts.class : ''),
    title: opts.title || '切换或管理保险箱',
    onclick: e => toggleVaultMenu(e)
  };
  if (opts.id) attrs.id = opts.id;
  if (opts.style) attrs.style = opts.style;

  return el('div', attrs, [
    el('span', { class: 'vault-shield' + (opts.isMain ? ' topbar-shield' : ''), html: sfIcon('shield', 14, 1.9) }),
    el('span', { class: opts.isMain ? 'topbar-title' : 'vault-name' }, vaultName),
    el('span', { class: 'arrow', html: CHEVRON_DOWN_SVG })
  ]);
}

function formatSize(bytes) {
  if (bytes < 1024) return bytes + ' B';
  if (bytes < 1024 * 1024) return (bytes / 1024).toFixed(1) + ' KB';
  if (bytes < 1024 * 1024 * 1024) return (bytes / (1024*1024)).toFixed(1) + ' MB';
  return (bytes / (1024*1024*1024)).toFixed(2) + ' GB';
}

function formatCompactDate(ts) {
  if (!ts) return '';
  const d = new Date(ts);
  const now = new Date();
  const pad = n => String(n).padStart(2, '0');
  const timeStr = `${pad(d.getHours())}:${pad(d.getMinutes())}`;
  if (d.getFullYear() === now.getFullYear() && d.getMonth() === now.getMonth() && d.getDate() === now.getDate()) {
    return `今天 ${timeStr}`;
  }
  const yest = new Date(now.getFullYear(), now.getMonth(), now.getDate() - 1);
  if (d.getFullYear() === yest.getFullYear() && d.getMonth() === yest.getMonth() && d.getDate() === yest.getDate()) {
    return `昨天 ${timeStr}`;
  }
  if (d.getFullYear() === now.getFullYear()) {
    return `${pad(d.getMonth() + 1)}/${pad(d.getDate())} ${timeStr}`;
  }
  return `${d.getFullYear()}/${pad(d.getMonth() + 1)}/${pad(d.getDate())}`;
}

function formatDate(ts) {
  const d = new Date(ts);
  try {
    return new Intl.DateTimeFormat('zh-CN', { year:'numeric', month:'long', day:'numeric', hour:'numeric', minute:'2-digit', hour12: true }).format(d);
  } catch {
    return d.toLocaleString('zh-CN');
  }
}

function getCategory(item) {
  if (typeof item === 'object' && item !== null) {
    if (item.kind === 'note') return '便签';
    if (item.kind === 'folder' || item.kind === 'vdir') return '文件夹';
    item = item.name;
  }
  const name = String(item || '');
  const ext = (name.split('.').pop() || '').toLowerCase();
  if (ext === 'note') return '便签';
  if (['jpg','jpeg','png','gif','bmp','webp','svg','heic','heif','tif','tiff','ico'].includes(ext)) return '图片';
  if (['mp4','mov','avi','mkv','flv','wmv','webm','m4v'].includes(ext)) return '视频';
  if (['mp3','wav','flac','aac','ogg','m4a','wma'].includes(ext)) return '音频';
  if (['pdf','doc','docx','xls','xlsx','ppt','pptx','txt','rtf','md','markdown','csv','tsv','pages','numbers','key'].includes(ext)) return '文档';
  if (['zip','rar','7z','tar','gz','bz2'].includes(ext)) return '压缩包';
  if (['js','ts','jsx','tsx','py','java','c','cpp','h','rs','go','swift','html','css','json','xml','yml','yaml'].includes(ext)) return '代码';
  return '其他';
}

function showToast(msg, opts = false) {
  const isError = typeof opts === 'boolean' ? opts : !!opts?.isError;
  const duration = (typeof opts === 'object' && opts?.duration) ? opts.duration : (typeof opts === 'number' ? opts : 2500);
  const actionLabel = typeof opts === 'object' ? opts?.actionLabel : null;
  const onAction = typeof opts === 'object' ? opts?.onAction : null;

  const container = $('#toastContainer');
  const t = el('div', { class: 'toast' + (isError ? ' error' : '') }, [
    el('span', {}, msg)
  ]);

  let dismissed = false;
  const dismiss = () => {
    if (dismissed) return;
    dismissed = true;
    t.style.transition = 'opacity 0.3s, transform 0.3s';
    t.style.opacity = '0';
    t.style.transform = 'translateY(-10px)';
    setTimeout(() => t.remove(), 300);
  };

  if (actionLabel && typeof onAction === 'function') {
    const actionBtn = el('button', {
      class: 'toast-action-btn',
      onclick: () => {
        dismiss();
        onAction();
      }
    }, actionLabel);
    t.appendChild(actionBtn);
  }

  container.appendChild(t);
  setTimeout(dismiss, duration);
}
function showError(msg) { showToast(msg, true); }

let clipboardTimerId = null;
function startClipboardCountdown(seconds = 30, label = '恢复码') {
  if (clipboardTimerId) clearInterval(clipboardTimerId);
  const container = $('#toastContainer');
  let remaining = seconds;
  const t = el('div', { class: 'toast' }, `${label}已复制（防窥保护：${remaining}s 后自动清空）`);
  container.appendChild(t);

  clipboardTimerId = setInterval(() => {
    remaining--;
    if (remaining > 0) {
      t.textContent = `${label}已复制（防窥保护：${remaining}s 后自动清空）`;
    } else {
      clearInterval(clipboardTimerId);
      clipboardTimerId = null;
      t.textContent = `剪贴板已自动清空，保护您的隐私安全`;
      setTimeout(() => {
        t.style.transition = 'opacity 0.3s, transform 0.3s';
        t.style.opacity = '0';
        t.style.transform = 'translateY(-10px)';
        setTimeout(() => t.remove(), 300);
      }, 2500);
    }
  }, 1000);
}

async function copySensitiveWithNotice(text, label = '恢复码') {
  try {
    await invoke('copy_sensitive_text', { text, timeoutSecs: 30 });
    startClipboardCountdown(30, label);
  } catch (err) {
    try {
      await navigator.clipboard.writeText(text);
      showToast(`${label}已复制`);
    } catch {
      showToast('复制失败，请手动选择复制', true);
    }
  }
}

// ===== 密码强度检测 =====
function checkPasswordStrength(pwd) {
  if (!pwd) return { score: 0, text: '', level: 'none', valid: false };
  if (pwd.length < 8) return { score: 1, text: '密码过短（至少 8 位）', level: 'weak', valid: false };

  // 常见弱密码与规律校验
  const weakPatterns = [
    /^12345678/i,
    /^password/i,
    /^qwerty/i,
    /^admin/i,
    /^(\w)\1{7,}$/i, // 全部连续相同字符
    /^\d+$/ // 纯数字
  ];
  for (const pat of weakPatterns) {
    if (pat.test(pwd)) {
      return { score: 1, text: '密码过于简单，容易被 AI/字典工具破解', level: 'weak', valid: false };
    }
  }

  let score = 0;
  if (pwd.length >= 8) score += 1;
  if (pwd.length >= 12) score += 1;
  if (/[a-z]/.test(pwd)) score += 1;
  if (/[A-Z]/.test(pwd)) score += 1;
  if (/[0-9]/.test(pwd)) score += 1;
  if (/[^a-zA-Z0-9]/.test(pwd)) score += 1;

  if (score <= 3) return { score: 2, text: '密码强度：中等（建议混入大写字母与符号）', level: 'medium', valid: true };
  return { score: 3, text: '密码强度：高（具备强抗 AI/暴力破解能力）', level: 'strong', valid: true };
}

function createAuthInputWrap(input, { leftIcon = null, rightEl = null, wrapClass = '' } = {}) {
  const classes = ['auth-input-wrap'];
  if (wrapClass) classes.push(wrapClass);
  if (leftIcon) classes.push('has-left-icon');
  if (rightEl) classes.push('has-right-btn');
  const children = [];
  if (leftIcon) {
    children.push(el('span', { class: 'auth-input-icon', html: sfIcon(leftIcon, 14, 1.8) }));
  }
  children.push(input);
  if (rightEl) children.push(rightEl);
  return el('div', { class: classes.join(' ') }, children);
}

function createPasswordField(attrs = {}, wrapClass = '') {
  const { leftIcon = 'lock', ...inputAttrs } = attrs;
  const input = el('input', { type: 'password', class: 'form-input', ...inputAttrs });
  const eyeBtn = el('button', {
    type: 'button',
    class: 'pwd-eye-btn',
    title: '显示密码',
    'aria-label': '显示或隐藏密码',
    html: sfIcon('eye', 15, 1.75)
  });
  eyeBtn.addEventListener('click', () => {
    if (input.disabled) return;
    const show = input.type === 'password';
    input.type = show ? 'text' : 'password';
    eyeBtn.innerHTML = sfIcon(show ? 'eye-off' : 'eye', 15, 1.75);
    eyeBtn.title = show ? '隐藏密码' : '显示密码';
    input.focus();
  });
  const wrap = createAuthInputWrap(input, { leftIcon: leftIcon || null, rightEl: eyeBtn, wrapClass });
  return { wrap, input, eyeBtn };
}

function createPasswordInputWithMeter(placeholder) {
  const { wrap, input, eyeBtn } = createPasswordField({ placeholder }, 'has-meter');
  const bar = el('div', { class: 'strength-bar' });
  const meter = el('div', { class: 'strength-meter' }, [bar]);
  const text = el('div', { class: 'strength-text' });

  input.addEventListener('input', () => {
    const res = checkPasswordStrength(input.value);
    if (!input.value) {
      bar.style.width = '0%';
      text.textContent = '';
      return;
    }
    if (res.level === 'weak') {
      bar.style.width = '33%';
      bar.style.background = 'var(--danger)';
      text.textContent = res.text;
      text.style.color = 'var(--danger)';
    } else if (res.level === 'medium') {
      bar.style.width = '66%';
      bar.style.background = '#FF9500';
      text.textContent = res.text;
      text.style.color = '#FF9500';
    } else if (res.level === 'strong') {
      bar.style.width = '100%';
      bar.style.background = '#34C759';
      text.textContent = res.text;
      text.style.color = '#34C759';
    }
  });

  return { input, eyeBtn, elements: [wrap, meter, text] };
}

// ===== Multi-Vault Info =====
async function loadVaultsInfo() {
  try {
    state.vaults = await invoke('list_vaults');
    state.currentVault = await invoke('get_current_vault');
    state.hasSavedPassword = state.currentVault ? state.currentVault.has_saved_password : false;
  } catch (e) {
    console.error('加载保险箱信息失败:', e);
  }
}

async function switchVault(vaultId) {
  hideAllMenus();
  if (state.currentVault && state.currentVault.id === vaultId) return;
  try {
    closeModal();
    const info = await invoke('switch_vault', { vaultId });
    state.currentVault = info;
    state.entries = [];
    state.thumbCache.clear();
    state.currentFolderId = null;
    state.internalDragging = false;
    state.selectedIds.clear();
    state.multiSelectMode = false;
    state.hasSavedPassword = info.has_saved_password;
    state.hasSessionPin = await invoke('has_session_pin').catch(() => false);
    if (state.lockoutInterval) { clearInterval(state.lockoutInterval); state.lockoutInterval = null; }
    state.lockoutRemaining = 0;
    await loadVaultsInfo();

    if (info.exists) {
      state.screen = 'unlock';
    } else {
      state.screen = 'setup';
    }
    showToast(`已切换至「${info.name}」`);
    render();
  } catch (e) {
    showError('切换失败: ' + e);
  }
}

// ===== Idle Auto-Lock =====
// Rust 侧为权威判定，前端活动需节流上报心跳（mousemove 频率很高）
let lastActivitySync = 0;
function resetIdleTimer() {
  state.lastActivity = Date.now();
  const now = Date.now();
  if (now - lastActivitySync > 10000) {
    lastActivitySync = now;
    invoke('touch_activity').catch(() => {});
  }
}
async function initAutoLockListener() {
  try {
    await listen('vault-auto-locked', async () => {
      if (state.screen !== 'main') return;
      closeModal();
      state.entries = [];
      state.thumbCache.clear();
      state.currentFolderId = null;
      state.internalDragging = false;
      state.selectedIds.clear();
      state.multiSelectMode = false;
      state.searchQuery = '';
      if (state.currentVault) state.currentVault.is_unlocked = false;
      state.hasSessionPin = await invoke('has_session_pin').catch(() => false);
      state.screen = 'unlock';
      render();
      showToast('长时间无操作，已自动锁定');
    });
  } catch {}
}

async function initAutoSaveListener() {
  try {
    await listen('vault-entry-auto-saved', async (e) => {
      const entryId = e.payload;
      try {
        state.thumbCache.delete(entryId);
        state.entries = await invoke('list_entries');
        const entry = state.entries.find(x => x.id === entryId);
        const name = entry ? entry.name : '文件';
        showToast(`已自动加密同步保存：${name}`);
        const list = $('#listContainer');
        if (list) renderListInto(list);
      } catch (err) { console.warn(err); }
    });
    await listen('vault-entries-expired', async (e) => {
      const names = Array.isArray(e.payload) ? e.payload : [];
      try {
        state.entries = await invoke('list_entries');
        if (state.screen === 'main') render();
        if (names.length > 0) {
          showToast(`${names.length} 项限时条目已到期并物理销毁`, { duration: 4000 });
        }
      } catch {}
    });
  } catch {}
}

async function initWatchFolderListener() {
  try {
    await listen('watch-folder-imported', async (e) => {
      const res = e && e.payload ? e.payload : null;
      try {
        state.entries = await invoke('list_entries');
        if (state.screen === 'main') render();
        if (res && res.imported_count > 0) {
          showToast(`安全投递箱已自动加密导入 ${res.imported_count} 项文件`, { duration: 3600 });
        }
      } catch {}
    });
  } catch {}
}

let progressDismissTimer = null;
function handleOperationProgress(p) {
  const card = $('#operationProgressCard');
  if (!card) return;
  const iconEl = $('#progressToastIcon');
  if (p.is_finished) {
    $('#progressToastBadge').textContent = '100%';
    $('#progressToastFill').style.width = '100%';
    if (iconEl) {
      iconEl.dataset.state = 'done';
      iconEl.style.color = '#34C759';
      iconEl.innerHTML = sfIcon('check-circle', 16, 2);
    }
    $('#progressToastTitle').textContent = p.stage === 'export' ? '导出完成' : '加密完成';
    $('#progressToastFile').textContent = `共 ${p.total_files} 个文件处理完毕`;
    clearTimeout(progressDismissTimer);
    progressDismissTimer = setTimeout(() => {
      card.classList.add('hidden');
    }, 1500);
    return;
  }

  clearTimeout(progressDismissTimer);
  card.classList.remove('hidden');
  const isExport = p.stage === 'export';
  if (iconEl) {
    iconEl.dataset.state = 'running';
    iconEl.style.color = 'var(--primary)';
    iconEl.innerHTML = sfIcon(isExport ? 'export' : 'bolt', 16, 2);
  }
  $('#progressToastTitle').textContent = isExport
    ? `正在导出 (${p.current_file}/${p.total_files})`
    : `正在并发加密 (${p.current_file}/${p.total_files})`;
  const pct = Math.min(100, Math.max(0, Math.round(p.percent)));
  $('#progressToastBadge').textContent = `${pct}%`;
  $('#progressToastFill').style.width = `${pct}%`;
  $('#progressToastFile').textContent = p.file_name || '处理中…';
  $('#progressToastBytes').textContent = `${formatSize(p.processed_bytes)} / ${formatSize(p.total_bytes)}`;
}

async function initOperationProgressListener() {
  try {
    await listen('vault-operation-progress', event => {
      if (event && event.payload) {
        handleOperationProgress(event.payload);
      }
    });
  } catch {}
}
function startIdleMonitor() {
  if (state.idleTimer) clearInterval(state.idleTimer);
  state.idleTimer = setInterval(() => {
    if (state.screen !== 'main') return;
    const mins = state.autoLockMinutes;
    if (mins <= 0) return;
    if (Date.now() - state.lastActivity >= mins * 60 * 1000) doLock();
  }, 5000);
}
['mousemove','keydown','click','scroll','touchstart'].forEach(evt => {
  window.addEventListener(evt, resetIdleTimer, true);
});

// ===== Rendering =====
function render() {
  const app = $('#app');
  app.innerHTML = '';
  hideAllMenus();
  localizeStaticMenus();
  switch (state.screen) {
    case 'loading': app.appendChild(renderLoading()); break;
    case 'setup': app.appendChild(renderSetup()); break;
    case 'unlock': app.appendChild(renderUnlock()); break;
    case 'main': app.appendChild(renderMain()); setupDragDrop(); break;
    case 'recovery-code': app.appendChild(renderRecoveryCode()); break;
    case 'recovery-flow': app.appendChild(renderRecoveryFlow()); break;
  }
}

const AUTH_SHOWCASE_PRESETS = {
  unlock: {
    badgeKind: 'shield',
    title: 'FileLocker 安全空间',
    subtitle: '纯本地离线加密，密码不存盘、不联网，仅在内存临时解密。',
    features: [
      { icon: 'lock', title: 'AES-256-GCM 流式分块加密', desc: '大文件分块独立鉴权，防篡改不落盘' },
      { icon: 'key', title: 'Argon2id 抗暴力密钥派生', desc: '配合安全冷却与系统钥匙串双重保护' },
      { icon: 'eye-off', title: '零明文预览与防窥保护', desc: '支持隐私遮罩与胁迫伪装保险箱隔离' }
    ],
    footText: '本地加密沙盒已就绪'
  },
  setup: {
    badgeKind: 'shield',
    title: '开启加密保险箱',
    subtitle: '本地派生不可逆主密钥，您的数据完全由自己掌控。',
    features: [
      { icon: 'shield', title: '纯本地无后门', desc: '密码与密钥永不上传，作者也无法查看您的数据' },
      { icon: 'key', title: '一次性应急恢复码', desc: '创建完成后请立即抄录或妥善保存' },
      { icon: 'box', title: '多保险箱物理隔离', desc: '支持独立密码、独立目录与胁迫密码空间' }
    ],
    footText: '将在本机安全目录初始化'
  },
  recovery: {
    badgeKind: 'key',
    title: '安全恢复与密钥重封装',
    subtitle: '通过一次性恢复码验证所有权并轮换新的主密码。',
    features: [
      { icon: 'key', title: '高熵恢复码本地校验', desc: '支持直接验证并重新封装保险箱主密钥' },
      { icon: 'lock', title: '既有加密文件无损保留', desc: '重置密码后可立即解锁访问全部内容' },
      { icon: 'refresh', title: '自动生成全新恢复码', desc: '重置成功瞬间作废旧恢复码以确保安全' }
    ],
    footText: '全程离线本地重封装'
  }
};

function createAuthBadgeNode(kind = 'lock', extraClass = '') {
  const safeKind = ['lock', 'unlock', 'shield', 'key', 'success'].includes(kind) ? kind : 'lock';
  return el('div', {
    class: `auth-badge-halo halo-${safeKind}` + (extraClass ? ' ' + extraClass : ''),
    'data-tauri-drag-region': ''
  }, [
    el('div', { class: 'lock-icon', 'data-tauri-drag-region': '', html: authBadgeSvg(safeKind) })
  ]);
}

function createAuthShowcase(presetKey) {
  const preset = AUTH_SHOWCASE_PRESETS[presetKey] || AUTH_SHOWCASE_PRESETS.unlock;
  return el('div', { class: 'auth-showcase', 'data-tauri-drag-region': '' }, [
    el('div', { class: 'auth-showcase-head', 'data-tauri-drag-region': '' }, [
      createAuthBadgeNode(preset.badgeKind),
      el('div', { class: 'auth-showcase-title', 'data-tauri-drag-region': '' }, preset.title),
      el('div', { class: 'auth-showcase-sub', 'data-tauri-drag-region': '' }, preset.subtitle),
      el('div', { class: 'auth-feature-list', 'data-tauri-drag-region': '' }, preset.features.map(f =>
        el('div', { class: 'auth-feature-item' }, [
          el('div', { class: 'auth-feature-icon', html: sfIcon(f.icon, 14, 1.85) }),
          el('div', { class: 'auth-feature-body' }, [
            el('div', { class: 'auth-feature-name' }, f.title),
            el('div', { class: 'auth-feature-desc' }, f.desc)
          ])
        ])
      ))
    ]),
    el('div', { class: 'auth-showcase-foot', 'data-tauri-drag-region': '' }, [
      el('span', { class: 'auth-status-dot', 'aria-hidden': 'true' }),
      el('span', {}, preset.footText)
    ])
  ]);
}

function createAuthLayout({ showcaseKey = null, footerText = '所有文件仅在本地加密 · 密钥不离开本机' } = {}) {
  const container = el('div', { class: 'auth-container', 'data-tauri-drag-region': '' });

  container.appendChild(el('div', { class: 'auth-stage-decor', 'data-tauri-drag-region': '' }, [
    el('div', { class: 'auth-dot-grid' }),
    el('div', { class: 'auth-glow-orb orb-a' }),
    el('div', { class: 'auth-glow-orb orb-b' })
  ]));

  container.appendChild(el('div', { class: 'auth-brand-corner', 'data-tauri-drag-region': '' }, [
    el('span', { class: 'brand-icon', html: sfIcon('shield', 14, 1.9) }),
    el('span', {}, 'FileLocker'),
    el('span', { class: 'brand-tag' }, '本地安全库')
  ]));

  const card = el('div', {
    class: 'auth-card' + (showcaseKey ? '' : ' auth-card-compact'),
    'data-tauri-drag-region': ''
  });
  if (showcaseKey) card.appendChild(createAuthShowcase(showcaseKey));
  const pane = el('div', { class: 'auth-form-pane', 'data-tauri-drag-region': '' });
  card.appendChild(pane);
  container.appendChild(card);

  if (footerText) {
    container.appendChild(el('div', { class: 'auth-footer-note', 'data-tauri-drag-region': '' }, [
      el('span', { class: 'foot-icon', html: sfIcon('lock', 12, 1.9) }),
      el('span', {}, footerText)
    ]));
  }

  return { container, card, pane };
}

function renderLoading() {
  const { container, pane } = createAuthLayout({ footerText: '' });
  pane.append(
    createAuthBadgeNode('lock'),
    el('div', { class: 'auth-title' }, '文件保险箱'),
    el('div', { class: 'auth-desc' }, '正在检查保险箱状态…')
  );
  return container;
}

function renderSetup() {
  const { container, pane } = createAuthLayout({ showcaseKey: 'setup' });
  const errDiv = el('div', { class: 'error-text' });
  const pwMeter = createPasswordInputWithMeter('设置主密码（至少 8 位）');
  const pwd1 = pwMeter.input;
  const pwd2Field = createPasswordField({ placeholder: '确认主密码' });
  const pwd2 = pwd2Field.input;
  const rememberCb = el('input', { type: 'checkbox' });
  rememberCb.checked = false; // 默认不勾选，符合最高安全基线
  let submitting = false;

  const vaultPill = createVaultPill({
    class: 'setup-pill',
    title: '切换保险箱'
  });

  const submit = async () => {
    if (submitting) return;
    const p1 = pwd1.value, p2 = pwd2.value;
    const rem = rememberCb.checked;
    errDiv.textContent = '';
    const check = checkPasswordStrength(p1);
    if (!check.valid) { errDiv.textContent = check.text; return; }
    if (p1 !== p2) { errDiv.textContent = '两次输入的密码不一致'; return; }
    submitting = true;
    setButtonLoading(btn, true, '正在生成主密钥…', '创建并解锁', [pwd1, pwMeter.eyeBtn, pwd2, pwd2Field.eyeBtn, rememberCb]);
    await waitNextPaint();
    try {
      const code = await invoke('setup_password', { password: p1, remember: rem });
      state.pendingRecoveryCode = code;
      state.entries = [];
      state.hasSavedPassword = rem;
      await loadVaultsInfo();
      state.screen = 'recovery-code';
      render();
    } catch (e) {
      errDiv.textContent = e || '创建失败';
      setButtonLoading(btn, false, '', '创建并解锁', [pwd1, pwMeter.eyeBtn, pwd2, pwd2Field.eyeBtn, rememberCb]);
      submitting = false;
    }
  };
  pwd1.addEventListener('keydown', e => { if (e.key === 'Enter') pwd2.focus(); });
  pwd2.addEventListener('keydown', e => { if (e.key === 'Enter') submit(); });
  const btn = el('button', { class: 'btn btn-primary', onclick: submit }, t('创建并解锁'));

  pane.append(
    createAuthBadgeNode('lock', 'auth-form-icon hide-on-split'),
    el('div', { class: 'auth-title', 'data-tauri-drag-region': '' }, t('初始化保险箱')),
    vaultPill,
    el('div', { class: 'auth-desc' }, '密码用于加密派生主密钥，请设置 8 位以上高强度密码。\n若忘记密码，仅可通过恢复码重置。'),
    ...pwMeter.elements,
    pwd2Field.wrap,
    el('label', { class: 'form-checkbox' }, [rememberCb, ' 记住此保险箱密码']),
    el('div', { class: 'form-checkbox-hint' }, '仅建议在个人私有电脑开启，公共设备建议关闭以防凭据被访问。'),
    errDiv, btn
  );
  setTimeout(() => pwd1.focus(), 50);
  return container;
}

function startLockoutCountdown(seconds, btn, input, errEl) {
  if (state.lockoutInterval) clearInterval(state.lockoutInterval);
  state.lockoutRemaining = seconds;
  input.disabled = true;
  btn.disabled = true;

  const update = () => {
    if (state.lockoutRemaining <= 0) {
      clearInterval(state.lockoutInterval);
      state.lockoutInterval = null;
      input.disabled = false;
      btn.disabled = false;
      btn.textContent = '解锁';
      errEl.textContent = '安全冷却结束，请重新输入密码';
      input.focus();
    } else {
      btn.textContent = `安全锁定中 (${state.lockoutRemaining}s)`;
      errEl.textContent = `输错次数过多，触发防暴力破解保护，请等待 ${state.lockoutRemaining} 秒后再试`;
      state.lockoutRemaining--;
    }
  };

  update();
  state.lockoutInterval = setInterval(update, 1000);
}

function renderUnlock() {
  const { container, pane } = createAuthLayout({
    showcaseKey: 'unlock',
    footerText: '所有文件仅在本地加密 · 密钥不离开本机 · 按 Return 键快速解锁'
  });
  const errDiv = el('div', { class: 'error-text' });
  const pwdField = createPasswordField({ placeholder: t('输入密码') });
  const pwd = pwdField.input;
  const rememberCb = el('input', { type: 'checkbox' });
  rememberCb.checked = !!state.hasSavedPassword;

  let unlocking = false;
  const unlockBtn = el('button', { class: 'btn btn-primary', onclick: () => doUnlock() }, t('解锁'));

  const vaultPill = createVaultPill({
    title: '切换保险箱'
  });

  const doUnlock = async () => {
    if (unlocking || state.lockoutRemaining > 0) return;
    const p = pwd.value;
    errDiv.textContent = '';
    if (!p) { errDiv.textContent = '请输入密码'; return; }
    unlocking = true;
    setButtonLoading(unlockBtn, true, '正在验证并解锁…', '解锁', [pwd, pwdField.eyeBtn, rememberCb, keychainBtn, bioBtn]);
    await waitNextPaint();
    try {
      const entries = await invoke('unlock', { password: p, remember: rememberCb.checked });
      state.entries = entries;
      state.hasSavedPassword = rememberCb.checked;
      if (state.currentVault) state.currentVault.is_unlocked = true;
      if (state.lockoutInterval) { clearInterval(state.lockoutInterval); state.lockoutInterval = null; }
      state.lockoutRemaining = 0;
      enterMain();
    } catch (e) {
      const errStr = String(e || '解锁失败');
      errDiv.textContent = errStr;
      setButtonLoading(unlockBtn, false, '', '解锁', [pwd, pwdField.eyeBtn, rememberCb, keychainBtn, bioBtn]);
      unlocking = false;

      // 提取剩余冷却秒数，触发倒计时 UI
      const match = errStr.match(/请等待\s*(\d+)\s*秒/);
      if (match) {
        startLockoutCountdown(parseInt(match[1]), unlockBtn, pwd, errDiv);
      } else {
        pwd.focus();
      }
    }
  };

  const keychainBtn = el('button', {
    class: 'btn bio-btn',
    style: 'display:flex;align-items:center;justify-content:center;gap:6px;',
    onclick: () => doKeychainUnlock()
  }, [el('span', { class: 'bio-icon', html: sfIcon('bolt', 15, 1.8) }), ' 使用已记住的密码解锁']);

  const doKeychainUnlock = async () => {
    if (unlocking || state.lockoutRemaining > 0) return;
    unlocking = true;
    errDiv.textContent = '';
    const restoreNodes = () => [el('span', { class: 'bio-icon', html: sfIcon('bolt', 15, 1.8) }), ' 使用已记住的密码解锁'];
    setButtonLoading(keychainBtn, true, '正在解锁…', [], [pwd, pwdField.eyeBtn, rememberCb, unlockBtn]);
    await waitNextPaint();
    try {
      const entries = await invoke('unlock_with_keychain');
      state.entries = entries;
      if (state.currentVault) state.currentVault.is_unlocked = true;
      enterMain();
    } catch (e) {
      const errStr = String(e || '解锁失败，请输入密码');
      errDiv.textContent = errStr;
      setButtonLoading(keychainBtn, false, '', restoreNodes(), [pwd, pwdField.eyeBtn, rememberCb, unlockBtn]);
      unlocking = false;

      const match = errStr.match(/请等待\s*(\d+)\s*秒/);
      if (match) {
        startLockoutCountdown(parseInt(match[1]), unlockBtn, pwd, errDiv);
      }
    }
  };

  const bioBtn = el('button', {
    class: 'btn bio-btn',
    style: 'display:flex;align-items:center;justify-content:center;gap:6px;',
    onclick: () => doBioUnlock()
  }, [el('span', { class: 'bio-icon', html: sfIcon('fingerprint', 17, 1.75) }), ' Touch ID 快速解锁']);

  const doBioUnlock = async () => {
    if (unlocking || state.lockoutRemaining > 0) return;
    unlocking = true;
    errDiv.textContent = '';
    const restoreNodes = () => [el('span', { class: 'bio-icon', html: sfIcon('fingerprint', 17, 1.75) }), ' Touch ID 快速解锁'];
    setButtonLoading(bioBtn, true, '请验证指纹或设备密码…', [], [pwd, pwdField.eyeBtn, rememberCb, unlockBtn]);
    await waitNextPaint();
    try {
      const entries = await invoke('unlock_with_biometrics');
      state.entries = entries;
      if (state.currentVault) state.currentVault.is_unlocked = true;
      enterMain();
    } catch (e) {
      const errStr = String(e || 'Touch ID 验证失败');
      errDiv.textContent = errStr;
      setButtonLoading(bioBtn, false, '', restoreNodes(), [pwd, pwdField.eyeBtn, rememberCb, unlockBtn]);
      unlocking = false;

      const match = errStr.match(/请等待\s*(\d+)\s*秒/);
      if (match) {
        startLockoutCountdown(parseInt(match[1]), unlockBtn, pwd, errDiv);
      }
    }
  };

  const goRecovery = () => {
    state.recoveryStep = 1;
    state.recoveryCodeInput = '';
    state.screen = 'recovery-flow';
    render();
  };
  pwd.addEventListener('keydown', e => { if (e.key === 'Enter') doUnlock(); });

  const controlsRow = el('div', { class: 'auth-controls-row' }, [
    el('label', { class: 'form-checkbox' }, [rememberCb, ' 记住密码']),
    el('button', { type: 'button', class: 'link-btn', title: '用恢复码找回并重置密码', onclick: goRecovery }, '忘记密码？')
  ]);

  let pinSection = null;
  let pinInput = null;
  if (state.hasSessionPin) {
    pinInput = el('input', {
      type: 'password',
      id: 'pinUnlockInput',
      class: 'form-input',
      style: 'flex:1;margin-bottom:0;letter-spacing:0.25em;text-align:center;font-weight:600;',
      maxlength: '12',
      inputmode: 'numeric',
      placeholder: '输入 4~12 位会话快捷 PIN'
    });
    const pinBtn = el('button', {
      type: 'button',
      id: 'pinUnlockBtn',
      class: 'btn btn-secondary',
      style: 'width:auto;padding:8px 14px;white-space:nowrap;',
      onclick: () => doPinUnlock()
    }, '快捷 PIN 解锁');
    const doPinUnlock = async () => {
      if (unlocking || state.lockoutRemaining > 0) return;
      const pv = (pinInput.value || '').trim();
      errDiv.textContent = '';
      if (!pv) { errDiv.textContent = '请输入会话快捷 PIN'; return; }
      unlocking = true;
      setButtonLoading(pinBtn, true, '验证中…', '快捷 PIN 解锁', [pinInput, pwd, unlockBtn]);
      await waitNextPaint();
      try {
        const entries = await invoke('unlock_with_pin', { pin: pv });
        state.entries = entries;
        if (state.currentVault) state.currentVault.is_unlocked = true;
        enterMain();
      } catch (e) {
        errDiv.textContent = String(e || 'PIN 解锁失败');
        setButtonLoading(pinBtn, false, '', '快捷 PIN 解锁', [pinInput, pwd, unlockBtn]);
        unlocking = false;
        const stillHasPin = await invoke('has_session_pin').catch(() => false);
        state.hasSessionPin = !!stillHasPin;
        if (!state.hasSessionPin) {
          if (pinSection) pinSection.style.display = 'none';
          pwd.focus();
        } else {
          pinInput.value = '';
          pinInput.focus();
        }
      }
    };
    pinInput.addEventListener('keydown', e => { if (e.key === 'Enter') doPinUnlock(); });
    pinSection = el('div', { class: 'pin-unlock-box', id: 'pinUnlockSection' }, [
      el('div', { class: 'pin-unlock-label' }, [
        el('span', { html: sfIcon('key', 13, 2), style: 'display:inline-flex;' }),
        '会话快捷数字 PIN（免钥匙串交互 · 仅内存）'
      ]),
      el('div', { class: 'pin-unlock-row' }, [pinInput, pinBtn])
    ]);
  }

  pane.append(
    createAuthBadgeNode('lock', 'auth-form-icon hide-on-split'),
    el('div', { class: 'auth-title', 'data-tauri-drag-region': '' }, '解锁保险箱'),
    vaultPill
  );
  if (pinSection) pane.append(pinSection);
  pane.append(
    pwdField.wrap,
    controlsRow,
    errDiv,
    unlockBtn
  );
  if (state.hasSavedPassword) {
    const isBio = state.biometricsAvailable && state.biometricsEnabled;
    pane.append(isBio ? bioBtn : keychainBtn);
  }

  if (state.lockoutRemaining > 0) {
    startLockoutCountdown(state.lockoutRemaining, unlockBtn, pwd, errDiv);
  } else if (pinInput) {
    setTimeout(() => pinInput.focus(), 50);
  } else {
    setTimeout(() => pwd.focus(), 50);
  }
  return container;
}

function renderRecoveryCode() {
  const { container, pane } = createAuthLayout({ showcaseKey: 'setup' });
  const copyBtn = el('button', {
    class: 'btn btn-secondary',
    style: 'width:100%;margin-bottom:10px;display:flex;align-items:center;justify-content:center;gap:6px;',
    onclick: () => copySensitiveWithNotice(state.pendingRecoveryCode, '恢复码')
  }, [el('span', { html: sfIcon('clipboard', 15), style: 'display:inline-flex;' }), ' 复制恢复码']);
  const done = () => { state.pendingRecoveryCode = ''; enterMain(); };

  pane.append(
    createAuthBadgeNode('shield', 'auth-form-icon hide-on-split'),
    el('div', { class: 'auth-title' }, '请保存您的恢复码'),
    el('div', { class: 'auth-desc' }, '如果忘记密码，您可以使用此恢复码重置密码。'),
    el('div', { class: 'recovery-warning' }, '恢复码只显示一次！请务必妥善保存，丢失将无法找回。'),
    el('div', { class: 'recovery-code-box' }, state.pendingRecoveryCode),
    copyBtn,
    el('button', { class: 'btn btn-primary', onclick: done }, '我已保存，进入保险箱')
  );
  return container;
}

function renderRecoveryFlow() {
  const { container, pane } = createAuthLayout({ showcaseKey: 'recovery' });
  const steps = el('div', { class: 'steps' });
  for (let i = 1; i <= 3; i++) steps.appendChild(el('div', { class: 'step-dot' + (i <= state.recoveryStep ? ' active' : '') }));
  const errDiv = el('div', { class: 'error-text' });

  if (state.recoveryStep === 1) {
    const modeSeg = el('div', { class: 'seg-group', style: 'margin-bottom:12px;' }, [
      el('button', {
        id: 'recModeCodeBtn',
        class: 'seg-btn' + (state.recoveryMode !== 'shards' ? ' active' : ''),
        onclick: () => { state.recoveryMode = 'code'; render(); }
      }, '24 位恢复码'),
      el('button', {
        id: 'recModeShardsBtn',
        class: 'seg-btn' + (state.recoveryMode === 'shards' ? ' active' : ''),
        onclick: () => { state.recoveryMode = 'shards'; render(); }
      }, 'Shamir 门限分片')
    ]);

    if (state.recoveryMode === 'shards') {
      const shardsInput = el('textarea', {
        id: 'recoveryShardsInput',
        class: 'form-input',
        style: 'min-height:110px;font-family:monospace;font-size:12px;line-height:1.5;resize:vertical;',
        placeholder: '每行粘贴 1 份 FLSHARD1-... 恢复分片（如 2-of-3 门限只需贴入任意 2 份）',
        value: state.recoveryShardsInput || ''
      });
      shardsInput.value = state.recoveryShardsInput || '';
      const nextShards = () => {
        const lines = shardsInput.value.split('\n').map(l => l.trim()).filter(Boolean);
        if (lines.length < 2) { errDiv.textContent = '请至少贴入 2 份有效的 Shamir 恢复分片'; return; }
        state.recoveryShardsInput = shardsInput.value;
        state.recoveryStep = 2;
        render();
      };
      pane.append(
        createAuthBadgeNode('key', 'auth-form-icon hide-on-split'),
        el('div', { class: 'auth-title' }, '使用恢复码重置'),
        modeSeg,
        el('div', { class: 'auth-desc' }, '第 1 步：粘贴凑齐门限数量的 Shamir 密钥分片'),
        steps, shardsInput, errDiv,
        el('button', { class: 'btn btn-primary', onclick: nextShards }, '下一步'),
        el('button', { class: 'link-btn', onclick: () => { state.screen = 'unlock'; render(); } }, '返回解锁')
      );
      setTimeout(() => shardsInput.focus(), 50);
    } else {
      const codeInput = el('input', { class: 'form-input', placeholder: '请输入恢复码', value: state.recoveryCodeInput || '' });
      const codeWrap = createAuthInputWrap(codeInput, { leftIcon: 'key' });
      codeInput.addEventListener('keydown', e => { if (e.key === 'Enter') next(); });
      const next = () => {
        if (!codeInput.value.trim()) { errDiv.textContent = '请输入恢复码'; return; }
        state.recoveryCodeInput = codeInput.value.trim();
        state.recoveryStep = 2;
        render();
      };
      pane.append(
        createAuthBadgeNode('key', 'auth-form-icon hide-on-split'),
        el('div', { class: 'auth-title' }, '使用恢复码重置'),
        modeSeg,
        el('div', { class: 'auth-desc' }, '第 1 步：输入您保存的恢复码'),
        steps, codeWrap, errDiv,
        el('button', { class: 'btn btn-primary', onclick: next }, '下一步'),
        el('button', { class: 'link-btn', onclick: () => { state.screen = 'unlock'; render(); } }, '返回解锁')
      );
      setTimeout(() => codeInput.focus(), 50);
    }
  } else if (state.recoveryStep === 2) {
    const pwMeter = createPasswordInputWithMeter('设置新密码（至少 8 位）');
    const p1 = pwMeter.input;
    const p2Field = createPasswordField({ placeholder: '确认新密码' });
    const p2 = p2Field.input;
    p1.addEventListener('keydown', e => { if (e.key === 'Enter') p2.focus(); });
    const confirmBtn = el('button', { class: 'btn btn-primary', onclick: () => next() }, '确认重置');
    const next = async () => {
      errDiv.textContent = '';
      const check = checkPasswordStrength(p1.value);
      if (!check.valid) { errDiv.textContent = check.text; return; }
      if (p1.value !== p2.value) { errDiv.textContent = '两次输入的密码不一致'; return; }
      setButtonLoading(confirmBtn, true, '正在重置并重新加密…', '确认重置', [p1, pwMeter.eyeBtn, p2, p2Field.eyeBtn]);
      await waitNextPaint();
      try {
        const code = state.recoveryMode === 'shards'
          ? await invoke('recover_password_with_shards', {
              shards: (state.recoveryShardsInput || '').split('\n').map(l => l.trim()).filter(Boolean),
              newPassword: p1.value
            })
          : await invoke('recover_password', { recoveryCode: state.recoveryCodeInput, newPassword: p1.value });
        state.pendingRecoveryCode = code;
        state.recoveryShardsInput = '';
        state.recoveryStep = 3;
        render();
      } catch (e) {
        errDiv.textContent = e || '恢复失败，请检查恢复凭证';
        setButtonLoading(confirmBtn, false, '', '确认重置', [p1, pwMeter.eyeBtn, p2, p2Field.eyeBtn]);
      }
    };
    p2.addEventListener('keydown', e => { if (e.key === 'Enter') next(); });
    pane.append(
      createAuthBadgeNode('lock', 'auth-form-icon hide-on-split'),
      el('div', { class: 'auth-title' }, '设置新密码'),
      el('div', { class: 'auth-desc' }, '第 2 步：设置新的 8 位以上高强度密码'),
      steps, ...pwMeter.elements, p2Field.wrap, errDiv,
      confirmBtn,
      el('button', {
        class: 'link-btn',
        onclick: () => { state.recoveryStep = 1; render(); }
      }, '上一步：修改恢复凭证')
    );
    setTimeout(() => p1.focus(), 50);
  } else {
    const copyBtn = el('button', {
      class: 'btn btn-secondary', style: 'width:100%;margin-bottom:10px;display:flex;align-items:center;justify-content:center;gap:6px;',
      onclick: () => copySensitiveWithNotice(state.pendingRecoveryCode, '恢复码')
    }, [el('span', { html: sfIcon('clipboard', 15), style: 'display:inline-flex;' }), ' 复制恢复码']);
    const done = async () => {
      try {
        const entries = await invoke('list_entries');
        state.entries = entries;
        state.pendingRecoveryCode = '';
        state.recoveryStep = 1;
        enterMain();
      } catch {
        state.screen = 'unlock';
        render();
      }
    };
    pane.append(
      createAuthBadgeNode('success', 'auth-form-icon hide-on-split'),
      el('div', { class: 'auth-title' }, '密码重置成功'),
      el('div', { class: 'auth-desc' }, '第 3 步：请保存新的恢复码'),
      el('div', { class: 'recovery-warning' }, '旧恢复码已失效，请妥善保存新恢复码。'),
      steps,
      el('div', { class: 'recovery-code-box' }, state.pendingRecoveryCode),
      copyBtn,
      el('button', { class: 'btn btn-primary', onclick: done }, '我已保存')
    );
  }
  return container;
}

// ===== Main Screen =====
function enterMain() {
  state.screen = 'main';
  state.multiSelectMode = false;
  state.selectedIds.clear();
  state.searchQuery = '';
  state.sortBy = 'time';
  state.sortAsc = false;
  resetIdleTimer();
  (async () => {
    try {
      const edits = await invoke('list_active_edits').catch(() => []);
      state.activeEdits = new Set((Array.isArray(edits) ? edits : []).map(x => x.entry_id));
      state.privacyScreenProtection = await invoke('get_privacy_screen_protection');
      state.shredSourceEnabled = await invoke('get_shred_source');
      state.stripExifOnImport = await invoke('get_strip_exif_on_import').catch(() => false);
      state.biometricsAvailable = await invoke('is_biometrics_available').catch(() => false);
      state.biometricsEnabled = await invoke('get_biometrics_enabled').catch(() => true);
      state.hasSessionPin = await invoke('has_session_pin').catch(() => false);
      render();
      if (state.pendingTrayAction === 'quick-note') {
        state.pendingTrayAction = null;
        openNoteModal();
      } else if (state.pendingTrayAction === 'quick-access') {
        state.pendingTrayAction = null;
        await showQuickAccessModal();
      } else if (state.pendingTrayAction === 'quick-clipboard') {
        state.pendingTrayAction = null;
        await importFromClipboardAction();
      }
    } catch (e) { console.warn(e); }
  })();
  render();
}

function renderMain() {
  const wrapper = el('div', { class: 'main-shell' });
  applyFilterAndSort();
  const totalCount = state.entries.length;
  const selectedCount = state.selectedIds.size;
  const activeEntries = state.entries.filter(e => !e.is_deleted);
  const trashCount = state.entries.filter(e => !!e.is_deleted).length;
  const isTrash = state.currentTab === 'trash';

  // 若当前虚拟目录已被删除或移入回收站，自动回退到根目录
  if (state.currentFolderId && !state.entries.some(e => e.id === state.currentFolderId && e.kind === 'vdir' && !e.is_deleted)) {
    state.currentFolderId = null;
  }

  // ---- 左侧 Finder 毛玻璃边栏 ----
  const sidebar = el('aside', { class: 'sidebar', id: 'sidebar' });
  sidebar.appendChild(el('div', { class: 'sidebar-top-drag', 'data-tauri-drag-region': '' }));
  sidebar.appendChild(el('div', { class: 'sidebar-vault-wrap' }, [
    createVaultPill({
      id: 'vaultPill',
      isMain: true,
      title: '切换或管理保险箱'
    })
  ]));

  const sidebarScroll = el('div', { class: 'sidebar-scroll' });
  sidebarScroll.appendChild(el('div', { class: 'sidebar-section-label' }, t('资料库')));

  const activeFilesCount = activeEntries.filter(e => e.kind !== 'vdir' && e.kind !== 'folder').length;
  const activeFoldersCount = activeEntries.filter(e => e.kind === 'vdir').length;
  const starredCount = activeEntries.filter(e => !!e.is_starred).length;
  const recentsCount = Math.min(50, activeEntries.filter(e => e.kind !== 'vdir' && e.kind !== 'folder' && (e.last_accessed_at || e.added_at)).length);
  const categoryDefs = [
    ['all', 'files', t('全部文件'), activeFilesCount],
    ['starred', 'star', t('星标收藏'), starredCount],
    ['recents', 'clock', t('最近访问'), recentsCount],
    ['note', 'note', t('机密便签'), activeEntries.filter(e => matchesFilterType(e, 'note')).length],
    ['image', 'photo', t('图片'), activeEntries.filter(e => matchesFilterType(e, 'image')).length],
    ['document', 'doc', t('文档'), activeEntries.filter(e => matchesFilterType(e, 'document')).length],
    ['media', 'film', t('音视频'), activeEntries.filter(e => matchesFilterType(e, 'media')).length],
    ['other', 'box', t('其他'), activeEntries.filter(e => matchesFilterType(e, 'other')).length]
  ];

  for (const [key, iconName, label, badgeCount] of categoryDefs) {
    const isActive = !isTrash && state.filterType === key && (key !== 'all' || !state.filterTag);
    const item = el('button', {
      class: 'sidebar-item' + (isActive ? ' active' : ''),
      'data-filter-type': key,
      onclick: () => {
        state.currentTab = 'files';
        state.filterType = key;
        state.currentFolderId = null;
        if (key === 'all') state.filterTag = '';
        state.selectedIds.clear();
        render();
      }
    }, [
      el('span', { class: 'sidebar-item-icon', html: sfIcon(iconName, 15, 1.8) }),
      el('span', { class: 'sidebar-item-text' }, label),
      badgeCount > 0 ? el('span', { class: 'sidebar-item-badge' }, String(badgeCount)) : null
    ]);
    sidebarScroll.appendChild(item);
  }

  // 智能整理视图
  const nowMs = Date.now();
  const isReminderDue = e => {
    if (!e.remind_at) return false;
    const days = typeof e.remind_days_before === 'number' ? e.remind_days_before : 30;
    return (e.remind_at - nowMs) <= days * 86400 * 1000;
  };
  const dueReminderCount = activeEntries.filter(isReminderDue).length;
  const smartDefs = [
    ['reminders', 'bell', t('到期提醒'), dueReminderCount > 0 ? dueReminderCount : activeEntries.filter(e => matchesFilterType(e, 'reminders')).length],
    ['untagged', 'tag', t('未打标签'), activeEntries.filter(e => matchesFilterType(e, 'untagged')).length],
    ['large', 'chart', t('大文件 (>10MB)'), activeEntries.filter(e => matchesFilterType(e, 'large')).length],
    ['expiring', 'clock', t('即将自毁'), activeEntries.filter(e => matchesFilterType(e, 'expiring')).length]
  ];
  sidebarScroll.appendChild(el('div', { class: 'sidebar-section-label' }, t('智能整理')));
  for (const [key, iconName, label, badgeCount] of smartDefs) {
    const isActive = !isTrash && state.filterType === key;
    sidebarScroll.appendChild(el('button', {
      class: 'sidebar-item' + (isActive ? ' active' : ''),
      'data-filter-type': key,
      onclick: () => {
        state.currentTab = 'files';
        state.filterType = key;
        state.currentFolderId = null;
        state.selectedIds.clear();
        render();
      }
    }, [
      el('span', { class: 'sidebar-item-icon', html: sfIcon(iconName, 15, 1.8) }),
      el('span', { class: 'sidebar-item-text' }, label),
      badgeCount > 0 ? el('span', { class: 'sidebar-item-badge' }, String(badgeCount)) : null
    ]));
  }

  // 边栏可折叠虚拟文件夹树（支持点击跳转与拖拽直接移入）
  const vdirList = activeEntries
    .filter(e => e.kind === 'vdir')
    .sort((a, b) => a.name.localeCompare(b.name, 'zh-CN'));
  if (vdirList.length > 0) {
    sidebarScroll.appendChild(el('div', { class: 'sidebar-section-label' }, t('文件夹')));
    const treeChildren = new Map();
    for (const dir of vdirList) {
      const pid = (dir.parent_id && vdirList.some(d => d.id === dir.parent_id)) ? dir.parent_id : null;
      if (!treeChildren.has(pid)) treeChildren.set(pid, []);
      treeChildren.get(pid).push(dir);
    }
    const renderTreeBranch = (parentId, depth) => {
      const nodes = treeChildren.get(parentId) || [];
      for (const dir of nodes) {
        const subDirs = treeChildren.get(dir.id) || [];
        const hasSub = subDirs.length > 0;
        const expanded = state.expandedFolders.has(dir.id);
        const isCurDir = !isTrash && state.filterType === 'all' && !state.filterTag && state.currentFolderId === dir.id;
        const toggleBtn = hasSub
          ? el('button', {
              class: 'sidebar-tree-toggle' + (expanded ? ' expanded' : ''),
              title: expanded ? '收起子文件夹' : '展开子文件夹',
              html: sfIcon('chevron-right', 11, 2.2),
              onclick: ev => {
                ev.stopPropagation();
                if (state.expandedFolders.has(dir.id)) state.expandedFolders.delete(dir.id);
                else state.expandedFolders.add(dir.id);
                render();
              }
            })
          : el('span', { class: 'sidebar-tree-spacer' });
        const row = el('div', {
          class: 'sidebar-tree-row' + (isCurDir ? ' active' : ''),
          'data-folder-id': dir.id,
          style: `padding-left:${6 + depth * 14}px;`
        }, [
          toggleBtn,
          el('button', {
            class: 'sidebar-tree-btn',
            title: dir.name,
            onclick: () => openVirtualFolder(dir.id)
          }, [
            el('span', { class: 'sidebar-item-icon', html: sfIcon('folder', 14, 1.8) }),
            el('span', { class: 'sidebar-item-text' }, dir.name)
          ])
        ]);
        bindFolderDropTarget(row, dir);
        sidebarScroll.appendChild(row);
        if (hasSub && expanded) {
          renderTreeBranch(dir.id, depth + 1);
        }
      }
    };
    renderTreeBranch(null, 0);
  }

  // 收集自定义标签
  const allTags = [];
  const seenTags = new Set();
  for (const e of activeEntries) {
    if (Array.isArray(e.tags)) {
      for (const t of e.tags) {
        if (!seenTags.has(t)) {
          seenTags.add(t);
          allTags.push(t);
        }
      }
    }
  }
  if (allTags.length > 0) {
    sidebarScroll.appendChild(el('div', { class: 'sidebar-section-label' }, t('标签')));
    for (const tag of allTags) {
      const isTagActive = !isTrash && state.filterTag === tag;
      sidebarScroll.appendChild(el('button', {
        class: 'sidebar-item' + (isTagActive ? ' active' : ''),
        'data-filter-tag': tag,
        onclick: () => {
          state.currentTab = 'files';
          state.filterTag = isTagActive ? '' : tag;
          state.currentFolderId = null;
          state.selectedIds.clear();
          render();
        }
      }, [
        el('span', { class: 'sidebar-item-icon', html: sfIcon('tag', 14, 1.8) }),
        el('span', { class: 'sidebar-item-text' }, `#${tag}`)
      ]));
    }
  }
  sidebar.appendChild(sidebarScroll);

  const trashBtn = el('button', {
    class: 'sidebar-item' + (trashCount > 0 ? ' danger' : '') + (isTrash ? ' active' : ''),
    'data-tab': 'trash',
    onclick: () => {
      state.currentTab = 'trash';
      state.selectedIds.clear();
      render();
    }
  }, [
    el('span', { class: 'sidebar-item-icon', html: sfIcon('trash', 15, 1.8) }),
    el('span', { class: 'sidebar-item-text' }, t('回收站')),
    trashCount > 0 ? el('span', { class: 'sidebar-item-badge' }, String(trashCount)) : null
  ]);
  sidebar.appendChild(el('div', { class: 'sidebar-footer' }, [trashBtn]));

  // ---- 右侧主工作区 ----
  const mainWorkspace = el('div', { class: 'main-workspace' });

  // 顶部一体化毛玻璃工具栏
  const topbar = el('div', { class: 'topbar', 'data-tauri-drag-region': '' });
  const currentFolderNode = (!isTrash && state.currentFolderId)
    ? state.entries.find(e => e.id === state.currentFolderId)
    : null;
  const activeCatDef = [...categoryDefs, ...smartDefs].find(c => c[0] === state.filterType);
  const navTitle = isTrash
    ? t('回收站')
    : (currentFolderNode
        ? currentFolderNode.name
        : (state.filterTag ? `#${state.filterTag}` : (activeCatDef ? activeCatDef[2] : t('全部文件'))));

  const leftChildren = [];
  if (currentFolderNode) {
    leftChildren.push(el('button', {
      class: 'icon-btn',
      title: '返回上一级目录',
      html: sfIcon('arrow-left', 16, 2),
      onclick: () => {
        state.currentFolderId = currentFolderNode.parent_id || null;
        state.selectedIds.clear();
        render();
      }
    }));
  }
  leftChildren.push(el('div', { class: 'topbar-nav-title', 'data-tauri-drag-region': '', title: navTitle }, navTitle));
  const countLabel = el('span', { class: 'count-label', id: 'countLabel' });
  leftChildren.push(countLabel);
  const left = el('div', { class: 'topbar-left', 'data-tauri-drag-region': '' }, leftChildren);

  const searchInput = el('input', {
    type: 'text',
    class: 'search-input',
    title: '搜索文件名、正文、备注或 OCR 文字 (⌘F)',
    placeholder: t('搜索文件…'),
    value: state.searchQuery
  });
  const searchBoxEl = el('div', {
    id: 'searchBox',
    class: 'search-box' + (state.searchQuery.trim() ? ' has-value expanded' : '')
  });
  const searchIconBtn = el('button', {
    id: 'searchToggleBtn',
    class: 'search-icon-btn',
    title: '搜索文件或正文 (⌘F)',
    html: sfIcon('search', 14, 1.9),
    onclick: () => {
      searchBoxEl.classList.add('expanded');
      topbar.classList.add('search-focused');
      searchInput.focus();
    }
  });
  searchBoxEl.append(searchIconBtn, searchInput);

  searchInput.addEventListener('focus', () => {
    searchBoxEl.classList.add('expanded');
    topbar.classList.add('search-focused');
  });
  searchInput.addEventListener('blur', () => {
    if (!searchInput.value.trim()) {
      searchBoxEl.classList.remove('expanded', 'has-value');
    }
    topbar.classList.remove('search-focused');
  });

  let searchTimer = null;
  searchInput.addEventListener('input', e => {
    state.searchQuery = e.target.value;
    searchBoxEl.classList.toggle('has-value', !!state.searchQuery.trim());
    clearTimeout(searchTimer);
    searchTimer = setTimeout(() => {
      const list = $('#listContainer');
      if (list) renderListInto(list);
      updateCountLabel();
      const crumb = $('.breadcrumb-bar');
      if (crumb) {
        const hasVdir = state.entries.some(en => !en.is_deleted && en.kind === 'vdir');
        const globalFiltered = (state.filterType && state.filterType !== 'all') || !!state.filterTag || !!state.searchQuery.trim();
        crumb.style.display = (!isTrash && !globalFiltered && (state.currentFolderId || hasVdir)) ? '' : 'none';
      }
    }, 120);
  });
  const spacer = el('div', { class: 'topbar-spacer', 'data-tauri-drag-region': '' });

  const rightItems = [
    searchBoxEl,
    el('div', { class: 'toolbar-sep', 'aria-hidden': 'true' })
  ];
  const sortLabelMap = { category: '分类', time: '时间', size: '大小' };
  if (!isTrash && totalCount > 0) {
    const viewSeg = el('div', { class: 'seg-group' });
    for (const [vKey, vIcon, vTitle] of [
      ['list', 'list', '经典详情列表视图'],
      ['grid', 'grid', '相册缩略图网格视图']
    ]) {
      viewSeg.appendChild(el('button', {
        class: 'seg-btn' + (state.viewMode === vKey ? ' active' : ''),
        title: vTitle,
        html: sfIcon(vIcon, 14, 1.9),
        onclick: () => {
          state.viewMode = vKey;
          localStorage.setItem('filelocker_view_mode', vKey);
          render();
        }
      }));
    }
    rightItems.push(viewSeg);

    const sortBtn = el('button', {
      id: 'sortBtn',
      class: 'toolbar-sort-btn',
      title: `排序：按${sortLabelMap[state.sortBy] || '时间'}${state.sortAsc ? '升序' : '降序'}`,
      onclick: e => toggleSortMenu(e)
    }, [
      el('span', { html: sfIcon('arrow-up-down', 14, 1.85), style: 'display:inline-flex;' }),
      el('span', { class: 'arrow', html: CHEVRON_DOWN_SVG })
    ]);
    rightItems.push(sortBtn, el('div', { class: 'toolbar-sep toolbar-overflow-sep', 'aria-hidden': 'true' }));
  }

  if (!isTrash) {
    rightItems.push(el('button', {
      class: 'icon-btn toolbar-overflow-item',
      title: '在当前目录下新建加密虚拟文件夹',
      html: sfIcon('folder-plus', 16, 1.8),
      onclick: () => showCreateFolderModal()
    }));
    rightItems.push(el('button', {
      id: 'addBtn',
      class: 'btn-add',
      title: '添加文件或文件夹',
      onclick: e => toggleAddMenu(e)
    }, [
      el('span', { html: sfIcon('plus', 13, 2.2), style: 'display:inline-flex;' }),
      el('span', {}, t('添加')),
      el('span', { class: 'arrow', html: CHEVRON_DOWN_SVG })
    ]));
    rightItems.push(el('div', { class: 'toolbar-sep toolbar-overflow-sep', 'aria-hidden': 'true' }));
  } else if (trashCount > 0) {
    rightItems.push(el('button', {
      class: 'btn btn-outline toolbar-danger-btn',
      onclick: emptyTrashAction
    }, t('清空回收站')));
    rightItems.push(el('div', { class: 'toolbar-sep toolbar-overflow-sep', 'aria-hidden': 'true' }));
  }

  const cmdPaletteBtn = el('button', {
    id: 'cmdPaletteBtn',
    class: 'icon-btn toolbar-overflow-item',
    title: t('快速指令面板 (⌘K)'),
    html: sfIcon('command', 16, 1.8),
    onclick: () => showCommandPalette()
  });

  const multiBtn = el('button', {
    class: 'icon-btn toolbar-overflow-item' + (state.multiSelectMode ? ' active' : ''),
    title: '多选',
    html: sfIcon('check-circle', 16, 1.8),
    onclick: () => {
      state.multiSelectMode = !state.multiSelectMode;
      if (!state.multiSelectMode) state.selectedIds.clear();
      render();
    }
  });
  const webdavBtn = el('button', {
    id: 'webdavBtn',
    class: 'icon-btn toolbar-overflow-item' + (state.webdavRunning ? ' active' : ''),
    title: state.webdavRunning ? '本地 WebDAV 虚拟盘运行中（点击管理/挂载）' : '本地 WebDAV 虚拟盘挂载',
    style: state.webdavRunning ? 'color: #34c759;' : '',
    html: sfIcon('drive', 16, 1.8),
    onclick: showWebDavModal
  });
  const inspectorBtn = el('button', {
    id: 'inspectorBtn',
    class: 'icon-btn toolbar-overflow-item' + (state.inspectorOpen ? ' active' : ''),
    title: '显示/隐藏详情与备注面板 (⌘I)',
    html: sfIcon('info', 16, 1.8),
    onclick: () => {
      state.inspectorOpen = !state.inspectorOpen;
      localStorage.setItem('filelocker_inspector', state.inspectorOpen ? 'true' : 'false');
      render();
    }
  });
  const moreToolsActive = state.multiSelectMode || state.inspectorOpen || state.webdavRunning;
  const moreToolsBtn = el('button', {
    id: 'moreToolsBtn',
    class: 'icon-btn toolbar-more-btn' + (moreToolsActive ? ' active' : ''),
    title: '更多工具与视图选项',
    html: sfIcon('ellipsis', 16, 2),
    onclick: e => toggleMoreToolsMenu(e)
  });
  const gearBtn = el('button', {
    id: 'gearBtn',
    class: 'icon-btn',
    title: '设置',
    html: sfIcon('gear', 16, 1.8),
    onclick: e => toggleGearMenu(e)
  });
  const lockSplit = el('div', { class: 'lock-split' }, [
    el('button', {
      id: 'lockBtn',
      class: 'lock-btn',
      title: '锁定保险箱',
      onclick: doLock
    }, [
      el('span', { html: sfIcon('lock', 13, 2), style: 'display:inline-flex;' }),
      el('span', {}, t('锁定'))
    ]),
    el('div', { class: 'lock-split-sep', 'aria-hidden': 'true' }),
    el('button', {
      id: 'lockMoreBtn',
      class: 'lock-more-btn',
      title: '更多锁定选项',
      html: CHEVRON_DOWN_SVG,
      onclick: e => toggleLockMenu(e)
    })
  ]);
  rightItems.push(
    cmdPaletteBtn,
    multiBtn,
    inspectorBtn,
    webdavBtn,
    moreToolsBtn,
    gearBtn,
    el('div', { class: 'toolbar-sep', 'aria-hidden': 'true' }),
    lockSplit
  );

  const right = el('div', { class: 'topbar-right', 'data-tauri-drag-region': '' }, rightItems);
  topbar.append(left, spacer, right);

  // Action bar
  const actionBar = el('div', {
    class: 'action-bar',
    style: state.multiSelectMode && selectedCount > 0 ? '' : 'display:none;'
  });
  if (isTrash) {
    actionBar.append(
      el('span', { class: 'action-bar-count' }, `已选 ${selectedCount} 项`),
      el('div', { class: 'action-bar-actions' }, [
        el('button', { class: 'btn btn-secondary', onclick: restoreSelectedFromTrash }, '还原选中项'),
        el('button', { class: 'btn btn-danger', onclick: permanentlyDeleteSelected }, '彻底粉碎'),
        el('button', {
          class: 'btn btn-ghost',
          onclick: () => { state.selectedIds.clear(); render(); }
        }, '取消选择')
      ])
    );
  } else {
    const selectedEntries = state.entries.filter(e => state.selectedIds.has(e.id));
    const selectedImageIds = selectedEntries.filter(isSupportedImageEntry).map(e => e.id);
    const selectedPdfOrImgIds = selectedEntries
      .filter(e => isSupportedImageEntry(e) || (e.kind === 'file' && e.name.toLowerCase().endsWith('.pdf')))
      .map(e => e.id);
    const actionButtons = [
      el('button', {
        class: 'btn btn-outline',
        onclick: () => toggleStarEntries(Array.from(state.selectedIds))
      }, selectedEntries.every(e => e.is_starred) ? '取消星标' : '星标'),
      el('button', {
        class: 'btn btn-outline',
        onclick: () => showMoveFolderModal(Array.from(state.selectedIds))
      }, '移动到…'),
      el('button', {
        class: 'btn btn-outline',
        onclick: () => showCrossVaultMoveModal(Array.from(state.selectedIds))
      }, '跨库迁移…'),
      el('button', {
        class: 'btn btn-outline',
        onclick: () => showBatchRenameModal(Array.from(state.selectedIds))
      }, '批量重命名…'),
      el('button', {
        class: 'btn btn-outline',
        onclick: () => showBulkTagsModal(Array.from(state.selectedIds))
      }, '批量标签…'),
      el('button', {
        class: 'btn btn-outline',
        onclick: () => showBulkExpirationModal(Array.from(state.selectedIds))
      }, '设自毁…')
    ];
    if (selectedPdfOrImgIds.length > 0) {
      actionButtons.push(el('button', {
        id: 'mixedBinderActionBtn',
        class: 'btn btn-outline',
        onclick: () => showMixedPdfBinderModal(selectedPdfOrImgIds)
      }, '合订加密 PDF…'));
    }
    if (selectedImageIds.length > 0) {
      actionButtons.push(el('button', {
        class: 'btn btn-outline',
        onclick: () => showBatchPdfExportModal(selectedImageIds)
      }, '合成 PDF…'));
      if (selectedImageIds.length <= 2) {
        actionButtons.push(el('button', {
          id: 'idCollageActionBtn',
          class: 'btn btn-outline',
          onclick: () => showIdCardCollageModal(selectedImageIds)
        }, '证件A4拼图…'));
      }
    }
    actionButtons.push(
      el('button', { class: 'btn btn-danger', onclick: moveSelectedToTrash }, '移入回收站'),
      el('button', {
        class: 'btn btn-outline',
        onclick: () => showExportFlockPackModal(Array.from(state.selectedIds), `分享包_${state.selectedIds.size}项`)
      }, '打包分享'),
      el('button', { class: 'btn btn-outline', onclick: exportSelected }, '导出'),
      el('button', {
        class: 'btn btn-ghost',
        onclick: () => { state.selectedIds.clear(); render(); }
      }, '取消选择')
    );
    actionBar.append(
      el('span', { class: 'action-bar-count' }, `已选 ${selectedCount} 项`),
      el('div', { class: 'action-bar-actions' }, actionButtons)
    );
  }

  const listContainer = el('div', { class: 'list-container', id: 'listContainer' });
  bindMarqueeSelection(listContainer);
  let activeBytes = 0;
  let trashBytes = 0;
  for (const e of state.entries) {
    if (e.is_deleted) trashBytes += (e.size || 0);
    else activeBytes += (e.size || 0);
  }
  const statusLeftText = isTrash
    ? `回收站共 ${trashCount} 项 · 占用 ${formatSize(trashBytes)}`
    : `全库共 ${activeFilesCount} 个文件${activeFoldersCount > 0 ? ` · ${activeFoldersCount} 个文件夹` : ''} · 已用 ${formatSize(activeBytes)}`;
  const statusBar = el('div', { class: 'status-bar' }, [
    el('span', {}, statusLeftText),
    el('span', { style: 'opacity:0.75;' }, t('AES-256-GCM 本地离线加密'))
  ]);

  // 回收站专属保护状态条 / 证件到期提醒横幅 / 未打标签自动分类建议横幅（常规浏览下不叠加多余顶栏）
  const showReminderBanner = !isTrash && dueReminderCount > 0 && !state.reminderBannerDismissed && state.filterType !== 'reminders';
  const showAutoTagBanner = !isTrash && state.filterType === 'untagged' && state.filteredEntries.length > 0;
  const filterBar = el('div', {
    class: 'filter-bar',
    id: 'filterBar',
    style: (isTrash || showReminderBanner || showAutoTagBanner) ? '' : 'display:none;'
  });
  if (isTrash) {
    const retentionText = state.trashRetentionDays > 0
      ? `超过 ${state.trashRetentionDays} 天将自动物理粉碎`
      : '当前为手动清空模式（可在设置中开启定时自动粉碎）';
    filterBar.appendChild(el('span', {
      style: 'font-size: 12px; color: var(--text-secondary); white-space: nowrap; display: inline-flex; align-items: center; gap: 6px;'
    }, [
      el('span', { html: sfIcon('shield', 14, 1.8), style: 'display:inline-flex;color:var(--primary);' }),
      `回收站中的文件仍保持强加密保护 · ${retentionText}`
    ]));
  } else if (showReminderBanner) {
    filterBar.append(
      el('span', {
        style: 'font-size: 12px; color: var(--text); white-space: nowrap; display: inline-flex; align-items: center; gap: 6px; margin-right: auto;'
      }, [
        el('span', { html: sfIcon('bell', 14, 1.9), style: 'display:inline-flex;color:#FF9F0A;' }),
        `到期管家：有 ${dueReminderCount} 项重要证件或合同临近/超出续期日（绝不自动删除）`
      ]),
      el('button', {
        id: 'viewRemindersBannerBtn',
        class: 'btn btn-secondary',
        style: 'width:auto;padding:3px 10px;font-size:11.5px;',
        onclick: () => {
          state.currentTab = 'files';
          state.filterType = 'reminders';
          state.currentFolderId = null;
          state.selectedIds.clear();
          render();
        }
      }, '立即查看'),
      el('button', {
        class: 'btn btn-ghost',
        style: 'width:auto;padding:3px 8px;font-size:11.5px;',
        onclick: () => { state.reminderBannerDismissed = true; render(); }
      }, '暂不提醒')
    );
  } else if (showAutoTagBanner) {
    filterBar.append(
      el('span', {
        style: 'font-size: 12px; color: var(--text); white-space: nowrap; display: inline-flex; align-items: center; gap: 6px; margin-right: auto;'
      }, [
        el('span', { html: sfIcon('sparkles', 14, 1.9), style: 'display:inline-flex;color:var(--primary);' }),
        `当前有 ${state.filteredEntries.length} 项未归类资产，可按文件名与 OCR 关键字一键自动打标`
      ]),
      el('button', {
        id: 'autoTagBannerBtn',
        class: 'btn btn-secondary',
        style: 'width:auto;padding:3px 12px;font-size:11.5px;',
        onclick: () => autoTagAction()
      }, '按规则自动分类打标')
    );
  }

  // 面包屑导航栏（仅在目录浏览态且存在文件夹上下文时展示；跨目录筛选/搜索时自动隐藏）
  const hasVdirContext = !!(state.currentFolderId || state.entries.some(e => !e.is_deleted && e.kind === 'vdir'));
  const hasGlobalFilter = !isTrash && ((state.filterType && state.filterType !== 'all') || !!state.filterTag || !!state.searchQuery.trim());
  const breadcrumbBar = el('div', {
    class: 'breadcrumb-bar',
    style: (!isTrash && !hasGlobalFilter && hasVdirContext) ? '' : 'display:none;'
  });
  if (!isTrash && hasVdirContext) {
    const chain = [];
    let curId = state.currentFolderId;
    while (curId) {
      const node = state.entries.find(e => e.id === curId);
      if (!node) break;
      chain.unshift(node);
      curId = node.parent_id || null;
    }

    const bindCrumbDrop = (btn, targetFolderId) => {
      btn.addEventListener('dragover', e => {
        if (state.internalDragging) {
          e.preventDefault();
          btn.classList.add('drag-target');
        }
      });
      btn.addEventListener('dragleave', () => btn.classList.remove('drag-target'));
      btn.addEventListener('drop', async e => {
        btn.classList.remove('drag-target');
        const dragId = e.dataTransfer && e.dataTransfer.getData('application/x-filelocker-entry-id');
        if (!dragId) return;
        e.preventDefault();
        e.stopPropagation();
        await moveEntriesToFolderAction([dragId], targetFolderId);
      });
    };

    const rootBtn = el('button', {
      class: 'crumb-item' + (!state.currentFolderId ? ' current' : ''),
      style: 'display:inline-flex;align-items:center;gap:4px;',
      onclick: () => {
        if (state.currentFolderId) {
          state.currentFolderId = null;
          state.selectedIds.clear();
          render();
        }
      }
    }, [el('span', { html: sfIcon('files', 12, 1.9), style: 'display:inline-flex;' }), t('根目录')]);
    if (state.currentFolderId) bindCrumbDrop(rootBtn, null);
    breadcrumbBar.appendChild(rootBtn);

    chain.forEach((node, idx) => {
      breadcrumbBar.appendChild(el('span', { class: 'crumb-sep' }, '›'));
      const isLast = idx === chain.length - 1;
      const cBtn = el('button', {
        class: 'crumb-item' + (isLast ? ' current' : ''),
        style: 'display:inline-flex;align-items:center;gap:4px;',
        onclick: () => {
          if (!isLast) {
            state.currentFolderId = node.id;
            state.selectedIds.clear();
            render();
          }
        }
      }, [el('span', { html: sfIcon('folder', 12, 1.9), style: 'display:inline-flex;' }), node.name]);
      if (!isLast) bindCrumbDrop(cBtn, node.id);
      breadcrumbBar.appendChild(cBtn);
    });
  }

  const inspectorPane = el('aside', {
    class: 'inspector-pane',
    id: 'inspectorPane',
    style: (state.inspectorOpen && !isTrash) ? '' : 'display:none;'
  });
  const workspaceBody = el('div', { class: 'workspace-body' }, [listContainer, inspectorPane]);

  mainWorkspace.append(topbar, filterBar, breadcrumbBar, workspaceBody, actionBar, statusBar);
  wrapper.append(sidebar, mainWorkspace);

  updateCountLabel();
  updateInspectorPane(inspectorPane);
  setTimeout(() => renderListInto(listContainer), 0);
  return wrapper;
}

function getEntryPathLabel(entry) {
  if (!entry || !entry.parent_id) return '';
  const parts = [];
  let cur = entry.parent_id;
  while (cur) {
    const node = state.entries.find(e => e.id === cur);
    if (!node) break;
    parts.unshift(node.name);
    cur = node.parent_id || null;
  }
  return parts.length > 0 ? parts.join(' / ') : '';
}

function countFolderChildren(folderId) {
  return state.entries.filter(e => !e.is_deleted && e.parent_id === folderId).length;
}

function updateCountLabel() {
  const label = $('#countLabel');
  if (!label) return;
  const isTrash = state.currentTab === 'trash';
  const total = state.entries.filter(e => isTrash ? !!e.is_deleted : !e.is_deleted).length;
  const sel = state.selectedIds.size;
  label.textContent = state.multiSelectMode && sel > 0 ? `已选 ${sel}/${total}` : `${isTrash ? '回收站 ' : '共 '}${total} 项`;
}

function openVirtualFolder(folderId) {
  state.currentTab = 'files';
  state.filterType = 'all';
  state.filterTag = '';
  state.searchQuery = '';
  state.currentFolderId = folderId || null;
  let cur = folderId ? state.entries.find(e => e.id === folderId) : null;
  while (cur && cur.parent_id) {
    state.expandedFolders.add(cur.parent_id);
    cur = state.entries.find(e => e.id === cur.parent_id);
  }
  state.selectedIds.clear();
  render();
}

function isSupportedImageEntry(entry) {
  if (!entry || entry.kind !== 'file' || entry.is_deleted) return false;
  const ext = (entry.name || '').split('.').pop().toLowerCase();
  return ['png', 'jpg', 'jpeg', 'gif', 'webp', 'bmp', 'tif', 'tiff', 'heic', 'heif'].includes(ext);
}

function matchesFilterType(entry, filterType) {
  if (!filterType || filterType === 'all') return true;
  if (filterType === 'reminders') return !!entry.remind_at;
  if (filterType === 'starred') return !!entry.is_starred;
  if (filterType === 'recents') return entry.kind !== 'vdir' && entry.kind !== 'folder';
  if (entry.kind === 'vdir' || entry.kind === 'folder') return false;
  if (filterType === 'untagged') return !Array.isArray(entry.tags) || entry.tags.length === 0;
  if (filterType === 'large') return (entry.size || 0) >= 10 * 1024 * 1024;
  if (filterType === 'expiring') return !!entry.expires_at;
  const cat = getCategory(entry);
  if (filterType === 'note') return entry.kind === 'note' || cat === '便签';
  if (filterType === 'image') return cat === '图片';
  if (filterType === 'document') return cat === '文档';
  if (filterType === 'media') return cat === '视频' || cat === '音频';
  if (filterType === 'other') return !['图片', '文档', '视频', '音频', '便签', '文件夹'].includes(cat);
  return true;
}

function applyFilterAndSort() {
  const isTrash = state.currentTab === 'trash';
  let list = state.entries.filter(e => isTrash ? !!e.is_deleted : !e.is_deleted);

  const hasSearchOrFilter = !isTrash && (
    (state.filterType && state.filterType !== 'all') ||
    !!state.filterTag ||
    !!state.searchQuery.trim()
  );

  // 未处于搜索或类型过滤态时，按当前所在虚拟目录逐层浏览
  if (!isTrash && !hasSearchOrFilter) {
    const curPid = state.currentFolderId || null;
    list = list.filter(e => (e.parent_id || null) === curPid);
  }

  if (!isTrash && state.filterType && state.filterType !== 'all') {
    list = list.filter(e => matchesFilterType(e, state.filterType));
  }
  if (!isTrash && state.filterTag) {
    list = list.filter(e => Array.isArray(e.tags) && e.tags.includes(state.filterTag));
  }

  const q = state.searchQuery.trim().toLowerCase();
  if (q) {
    list = list.filter(e => {
      if (e.name.toLowerCase().includes(q)) return true;
      if (getCategory(e).toLowerCase().includes(q)) return true;
      if (Array.isArray(e.tags) && e.tags.some(t => t.toLowerCase().includes(q))) return true;
      if (e.memo && e.memo.toLowerCase().includes(q)) return true;
      if (e.indexed_text && e.indexed_text.toLowerCase().includes(q)) return true;
      if (e.original_path && e.original_path.toLowerCase().includes(q)) return true;
      return false;
    });
  }

  if (!isTrash && state.filterType === 'recents') {
    list.sort((a, b) => (b.last_accessed_at || b.added_at || 0) - (a.last_accessed_at || a.added_at || 0));
    state.filteredEntries = list.slice(0, 50);
    return;
  }
  if (!isTrash && state.filterType === 'reminders') {
    list.sort((a, b) => (a.remind_at || 0) - (b.remind_at || 0));
    state.filteredEntries = list;
    return;
  }

  list.sort((a, b) => {
    // 虚拟文件夹优先置顶；随后置顶星标收藏条目
    const aDir = a.kind === 'vdir' ? 0 : (a.kind === 'folder' ? 1 : 2);
    const bDir = b.kind === 'vdir' ? 0 : (b.kind === 'folder' ? 1 : 2);
    if (aDir !== bDir) return aDir - bDir;

    const aStar = a.is_starred ? 0 : 1;
    const bStar = b.is_starred ? 0 : 1;
    if (aStar !== bStar) return aStar - bStar;

    let cmp = 0;
    if (state.sortBy === 'category') {
      cmp = getCategory(a).localeCompare(getCategory(b), 'zh-CN');
      if (cmp === 0) cmp = a.name.localeCompare(b.name, 'zh-CN');
    } else if (state.sortBy === 'size') {
      cmp = (a.size || 0) - (b.size || 0);
    } else {
      const timeA = isTrash && a.deleted_at ? a.deleted_at : (a.added_at || 0);
      const timeB = isTrash && b.deleted_at ? b.deleted_at : (b.added_at || 0);
      cmp = timeA - timeB;
    }
    return state.sortAsc ? cmp : -cmp;
  });
  state.filteredEntries = list;
}

const VIRTUAL_ROW_HEIGHT = 56;
const VIRTUAL_BUFFER = 6;

function renderListInto(container) {
  container.innerHTML = '';
  applyFilterAndSort();

  const isTrash = state.currentTab === 'trash';
  const hasSearchOrFilter = !isTrash && (
    (state.filterType && state.filterType !== 'all') ||
    !!state.filterTag ||
    !!state.searchQuery.trim()
  );

  if (state.filteredEntries.length === 0) {
    if (isTrash) {
      container.appendChild(el('div', { class: 'empty-state' }, [
        el('div', { class: 'empty-icon', html: sfIcon('trash', 42, 1.3) }),
        el('div', { class: 'empty-text' }, '回收站为空'),
        el('div', { class: 'empty-sub' }, '移入回收站的文件将在此暂存，支持随时一键还原或彻底物理粉碎')
      ]));
    } else if (hasSearchOrFilter) {
      container.appendChild(el('div', { class: 'no-results' }, [
        el('div', { class: 'no-results-icon', html: sfIcon('search', 38, 1.4) }),
        el('div', {}, '没有找到匹配的文件')
      ]));
    } else {
      const chooseFileBtn = el('button', {
        class: 'btn btn-primary',
        style: 'width:auto;',
        onclick: () => chooseAndAdd(false)
      }, '选择文件存入');
      const chooseFolderBtn = el('button', {
        class: 'btn btn-outline',
        style: 'width:auto;',
        onclick: () => chooseAndAdd(true)
      }, '选择文件夹存入');
      const newVdirBtn = el('button', {
        class: 'btn btn-outline',
        style: 'width:auto;',
        onclick: () => showCreateFolderModal()
      }, '新建虚拟文件夹');
      const createNoteBtn = el('button', {
        class: 'btn btn-secondary',
        style: 'width:auto;',
        onclick: () => openNoteModal()
      }, '新建机密便签');
      container.appendChild(el('div', { class: 'empty-state' }, [
        el('div', { class: 'empty-icon', html: authBadgeSvg(state.currentFolderId ? 'lock' : 'shield') }),
        el('div', { class: 'empty-text' }, state.currentFolderId ? '当前虚拟文件夹为空' : '拖拽文件或文件夹到此处加密存入'),
        el('div', { class: 'empty-sub' }, '文件将被加密存入当前目录，所有文件名与层级结构均受 AES-256-GCM 保护'),
        el('div', { style: 'display:flex;gap:10px;margin-top:16px;flex-wrap:wrap;justify-content:center;' }, [chooseFileBtn, chooseFolderBtn, newVdirBtn, createNoteBtn])
      ]));
    }
    return;
  }

  // 相册网格视图（支持虚拟文件夹与图片内存缩略图懒加载）
  if (!isTrash && state.viewMode === 'grid') {
    container.onscroll = null;
    const grid = el('div', { class: 'grid-container' });
    const thumbQueue = [];
    let thumbRunning = 0;

    const pumpThumbQueue = () => {
      while (thumbRunning < 2 && thumbQueue.length > 0) {
        const task = thumbQueue.shift();
        if (!task || !task.img.isConnected) continue;
        thumbRunning++;
        invoke('read_entry_thumbnail', { id: task.entry.id })
          .then(url => {
            if (typeof url === 'string' && url) {
              state.thumbCache.set(task.entry.id, url);
              if (task.img.isConnected) {
                task.img.src = url;
                task.img.style.opacity = '1';
                if (task.fallback) task.fallback.style.display = 'none';
              }
            }
          })
          .catch(() => {})
          .finally(() => {
            thumbRunning--;
            pumpThumbQueue();
          });
      }
    };

    const observer = typeof IntersectionObserver !== 'undefined'
      ? new IntersectionObserver((entries, obs) => {
          for (const it of entries) {
            if (it.isIntersecting) {
              obs.unobserve(it.target);
              const meta = it.target._thumbTask;
              if (meta) {
                thumbQueue.push(meta);
                pumpThumbQueue();
              }
            }
          }
        }, { root: container, rootMargin: '220px' })
      : null;

    for (const entry of state.filteredEntries) {
      grid.appendChild(renderGridCard(entry, observer, thumbQueue));
    }
    container.appendChild(grid);
    if (!observer) pumpThumbQueue();
    return;
  }

  // 列表视图：小于等于 35 项直接渲染，极低开销
  if (state.filteredEntries.length <= 35) {
    container.onscroll = null;
    for (const entry of state.filteredEntries) {
      container.appendChild(renderFileItem(entry));
    }
    return;
  }

  // 大数据量启用虚拟滚动（Virtual List），仅渲染当前可视区域的 DOM，支撑 10 万+ 条目流畅如丝
  const totalItems = state.filteredEntries.length;
  const totalHeight = totalItems * VIRTUAL_ROW_HEIGHT;

  const spacer = el('div', {
    class: 'virtual-spacer',
    style: `height:${totalHeight}px;`
  });
  const windowLayer = el('div', {
    class: 'virtual-content',
    id: 'virtualWindowLayer'
  });

  container.append(spacer, windowLayer);

  let lastStart = -1;
  let lastEnd = -1;

  const updateVirtualRows = () => {
    const scrollTop = container.scrollTop;
    const clientHeight = container.clientHeight || 500;
    const start = Math.max(0, Math.floor(scrollTop / VIRTUAL_ROW_HEIGHT) - VIRTUAL_BUFFER);
    const end = Math.min(totalItems, Math.ceil((scrollTop + clientHeight) / VIRTUAL_ROW_HEIGHT) + VIRTUAL_BUFFER);

    if (start === lastStart && end === lastEnd) return;
    lastStart = start;
    lastEnd = end;

    windowLayer.style.transform = `translateY(${start * VIRTUAL_ROW_HEIGHT}px)`;
    windowLayer.innerHTML = '';
    for (let i = start; i < end; i++) {
      windowLayer.appendChild(renderFileItem(state.filteredEntries[i]));
    }
  };

  container.onscroll = () => requestAnimationFrame(updateVirtualRows);
  updateVirtualRows();
}

function bindFolderDropTarget(elem, folderEntry) {
  if (folderEntry.kind !== 'vdir' || folderEntry.is_deleted) return;
  elem.addEventListener('dragover', e => {
    if (state.internalDragging) {
      e.preventDefault();
      elem.classList.add('drag-target');
    }
  });
  elem.addEventListener('dragleave', () => elem.classList.remove('drag-target'));
  elem.addEventListener('drop', async e => {
    elem.classList.remove('drag-target');
    const dragId = e.dataTransfer && e.dataTransfer.getData('application/x-filelocker-entry-id');
    if (!dragId || dragId === folderEntry.id) return;
    e.preventDefault();
    e.stopPropagation();
    await moveEntriesToFolderAction([dragId], folderEntry.id);
  });
}

function getEntryIconInfo(entry) {
  const isVdir = entry.kind === 'vdir';
  const isFolder = entry.kind === 'folder' || isVdir;
  const isNote = entry.kind === 'note';
  const category = getCategory(entry);
  let iconClass = 'other';
  let iconChar = '📄';
  if (isVdir) { iconClass = 'folder'; iconChar = '📁'; }
  else if (isNote) { iconClass = 'document'; iconChar = '📝'; }
  else if (isFolder) { iconClass = 'folder'; iconChar = '🗂️'; }
  else if (category === '图片') { iconClass = 'image'; iconChar = '🖼️'; }
  else if (category === '视频' || category === '音频') { iconClass = 'media'; iconChar = '🎬'; }
  else if (category === '文档') { iconClass = 'document'; iconChar = '📄'; }
  else if (category === '压缩包') { iconClass = 'archive'; iconChar = '📦'; }
  else if (category === '代码') { iconClass = 'code'; iconChar = '💻'; }
  return { isVdir, isFolder, isNote, category, iconClass, iconChar };
}

function renderGridCard(entry, observer, thumbQueue) {
  const isSelected = state.selectedIds.has(entry.id);
  const { isVdir, isFolder, isNote, category, iconChar } = getEntryIconInfo(entry);
  const displayName = isNote ? entry.name.replace(/\.note$/, '') : entry.name;

  const card = el('div', {
    class: 'grid-card' + (isSelected ? ' selected' : ''),
    'data-id': entry.id,
    draggable: 'true'
  });

  if (state.multiSelectMode) {
    card.appendChild(el('div', {
      class: 'grid-select-box' + (isSelected ? ' checked' : ''),
      onclick: e => { e.stopPropagation(); toggleSelect(entry.id); }
    }, isSelected ? '✓' : ''));
  }

  const thumbArea = el('div', { class: 'grid-thumb' });
  const fallbackIcon = el('div', { class: 'grid-thumb-icon', html: fileTypeArtwork(entry, 56) });
  thumbArea.appendChild(fallbackIcon);

  if (isVdir) {
    const childCount = countFolderChildren(entry.id);
    thumbArea.appendChild(el('div', { class: 'grid-folder-badge' }, `${childCount} 项`));
  } else if ((category === '图片' || category === '视频') && entry.size <= 40 * 1024 * 1024) {
    const img = el('img', { alt: entry.name, style: 'opacity:0;position:absolute;inset:0;' });
    thumbArea.appendChild(img);
    const cached = state.thumbCache.get(entry.id);
    if (cached) {
      img.src = cached;
      img.style.opacity = '1';
      fallbackIcon.style.display = 'none';
    } else if (observer) {
      img._thumbTask = { entry, img, fallback: fallbackIcon };
      observer.observe(img);
    } else if (Array.isArray(thumbQueue)) {
      thumbQueue.push({ entry, img, fallback: fallbackIcon });
    }
    if (category === '视频') {
      thumbArea.appendChild(el('div', { class: 'grid-video-badge', html: sfIcon('play', 11) + '<span>视频</span>' }));
    }
  }
  if (entry.is_starred) {
    thumbArea.appendChild(el('div', { class: 'grid-star-badge', title: '已星标收藏', html: sfIcon('star', 11, 2) }));
  }

  const metaText = isVdir
    ? `文件夹 · ${countFolderChildren(entry.id)} 项`
    : `${formatSize(entry.size)} · ${formatCompactDate(entry.added_at)}`;

  card.append(
    thumbArea,
    el('div', { class: 'grid-card-body' }, [
      el('div', { class: 'grid-card-title', title: displayName }, displayName),
      el('div', { class: 'grid-card-meta', title: isVdir ? metaText : formatDate(entry.added_at) }, metaText)
    ])
  );

  card.addEventListener('click', e => {
    if (e.target.closest('.grid-select-box')) return;
    if (e.shiftKey && state.lastAnchorId && applyShiftRangeSelection(entry.id)) {
      return;
    }
    state.lastAnchorId = entry.id;
    if (state.multiSelectMode) {
      toggleSelect(entry.id);
    } else {
      state.selectedIds.clear();
      state.selectedIds.add(entry.id);
      $$('.grid-card').forEach(el => el.classList.toggle('selected', el.dataset.id === entry.id));
      updateCountLabel();
      updateInspectorPane();
    }
  });
  card.addEventListener('dblclick', () => {
    if (isVdir) {
      openVirtualFolder(entry.id);
    } else if (isNote) {
      openNoteModal(entry);
    } else {
      previewOrOpenEntry(entry);
    }
  });
  card.addEventListener('contextmenu', e => {
    e.preventDefault();
    state.contextMenuTargetId = entry.id;
    showContextMenu(e.clientX, e.clientY);
  });
  card.addEventListener('dragstart', e => {
    state.internalDragging = true;
    e.dataTransfer.setData('application/x-filelocker-entry-id', entry.id);
    e.dataTransfer.effectAllowed = 'copyMove';
  });
  card.addEventListener('dragend', () => { state.internalDragging = false; });
  if (isVdir) bindFolderDropTarget(card, entry);

  return card;
}

function renderFileItem(entry) {
  const isTrash = state.currentTab === 'trash';
  const { isVdir, isFolder, isNote, category, iconClass, iconChar } = getEntryIconInfo(entry);
  const isSelected = state.selectedIds.has(entry.id);

  const row = el('div', {
    class: 'file-item' + (isSelected ? ' selected' : ''),
    'data-id': entry.id,
    draggable: 'true'
  });
  if (state.multiSelectMode) {
    row.appendChild(el('div', {
      class: 'file-checkbox' + (isSelected ? ' checked' : ''),
      onclick: e => { e.stopPropagation(); toggleSelect(entry.id); }
    }, isSelected ? '✓' : ''));
  }
  row.appendChild(el('div', { class: 'file-icon ' + iconClass, html: fileTypeArtwork(entry, 28) }));

  const pathBadge = (!isTrash && (state.searchQuery.trim() || state.filterTag || (state.filterType && state.filterType !== 'all')))
    ? getEntryPathLabel(entry)
    : '';

  const meta = isTrash && entry.deleted_at
    ? `${category} · ${formatSize(entry.size)} · 删除于 ${formatCompactDate(entry.deleted_at)}`
    : (isVdir
        ? `虚拟文件夹 · ${countFolderChildren(entry.id)} 项 · ${formatCompactDate(entry.added_at)}`
        : `${category} · ${formatSize(entry.size)} · ${formatCompactDate(entry.added_at)}${pathBadge ? ' · ' + pathBadge : ''}`);
  const isEditing = state.activeEdits && state.activeEdits.has(entry.id);
  const displayName = isNote ? entry.name.replace(/\.note$/, '') : entry.name;
  const nameChildren = [displayName];
  if (entry.is_starred) {
    nameChildren.push(el('span', { class: 'star-pill', style: 'margin-left:6px;', title: '已星标置顶', html: sfIcon('star', 13, 2) }));
  }
  if (isEditing) {
    nameChildren.push(el('span', { class: 'badge-editing' }, '正在编辑'));
  }
  if (isNote) {
    nameChildren.push(el('span', { class: 'preview-badge', style: 'margin-left:6px;font-size:10px;padding:1px 6px;' }, '机密便签'));
  }
  if (entry.expires_at) {
    const diffMs = entry.expires_at - Date.now();
    let expLabel = '即将销毁';
    if (diffMs > 0) {
      const mins = Math.ceil(diffMs / 60000);
      if (mins < 60) expLabel = `${mins}分钟后自毁`;
      else if (mins < 1440) expLabel = `${Math.ceil(mins / 60)}小时后自毁`;
      else expLabel = `${Math.ceil(mins / 1440)}天后自毁`;
    }
    nameChildren.push(el('span', {
      class: 'badge-editing',
      style: 'margin-left:6px;background:rgba(255,59,48,0.10);color:var(--danger);border-color:rgba(255,59,48,0.25);font-size:10px;padding:1px 6px;',
      title: `到期自动物理粉碎：${formatDate(entry.expires_at)}`
    }, expLabel));
  }
  if (Array.isArray(entry.tags)) {
    for (const tag of entry.tags) {
      nameChildren.push(el('span', { class: 'tag-chip' }, `#${tag}`));
    }
  }
  const qSearch = state.searchQuery.trim().toLowerCase();
  let snippetNode = null;
  if (qSearch && !entry.name.toLowerCase().includes(qSearch)) {
    const matchText = [entry.memo, entry.indexed_text].find(s => s && s.toLowerCase().includes(qSearch));
    if (matchText) {
      const hitIdx = matchText.toLowerCase().indexOf(qSearch);
      const start = Math.max(0, hitIdx - 14);
      const snippet = (start > 0 ? '…' : '') + matchText.slice(start, start + 64).replace(/\s+/g, ' ');
      snippetNode = el('div', { class: 'search-snippet', title: matchText }, `匹配正文: ${snippet}`);
    }
  }
  const infoChildren = [
    el('div', { class: 'file-name', title: entry.name }, nameChildren),
    el('div', { class: 'file-meta', title: formatDate(isTrash && entry.deleted_at ? entry.deleted_at : entry.added_at) }, meta)
  ];
  if (snippetNode) infoChildren.push(snippetNode);
  row.appendChild(el('div', { class: 'file-info' }, infoChildren));

  const actions = el('div', { class: 'file-actions' });
  const mkBtn = (iconOrLabel, title, handler, danger, extraClass) => {
    const isHtml = typeof iconOrLabel === 'string' && iconOrLabel.startsWith('<');
    const attrs = {
      class: 'file-action-btn' + (danger ? ' danger' : '') + (extraClass ? ' ' + extraClass : ''),
      title,
      onclick: e => { e.stopPropagation(); handler(); }
    };
    if (isHtml) attrs.html = iconOrLabel;
    return actions.appendChild(el('button', attrs, isHtml ? null : iconOrLabel));
  };

  if (isTrash) {
    mkBtn(sfIcon('restore', 14), '还原条目到全部文件', () => restoreFromTrash(entry.id));
    mkBtn(sfIcon('trash', 14), '彻底物理粉碎（不可恢复）', () => permanentlyDeleteEntry(entry), true);
  } else {
    if (isVdir) {
      mkBtn(sfIcon('folder', 14), '打开虚拟文件夹', () => openVirtualFolder(entry.id));
      mkBtn(sfIcon('pencil', 14), '重命名', () => showRenameModal(entry));
    } else if (isNote) {
      mkBtn(sfIcon('pencil', 14), '查看与编辑便签', () => openNoteModal(entry));
    } else {
      if (isEditing) {
        mkBtn('完成', '完成编辑并安全物理粉碎临时明文', () => finishEntryEdit(entry), false, 'btn-finish-edit');
      } else if (!isFolder) {
        mkBtn(sfIcon('bolt', 14), '原地编辑（外部软件保存后自动加密写回）', () => openEntryForEdit(entry));
      }
      mkBtn(sfIcon('pencil', 14), '重命名', () => showRenameModal(entry));
    }
    mkBtn(sfIcon('star', 14), entry.is_starred ? '取消星标收藏' : '星标收藏', () => toggleStarEntries([entry.id], !entry.is_starred));
    mkBtn(sfIcon('move', 14), '移动到文件夹', () => showMoveFolderModal([entry.id]));
    mkBtn(sfIcon('tag', 14), '编辑标签', () => showTagsModal(entry));
    mkBtn(sfIcon('clock', 14), '设置限时自毁', () => showExpirationModal(entry));
    if (!isVdir) mkBtn(sfIcon('eye', 14), '无痕预览', () => previewOrOpenEntry(entry));
    mkBtn(sfIcon('export', 14), '导出', () => exportEntry(entry));
    mkBtn(sfIcon('trash', 14), '移入回收站', () => moveToTrash(entry), true);
  }
  row.appendChild(actions);

  row.addEventListener('click', e => {
    if (e.target.closest('.file-actions') || e.target.closest('.file-checkbox')) return;
    if (e.shiftKey && state.lastAnchorId && applyShiftRangeSelection(entry.id)) {
      return;
    }
    state.lastAnchorId = entry.id;
    if (state.multiSelectMode) {
      toggleSelect(entry.id);
    } else {
      state.selectedIds.clear();
      state.selectedIds.add(entry.id);
      $$('.file-item').forEach(el => el.classList.toggle('selected', el.dataset.id === entry.id));
      updateCountLabel();
      updateInspectorPane();
    }
  });
  row.addEventListener('dblclick', e => {
    if (e.target.closest('.file-actions') || e.target.closest('.file-checkbox')) return;
    if (isTrash) return;
    if (isVdir) {
      openVirtualFolder(entry.id);
    } else if (isNote) {
      openNoteModal(entry);
    } else {
      previewOrOpenEntry(entry);
    }
  });
  row.addEventListener('contextmenu', e => {
    e.preventDefault();
    state.contextMenuTargetId = entry.id;
    showContextMenu(e.clientX, e.clientY);
  });
  row.addEventListener('dragstart', e => {
    state.internalDragging = true;
    e.dataTransfer.setData('application/x-filelocker-entry-id', entry.id);
    e.dataTransfer.effectAllowed = 'copyMove';
  });
  row.addEventListener('dragend', () => { state.internalDragging = false; });
  if (isVdir) bindFolderDropTarget(row, entry);
  return row;
}

function toggleSelect(id) {
  if (state.selectedIds.has(id)) state.selectedIds.delete(id);
  else state.selectedIds.add(id);
  render();
}

// ---- File ops ----
function showRenameModal(entry) {
  const errDiv = el('div', { class: 'error-text' });
  const nameInput = el('input', {
    type: 'text',
    class: 'form-input',
    value: entry.name,
    placeholder: '输入新名称'
  });

  const submit = async () => {
    const newName = nameInput.value.trim();
    errDiv.textContent = '';
    if (!newName) { errDiv.textContent = '条目名称不能为空'; return; }
    if (newName === entry.name) { closeModal(); return; }
    try {
      const updated = await invoke('rename_entry', { id: entry.id, newName });
      const idx = state.entries.findIndex(e => e.id === entry.id);
      if (idx !== -1) state.entries[idx] = updated;
      closeModal();
      showToast('重命名成功');
      render();
    } catch (e) {
      errDiv.textContent = e || '重命名失败';
    }
  };

  nameInput.addEventListener('keydown', e => {
    if (e.key === 'Enter') submit();
  });

  const modal = el('div', { class: 'modal' }, [
    modalTitle('重命名条目', 'pencil'),
    el('div', { class: 'modal-desc' }, `为「${entry.name}」输入新的文件或文件夹名称。`),
    nameInput,
    errDiv,
    el('div', { class: 'modal-actions' }, [
      el('button', { class: 'btn btn-ghost', onclick: closeModal }, '取消'),
      el('button', { class: 'btn btn-primary', style: 'width:auto;padding:8px 20px;', onclick: submit }, '确定')
    ])
  ]);
  showModal(modal);
  setTimeout(() => {
    nameInput.focus();
    const dotIdx = entry.name.lastIndexOf('.');
    if (dotIdx > 0 && entry.kind !== 'folder' && entry.kind !== 'vdir') {
      nameInput.setSelectionRange(0, dotIdx);
    } else {
      nameInput.select();
    }
  }, 50);
}

function getFolderDisplayName(folderId) {
  if (!folderId) return '根目录';
  const f = state.entries.find(e => e.id === folderId);
  return f ? f.name : '根目录';
}

function showCreateFolderModal() {
  const errDiv = el('div', { class: 'error-text' });
  const nameInput = el('input', {
    type: 'text',
    class: 'form-input',
    value: '',
    placeholder: '输入文件夹名称，如：证件资料 / 旅行相册'
  });

  const parentLabel = getFolderDisplayName(state.currentFolderId);
  const submit = async () => {
    const name = nameInput.value.trim();
    errDiv.textContent = '';
    if (!name) { errDiv.textContent = '文件夹名称不能为空'; return; }
    try {
      const created = await invoke('create_virtual_folder', {
        name,
        parentId: state.currentFolderId || null
      });
      state.entries = await invoke('list_entries');
      closeModal();
      showToast(`已创建文件夹「${created.name}」`);
      render();
    } catch (e) {
      errDiv.textContent = String(e || '创建失败');
    }
  };

  nameInput.addEventListener('keydown', e => {
    if (e.key === 'Enter') submit();
  });

  const modal = el('div', { class: 'modal' }, [
    modalTitle('新建虚拟文件夹', 'folder-plus'),
    el('div', { class: 'modal-desc' }, `将在「${parentLabel}」下创建加密虚拟文件夹。`),
    nameInput,
    errDiv,
    el('div', { class: 'modal-actions' }, [
      el('button', { class: 'btn btn-ghost', onclick: closeModal }, '取消'),
      el('button', { class: 'btn btn-primary', style: 'width:auto;', onclick: submit }, '创建')
    ])
  ]);
  showModal(modal);
  setTimeout(() => nameInput.focus(), 50);
}

async function moveEntriesToFolderAction(ids, targetParentId) {
  if (!ids || ids.length === 0) return;
  try {
    await invoke('move_entries_to_folder', {
      ids,
      targetParentId: targetParentId || null
    });
    state.selectedIds.clear();
    state.entries = await invoke('list_entries');
    const destName = getFolderDisplayName(targetParentId || null);
    showToast(`已移动 ${ids.length} 项到「${destName}」`);
    render();
  } catch (e) {
    showError('移动失败: ' + e);
  }
}

function showMoveFolderModal(ids) {
  if (!ids || ids.length === 0) return;
  const excludeSet = new Set(ids);
  let grew = true;
  while (grew) {
    grew = false;
    for (const e of state.entries) {
      if (!e.is_deleted && e.parent_id && excludeSet.has(e.parent_id) && !excludeSet.has(e.id)) {
        excludeSet.add(e.id);
        grew = true;
      }
    }
  }

  const allVdirs = state.entries.filter(e => !e.is_deleted && e.kind === 'vdir' && !excludeSet.has(e.id));
  const byParent = new Map();
  for (const d of allVdirs) {
    const k = d.parent_id || '__root__';
    if (!byParent.has(k)) byParent.set(k, []);
    byParent.get(k).push(d);
  }
  for (const list of byParent.values()) {
    list.sort((a, b) => a.name.localeCompare(b.name, 'zh-CN'));
  }

  const options = [{ id: null, name: '根目录（全部文件）', depth: 0 }];
  function walk(parentId, depth) {
    const children = byParent.get(parentId || '__root__') || [];
    for (const child of children) {
      options.push({ id: child.id, name: child.name, depth });
      walk(child.id, depth + 1);
    }
  }
  walk(null, 1);

  let selectedTarget = state.currentFolderId && !excludeSet.has(state.currentFolderId)
    ? state.currentFolderId
    : null;

  const listWrap = el('div', {
    style: 'max-height:260px;overflow-y:auto;border:1px solid var(--border);border-radius:8px;margin:10px 0 4px;padding:4px;'
  });

  function renderOptions() {
    listWrap.innerHTML = '';
    for (const opt of options) {
      const isActive = opt.id === selectedTarget;
      const row = el('div', {
        style: `display:flex;align-items:center;gap:6px;padding:7px 10px 7px ${10 + opt.depth * 18}px;border-radius:6px;cursor:pointer;font-size:13px;background:${isActive ? 'var(--selected)' : 'transparent'};color:${isActive ? 'var(--primary)' : 'var(--text)'};font-weight:${isActive ? '600' : '400'};`,
        onclick: () => {
          selectedTarget = opt.id;
          renderOptions();
        },
        ondblclick: async () => {
          closeModal();
          await moveEntriesToFolderAction(ids, opt.id);
        }
      }, [
        el('span', { html: sfIcon(opt.id === null ? 'files' : 'folder', 14, 1.8), style: 'display:inline-flex;opacity:0.85;' }),
        el('span', { style: 'overflow:hidden;text-overflow:ellipsis;white-space:nowrap;' }, opt.name)
      ]);
      listWrap.appendChild(row);
    }
  }
  renderOptions();

  const modal = el('div', { class: 'modal' }, [
    modalTitle('移动到文件夹', 'move'),
    el('div', { class: 'modal-desc' }, `为选中的 ${ids.length} 个项目选择目标位置：`),
    listWrap,
    el('div', { class: 'modal-actions', style: 'margin-top:14px;' }, [
      el('button', { class: 'btn btn-ghost', onclick: closeModal }, '取消'),
      el('button', {
        class: 'btn btn-primary',
        style: 'width:auto;padding:8px 20px;',
        onclick: async () => {
          const target = selectedTarget;
          closeModal();
          await moveEntriesToFolderAction(ids, target);
        }
      }, '移动到此处')
    ])
  ]);
  showModal(modal);
}

async function previewOrOpenEntry(entry, opts = {}) {
  if (entry.kind === 'vdir') {
    state.currentFolderId = entry.id;
    state.selectedIds.clear();
    render();
    return;
  }
  try {
    const previewData = await invoke('read_entry_preview', { id: entry.id });
    if (previewData.kind === 'unsupported' || previewData.kind === 'folder') {
      return openEntry(entry.id);
    }
    showPreviewModal(previewData, entry, opts);
  } catch (e) {
    showError('预览失败: ' + e);
  }
}

function showPreviewModal(initialPreviewData, initialEntry, initialOpts = {}) {
  const rawNav = state.filteredEntries.filter(
    x => !x.is_deleted && x.kind !== 'vdir' && x.kind !== 'folder'
  );
  const navEntries = rawNav.some(x => x.id === initialEntry.id)
    ? rawNav
    : [initialEntry, ...rawNav];

  let currentIdx = Math.max(0, navEntries.findIndex(x => x.id === initialEntry.id));
  let currentEntry = navEntries[currentIdx];
  let zoom = 1;
  let rotateDeg = 0;
  let loadSeq = 0;
  let isImage = initialPreviewData.kind === 'image';
  let currentImgEl = null;
  let redactModeActive = false;
  let redactMode = 'mosaic';
  let redactRects = [];
  let redactOverlayEl = null;
  let activeDragCleanups = [];
  let scanEnhanceMode = 'orig';
  let origImgSrc = null;
  let currentTextContent = null;

  const titleEl = el('span', { class: 'preview-title', title: initialPreviewData.name }, initialPreviewData.name);
  const counterEl = el('span', { class: 'preview-counter' });
  const badgeEl = el('span', { class: 'preview-badge' }, '内存无痕预览 (0 磁盘写入)');

  const zoomResetBtn = el('button', {
    class: 'btn btn-ghost',
    style: 'padding: 4px 8px; font-size: 12px; font-variant-numeric: tabular-nums;',
    title: '重置缩放与旋转 (快捷键 0)',
    onclick: () => {
      zoom = 1;
      rotateDeg = 0;
      applyImgTransform();
    }
  }, '100%');

  function applyImgTransform() {
    zoom = Math.max(0.25, Math.min(4, Math.round(zoom * 100) / 100));
    zoomResetBtn.textContent = `${Math.round(zoom * 100)}%`;
    if (currentImgEl) {
      currentImgEl.style.transform = `scale(${zoom}) rotate(${rotateDeg}deg)`;
    }
  }

  const imgControlsBox = el('div', {
    style: 'display:none;align-items:center;gap:4px;border-right:1px solid var(--border);padding-right:8px;margin-right:2px;'
  }, [
    el('button', {
      class: 'btn btn-ghost',
      style: 'padding: 4px 8px; font-size: 13px;',
      title: '缩小 (-)',
      onclick: () => { zoom -= 0.25; applyImgTransform(); }
    }, '−'),
    zoomResetBtn,
    el('button', {
      class: 'btn btn-ghost',
      style: 'padding: 4px 8px; font-size: 13px;',
      title: '放大 (+)',
      onclick: () => { zoom += 0.25; applyImgTransform(); }
    }, '+'),
    el('button', {
      class: 'btn btn-ghost',
      style: 'padding: 4px 8px; font-size: 13px;',
      title: '顺时针旋转 90° (R)',
      onclick: () => { rotateDeg += 90; applyImgTransform(); }
    }, '↻')
  ]);

  const editBtn = el('button', {
    class: 'btn btn-secondary',
    style: 'padding: 5px 11px; font-size: 12px; display:inline-flex; align-items:center; gap:4px;',
    title: '在系统外部应用中编辑，修改保存后自动加密写回',
    onclick: () => {
      const target = currentEntry;
      closeModal();
      if (target.kind === 'note') openNoteModal(target);
      else openEntryForEdit(target);
    }
  }, [el('span', { html: sfIcon('pencil', 13, 1.9), style: 'display:inline-flex;' }), '原地编辑']);

  const copyBtn = el('button', {
    id: 'previewCopyBtn',
    class: 'btn btn-secondary',
    style: 'padding: 5px 11px; font-size: 12px; display:inline-flex; align-items:center; gap:4px;',
    title: '安全复制到系统剪贴板（30s 后自动防窥清空）',
    onclick: () => copyPreviewToClipboard()
  }, [el('span', { html: sfIcon('copy', 13, 1.9), style: 'display:inline-flex;' }), t('复制')]);

  const redactBtn = el('button', {
    id: 'previewRedactBtn',
    class: 'btn btn-secondary',
    style: 'padding: 5px 11px; font-size: 12px; display:none; align-items:center; gap:4px;',
    title: '对图片敏感信息框选打码后安全复制或导出',
    onclick: () => setRedactionActive(!redactModeActive)
  }, [el('span', { html: sfIcon('redact', 13, 1.9), style: 'display:inline-flex;' }), t('局部打码')]);

  const scanEnhanceBtn = el('button', {
    id: 'previewScanEnhanceBtn',
    class: 'btn btn-secondary',
    style: 'padding: 5px 11px; font-size: 12px; display:none; align-items:center; gap:4px;',
    title: '文档扫描件锐化增强：切换原图 / 黑白扫描件 / 护眼灰度预览（0 写盘）',
    onclick: () => cycleScanEnhance()
  }, [el('span', { html: sfIcon('sparkles', 13, 1.9), style: 'display:inline-flex;' }), t('扫描增强')]);

  const scanExportBtn = el('button', {
    id: 'previewScanExportBtn',
    class: 'btn btn-secondary',
    style: 'padding: 5px 11px; font-size: 12px; display:none; align-items:center; gap:4px;',
    title: '将当前扫描增强效果安全导出到磁盘…',
    onclick: () => { if (currentEntry) showScanEnhanceModal(currentEntry, scanEnhanceMode === 'orig' ? 'bw' : scanEnhanceMode); }
  }, [el('span', { html: sfIcon('export', 13, 1.9), style: 'display:inline-flex;' }), '导出增强…']);

  const qrDetectBtn = el('button', {
    id: 'previewQrDetectBtn',
    class: 'btn btn-secondary',
    style: 'padding: 5px 11px; font-size: 12px; display:none; align-items:center; gap:4px;',
    title: '纯离线识别当前图片中嵌入的二维码内容',
    onclick: () => { if (currentEntry) detectQrFromEntryAction(currentEntry); }
  }, [el('span', { html: sfIcon('qr', 13, 1.9), style: 'display:inline-flex;' }), t('识别二维码')]);

  const qrGenBtn = el('button', {
    id: 'previewQrGenBtn',
    class: 'btn btn-secondary',
    style: 'padding: 5px 11px; font-size: 12px; display:none; align-items:center; gap:4px;',
    title: '纯离线将当前便签或文本生成二维码（方便手机端扫码接收）',
    onclick: () => { if (currentEntry) showQrGenerateModal({ entry: currentEntry }); }
  }, [el('span', { html: sfIcon('qr', 13, 1.9), style: 'display:inline-flex;' }), t('二维码')]);

  const printBtn = el('button', {
    id: 'previewPrintBtn',
    class: 'btn btn-secondary',
    style: 'padding: 5px 11px; font-size: 12px; display:none; align-items:center; gap:4px;',
    title: '纯内存安全直连打印（不写入任何明文文件到磁盘）',
    onclick: () => {
      if (!currentEntry) return;
      if (isImage && currentImgEl) {
        printInMemoryContent({ title: currentEntry.name, kind: 'image', imgSrc: currentImgEl.src });
      } else if (typeof currentTextContent === 'string') {
        printInMemoryContent({ title: currentEntry.name, kind: 'text', text: currentTextContent });
      }
    }
  }, [el('span', { html: sfIcon('printer', 13, 1.9), style: 'display:inline-flex;' }), t('打印')]);

  function updateScanBtnUI() {
    const labelMap = { orig: t('扫描增强'), bw: '黑白扫描件', gray: '护眼灰度' };
    scanEnhanceBtn.innerHTML = '';
    scanEnhanceBtn.append(
      el('span', { html: sfIcon('sparkles', 13, 1.9), style: 'display:inline-flex;' }),
      el('span', {}, labelMap[scanEnhanceMode] || t('扫描增强'))
    );
    scanEnhanceBtn.style.background = scanEnhanceMode !== 'orig' ? 'var(--selected)' : '';
    scanEnhanceBtn.style.color = scanEnhanceMode !== 'orig' ? 'var(--primary)' : '';
    scanExportBtn.style.display = (isImage && scanEnhanceMode !== 'orig') ? 'inline-flex' : 'none';
  }

  async function cycleScanEnhance() {
    if (!currentEntry || !isImage || !currentImgEl) return;
    const order = ['orig', 'bw', 'gray'];
    const next = order[(order.indexOf(scanEnhanceMode) + 1) % order.length];
    if (next === 'orig') {
      scanEnhanceMode = 'orig';
      if (origImgSrc) currentImgEl.src = origImgSrc;
      updateScanBtnUI();
      return;
    }
    const reqTargetId = currentEntry.id;
    try {
      scanEnhanceBtn.disabled = true;
      const enhancedUrl = await invoke('preview_enhanced_scan_image', { id: reqTargetId, mode: next });
      if (!currentEntry || currentEntry.id !== reqTargetId || !currentImgEl) return;
      scanEnhanceMode = next;
      currentImgEl.src = enhancedUrl;
      updateScanBtnUI();
    } catch (e) {
      showError('扫描增强预览失败: ' + e);
    } finally {
      scanEnhanceBtn.disabled = false;
    }
  }

  const redactCountSpan = el('span', { id: 'redactCountSpan', style: 'color:var(--text-secondary);margin-right:auto;' }, '在图片上按住鼠标拖动框选敏感区域');
  const modeMosaicBtn = el('button', {
    class: 'btn btn-primary',
    style: 'width:auto;padding:4px 10px;font-size:11.5px;',
    onclick: () => {
      redactMode = 'mosaic';
      modeMosaicBtn.className = 'btn btn-primary';
      modeSolidBtn.className = 'btn btn-ghost';
      renderRedactBoxes();
    }
  }, '马赛克');
  const modeSolidBtn = el('button', {
    class: 'btn btn-ghost',
    style: 'width:auto;padding:4px 10px;font-size:11.5px;',
    onclick: () => {
      redactMode = 'solid';
      modeSolidBtn.className = 'btn btn-primary';
      modeMosaicBtn.className = 'btn btn-ghost';
      renderRedactBoxes();
    }
  }, '纯黑遮挡');

  const redactToolbar = el('div', { class: 'redact-toolbar', id: 'redactToolbar' }, [
    modeMosaicBtn,
    modeSolidBtn,
    redactCountSpan,
    el('button', {
      id: 'redactUndoBtn',
      class: 'btn btn-outline',
      style: 'width:auto;padding:4px 10px;font-size:11.5px;',
      onclick: () => { redactRects.pop(); renderRedactBoxes(); }
    }, '撤销'),
    el('button', {
      id: 'redactClearBtn',
      class: 'btn btn-outline',
      style: 'width:auto;padding:4px 10px;font-size:11.5px;',
      onclick: () => { redactRects = []; renderRedactBoxes(); }
    }, '清空'),
    el('button', {
      id: 'redactCopyBtn',
      class: 'btn btn-secondary',
      style: 'width:auto;padding:4px 10px;font-size:11.5px;',
      onclick: () => copyPreviewToClipboard()
    }, '复制打码图'),
    el('button', {
      id: 'redactExportBtn',
      class: 'btn btn-primary',
      style: 'width:auto;padding:4px 12px;font-size:11.5px;',
      onclick: () => exportRedactedAction()
    }, '导出打码图…')
  ]);

  function renderRedactBoxes() {
    redactCountSpan.textContent = redactRects.length > 0
      ? `已标记 ${redactRects.length} 处打码区域`
      : '在图片上按住鼠标拖动框选敏感区域';
    if (!redactOverlayEl) return;
    redactOverlayEl.innerHTML = '';
    for (const r of redactRects) {
      redactOverlayEl.appendChild(el('div', {
        class: 'redact-rect-box' + (redactMode === 'solid' ? ' solid' : ''),
        style: `left:${(r.x * 100).toFixed(2)}%;top:${(r.y * 100).toFixed(2)}%;width:${(r.w * 100).toFixed(2)}%;height:${(r.h * 100).toFixed(2)}%;`
      }));
    }
  }

  function setRedactionActive(active) {
    redactModeActive = !!active && isImage;
    redactToolbar.classList.toggle('visible', redactModeActive);
    if (redactModeActive) {
      zoom = 1;
      rotateDeg = 0;
      applyImgTransform();
    }
    if (redactOverlayEl) {
      redactOverlayEl.style.display = redactModeActive ? '' : 'none';
    }
    redactBtn.style.background = redactModeActive ? 'var(--selected)' : '';
    redactBtn.style.color = redactModeActive ? 'var(--primary)' : '';
    renderRedactBoxes();
  }

  async function copyPreviewToClipboard() {
    if (!currentEntry) return;
    try {
      const useRects = isImage && redactRects.length > 0 ? redactRects : null;
      const kind = await invoke('copy_entry_to_clipboard', {
        id: currentEntry.id,
        rects: useRects,
        mode: useRects ? redactMode : null,
        timeoutSecs: 30
      });
      startClipboardCountdown(30, kind === 'image' ? (useRects ? '打码后图片' : '图片') : '文本内容');
    } catch (e) {
      showError('复制到剪贴板失败: ' + e);
    }
  }

  async function exportRedactedAction() {
    if (!currentEntry || !isImage) return;
    if (redactRects.length === 0) {
      showError('请先在图片上拖动框选需要打码的区域');
      return;
    }
    try {
      const dotIdx = currentEntry.name.lastIndexOf('.');
      const stem = dotIdx > 0 ? currentEntry.name.slice(0, dotIdx) : currentEntry.name;
      const destPath = await invoke('pick_save_path', { defaultName: `${stem}_redacted.jpg` });
      if (!destPath) return;
      await invoke('export_redacted_image', {
        id: currentEntry.id,
        destPath,
        rects: redactRects,
        mode: redactMode
      });
      showToast(`已安全导出打码隐私图片（共 ${redactRects.length} 处遮挡）`);
    } catch (e) {
      showError('导出打码图片失败: ' + e);
    }
  }

  const openBtn = el('button', {
    class: 'btn btn-ghost',
    style: 'padding: 5px 11px; font-size: 12px;',
    title: '在系统外部关联应用中打开此文件',
    onclick: () => {
      const target = currentEntry;
      closeModal();
      openEntry(target.id);
    }
  }, '在系统应用中打开…');

  const closeBtn = el('button', {
    class: 'icon-btn',
    style: 'width:28px;height:28px;',
    title: '关闭 (Esc)',
    html: sfIcon('close', 14, 2),
    onclick: closeModal
  });

  const bodyEl = el('div', { class: 'preview-body', style: 'flex:1;width:100%;height:100%;' });

  const prevBtn = el('button', {
    class: 'preview-nav-btn prev',
    title: '上一张 (←)',
    onclick: () => navigateTo(currentIdx - 1)
  }, '‹');

  const nextBtn = el('button', {
    class: 'preview-nav-btn next',
    title: '下一张 (→)',
    onclick: () => navigateTo(currentIdx + 1)
  }, '›');

  function updateNavChrome() {
    if (navEntries.length <= 1) {
      counterEl.style.display = 'none';
      prevBtn.style.display = 'none';
      nextBtn.style.display = 'none';
    } else {
      counterEl.style.display = '';
      counterEl.textContent = `${currentIdx + 1} / ${navEntries.length}`;
      prevBtn.style.display = '';
      nextBtn.style.display = '';
      prevBtn.disabled = currentIdx <= 0;
      nextBtn.disabled = currentIdx >= navEntries.length - 1;
    }
  }

  function renderPreviewContent(previewData, entry) {
    currentEntry = entry;
    isImage = previewData && previewData.kind === 'image';
    currentImgEl = null;
    redactOverlayEl = null;
    scanEnhanceMode = 'orig';
    origImgSrc = null;
    currentTextContent = (previewData && previewData.kind === 'text') ? (previewData.text_content || '') : null;

    titleEl.textContent = (previewData && previewData.name) || entry.name;
    titleEl.title = titleEl.textContent;
    imgControlsBox.style.display = isImage ? 'inline-flex' : 'none';
    redactBtn.style.display = isImage ? 'inline-flex' : 'none';
    scanEnhanceBtn.style.display = isImage ? 'inline-flex' : 'none';
    qrDetectBtn.style.display = isImage ? 'inline-flex' : 'none';
    qrGenBtn.style.display = (entry.kind === 'note' || isTextPreviewableEntry(entry)) ? 'inline-flex' : 'none';
    printBtn.style.display = (isImage || (previewData && previewData.kind === 'text')) ? 'inline-flex' : 'none';
    updateScanBtnUI();
    copyBtn.style.display = (entry.kind === 'folder' || entry.kind === 'vdir') ? 'none' : 'inline-flex';
    editBtn.style.display = (entry.kind === 'folder' || entry.kind === 'vdir') ? 'none' : '';
    updateNavChrome();

    bodyEl.innerHTML = '';
    if (!previewData) return;

    if (previewData.kind === 'image') {
      const src = `data:${previewData.mime_type};base64,${previewData.data_base64}`;
      origImgSrc = src;
      currentImgEl = el('img', {
        class: 'preview-img',
        src,
        alt: previewData.name,
        style: 'transform-origin: center center; display: block;'
      });
      redactOverlayEl = el('div', {
        class: 'redact-overlay',
        id: 'redactOverlay',
        style: redactModeActive ? '' : 'display:none;'
      });

      const pointToNorm = evt => {
        const rect = typeof redactOverlayEl.getBoundingClientRect === 'function'
          ? redactOverlayEl.getBoundingClientRect()
          : null;
        const left = rect ? rect.left : 0;
        const top = rect ? rect.top : 0;
        const w = (rect && rect.width) ? rect.width : (redactOverlayEl.clientWidth || 400);
        const h = (rect && rect.height) ? rect.height : (redactOverlayEl.clientHeight || 300);
        const cx = typeof evt.clientX === 'number' ? evt.clientX : 0;
        const cy = typeof evt.clientY === 'number' ? evt.clientY : 0;
        return {
          x: Math.max(0, Math.min(1, (cx - left) / w)),
          y: Math.max(0, Math.min(1, (cy - top) / h))
        };
      };

      let dragStart = null;
      let draftEl = null;
      const updateDrag = evt => {
        if (!dragStart || !draftEl) return;
        const cur = pointToNorm(evt);
        const x = Math.min(dragStart.x, cur.x);
        const y = Math.min(dragStart.y, cur.y);
        const w = Math.abs(cur.x - dragStart.x);
        const h = Math.abs(cur.y - dragStart.y);
        draftEl.style.left = `${(x * 100).toFixed(2)}%`;
        draftEl.style.top = `${(y * 100).toFixed(2)}%`;
        draftEl.style.width = `${(w * 100).toFixed(2)}%`;
        draftEl.style.height = `${(h * 100).toFixed(2)}%`;
      };
      const finishDrag = evt => {
        if (!dragStart) return;
        const cur = pointToNorm(evt);
        const x = Math.min(dragStart.x, cur.x);
        const y = Math.min(dragStart.y, cur.y);
        const w = Math.abs(cur.x - dragStart.x);
        const h = Math.abs(cur.y - dragStart.y);
        dragStart = null;
        if (draftEl && draftEl.parentNode) draftEl.remove();
        draftEl = null;
        if (w >= 0.01 && h >= 0.01) {
          redactRects.push({ x, y, w, h });
          renderRedactBoxes();
        }
      };

      redactOverlayEl.addEventListener('mousedown', evt => {
        if (!redactModeActive) return;
        if (typeof evt.preventDefault === 'function') evt.preventDefault();
        dragStart = pointToNorm(evt);
        draftEl = el('div', {
          class: 'redact-rect-box' + (redactMode === 'solid' ? ' solid' : ''),
          style: `left:${(dragStart.x * 100).toFixed(2)}%;top:${(dragStart.y * 100).toFixed(2)}%;width:0%;height:0%;`
        });
        redactOverlayEl.appendChild(draftEl);
      });
      redactOverlayEl.addEventListener('mousemove', updateDrag);
      redactOverlayEl.addEventListener('mouseup', finishDrag);
      activeDragCleanups.forEach(fn => fn());
      document.addEventListener('mousemove', updateDrag);
      document.addEventListener('mouseup', finishDrag);
      activeDragCleanups = [
        () => document.removeEventListener('mousemove', updateDrag),
        () => document.removeEventListener('mouseup', finishDrag)
      ];

      applyImgTransform();
      renderRedactBoxes();
      const redactStage = el('div', { class: 'redact-stage' }, [currentImgEl, redactOverlayEl]);
      bodyEl.appendChild(redactStage);
    } else if (previewData.kind === 'text') {
      const lowerName = entry.name.toLowerCase();
      const rawText = previewData.text_content || '';
      if (lowerName.endsWith('.csv') || lowerName.endsWith('.tsv')) {
        const delim = lowerName.endsWith('.tsv') ? '\t' : ',';
        const tableEl = buildDelimitedTablePreview(rawText, delim);
        if (tableEl) {
          let showRaw = false;
          const preEl = el('pre', { class: 'preview-text', style: 'display:none;' }, rawText);
          const wrap = el('div', { style: 'width:100%;height:100%;display:flex;flex-direction:column;gap:8px;' }, [
            el('div', { style: 'display:flex;justify-content:flex-end;' }, [
              el('button', {
                class: 'btn btn-ghost',
                style: 'padding:3px 10px;font-size:12px;width:auto;',
                onclick: e => {
                  showRaw = !showRaw;
                  tableEl.style.display = showRaw ? 'none' : '';
                  preEl.style.display = showRaw ? '' : 'none';
                  e.target.textContent = showRaw ? '切换表格视图' : '</> 查看 CSV 原文';
                }
              }, '</> 查看 CSV 原文')
            ]),
            el('div', { style: 'flex:1;min-height:0;' }, [tableEl, preEl])
          ]);
          bodyEl.appendChild(wrap);
        } else {
          bodyEl.appendChild(el('pre', { class: 'preview-text' }, rawText));
        }
      } else if (lowerName.endsWith('.md') || lowerName.endsWith('.markdown')) {
        let showRawMd = false;
        const mdEl = buildSafeMarkdownPreview(rawText);
        const preEl = el('pre', { class: 'preview-text', style: 'display:none;' }, rawText);
        const wrap = el('div', { style: 'width:100%;height:100%;display:flex;flex-direction:column;gap:8px;' }, [
          el('div', { style: 'display:flex;justify-content:flex-end;' }, [
            el('button', {
              class: 'btn btn-ghost',
              style: 'padding:3px 10px;font-size:12px;width:auto;',
              onclick: e => {
                showRawMd = !showRawMd;
                mdEl.style.display = showRawMd ? 'none' : '';
                preEl.style.display = showRawMd ? '' : 'none';
                e.target.textContent = showRawMd ? '切换排版视图' : '</> 查看 Markdown 原文';
              }
            }, '</> 查看 Markdown 原文')
          ]),
          el('div', { style: 'flex:1;min-height:0;' }, [mdEl, preEl])
        ]);
        bodyEl.appendChild(wrap);
      } else {
        bodyEl.appendChild(el('pre', { class: 'preview-text' }, rawText));
      }
    } else if (previewData.kind === 'pdf') {
      const src = previewData.stream_url || `data:application/pdf;base64,${previewData.data_base64}`;
      bodyEl.appendChild(el('iframe', { class: 'preview-iframe', src }));
    } else if (previewData.kind === 'audio') {
      const src = previewData.stream_url || `data:${previewData.mime_type};base64,${previewData.data_base64}`;
      bodyEl.appendChild(el('audio', { class: 'preview-audio', controls: true, autoplay: false, src }));
    } else if (previewData.kind === 'video') {
      const src = previewData.stream_url || `data:${previewData.mime_type};base64,${previewData.data_base64}`;
      bodyEl.appendChild(el('video', { class: 'preview-video', controls: true, autoplay: false, src }));
    } else if (previewData.kind === 'archive') {
      const items = Array.isArray(previewData.archive_entries) ? previewData.archive_entries : [];
      const wrap = el('div', { style: 'width:100%;height:100%;display:flex;flex-direction:column;gap:8px;overflow:hidden;' });
      wrap.appendChild(el('div', { style: 'font-size:12px;color:var(--text-secondary);display:flex;justify-content:space-between;' }, [
        el('span', {}, `压缩包目录只读预览（共 ${items.length} 项，纯内存解析不整包解压）`),
        el('span', {}, `归档体积 ${formatSize(entry.size)}`)
      ]));
      const scrollTbl = el('div', { style: 'flex:1;overflow:auto;border:0.5px solid var(--border);border-radius:8px;background:var(--bg);' });
      const tbl = el('table', { class: 'archive-table' });
      tbl.appendChild(el('thead', {}, el('tr', {}, [
        el('th', {}, '内部路径 / 文件名'),
        el('th', {}, '原始大小'),
        el('th', {}, '压缩大小'),
        el('th', {}, '修改时间'),
        el('th', { style: 'width:84px;text-align:right;' }, '按需提取')
      ])));
      const tbody = el('tbody');
      if (items.length === 0) {
        tbody.appendChild(el('tr', {}, el('td', { colspan: '5', style: 'text-align:center;color:var(--text-secondary);padding:24px;' }, '此压缩包为空')));
      } else {
        for (const item of items) {
          const actionCell = el('td', { style: 'text-align:right;' });
          if (!item.is_dir) {
            actionCell.appendChild(el('button', {
              class: 'btn btn-outline',
              style: 'width:auto;padding:3px 9px;font-size:11.5px;',
              onclick: async () => {
                try {
                  const destPath = await invoke('pick_save_path', { defaultName: item.name });
                  if (!destPath) return;
                  await invoke('extract_archive_member', { id: currentEntry.id, memberPath: item.path, destPath });
                  showToast(`已从压缩包安全提取「${item.name}」`);
                } catch (err) {
                  showError('提取成员失败: ' + err);
                }
              }
            }, '提取…'));
          } else {
            actionCell.appendChild(el('span', { style: 'font-size:11px;color:var(--text-secondary);' }, '目录'));
          }
          tbody.appendChild(el('tr', {}, [
            el('td', { title: item.path, style: 'font-family:monospace;font-size:12px;' }, item.is_dir ? `[目录] ${item.path}` : item.path),
            el('td', { style: 'font-variant-numeric:tabular-nums;' }, item.is_dir ? '-' : formatSize(item.size)),
            el('td', { style: 'font-variant-numeric:tabular-nums;' }, item.is_dir ? '-' : formatSize(item.compressed_size)),
            el('td', { style: 'color:var(--text-secondary);font-variant-numeric:tabular-nums;' }, item.modified || '-'),
            actionCell
          ]));
        }
      }
      tbl.appendChild(tbody);
      scrollTbl.appendChild(tbl);
      wrap.appendChild(scrollTbl);
      bodyEl.appendChild(wrap);
    } else {
      bodyEl.appendChild(el('div', {
        style: 'color: var(--text-secondary); text-align: center; display:flex; flex-direction:column; align-items:center; gap:10px;'
      }, [
        el('div', { html: fileTypeArtwork(entry, 56), style: 'display:inline-flex;' }),
        el('div', {}, `暂不支持「${entry.name}」的内存渲染预览`),
        el('button', {
          class: 'btn btn-secondary',
          style: 'width:auto;padding:6px 14px;font-size:12px;',
          onclick: () => {
            const target = currentEntry;
            closeModal();
            openEntry(target.id);
          }
        }, '在系统应用中打开…')
      ]));
    }
  }

  async function navigateTo(targetIdx) {
    if (targetIdx < 0 || targetIdx >= navEntries.length || targetIdx === currentIdx) return;
    currentIdx = targetIdx;
    currentEntry = navEntries[currentIdx];
    zoom = 1;
    rotateDeg = 0;
    isImage = false;
    currentImgEl = null;
    origImgSrc = null;
    currentTextContent = null;
    scanEnhanceMode = 'orig';
    redactRects = [];
    setRedactionActive(false);
    imgControlsBox.style.display = 'none';
    redactBtn.style.display = 'none';
    scanEnhanceBtn.style.display = 'none';
    scanExportBtn.style.display = 'none';
    qrDetectBtn.style.display = 'none';
    qrGenBtn.style.display = 'none';
    printBtn.style.display = 'none';
    titleEl.textContent = currentEntry.name;
    titleEl.title = currentEntry.name;
    updateNavChrome();
    bodyEl.innerHTML = '';
    bodyEl.appendChild(el('div', { style: 'color:var(--text-secondary);font-size:13px;' }, '正在内存解密加载…'));

    const reqId = ++loadSeq;
    try {
      const data = await invoke('read_entry_preview', { id: currentEntry.id });
      if (reqId !== loadSeq || !$('#modalOverlay')) return;
      renderPreviewContent(data, currentEntry);
    } catch (e) {
      if (reqId !== loadSeq || !$('#modalOverlay')) return;
      bodyEl.innerHTML = '';
      bodyEl.appendChild(el('div', { class: 'error-text', style: 'text-align:center;' }, '预览加载失败: ' + e));
    }
  }

  bodyEl.addEventListener('wheel', e => {
    if (!isImage) return;
    if (e.ctrlKey || e.metaKey || zoom !== 1 || Math.abs(e.deltaY) > 0) {
      e.preventDefault();
      zoom += e.deltaY < 0 ? 0.15 : -0.15;
      applyImgTransform();
    }
  }, { passive: false });

  renderPreviewContent(initialPreviewData, initialEntry);
  if (initialOpts && initialOpts.redact && isImage) {
    setRedactionActive(true);
  }

  const stage = el('div', {
    style: 'position:relative;flex:1;min-height:0;display:flex;flex-direction:column;'
  }, [redactToolbar, bodyEl, prevBtn, nextBtn]);

  const modal = el('div', { class: 'preview-modal' }, [
    el('div', { class: 'preview-header' }, [
      el('div', { class: 'preview-title-box' }, [
        titleEl,
        counterEl,
        badgeEl
      ]),
      el('div', { class: 'preview-actions' }, [
        imgControlsBox,
        scanEnhanceBtn,
        scanExportBtn,
        qrDetectBtn,
        qrGenBtn,
        redactBtn,
        printBtn,
        copyBtn,
        editBtn,
        openBtn,
        closeBtn
      ])
    ]),
    stage
  ]);

  showModal(modal);

  const onKeyDown = (e) => {
    if (!state.modalOpen) return;
    const tag = (e.target && e.target.tagName) || '';
    if (tag === 'INPUT' || tag === 'TEXTAREA') return;
    if (e.key === ' ') {
      if (tag === 'VIDEO' || tag === 'AUDIO') return;
      e.preventDefault();
      if (typeof e.stopImmediatePropagation === 'function') e.stopImmediatePropagation();
      lastPreviewSpaceClosedAt = Date.now();
      closeModal();
      return;
    }
    if (e.key === 'ArrowLeft') {
      e.preventDefault();
      navigateTo(currentIdx - 1);
    } else if (e.key === 'ArrowRight') {
      e.preventDefault();
      navigateTo(currentIdx + 1);
    } else if (isImage && (e.key === '+' || e.key === '=')) {
      e.preventDefault();
      zoom += 0.25;
      applyImgTransform();
    } else if (isImage && (e.key === '-' || e.key === '_')) {
      e.preventDefault();
      zoom -= 0.25;
      applyImgTransform();
    } else if (isImage && e.key.toLowerCase() === 'r') {
      e.preventDefault();
      rotateDeg += 90;
      applyImgTransform();
    } else if (isImage && e.key === '0') {
      e.preventDefault();
      zoom = 1;
      rotateDeg = 0;
      applyImgTransform();
    }
  };
  document.addEventListener('keydown', onKeyDown);
  state.previewCleanup = () => {
    loadSeq++;
    activeDragCleanups.forEach(fn => fn());
    activeDragCleanups = [];
    document.removeEventListener('keydown', onKeyDown);
  };
}

async function openEntry(id) {
  try { await invoke('open_entry', { id }); }
  catch (e) { showError('打开失败: ' + e); }
}

async function openEntryForEdit(entry) {
  if (entry.kind === 'folder') {
    showError('目录暂不支持原地编辑，请使用导出功能');
    return;
  }
  try {
    showToast(`正在解密并打开「${entry.name}」…`);
    await invoke('open_entry_for_edit', { id: entry.id });
    state.activeEdits.add(entry.id);
    render();
    showToast(`已在系统编辑器打开，修改并保存后将自动加密同步写回`, 4500);
  } catch (e) {
    showError('开启原地编辑失败: ' + e);
  }
}

async function finishEntryEdit(entry) {
  try {
    await invoke('finish_entry_edit', { id: entry.id });
    state.activeEdits.delete(entry.id);
    state.entries = await invoke('list_entries');
    render();
    showToast(`✓ 已完成编辑！最新修改已加密入库，临时明文已安全物理粉碎！`);
  } catch (e) {
    showError('完成编辑失败: ' + e);
  }
}

async function exportEntry(entry) {
  try {
    state.pickingFile = true;
    const savePath = await invoke('pick_save_path', { defaultName: entry.name }).catch(() => null);
    if (!savePath) return;
    await invoke('export_entry', { id: entry.id, targetPath: savePath });
    showToast('导出成功');
  } catch (e) { showError('导出失败: ' + e); }
  finally { setTimeout(() => { state.pickingFile = false; }, 500); }
}

async function exportSelected() {
  const ids = Array.from(state.selectedIds);
  if (ids.length === 0) return;
  try {
    state.pickingFile = true;
    const picked = await invoke('pick_paths', { directory: true, multiple: false }).catch(() => null);
    const targetDir = picked && picked.length > 0 ? picked[0] : null;
    if (!targetDir) return;
    await invoke('export_entries_to_dir', { ids, dir: targetDir });
    showToast(`已导出 ${ids.length} 项`);
    state.selectedIds.clear();
    state.multiSelectMode = false;
    render();
  } catch (e) { showError('导出失败: ' + e); }
  finally { setTimeout(() => { state.pickingFile = false; }, 500); }
}

async function restoreEntry(id) {
  try {
    await invoke('restore_entry', { id });
    state.entries = await invoke('list_entries');
    showToast('已还原到原位置');
    render();
  } catch (e) { showError('还原失败: ' + e); }
}

async function moveToTrash(entry) {
  try {
    await invoke('move_to_trash', { ids: [entry.id] });
    state.entries = await invoke('list_entries');
    state.selectedIds.delete(entry.id);
    showToast('已移入回收站', {
      duration: 5000,
      actionLabel: '↩ 撤销',
      onAction: () => restoreFromTrash(entry.id)
    });
    render();
  } catch (e) {
    showError('移入回收站失败: ' + e);
  }
}

async function moveSelectedToTrash() {
  const ids = Array.from(state.selectedIds);
  if (ids.length === 0) return;
  try {
    await invoke('move_to_trash', { ids });
    state.entries = await invoke('list_entries');
    state.selectedIds.clear();
    state.multiSelectMode = false;
    showToast(`已将 ${ids.length} 项移入回收站`, {
      duration: 5000,
      actionLabel: '↩ 撤销',
      onAction: async () => {
        try {
          await invoke('restore_from_trash', { ids });
          state.entries = await invoke('list_entries');
          showToast(`已撤销，还原 ${ids.length} 项`);
          render();
        } catch (err) { showError('撤销失败: ' + err); }
      }
    });
    render();
  } catch (e) {
    showError('移入回收站失败: ' + e);
  }
}

function openTagEditorModal({ titleText, descText, initialTags = [], showMergeMode = false, onSubmit }) {
  let currentTags = Array.isArray(initialTags) ? [...initialTags] : [];
  let mergeMode = true;
  const modal = el('div', { class: 'modal', style: 'max-width: 440px;' });

  const tagsContainer = el('div', { style: 'display:flex;flex-wrap:wrap;gap:6px;min-height:32px;margin-bottom:12px;' });
  const renderTagsList = () => {
    tagsContainer.innerHTML = '';
    if (currentTags.length === 0) {
      tagsContainer.appendChild(el('span', { style: 'font-size:12px;color:var(--text-secondary);' }, '暂无标签，可在下方输入或点选常用标签'));
      return;
    }
    currentTags.forEach((tag, idx) => {
      const chip = el('span', { class: 'tag-chip', style: 'margin-left:0;padding:3px 9px;font-size:12px;' }, [
        el('span', {}, `#${tag}`),
        el('span', {
          class: 'tag-chip-remove',
          title: '移除',
          onclick: () => { currentTags.splice(idx, 1); renderTagsList(); }
        }, '×')
      ]);
      tagsContainer.appendChild(chip);
    });
  };
  renderTagsList();

  const tagInput = el('input', {
    class: 'form-input',
    style: 'margin-bottom:0;flex:1;',
    placeholder: '输入标签名后按回车或点添加…'
  });
  const addTag = val => {
    const t = (val || '').trim().slice(0, 24);
    if (!t) return;
    if (!currentTags.includes(t)) {
      if (currentTags.length >= 15) { showError('最多添加 15 个标签'); return; }
      currentTags.push(t);
      renderTagsList();
    }
  };
  tagInput.addEventListener('keydown', e => {
    if (e.key === 'Enter') {
      e.preventDefault();
      addTag(tagInput.value);
      tagInput.value = '';
    }
  });

  const addBtn = el('button', {
    class: 'btn btn-secondary',
    style: 'width:auto;padding:8px 14px;',
    onclick: () => { addTag(tagInput.value); tagInput.value = ''; tagInput.focus(); }
  }, '添加');

  const presetBox = el('div', { style: 'display:flex;flex-wrap:wrap;gap:6px;margin:10px 0 4px 0;' });
  for (const p of ['证件', '财务', '工作', '密码', '合同', '重要']) {
    presetBox.appendChild(el('button', {
      class: 'filter-chip',
      onclick: () => addTag(p)
    }, `+ ${p}`));
  }

  let modeBox = null;
  if (showMergeMode) {
    const appendCb = el('input', { type: 'checkbox' });
    appendCb.checked = true;
    appendCb.addEventListener('change', () => { mergeMode = !!appendCb.checked; });
    modeBox = el('label', { class: 'form-checkbox', style: 'margin:10px 0 2px 0;font-size:12.5px;' }, [
      appendCb,
      ' 追加到选中条目原有标签后（取消勾选则覆盖替换原标签）'
    ]);
  }

  const saveBtn = el('button', {
    class: 'btn btn-primary',
    style: 'width:auto;padding:8px 18px;',
    onclick: async () => {
      if (tagInput.value.trim()) addTag(tagInput.value);
      try {
        await onSubmit(currentTags, mergeMode);
      } catch (e) { showError('保存标签失败: ' + e); }
    }
  }, '保存');

  const children = [
    modalTitle(titleText, 'tag'),
    el('div', { class: 'modal-desc', style: 'margin-bottom:12px;' }, descText),
    tagsContainer,
    el('div', { style: 'display:flex;gap:8px;align-items:center;' }, [tagInput, addBtn]),
    presetBox
  ];
  if (modeBox) children.push(modeBox);
  children.push(el('div', { class: 'modal-actions' }, [
    el('button', { class: 'btn btn-ghost', onclick: closeModal }, '取消'),
    saveBtn
  ]));
  modal.append(...children);
  showModal(modal);
  setTimeout(() => tagInput.focus(), 50);
}

function showTagsModal(entry) {
  openTagEditorModal({
    titleText: '编辑条目标签',
    descText: `为「${entry.name.replace(/\.note$/, '')}」分类打标，支持侧边栏或搜索快速筛选。`,
    initialTags: entry.tags,
    showMergeMode: false,
    onSubmit: async (tags) => {
      await invoke('set_entry_tags', { id: entry.id, tags });
      state.entries = await invoke('list_entries');
      closeModal();
      showToast('标签已保存');
      render();
    }
  });
}

function showBulkTagsModal(ids) {
  if (!ids || ids.length === 0) return;
  openTagEditorModal({
    titleText: '批量编辑条目标签',
    descText: `为已选中的 ${ids.length} 项文件批量设置分类标签。`,
    initialTags: [],
    showMergeMode: true,
    onSubmit: async (tags, merge) => {
      await invoke('set_entries_tags', { ids, tags, merge });
      state.entries = await invoke('list_entries');
      closeModal();
      showToast(`已为 ${ids.length} 项更新标签`);
      render();
    }
  });
}

async function restoreFromTrash(id) {
  try {
    await invoke('restore_from_trash', { ids: [id] });
    state.entries = await invoke('list_entries');
    state.selectedIds.delete(id);
    showToast('已还原到全部文件');
    render();
  } catch (e) {
    showError('还原失败: ' + e);
  }
}

async function restoreSelectedFromTrash() {
  const ids = Array.from(state.selectedIds);
  if (ids.length === 0) return;
  try {
    await invoke('restore_from_trash', { ids });
    state.entries = await invoke('list_entries');
    state.selectedIds.clear();
    state.multiSelectMode = false;
    showToast(`已还原 ${ids.length} 项`);
    render();
  } catch (e) {
    showError('还原失败: ' + e);
  }
}

async function permanentlyDeleteEntry(entry) {
  showConfirm(`确定要彻底物理粉碎「${entry.name}」吗？文件将使用 DoD 3 遍标准安全覆写擦除，彻底无法恢复！`, async () => {
    try {
      await invoke('permanently_delete_entries', { ids: [entry.id] });
      state.entries = await invoke('list_entries');
      state.selectedIds.delete(entry.id);
      showToast('已彻底物理粉碎');
      render();
    } catch (e) {
      showError('粉碎失败: ' + e);
    }
  });
}

async function permanentlyDeleteSelected() {
  const ids = Array.from(state.selectedIds);
  if (ids.length === 0) return;
  showConfirm(`确定要彻底物理粉碎选中的 ${ids.length} 项吗？数据将被擦除且不可恢复！`, async () => {
    try {
      await invoke('permanently_delete_entries', { ids });
      state.entries = await invoke('list_entries');
      state.selectedIds.clear();
      state.multiSelectMode = false;
      showToast(`已彻底物理粉碎 ${ids.length} 项`);
      render();
    } catch (e) {
      showError('粉碎失败: ' + e);
    }
  });
}

async function emptyTrashAction() {
  const trashItems = state.entries.filter(e => e.is_deleted);
  if (trashItems.length === 0) return;
  showConfirm(`确定要清空回收站吗？回收站内的 ${trashItems.length} 个项目都将被彻底物理擦除，无法恢复！`, async () => {
    try {
      const purged = await invoke('empty_trash');
      state.entries = await invoke('list_entries');
      state.selectedIds.clear();
      showToast(`已清空回收站，彻底粉碎 ${purged} 项`);
      render();
    } catch (e) {
      showError('清空回收站失败: ' + e);
    }
  });
}

  // 兼容：先定义表格解析辅助并接管增强版机密便签与结构化隐私卡片
function buildDelimitedTablePreview(text, delim) {
  const lines = String(text || '').split(/\r?\n/).filter(l => l.length > 0).slice(0, 300);
  if (lines.length === 0) return null;
  const parseRow = (line) => {
    if (delim === '\t') return line.split('\t');
    const cells = [];
    let cur = '';
    let inQuote = false;
    for (let i = 0; i < line.length; i++) {
      const ch = line[i];
      if (ch === '"') {
        if (inQuote && line[i + 1] === '"') { cur += '"'; i++; }
        else inQuote = !inQuote;
      } else if (ch === delim && !inQuote) {
        cells.push(cur);
        cur = '';
      } else {
        cur += ch;
      }
    }
    cells.push(cur);
    return cells;
  };
  const headerCells = parseRow(lines[0]);
  const thead = el('thead', {}, el('tr', {}, headerCells.map(h => el('th', {}, h))));
  const tbody = el('tbody', {}, lines.slice(1).map(l => el('tr', {}, parseRow(l).map(c => el('td', {}, c)))));
  return el('div', { class: 'preview-table-wrap' }, [
    el('table', { class: 'preview-table' }, [thead, tbody])
  ]);
}

function renderInlineMdNodes(text) {
  const parts = String(text || '').split(/(`[^`]+`|\*\*[^*]+\*\*)/g);
  return parts.filter(Boolean).map(seg => {
    if (seg.startsWith('`') && seg.endsWith('`') && seg.length > 2) {
      return el('code', {}, seg.slice(1, -1));
    }
    if (seg.startsWith('**') && seg.endsWith('**') && seg.length > 4) {
      return el('strong', {}, seg.slice(2, -2));
    }
    return document.createTextNode(seg);
  });
}

function buildSafeMarkdownPreview(raw) {
  const wrap = el('div', { class: 'preview-md' });
  const lines = String(raw || '').split(/\r?\n/);
  let inCode = false;
  let codeBuf = [];
  let listEl = null;
  const flushList = () => {
    if (listEl) { wrap.appendChild(listEl); listEl = null; }
  };
  for (const line of lines) {
    if (line.trim().startsWith('```')) {
      flushList();
      if (inCode) {
        wrap.appendChild(el('pre', {}, codeBuf.join('\n')));
        codeBuf = [];
        inCode = false;
      } else {
        inCode = true;
      }
      continue;
    }
    if (inCode) { codeBuf.push(line); continue; }
    if (/^\s*[-*]\s+/.test(line)) {
      if (!listEl) listEl = el('ul');
      listEl.appendChild(el('li', {}, renderInlineMdNodes(line.replace(/^\s*[-*]\s+/, ''))));
      continue;
    }
    flushList();
    if (line.startsWith('### ')) wrap.appendChild(el('h3', {}, renderInlineMdNodes(line.slice(4))));
    else if (line.startsWith('## ')) wrap.appendChild(el('h2', {}, renderInlineMdNodes(line.slice(3))));
    else if (line.startsWith('# ')) wrap.appendChild(el('h1', {}, renderInlineMdNodes(line.slice(2))));
    else if (line.startsWith('> ')) wrap.appendChild(el('blockquote', {}, renderInlineMdNodes(line.slice(2))));
    else if (line.trim() === '') wrap.appendChild(el('div', { style: 'height:6px;' }));
    else wrap.appendChild(el('p', { style: 'margin:4px 0;' }, renderInlineMdNodes(line)));
  }
  if (inCode && codeBuf.length > 0) wrap.appendChild(el('pre', {}, codeBuf.join('\n')));
  flushList();
  return wrap;
}

const CARD_PRESETS = {
  bank: {
    label: '银行卡 / 支付账户',
    fields: [
      { label: '发卡行/机构', value: '', secret: false },
      { label: '卡号/账号', value: '', secret: true },
      { label: '有效期', value: '', secret: false },
      { label: 'CVV / 安全码', value: '', secret: true },
      { label: '取款/查询密码', value: '', secret: true }
    ]
  },
  idcard: {
    label: '身份证明 / 护照',
    fields: [
      { label: '证件类型/姓名', value: '', secret: false },
      { label: '证件号码', value: '', secret: true },
      { label: '签发机关', value: '', secret: false },
      { label: '有效期限', value: '', secret: false },
      { label: '备注说明', value: '', secret: false }
    ]
  },
  account: {
    label: '网站 / 应用账号',
    fields: [
      { label: '网站/应用名称', value: '', secret: false },
      { label: '登录账号/邮箱', value: '', secret: false },
      { label: '登录密码', value: '', secret: true },
      { label: 'TOTP 动态密钥', value: '', secret: true },
      { label: '2FA 备用恢复码', value: '', secret: true }
    ]
  },
  apikey: {
    label: 'API / SSH 密钥',
    fields: [
      { label: '服务名称', value: '', secret: false },
      { label: 'Access Key / 公钥', value: '', secret: false },
      { label: 'Secret Key / 私钥', value: '', secret: true },
      { label: '备注/到期时间', value: '', secret: false }
    ]
  }
};

function openNoteModal(entry = null) {
  let noteTitle = '';
  let noteId = null;

  if (entry && entry.kind === 'note') {
    noteId = entry.id;
    noteTitle = entry.name.replace(/\.note$/, '');
  }

  const overlay = el('div', { class: 'modal-overlay' });
  const modal = el('div', { class: 'modal', style: 'max-width: 600px; width: 92%;' });

  const titleInput = el('input', {
    class: 'form-input',
    style: 'font-weight: 600; font-size: 15px; margin-bottom: 10px;',
    placeholder: '便签 / 隐私卡片标题（如：招行储蓄卡、护照备份、服务器密钥）',
    value: noteTitle
  });

  let cardMode = false;
  let cardData = { __fl_card_v1: true, template: 'account', fields: JSON.parse(JSON.stringify(CARD_PRESETS.account.fields)) };
  let noteTotpTimer = null;
  let totpRefreshers = [];
  const cleanupNoteOverlay = () => {
    if (noteTotpTimer) {
      clearInterval(noteTotpTimer);
      noteTotpTimer = null;
    }
    totpRefreshers = [];
    overlay.remove();
  };

  const contentTextarea = el('textarea', {
    class: 'form-input',
    style: 'height: 220px; font-family: monospace; font-size: 13px; line-height: 1.6; resize: vertical; margin-bottom: 8px;',
    placeholder: '在此输入机密文字内容（将直接在内存中强加密后存入保险箱，0 磁盘明文残留）…'
  });

  const cardContainer = el('div', {
    style: 'display:none; max-height: 260px; overflow-y: auto; border: 1px solid var(--border); border-radius: 8px; padding: 10px; margin-bottom: 8px; background: var(--bg-secondary);'
  });

  const wordCountLabel = el('span', { style: 'font-size: 12px; color: var(--text-secondary);' }, '0 字符');
  const updateStats = () => {
    if (cardMode) {
      wordCountLabel.textContent = `结构化隐私卡片 · ${cardData.fields.length} 个字段`;
    } else {
      wordCountLabel.textContent = `${contentTextarea.value.length} 字符`;
    }
  };
  contentTextarea.addEventListener('input', updateStats);

  function isTotpCardFieldUI(label, val) {
    const lv = String(val || '').trim().toLowerCase();
    if (lv.startsWith('otpauth://')) return true;
    const ll = String(label || '').trim().toLowerCase();
    return (ll.includes('totp') || ll.includes('otp') || ll.includes('动态') || ll.includes('令牌') || (ll.includes('二次验证') && !ll.includes('备用')));
  }

  function renderCardEditor() {
    cardContainer.innerHTML = '';
    totpRefreshers = [];
    if (noteTotpTimer) {
      clearInterval(noteTotpTimer);
      noteTotpTimer = null;
    }
    const presetRow = el('div', { style: 'display:flex;align-items:center;justify-content:space-between;gap:8px;margin-bottom:10px;flex-wrap:wrap;' }, [
      el('div', { style: 'display:flex;gap:6px;flex-wrap:wrap;' }, Object.entries(CARD_PRESETS).map(([k, p]) => el('button', {
        class: 'btn ' + (cardData.template === k ? 'btn-secondary' : 'btn-outline'),
        style: 'width:auto;padding:3px 9px;font-size:11.5px;',
        onclick: () => {
          cardData.template = k;
          if (cardData.fields.every(f => !f.value)) {
            cardData.fields = JSON.parse(JSON.stringify(p.fields));
          }
          renderCardEditor();
          updateStats();
        }
      }, p.label))),
      el('button', {
        class: 'btn btn-outline',
        style: 'width:auto;padding:3px 9px;font-size:11.5px;',
        onclick: () => {
          cardData.fields.push({ label: '自定义字段', value: '', secret: false });
          renderCardEditor();
          updateStats();
        }
      }, '＋ 添加字段')
    ]);
    cardContainer.appendChild(presetRow);

    cardData.fields.forEach((field, idx) => {
      let revealed = !field.secret;
      const lblInput = el('input', {
        class: 'form-input',
        style: 'width:128px;margin-bottom:0;font-size:12px;padding:6px 8px;',
        value: field.label,
        placeholder: '字段名',
        oninput: e => { field.label = e.target.value; }
      });
      const valInput = el('input', {
        type: revealed ? 'text' : 'password',
        class: 'form-input',
        style: 'flex:1;margin-bottom:0;font-size:12.5px;padding:6px 8px;font-family:monospace;',
        value: field.value,
        placeholder: '输入内容…',
        oninput: e => { field.value = e.target.value; }
      });
      const eyeBtn = el('button', {
        class: 'icon-btn',
        style: 'width:28px;height:28px;',
        title: '显示 / 脱敏掩码',
        html: sfIcon('eye', 14, 1.8),
        onclick: () => {
          revealed = !revealed;
          valInput.type = revealed ? 'text' : 'password';
        }
      });
      const secToggle = el('button', {
        class: 'icon-btn' + (field.secret ? ' active' : ''),
        style: 'width:28px;height:28px;',
        title: field.secret ? '当前为敏感打码字段（点击取消打码）' : '设为默认打码敏感字段',
        html: sfIcon(field.secret ? 'lock' : 'unlock', 14, 1.8),
        onclick: () => {
          field.secret = !field.secret;
          renderCardEditor();
        }
      });
      const cpBtn = el('button', {
        class: 'icon-btn',
        style: 'width:28px;height:28px;color:var(--primary);',
        title: '安全复制该字段（30秒后自动清剪贴板）',
        html: sfIcon('clipboard', 14, 1.8),
        onclick: async () => {
          if (!field.value) return;
          try {
            await invoke('copy_sensitive_text', { text: field.value });
            showToast(`已安全复制「${field.label}」（30秒后自动清除）`);
          } catch (e) { showError('复制失败: ' + e); }
        }
      });
      const delBtn = el('button', {
        class: 'icon-btn',
        style: 'width:26px;height:26px;color:var(--danger);',
        title: '移除此字段',
        html: sfIcon('close', 13, 2),
        onclick: () => {
          cardData.fields.splice(idx, 1);
          renderCardEditor();
          updateStats();
        }
      });
      cardContainer.appendChild(el('div', { class: 'card-field-row' }, [lblInput, valInput, eyeBtn, secToggle, cpBtn, delBtn]));

      if (isTotpCardFieldUI(field.label, field.value)) {
        const totpBox = el('div', { style: 'display:none;margin:-2px 0 8px 136px;align-items:center;gap:8px;' });
        const totpPill = el('button', {
          class: 'totp-pill',
          title: '点击复制 6 位实时动态验证码（30s 自动清空）',
          onclick: async () => {
            const codeText = (totpPill.dataset.rawCode || '').trim();
            if (!codeText) return;
            try {
              await invoke('copy_sensitive_text', { text: codeText });
              startClipboardCountdown(30, '2FA 动态验证码');
            } catch (err) { showError('复制失败: ' + err); }
          }
        });
        totpBox.appendChild(totpPill);
        cardContainer.appendChild(totpBox);

        const refreshTotp = async () => {
          const raw = String(field.value || '').trim();
          if (!raw) {
            totpBox.style.display = 'none';
            return;
          }
          try {
            const res = await invoke('generate_totp_code', { secretOrUri: raw });
            if (!res || !res.code) { totpBox.style.display = 'none'; return; }
            totpBox.style.display = 'flex';
            totpPill.dataset.rawCode = res.code;
            const formatted = res.code.length === 6 ? `${res.code.slice(0, 3)} ${res.code.slice(3)}` : res.code;
            totpPill.innerHTML = '';
            totpPill.append(
              el('span', { html: sfIcon('clock', 12, 2), style: 'display:inline-flex;' }),
              el('span', {}, `2FA: ${formatted}`),
              el('span', { class: 'totp-ttl' + (res.remaining_secs <= 5 ? ' expiring' : '') }, `${res.remaining_secs}s`)
            );
          } catch {
            totpBox.style.display = 'none';
          }
        };
        valInput.addEventListener('input', () => { refreshTotp(); });
        totpRefreshers.push(refreshTotp);
        refreshTotp();
      }
    });
    if (totpRefreshers.length > 0) {
      noteTotpTimer = setInterval(() => {
        if (!overlay.isConnected) {
          clearInterval(noteTotpTimer);
          noteTotpTimer = null;
          return;
        }
        totpRefreshers.forEach(fn => fn());
      }, 1000);
    }
  }

  const modeBtnText = el('button', { class: 'seg-btn active' }, '自由文本');
  const modeBtnCard = el('button', { class: 'seg-btn' }, '隐私卡片');
  const applyModeUI = (toCard) => {
    cardMode = toCard;
    modeBtnText.classList.toggle('active', !cardMode);
    modeBtnCard.classList.toggle('active', cardMode);
    contentTextarea.style.display = cardMode ? 'none' : '';
    cardContainer.style.display = cardMode ? 'block' : 'none';
    if (cardMode) renderCardEditor();
    updateStats();
  };
  modeBtnText.onclick = () => applyModeUI(false);
  modeBtnCard.onclick = () => applyModeUI(true);
  const modeSeg = el('div', { class: 'seg-group' }, [modeBtnText, modeBtnCard]);

  if (noteId) {
    contentTextarea.value = '正在安全解密便签内容…';
    contentTextarea.disabled = true;
    invoke('read_note', { id: noteId })
      .then(text => {
        contentTextarea.disabled = false;
        let parsedCard = null;
        if (text && text.trim().startsWith('{')) {
          try {
            const obj = JSON.parse(text);
            if (obj && obj.__fl_card_v1 && Array.isArray(obj.fields)) parsedCard = obj;
          } catch {}
        }
        if (parsedCard) {
          cardData = parsedCard;
          applyModeUI(true);
        } else {
          contentTextarea.value = text;
          applyModeUI(false);
        }
      })
      .catch(e => {
        contentTextarea.value = '读取便签失败: ' + e;
      });
  }

  const copyBtn = el('button', {
    class: 'btn btn-secondary',
    style: 'font-size: 12px; padding: 4px 10px;',
    title: '复制机密文本，并在 30 秒后自动清空剪贴板',
    onclick: async () => {
      const val = cardMode
        ? cardData.fields.map(f => `${f.label}: ${f.value}`).join('\n')
        : contentTextarea.value;
      if (!val) return;
      try {
        await invoke('copy_sensitive_text', { text: val });
        showToast('已隐蔽复制（30秒后自动清空剪贴板）');
      } catch (e) {
        showError('复制失败: ' + e);
      }
    }
  }, '隐蔽复制');

  // 快捷插入文本到光标位置或末尾
  const insertAtCursor = text => {
    if (contentTextarea.disabled) return;
    const start = contentTextarea.selectionStart ?? contentTextarea.value.length;
    const end = contentTextarea.selectionEnd ?? contentTextarea.value.length;
    const before = contentTextarea.value.slice(0, start);
    const after = contentTextarea.value.slice(end);
    contentTextarea.value = before + text + after;
    contentTextarea.selectionStart = contentTextarea.selectionEnd = start + text.length;
    contentTextarea.focus();
    updateStats();
  };

  // 内置高强度随机密码生成器面板
  const pwGenPanel = el('div', { class: 'pw-gen-panel', style: 'display:none;' });
  let pwLen = 16;
  let pwUpper = true, pwLower = true, pwDigits = true, pwSymbols = true, pwNoAmb = true;
  const pwOutput = el('div', { class: 'pw-gen-output' }, '点击刷新生成');
  const lenLabel = el('span', { style: 'font-weight:600;' }, '16 位');

  const regenPassword = async () => {
    try {
      const pwd = await invoke('generate_secure_password', {
        length: pwLen, upper: pwUpper, lower: pwLower, digits: pwDigits, symbols: pwSymbols, excludeAmbiguous: pwNoAmb
      });
      pwOutput.textContent = pwd;
    } catch (e) {
      pwOutput.textContent = '生成失败: ' + e;
    }
  };

  const lenSlider = el('input', {
    type: 'range', min: '8', max: '48', value: '16',
    style: 'flex:1;accent-color:var(--primary);cursor:pointer;',
    oninput: e => {
      pwLen = parseInt(e.target.value, 10);
      lenLabel.textContent = `${pwLen} 位`;
      regenPassword();
    }
  });

  const mkChk = (label, checked, onChange) => {
    const inp = el('input', { type: 'checkbox', style: 'accent-color:var(--primary);' });
    inp.checked = checked;
    inp.addEventListener('change', () => { onChange(inp.checked); regenPassword(); });
    return el('label', { style: 'display:inline-flex;align-items:center;gap:4px;cursor:pointer;' }, [inp, label]);
  };

  pwGenPanel.append(
    el('div', { class: 'pw-gen-row' }, [
      el('span', { style: 'font-weight:600;' }, 'CSPRNG 随机密码'),
      el('div', { style: 'display:flex;gap:6px;' }, [
        el('button', { class: 'btn btn-outline', style: 'padding:3px 9px;font-size:12px;', onclick: regenPassword }, '换一个'),
        el('button', {
          class: 'btn btn-secondary', style: 'padding:3px 9px;font-size:12px;',
          onclick: async () => {
            try {
              await invoke('copy_sensitive_text', { text: pwOutput.textContent });
              showToast('随机密码已隐蔽复制（30s后清空）');
            } catch (e) { showError('复制失败: ' + e); }
          }
        }, '复制'),
        el('button', {
          class: 'btn btn-primary', style: 'width:auto;padding:3px 10px;font-size:12px;',
          onclick: () => insertAtCursor(pwOutput.textContent)
        }, '插入正文')
      ])
    ]),
    el('div', { class: 'pw-gen-row' }, [pwOutput]),
    el('div', { class: 'pw-gen-row' }, [
      el('span', {}, '长度：'),
      lenSlider,
      lenLabel
    ]),
    el('div', { class: 'pw-gen-row', style: 'margin-bottom:0;' }, [
      mkChk('大写 A-Z', pwUpper, v => { pwUpper = v; }),
      mkChk('小写 a-z', pwLower, v => { pwLower = v; }),
      mkChk('数字 0-9', pwDigits, v => { pwDigits = v; }),
      mkChk('符号 !@#', pwSymbols, v => { pwSymbols = v; }),
      mkChk('排除易混淆 0O1lI', pwNoAmb, v => { pwNoAmb = v; })
    ])
  );

  const pwToggleBtn = el('button', {
    class: 'btn btn-secondary',
    style: 'font-size: 12px; padding: 4px 10px;',
    onclick: () => {
      const showing = pwGenPanel.style.display !== 'none';
      pwGenPanel.style.display = showing ? 'none' : 'block';
      if (!showing) regenPassword();
    }
  }, '生成密码');

  const tplSelect = el('select', {
    class: 'form-input',
    style: 'width:auto;margin-bottom:0;padding:4px 8px;font-size:12px;',
    onchange: e => {
      const v = e.target.value;
      e.target.value = '';
      if (!v) return;
      if (v === 'account') {
        insertAtCursor('网站/应用：\n账号/邮箱：\n密码：\n绑定手机/2FA 备用码：\n备注：\n');
      } else if (v === 'card') {
        insertAtCursor('银行/机构：\n卡号：\n有效期：\nCVV/安全码：\n取款/查询密码：\n');
      } else if (v === 'key') {
        insertAtCursor('服务名称：\nAccess Key / 公钥：\nSecret Key / 私钥：\n过期时间：\n');
      }
    }
  }, [
    el('option', { value: '' }, '插入模板…'),
    el('option', { value: 'account' }, '账号密码模板'),
    el('option', { value: 'card' }, '银行卡信息模板'),
    el('option', { value: 'key' }, 'API / SSH 密钥模板')
  ]);

  const cancelBtn = el('button', {
    class: 'btn btn-outline',
    onclick: cleanupNoteOverlay
  }, '取消');

  const saveBtn = el('button', {
    class: 'btn btn-primary',
    onclick: async () => {
      const title = titleInput.value.trim() || (cardMode ? '无标题隐私卡片' : '无标题便签');
      const content = cardMode ? JSON.stringify(cardData) : contentTextarea.value;
      try {
        saveBtn.disabled = true;
        saveBtn.textContent = '保存中…';
        await invoke('save_note', {
          id: noteId,
          title,
          content,
          parentId: noteId ? null : (state.currentFolderId || null)
        });
        state.entries = await invoke('list_entries');
        showToast(noteId ? '已更新并加密保存' : '机密内容已加密保存');
        cleanupNoteOverlay();
        render();
      } catch (e) {
        showError('保存失败: ' + e);
        saveBtn.disabled = false;
        saveBtn.textContent = '保存加密';
      }
    }
  }, '保存加密');

  const qrNoteBtn = el('button', {
    id: 'noteQrGenBtn',
    class: 'btn btn-secondary',
    style: 'font-size: 12px; padding: 4px 10px; display:inline-flex; align-items:center; gap:4px;',
    title: '纯离线生成当前便签/卡片内容二维码',
    onclick: () => {
      const txt = cardMode
        ? (cardData.fields || []).filter(f => f && f.value && String(f.value).trim()).map(f => f.label ? `${f.label}: ${f.value}` : f.value).join('\n')
        : contentTextarea.value;
      showQrGenerateModal({ text: txt, entry: noteId ? entry : null });
    }
  }, [el('span', { html: sfIcon('qr', 13, 1.9), style: 'display:inline-flex;' }), '二维码']);

  const header = el('div', { style: 'display:flex; justify-content:space-between; align-items:center; margin-bottom: 12px; gap:8px; flex-wrap:wrap;' }, [
    el('div', { style: 'display:flex; align-items:center; gap:8px; flex-wrap:wrap;' }, [
      modalTitle(noteId ? '编辑机密资料' : '新建机密资料', 'note', false, 'margin-bottom:0;'),
      modeSeg
    ]),
    el('div', { style: 'display:flex; gap:6px; align-items:center;' }, [tplSelect, pwToggleBtn, qrNoteBtn, copyBtn])
  ]);

  const footer = el('div', { class: 'modal-actions', style: 'display:flex; justify-content:space-between; align-items:center; margin-top: 14px;' }, [
    wordCountLabel,
    el('div', { style: 'display:flex; gap: 8px;' }, [cancelBtn, saveBtn])
  ]);

  modal.append(header, pwGenPanel, titleInput, contentTextarea, cardContainer, footer);
  overlay.appendChild(modal);
  document.body.appendChild(overlay);
  if (!noteId) titleInput.focus();
}

async function deleteEntry(entry) {
  if (entry.is_deleted) {
    permanentlyDeleteEntry(entry);
  } else {
    moveToTrash(entry);
  }
}

async function deleteSelected() {
  if (state.currentTab === 'trash') {
    permanentlyDeleteSelected();
  } else {
    moveSelectedToTrash();
  }
}

async function doLock() {
  closeModal();
  hidePrivacyOverlay();
  try { await invoke('lock'); } catch {}
  state.entries = [];
  state.thumbCache.clear();
  state.currentFolderId = null;
  state.internalDragging = false;
  state.activeEdits.clear();
  state.selectedIds.clear();
  state.multiSelectMode = false;
  state.searchQuery = '';
  state.currentTab = 'files';
  state.filterType = 'all';
  state.filterTag = '';
  state.webdavRunning = false;
  if (state.currentVault) state.currentVault.is_unlocked = false;
  state.hasSessionPin = await invoke('has_session_pin').catch(() => false);
  state.screen = 'unlock';
  render();
}

async function doPanicLock() {
  closeModal();
  hidePrivacyOverlay();
  try { await invoke('panic_lock'); } catch {}
  state.hasSessionPin = false;
  state.entries = [];
  state.thumbCache.clear();
  state.currentFolderId = null;
  state.internalDragging = false;
  state.activeEdits.clear();
  state.selectedIds.clear();
  state.multiSelectMode = false;
  state.searchQuery = '';
  state.currentTab = 'files';
  state.filterType = 'all';
  state.filterTag = '';
  state.webdavRunning = false;
  if (state.currentVault) state.currentVault.is_unlocked = false;
  state.screen = 'unlock';
  render();
  showToast('紧急防窥锁屏：内存密钥已销毁，窗口已退回后台');
}

// ---- Drag & Drop into app ----
function setupDragDrop() {
  const container = $('#listContainer');
  if (!container) return;
  let dragDepth = 0;
  container.addEventListener('dragenter', e => {
    if (state.internalDragging) return;
    e.preventDefault();
    dragDepth++;
    container.classList.add('drag-over');
    if (!container.querySelector('.drag-hint')) {
      container.appendChild(el('div', { class: 'drag-hint' }, '松开以加入保险箱'));
    }
  });
  container.addEventListener('dragover', e => {
    if (state.internalDragging) return;
    e.preventDefault();
    e.dataTransfer.dropEffect = 'copy';
  });
  container.addEventListener('dragleave', e => {
    if (state.internalDragging) return;
    dragDepth--;
    if (dragDepth <= 0) {
      dragDepth = 0;
      container.classList.remove('drag-over');
      const hint = container.querySelector('.drag-hint');
      if (hint) hint.remove();
    }
  });
  container.addEventListener('drop', e => {
    if (state.internalDragging) return;
    e.preventDefault();
    dragDepth = 0;
    container.classList.remove('drag-over');
    const hint = container.querySelector('.drag-hint');
    if (hint) hint.remove();
  });
}

function showDropOverlay() {
  const overlay = $('#dropOverlay');
  if (overlay) overlay.classList.remove('hidden');
}

function hideDropOverlay() {
  const overlay = $('#dropOverlay');
  if (overlay) overlay.classList.add('hidden');
}

async function handleDroppedPaths(raw) {
  if (!Array.isArray(raw) || raw.length === 0) return;

  // 智能识别单个 .flock 独立分享包或 .flockvault 整库备份包
  if (raw.length === 1 && typeof raw[0] === 'string') {
    const lower = raw[0].toLowerCase();
    if (lower.endsWith('.flock')) {
      showOpenFlockPackModal(raw[0]);
      return;
    }
    if (lower.endsWith('.flockvault')) {
      importVaultBackupAction(raw[0]);
      return;
    }
  }

  if (state.screen !== 'main' || !state.currentVault || !state.currentVault.is_unlocked) {
    showToast('请先解锁保险箱后再拖入普通文件（.flock / .flockvault 可直接拖入解包）');
    return;
  }
  await addFilesByPaths(raw);
}

async function initDragDropListener() {
  try {
    await listen('window-drag-entered', () => {
      if (state.internalDragging) return;
      if (state.screen === 'main' && state.currentVault && state.currentVault.is_unlocked) {
        showDropOverlay();
      }
    });

    await listen('window-drag-left', () => {
      hideDropOverlay();
    });

    await listen('files-drag-dropped', async event => {
      hideDropOverlay();
      const raw = Array.isArray(event.payload) ? event.payload : [];
      await handleDroppedPaths(raw);
    });

    await listen('tauri://drag-drop', async event => {
      hideDropOverlay();
      let raw = [];
      if (Array.isArray(event.payload)) {
        raw = event.payload;
      } else if (event.payload && Array.isArray(event.payload.paths)) {
        raw = event.payload.paths;
      } else if (event.payload && Array.isArray(event.payload.urls)) {
        raw = event.payload.urls;
      }
      if (raw.length === 0) return;
      const paths = raw.map(u => {
        let p = u;
        if (typeof p === 'string' && p.startsWith('file://')) {
          p = decodeURIComponent(p.slice(7));
          if (p.startsWith('/') && /^[A-Za-z]:/.test(p.slice(1))) p = p.slice(1);
        }
        return p;
      });
      await handleDroppedPaths(paths);
    });
  } catch {}
}

// ---- 📦 独立单文件加密包 (.flock) ----
function showExportFlockPackModal(ids, defaultTitle) {
  if (!ids || ids.length === 0) return;
  const overlay = el('div', { class: 'modal-overlay' });
  const modal = el('div', { class: 'modal', style: 'max-width: 460px;' });
  let packFormat = 'flock'; // 'flock' | 'html'

  const fmtDesc = el('div', { class: 'modal-desc', style: 'margin-bottom:12px;' });
  const fmtFlockBtn = el('button', {
    id: 'packFormatFlockBtn',
    class: 'seg-btn active',
    onclick: () => { packFormat = 'flock'; syncFmtUI(); }
  }, '.flock 客户端加密包');
  const fmtHtmlBtn = el('button', {
    id: 'packFormatHtmlBtn',
    class: 'seg-btn',
    onclick: () => { packFormat = 'html'; syncFmtUI(); }
  }, '.html 浏览器免安装自解密');
  const fmtSeg = el('div', { class: 'seg-group', style: 'margin-bottom:12px;' }, [fmtFlockBtn, fmtHtmlBtn]);

  function syncFmtUI() {
    fmtFlockBtn.classList.toggle('active', packFormat === 'flock');
    fmtHtmlBtn.classList.toggle('active', packFormat === 'html');
    fmtDesc.textContent = packFormat === 'html'
      ? `已选 ${ids.length} 项。将生成零客户端依赖的离线单文件 HTML（PBKDF2 60万轮 + AES-256-GCM），对方用任意浏览器打开输入口令即可现场解密。`
      : `已选 ${ids.length} 项。打包后将使用 Argon2id + AES-256-GCM 独立加密，可安全通过微信、邮件或网盘分享，对方无需知道您的主密码。`;
  }
  syncFmtUI();

  const pwInput = el('input', {
    type: 'text',
    class: 'form-input',
    id: 'flockPackPwInput',
    style: 'margin-bottom:0;flex:1;font-family:monospace;',
    placeholder: '设置独立传输口令（至少 4 位）'
  });

  const genBtn = el('button', {
    class: 'btn btn-secondary',
    style: 'width:auto;padding:8px 12px;font-size:12px;',
    onclick: async () => {
      try {
        pwInput.value = await invoke('generate_secure_password', {
          length: 14, upper: true, lower: true, digits: true, symbols: false, excludeAmbiguous: true
        });
      } catch (e) { showError('生成失败: ' + e); }
    }
  }, '随机生成');

  const copyPwBtn = el('button', {
    class: 'btn btn-outline',
    style: 'width:auto;padding:7px 10px;display:inline-flex;align-items:center;',
    title: '复制传输口令',
    html: sfIcon('clipboard', 14, 1.8),
    onclick: async () => {
      if (!pwInput.value) return;
      try {
        await invoke('copy_sensitive_text', { text: pwInput.value });
        showToast('传输口令已隐蔽复制（30s后清空）');
      } catch (e) { showError('复制失败: ' + e); }
    }
  });

  const exportBtn = el('button', {
    id: 'confirmPackExportBtn',
    class: 'btn btn-primary',
    style: 'width:auto;padding:8px 18px;',
    onclick: async () => {
      const pw = pwInput.value;
      if (!pw || pw.length < 4) {
        showError('传输口令至少需要 4 位字符');
        return;
      }
      try {
        state.pickingFile = true;
        const cleanTitle = (defaultTitle || 'FileLocker_Share').replace(/\.note$/, '');
        const defaultName = packFormat === 'html' ? `${cleanTitle}_自解密分享.html` : `${cleanTitle}.flock`;
        const outPath = await invoke('pick_save_path', { defaultName }).catch(() => null);
        if (!outPath) return;
        exportBtn.disabled = true;
        exportBtn.textContent = '加密打包中…';
        if (packFormat === 'html') {
          await invoke('export_self_decrypting_html', { ids, title: cleanTitle, password: pw, outPath });
          overlay.remove();
          showToast('已导出零依赖自解密 HTML 分享包');
        } else {
          await invoke('export_flock_pack', { ids, password: pw, outPath });
          overlay.remove();
          showToast('已导出独立 .flock 加密分享包');
        }
      } catch (e) {
        showError('打包失败: ' + e);
        exportBtn.disabled = false;
        exportBtn.textContent = '选择路径并打包';
      } finally {
        setTimeout(() => { state.pickingFile = false; }, 500);
      }
    }
  }, '选择路径并打包');

  modal.append(
    modalTitle('打包独立加密分享包', 'box'),
    fmtSeg,
    fmtDesc,
    el('div', { style: 'display:flex;gap:8px;align-items:center;margin-bottom:12px;' }, [pwInput, genBtn, copyPwBtn]),
    el('div', { class: 'modal-actions' }, [
      el('button', { class: 'btn btn-ghost', onclick: () => overlay.remove() }, '取消'),
      exportBtn
    ])
  );
  overlay.appendChild(modal);
  overlay.addEventListener('click', e => { if (e.target === overlay) overlay.remove(); });
  document.body.appendChild(overlay);
  setTimeout(() => pwInput.focus(), 50);
}

async function pickAndOpenFlockPack() {
  try {
    state.pickingFile = true;
    const paths = await invoke('pick_paths', { directory: false, multiple: false }).catch(() => null);
    if (paths && paths.length > 0) {
      showOpenFlockPackModal(paths[0]);
    }
  } catch (e) {
    showError('选择加密包失败: ' + e);
  } finally {
    setTimeout(() => { state.pickingFile = false; }, 500);
  }
}

function showOpenFlockPackModal(packPath) {
  const overlay = el('div', { class: 'modal-overlay' });
  const modal = el('div', { class: 'modal', style: 'max-width: 480px;' });
  const fileName = packPath.split(/[\\/]/).pop() || packPath;

  const pwInput = el('input', {
    type: 'password',
    class: 'form-input',
    placeholder: '输入 .flock 传输口令…'
  });

  const manifestBox = el('div', {
    style: 'display:none;background:var(--bg-secondary);border:1px solid var(--border-light);border-radius:8px;padding:10px 12px;margin-bottom:12px;max-height:140px;overflow-y:auto;font-size:12px;'
  });

  const inspectBtn = el('button', {
    class: 'btn btn-secondary',
    style: 'width:auto;padding:8px 14px;',
    onclick: async () => {
      try {
        const mf = await invoke('inspect_flock_pack', { packPath, password: pwInput.value });
        manifestBox.innerHTML = '';
        manifestBox.style.display = 'block';
        manifestBox.appendChild(el('div', { style: 'font-weight:600;margin-bottom:6px;color:var(--primary);' }, `✓ 口令验证通过 · 共 ${mf.items.length} 项：`));
        for (const it of mf.items) {
          manifestBox.appendChild(el('div', { style: 'padding:2px 0;color:var(--text);' }, `• ${it.name} (${formatSize(it.size)})`));
        }
      } catch (e) {
        showError('验证失败: ' + e);
      }
    }
  }, '校验并查看清单');

  const isUnlocked = state.screen === 'main' && state.currentVault && state.currentVault.is_unlocked;

  const importBtn = el('button', {
    class: 'btn btn-primary',
    style: 'width:auto;padding:8px 14px;' + (isUnlocked ? '' : 'display:none;'),
    onclick: async () => {
      try {
        importBtn.disabled = true;
        importBtn.textContent = '导入中…';
        const added = await invoke('import_flock_pack', { packPath, password: pwInput.value });
        state.entries = await invoke('list_entries');
        overlay.remove();
        showToast(`已解密并导入 ${added.length} 项到当前保险箱`);
        render();
      } catch (e) {
        showError('导入失败: ' + e);
        importBtn.disabled = false;
        importBtn.textContent = '导入当前保险箱';
      }
    }
  }, '导入当前保险箱');

  const extractBtn = el('button', {
    class: isUnlocked ? 'btn btn-outline' : 'btn btn-primary',
    style: 'width:auto;padding:8px 14px;',
    onclick: async () => {
      try {
        state.pickingFile = true;
        const dirs = await invoke('pick_paths', { directory: true, multiple: false }).catch(() => null);
        if (!dirs || dirs.length === 0) return;
        extractBtn.disabled = true;
        extractBtn.textContent = '解压中…';
        const cnt = await invoke('extract_flock_pack_to_dir', { packPath, password: pwInput.value, targetDir: dirs[0] });
        overlay.remove();
        showToast(`已成功解密还原 ${cnt} 项到目标目录`);
      } catch (e) {
        showError('解包失败: ' + e);
        extractBtn.disabled = false;
        extractBtn.textContent = '解压到文件夹';
      } finally {
        setTimeout(() => { state.pickingFile = false; }, 500);
      }
    }
  }, '解压到文件夹');

  modal.append(
    modalTitle('打开独立加密包 (.flock)', 'box'),
    el('div', { class: 'modal-desc', style: 'margin-bottom:12px;word-break:break-all;' }, `文件：${fileName}`),
    pwInput,
    manifestBox,
    el('div', { class: 'modal-actions', style: 'justify-content:space-between;flex-wrap:wrap;gap:8px;' }, [
      inspectBtn,
      el('div', { style: 'display:flex;gap:8px;' }, [
        el('button', { class: 'btn btn-ghost', onclick: () => overlay.remove() }, '取消'),
        extractBtn,
        importBtn
      ])
    ])
  );
  overlay.appendChild(modal);
  overlay.addEventListener('click', e => { if (e.target === overlay) overlay.remove(); });
  document.body.appendChild(overlay);
  setTimeout(() => pwInput.focus(), 50);
}

// ---- 💾 整库加密备份与恢复 (.flockvault) ----
async function exportVaultBackupAction() {
  if (state.screen !== 'main' || !state.currentVault || !state.currentVault.is_unlocked) {
    showError('请先解锁当前保险箱后再导出整库备份');
    return;
  }
  try {
    state.pickingFile = true;
    const vname = state.currentVault ? state.currentVault.name : 'Default';
    const outPath = await invoke('pick_save_path', { defaultName: `FileLocker_${vname}_备份.flockvault` }).catch(() => null);
    if (!outPath) return;
    showToast('正在打包整库加密备份…');
    await invoke('export_vault_backup', { outPath });
    showToast('✓ 整库备份包 (.flockvault) 导出成功');
  } catch (e) {
    showError('导出备份失败: ' + e);
  } finally {
    setTimeout(() => { state.pickingFile = false; }, 500);
  }
}

async function importVaultBackupAction(presetPath = null) {
  try {
    let backupPath = presetPath;
    if (!backupPath) {
      state.pickingFile = true;
      const paths = await invoke('pick_paths', { directory: false, multiple: false }).catch(() => null);
      if (!paths || paths.length === 0) return;
      backupPath = paths[0];
    }
    const info = await invoke('import_vault_backup', { backupPath });
    await loadVaultsInfo();
    state.entries = [];
    state.selectedIds.clear();
    state.multiSelectMode = false;
    state.screen = 'unlock';
    showToast(`✓ 已恢复保险箱「${info.name}」，请输入原主密码解锁`);
    render();
  } catch (e) {
    showError('从备份恢复失败: ' + e);
  } finally {
    setTimeout(() => { state.pickingFile = false; }, 500);
  }
}

async function restoreZeroKnowledgeBackupAction(presetDir = null) {
  try {
    let sourceDir = presetDir;
    if (!sourceDir) {
      state.pickingFile = true;
      const paths = await invoke('pick_paths', { directory: true, multiple: false }).catch(() => null);
      if (!paths || paths.length === 0) return;
      sourceDir = paths[0];
    }
    const info = await invoke('restore_zero_knowledge_backup', { sourceDir });
    await loadVaultsInfo();
    state.entries = [];
    state.thumbCache.clear();
    state.currentFolderId = null;
    state.selectedIds.clear();
    state.multiSelectMode = false;
    state.screen = 'unlock';
    closeModal();
    showToast(`✓ 已从加密备份恢复保险箱「${info.name}」，请输入原主密码解锁`);
    render();
  } catch (e) {
    showError('从加密备份恢复失败: ' + e);
  } finally {
    setTimeout(() => { state.pickingFile = false; }, 500);
  }
}

// ---- 💽 本地 WebDAV 虚拟盘控制面板 ----
async function showWebDavModal() {
  const overlay = el('div', { class: 'modal-overlay' });
  const modal = el('div', { class: 'modal', style: 'max-width: 500px;' });

  const renderBody = async () => {
    const st = await invoke('get_webdav_status');
    state.webdavRunning = !!st.running;
    modal.innerHTML = '';

    modal.appendChild(modalTitle('本地 WebDAV 虚拟盘挂载', 'drive'));
    modal.appendChild(el('div', { class: 'modal-desc', style: 'margin-bottom:14px;' },
      '在本地回环地址（127.0.0.1）启动受随机一次性凭证保护的加密虚拟盘。外部软件可直接读取、编辑并自动加密保存，锁屏或退出瞬间自动销毁挂载。'
    ));

    if (!st.running) {
      const startBtn = el('button', {
        class: 'btn btn-primary',
        style: 'width:auto;padding:8px 20px;',
        onclick: async () => {
          try {
            await invoke('start_webdav_drive');
            await renderBody();
            const topBtn = $('#webdavBtn');
            if (topBtn) { topBtn.classList.add('active'); topBtn.style.color = '#22c55e'; }
            showToast('本地 WebDAV 虚拟盘已启动');
          } catch (e) { showError('启动失败: ' + e); }
        }
      }, '启动本地虚拟盘');

      modal.appendChild(el('div', { class: 'modal-actions' }, [
        el('button', { class: 'btn btn-ghost', onclick: () => overlay.remove() }, '关闭'),
        startBtn
      ]));
    } else {
      const cleanUrl = `http://127.0.0.1:${st.port}/`;
      const infoBox = el('div', {
        style: 'background:var(--bg-secondary);border:1px solid var(--border-light);border-radius:8px;padding:12px;font-size:12px;margin-bottom:14px;display:flex;flex-direction:column;gap:6px;'
      }, [
        el('div', { style: 'color:#22c55e;font-weight:600;' }, `● 运行中 · 127.0.0.1:${st.port}`),
        el('div', { style: 'display:flex;align-items:center;justify-content:space-between;gap:8px;' }, [
          el('span', { style: 'font-family:monospace;user-select:all;-webkit-user-select:all;' }, `地址：${cleanUrl}`),
          el('button', {
            class: 'btn btn-outline', style: 'padding:2px 8px;font-size:11px;',
            onclick: async () => {
              await invoke('copy_sensitive_text', { text: cleanUrl });
              showToast('已复制本地挂载地址');
            }
          }, '复制地址')
        ]),
        el('div', { style: 'font-family:monospace;color:var(--text-secondary);user-select:all;-webkit-user-select:all;' }, `账号：${st.username}   密码：${st.password}`)
      ]);

      const mountBtn = el('button', {
        class: 'btn btn-primary',
        style: 'width:auto;padding:8px 16px;',
        onclick: async () => {
          try {
            mountBtn.disabled = true;
            mountBtn.textContent = '正在挂载…';
            await invoke('mount_webdav_drive', { url: st.url });
            showToast('✓ 已挂载至 Finder 虚拟磁盘！');
          } catch (e) {
            showError('挂载提示: ' + e);
          } finally {
            mountBtn.disabled = false;
            mountBtn.textContent = '在 Finder 中挂载';
          }
        }
      }, '在 Finder 中挂载');

      const stopBtn = el('button', {
        class: 'btn btn-danger',
        style: 'width:auto;padding:8px 16px;',
        onclick: async () => {
          try {
            await invoke('stop_webdav_drive');
            state.webdavRunning = false;
            state.entries = await invoke('list_entries').catch(() => state.entries);
            await renderBody();
            render();
            showToast('虚拟盘服务已安全停止并尝试卸载');
          } catch (e) { showError('停止失败: ' + e); }
        }
      }, '⏹ 停止并卸载');

      modal.append(
        infoBox,
        el('div', { class: 'modal-actions', style: 'justify-content:space-between;' }, [
          stopBtn,
          el('div', { style: 'display:flex;gap:8px;' }, [
            el('button', {
              class: 'btn btn-ghost',
              onclick: async () => {
                overlay.remove();
                try { state.entries = await invoke('list_entries'); render(); } catch {}
              }
            }, '关闭'),
            mountBtn
          ])
        ])
      );
    }
  };

  overlay.appendChild(modal);
  overlay.addEventListener('click', e => { if (e.target === overlay) overlay.remove(); });
  document.body.appendChild(overlay);
  await renderBody();
}

// ---- 限时自毁条目设置 ----
function openExpirationEditorModal({ titleText, descText, initialExpiresAt = null, onSubmit }) {
  const modal = el('div', { class: 'modal', style: 'max-width: 440px;' });
  let selectedTs = initialExpiresAt || null;

  const customInput = el('input', {
    type: 'datetime-local',
    class: 'form-input',
    style: 'margin-bottom:0;'
  });
  if (selectedTs) {
    const dt = new Date(selectedTs - new Date().getTimezoneOffset() * 60000);
    customInput.value = dt.toISOString().slice(0, 16);
  }

  const presets = [
    ['永久保留', null],
    ['10 分钟后', 10 * 60 * 1000],
    ['24 小时后', 24 * 3600 * 1000],
    ['7 天后', 7 * 24 * 3600 * 1000],
    ['30 天后', 30 * 24 * 3600 * 1000],
  ];
  const presetBtns = [];
  const presetBox = el('div', { style: 'display:flex;flex-wrap:wrap;gap:6px;margin-bottom:14px;' });

  const refreshBtnHighlight = () => {
    presetBtns.forEach(({ btn, delta }) => {
      const isPerm = delta === null && selectedTs === null;
      btn.className = 'filter-chip' + (isPerm ? ' active' : '');
    });
  };
  customInput.addEventListener('change', () => {
    if (customInput.value) {
      selectedTs = new Date(customInput.value).getTime();
      refreshBtnHighlight();
    }
  });

  for (const [label, delta] of presets) {
    const btn = el('button', {
      class: 'filter-chip',
      onclick: () => {
        selectedTs = delta === null ? null : (Date.now() + delta);
        if (selectedTs) {
          const dt = new Date(selectedTs - new Date().getTimezoneOffset() * 60000);
          customInput.value = dt.toISOString().slice(0, 16);
        } else {
          customInput.value = '';
        }
        presetBtns.forEach(x => { x.btn.className = 'filter-chip' + (x.btn === btn ? ' active' : ''); });
      }
    }, label);
    presetBtns.push({ btn, delta });
    presetBox.appendChild(btn);
  }
  refreshBtnHighlight();

  const saveBtn = el('button', {
    class: 'btn btn-primary',
    style: 'width:auto;padding:8px 18px;',
    onclick: async () => {
      if (selectedTs && selectedTs <= Date.now()) {
        showError('自毁时间必须晚于当前时间');
        return;
      }
      try {
        await onSubmit(selectedTs);
      } catch (e) { showError('设置失败: ' + e); }
    }
  }, '确认设置');

  modal.append(
    modalTitle(titleText, 'clock', true),
    el('div', { class: 'modal-desc', style: 'margin-bottom:12px;' }, descText),
    presetBox,
    el('div', { style: 'font-size:12px;color:var(--text-secondary);margin-bottom:6px;' }, '或自定义精确自毁时间：'),
    customInput,
    el('div', { class: 'modal-actions' }, [
      el('button', { class: 'btn btn-ghost', onclick: closeModal }, '取消'),
      saveBtn
    ])
  );
  showModal(modal);
}

function showExpirationModal(entry) {
  openExpirationEditorModal({
    titleText: '设定限时物理自毁',
    descText: `为「${entry.name.replace(/\.note$/, '')}」设置有效期。到期后将自动执行 DoD 物理级安全擦除，彻底不可恢复。`,
    initialExpiresAt: entry.expires_at || null,
    onSubmit: async (selectedTs) => {
      await invoke('set_entry_expiration', { id: entry.id, expiresAt: selectedTs });
      state.entries = await invoke('list_entries');
      closeModal();
      showToast(selectedTs ? `已设定定时自毁：${formatDate(selectedTs)}` : '已取消自毁，恢复永久保留');
      render();
    }
  });
}

function showBulkExpirationModal(ids) {
  if (!ids || ids.length === 0) return;
  openExpirationEditorModal({
    titleText: '批量设定限时自毁',
    descText: `为已选中的 ${ids.length} 项文件批量设置自毁有效期。到期后将统一执行物理级安全擦除。`,
    initialExpiresAt: null,
    onSubmit: async (selectedTs) => {
      await invoke('set_entries_expiration', { ids, expiresAt: selectedTs });
      state.entries = await invoke('list_entries');
      closeModal();
      showToast(selectedTs ? `已为 ${ids.length} 项设定自毁：${formatDate(selectedTs)}` : `已为 ${ids.length} 项取消自毁`);
      render();
    }
  });
}

// ---- 🎭 胁迫密码与伪装空间设置 ----
async function showDuressSettingsModal() {
  const hasDuress = await invoke('has_duress_password').catch(() => false);
  const overlay = el('div', { class: 'modal-overlay' });
  const modal = el('div', { class: 'modal', style: 'max-width: 460px;' });

  const pw1 = el('input', { type: 'password', class: 'form-input', placeholder: '输入新胁迫密码（至少 6 位，不得与主密码相同）' });
  const pw2 = el('input', { type: 'password', class: 'form-input', placeholder: '再次确认胁迫密码' });
  const errDiv = el('div', { class: 'error-text' });

  const saveBtn = el('button', {
    class: 'btn btn-primary',
    style: 'width:auto;padding:8px 18px;',
    onclick: async () => {
      errDiv.textContent = '';
      if (!pw1.value || pw1.value.length < 6) { errDiv.textContent = '胁迫密码至少需要 6 位字符'; return; }
      if (pw1.value !== pw2.value) { errDiv.textContent = '两次输入的胁迫密码不一致'; return; }
      try {
        saveBtn.disabled = true;
        saveBtn.textContent = '初始化伪装空间中…';
        await invoke('set_duress_password', { duressPassword: pw1.value });
        overlay.remove();
        showToast('胁迫密码与伪装保险箱已就绪！下次锁屏输入该密码即可无痕进入伪装空间', { duration: 4500 });
      } catch (e) {
        errDiv.textContent = String(e);
        saveBtn.disabled = false;
        saveBtn.textContent = hasDuress ? '更新胁迫密码' : '启用胁迫密码';
      }
    }
  }, hasDuress ? '更新胁迫密码' : '启用胁迫密码');

  const actionsRow = el('div', { class: 'modal-actions', style: 'justify-content:space-between;' });
  if (hasDuress) {
    actionsRow.appendChild(el('button', {
      class: 'btn btn-danger',
      style: 'width:auto;padding:8px 14px;',
      onclick: async () => {
        showConfirm('确定要关闭胁迫密码并彻底删除伪装空间中的所有示例文件吗？', async () => {
          try {
            await invoke('clear_duress_password');
            overlay.remove();
            showToast('已清除胁迫密码与伪装空间');
          } catch (e) { showError('清除失败: ' + e); }
        });
      }
    }, '关闭并清理伪装空间'));
  } else {
    actionsRow.appendChild(el('span', {}));
  }
  actionsRow.appendChild(el('div', { style: 'display:flex;gap:8px;' }, [
    el('button', { class: 'btn btn-ghost', onclick: () => overlay.remove() }, '取消'),
    saveBtn
  ]));

  modal.append(
    modalTitle('胁迫密码与伪装保险箱', 'shield'),
    el('div', { class: 'modal-desc', style: 'margin-bottom:12px;' },
      (hasDuress ? '当前已启用胁迫密码保护。' : '尚未启用。') +
      '\n在极端情况被迫输入密码时，输入「胁迫密码」将正常解锁进入一个独立的伪装空间（仅展示日常备忘或公开文件），真实保险箱在界面与内存中完全隐身无痕。'
    ),
    pw1,
    pw2,
    errDiv,
    actionsRow
  );
  overlay.appendChild(modal);
  overlay.addEventListener('click', e => { if (e.target === overlay) overlay.remove(); });
  document.body.appendChild(overlay);
  setTimeout(() => pw1.focus(), 50);
}

window.addEventListener('DOMContentLoaded', () => {
  document.addEventListener('drop', async e => {
    if (state.screen !== 'main') return;
    if (e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files.length > 0) {
      const paths = [];
      for (let i = 0; i < e.dataTransfer.files.length; i++) {
        const f = e.dataTransfer.files[i];
        if (f.path) paths.push(f.path);
      }
      if (paths.length > 0) {
        e.preventDefault();
        await addFilesByPaths(paths);
      }
    }
  });
  document.addEventListener('dragover', e => {
    if (state.screen === 'main') e.preventDefault();
  });

  // 窗口失焦防窥保护
  window.addEventListener('blur', () => {
    if (state.screen === 'main' && state.privacyBlurEnabled && !state.pickingFile) {
      const overlay = $('#privacyOverlay');
      if (overlay) overlay.classList.remove('hidden');
    }
  });
  window.addEventListener('focus', () => {
    hidePrivacyOverlay();
  });
  window.addEventListener('resize', () => {
    hideAllMenus();
  });
  const privacyOverlay = $('#privacyOverlay');
  if (privacyOverlay) {
    privacyOverlay.addEventListener('click', () => {
      hidePrivacyOverlay();
    });
  }
});

async function addFilesByPaths(paths) {
  try {
    showToast(`正在加密存入 ${paths.length} 个项目…`);
    const added = await invoke('add_files', {
      paths,
      parentId: state.currentFolderId || null,
      expandDirs: true
    });
    state.entries = await invoke('list_entries');
    const progCard = $('#operationProgressCard');
    const progIcon = $('#progressToastIcon');
    if (progCard && !progCard.classList.contains('hidden') && progIcon && progIcon.dataset.state !== 'done') {
      handleOperationProgress({ stage: 'encrypt', total_files: added.length || paths.length, is_finished: true });
    }
    showToast(`已加密存入 ${added.length} 项`);
    render();
  } catch (e) {
    const progCard = $('#operationProgressCard');
    if (progCard && !progCard.classList.contains('hidden')) {
      progCard.classList.add('hidden');
    }
    showError('添加失败: ' + e);
  }
}

// ---- Context menu ----
function showContextMenu(x, y) {
  const menu = $('#contextMenu');
  const target = state.entries.find(item => item.id === state.contextMenuTargetId);
  const isTrash = !!(target && target.is_deleted);
  const isVdir = !!(target && target.kind === 'vdir');
  const isFolder = !!(target && target.kind === 'folder');
  const ext = target && target.name ? target.name.split('.').pop().toLowerCase() : '';
  const isExifPhoto = !!(target && target.kind === 'file' && ['jpg', 'jpeg', 'png'].includes(ext));
  const isImg = isSupportedImageEntry(target);
  const isPdf = !!(target && target.kind === 'file' && ext === 'pdf');
  const isQrGenCapable = !!(target && (target.kind === 'note' || isTextPreviewableEntry(target)));
  menu.querySelectorAll('.context-menu-item').forEach(el => {
    const act = el.dataset.action;
    if (act === 'star') {
      el.textContent = target && target.is_starred ? '取消星标收藏' : '星标收藏';
    }
    if (isTrash) {
      el.style.display = (act === 'restore' || act === 'delete') ? '' : 'none';
    } else if (isVdir) {
      el.style.display = ['preview', 'copy-clipboard', 'edit', 'open', 'restore', 'strip-exif', 'revisions', 'redact-export', 'scan-enhance', 'qr-detect', 'qr-generate', 'watermark', 'pdf-split', 'export-pdf'].includes(act) ? 'none' : '';
    } else if (isFolder) {
      el.style.display = ['copy-clipboard', 'edit', 'restore', 'strip-exif', 'revisions', 'redact-export', 'scan-enhance', 'qr-detect', 'qr-generate', 'watermark', 'pdf-split', 'export-pdf'].includes(act) ? 'none' : '';
    } else if (act === 'strip-exif') {
      el.style.display = isExifPhoto ? '' : 'none';
    } else if (act === 'watermark') {
      el.style.display = (isImg || isPdf) ? '' : 'none';
    } else if (act === 'pdf-split') {
      el.style.display = isPdf ? '' : 'none';
    } else if (act === 'scan-enhance' || act === 'qr-detect' || act === 'export-pdf' || act === 'redact-export') {
      el.style.display = isImg ? '' : 'none';
    } else if (act === 'qr-generate') {
      el.style.display = isQrGenCapable ? '' : 'none';
    } else {
      el.style.display = '';
    }
  });
  menu.classList.add('visible');
  const maxX = window.innerWidth - 200;
  const maxY = window.innerHeight - 280;
  menu.style.left = Math.min(x, maxX) + 'px';
  menu.style.top = Math.min(y, maxY) + 'px';
}
function hideContextMenu() { $('#contextMenu').classList.remove('visible'); }

function hideSortMenu() {
  const m = $('#sortMenu');
  if (m) m.classList.remove('visible');
  const sb = $('#sortBtn');
  if (sb) sb.classList.remove('open');
}

function hideLockMenu() {
  const m = $('#lockMenu');
  if (m) m.classList.remove('visible');
  const lb = $('#lockMoreBtn');
  if (lb) lb.classList.remove('open');
}

function hideMoreToolsMenu() {
  const m = $('#moreToolsMenu');
  if (m) m.classList.remove('visible');
  const mb = $('#moreToolsBtn');
  if (mb) mb.classList.remove('open');
}

function hideAllMenus() {
  hideContextMenu();
  const gm = $('#gearMenu');
  if (gm) gm.classList.remove('visible');
  hideAddMenu();
  hideVaultMenu();
  hideSortMenu();
  hideMoreToolsMenu();
  hideLockMenu();
}

function openAnchoredMenu(menuId, anchorBtn, { align = 'right', populate = null } = {}) {
  const menu = $(menuId);
  if (!menu) return;
  if (menu.classList.contains('visible')) {
    hideAllMenus();
    return;
  }
  hideAllMenus();
  if (typeof populate === 'function') populate(menu);
  if (anchorBtn) anchorBtn.classList.add('open');
  menu.classList.add('visible');
  const fallbackRect = { left: 20, right: 220, top: 10, bottom: 40, width: 120, height: 28 };
  const rect = anchorBtn && typeof anchorBtn.getBoundingClientRect === 'function' ? anchorBtn.getBoundingClientRect() : fallbackRect;
  const menuRect = typeof menu.getBoundingClientRect === 'function' ? menu.getBoundingClientRect() : { width: 184, height: 180 };
  let x = align === 'left' ? rect.left : (rect.right - menuRect.width);
  if (x + menuRect.width > window.innerWidth - 8) x = window.innerWidth - menuRect.width - 8;
  if (x < 8) x = 8;
  let y = rect.bottom + 6;
  if (y + menuRect.height > window.innerHeight - 8) y = Math.max(8, rect.top - menuRect.height - 6);
  menu.style.left = x + 'px';
  menu.style.top = y + 'px';
}

function buildMenuOptionItem(label, { active = false, showCheck = true, iconName = null, danger = false, onClick = null } = {}) {
  const leftNodes = [];
  if (showCheck) {
    leftNodes.push(el('span', { class: 'menu-check' + (active ? ' visible' : '') }, '✓'));
  }
  if (iconName) {
    leftNodes.push(el('span', { class: 'menu-item-icon', html: sfIcon(iconName, 14, 1.8) }));
  }
  leftNodes.push(el('span', {}, label));
  return el('div', {
    class: 'dropdown-item' + (active ? ' active' : '') + (danger ? ' danger' : ''),
    onclick: onClick
  }, [
    el('span', { style: 'display:flex;align-items:center;gap:7px;' }, leftNodes)
  ]);
}

function toggleSortMenu(e) {
  if (e) {
    e.stopPropagation();
    e.preventDefault();
  }
  const btn = e ? (e.currentTarget || e.target.closest('#sortBtn')) : $('#sortBtn');
  openAnchoredMenu('#sortMenu', btn, {
    align: 'right',
    populate: (menu) => {
      menu.innerHTML = '';
      for (const [key, label] of [['time', '按时间排序'], ['category', '按分类排序'], ['size', '按大小排序']]) {
        menu.appendChild(buildMenuOptionItem(label, {
          active: state.sortBy === key,
          onClick: () => {
            state.sortBy = key;
            hideAllMenus();
            render();
          }
        }));
      }
      menu.appendChild(el('div', { class: 'menu-sep' }));
      menu.appendChild(buildMenuOptionItem('降序排列', {
        active: !state.sortAsc,
        iconName: 'sort-desc',
        onClick: () => {
          state.sortAsc = false;
          hideAllMenus();
          render();
        }
      }));
      menu.appendChild(buildMenuOptionItem('升序排列', {
        active: !!state.sortAsc,
        iconName: 'sort-asc',
        onClick: () => {
          state.sortAsc = true;
          hideAllMenus();
          render();
        }
      }));
    }
  });
}

function toggleMoreToolsMenu(e) {
  if (e) {
    e.stopPropagation();
    e.preventDefault();
  }
  const btn = e ? (e.currentTarget || e.target.closest('#moreToolsBtn')) : $('#moreToolsBtn');
  openAnchoredMenu('#moreToolsMenu', btn, {
    align: 'right',
    populate: (menu) => {
      menu.innerHTML = '';
      if (state.currentTab !== 'trash') {
        menu.appendChild(buildMenuOptionItem('新建虚拟文件夹…', {
          showCheck: false,
          iconName: 'folder-plus',
          onClick: () => {
            hideAllMenus();
            showCreateFolderModal();
          }
        }));
      }
      menu.appendChild(buildMenuOptionItem('多选批量管理', {
        active: !!state.multiSelectMode,
        iconName: 'check-circle',
        onClick: () => {
          state.multiSelectMode = !state.multiSelectMode;
          if (!state.multiSelectMode) state.selectedIds.clear();
          hideAllMenus();
          render();
        }
      }));
      menu.appendChild(buildMenuOptionItem('显示详情与备注面板 (⌘I)', {
        active: !!state.inspectorOpen,
        iconName: 'info',
        onClick: () => {
          state.inspectorOpen = !state.inspectorOpen;
          localStorage.setItem('filelocker_inspector', state.inspectorOpen ? 'true' : 'false');
          hideAllMenus();
          render();
        }
      }));
      menu.appendChild(buildMenuOptionItem(
        state.webdavRunning ? '本地 WebDAV 虚拟盘（运行中）' : '本地 WebDAV 虚拟盘挂载…',
        {
          active: !!state.webdavRunning,
          iconName: 'drive',
          onClick: () => {
            hideAllMenus();
            showWebDavModal();
          }
        }
      ));
      menu.appendChild(el('div', { class: 'menu-sep' }));
      menu.appendChild(buildMenuOptionItem('快速指令面板 (⌘K)', {
        showCheck: false,
        iconName: 'command',
        onClick: () => {
          hideAllMenus();
          showCommandPalette();
        }
      }));
      menu.appendChild(buildMenuOptionItem('快速取用账号与动态码 (⌘⇧K)', {
        showCheck: false,
        iconName: 'bolt',
        onClick: () => {
          hideAllMenus();
          showQuickAccessModal();
        }
      }));
    }
  });
}

function toggleLockMenu(e) {
  if (e) {
    e.stopPropagation();
    e.preventDefault();
  }
  const btn = e ? (e.currentTarget || e.target.closest('#lockMoreBtn')) : $('#lockMoreBtn');
  openAnchoredMenu('#lockMenu', btn, {
    align: 'right',
    populate: (menu) => {
      menu.innerHTML = '';
      menu.appendChild(buildMenuOptionItem('锁定保险箱', {
        showCheck: false,
        iconName: 'lock',
        onClick: () => {
          hideAllMenus();
          doLock();
        }
      }));
      menu.appendChild(el('div', { class: 'menu-sep' }));
      menu.appendChild(buildMenuOptionItem('紧急防窥锁屏 (⌘⇧L)', {
        showCheck: false,
        iconName: 'bolt',
        danger: true,
        onClick: () => {
          hideAllMenus();
          doPanicLock();
        }
      }));
    }
  });
}

document.addEventListener('click', e => {
  const item = e.target.closest('.context-menu-item');
  if (item) {
    const action = item.dataset.action;
    const id = state.contextMenuTargetId;
    hideContextMenu();
    if (!id) return;
    const entry = state.entries.find(x => x.id === id);
    if (!entry) return;
    if (action === 'preview') previewOrOpenEntry(entry);
    else if (action === 'copy-clipboard') {
      (async () => {
        try {
          const kind = await invoke('copy_entry_to_clipboard', { id: entry.id, rects: null, mode: null, timeoutSecs: 30 });
          startClipboardCountdown(30, kind === 'image' ? '图片' : '内容');
        } catch (err) { showError('复制失败: ' + err); }
      })();
    }
    else if (action === 'redact-export') previewOrOpenEntry(entry, { redact: true });
    else if (action === 'scan-enhance') showScanEnhanceModal(entry);
    else if (action === 'qr-detect') detectQrFromEntryAction(entry);
    else if (action === 'qr-generate') showQrGenerateModal({ entry });
    else if (action === 'pdf-split') showPdfSplitModal(entry);
    else if (action === 'edit') {
      if (entry.kind === 'note') openNoteModal(entry);
      else openEntryForEdit(entry);
    }
    else if (action === 'open') openEntry(id);
    else if (action === 'star') toggleStarEntries([entry.id], !entry.is_starred);
    else if (action === 'inspector') {
      state.selectedIds.clear();
      state.selectedIds.add(entry.id);
      state.inspectorOpen = true;
      localStorage.setItem('filelocker_inspector', 'true');
      render();
    }
    else if (action === 'rename') showRenameModal(entry);
    else if (action === 'move') showMoveFolderModal([entry.id]);
    else if (action === 'cross-move') showCrossVaultMoveModal([entry.id]);
    else if (action === 'strip-exif') stripEntryExifAction(entry);
    else if (action === 'tags') showTagsModal(entry);
    else if (action === 'revisions') showRevisionsModal(entry);
    else if (action === 'reminder') showReminderModal(entry);
    else if (action === 'expiration') showExpirationModal(entry);
    else if (action === 'watermark') showWatermarkExportModal(entry);
    else if (action === 'export-pdf') showBatchPdfExportModal([entry.id]);
    else if (action === 'export-pack') showExportFlockPackModal([entry.id], entry.name);
    else if (action === 'export') exportEntry(entry);
    else if (action === 'restore') {
      if (entry.is_deleted) restoreFromTrash(id);
      else restoreEntry(id);
    }
    else if (action === 'delete') {
      if (entry.is_deleted) permanentlyDeleteEntry(entry);
      else moveToTrash(entry);
    }
    return;
  }
  if (!e.target.closest('#contextMenu')) hideContextMenu();

  const aItem = e.target.closest('#addMenu .dropdown-item');
  if (aItem) {
    const act = aItem.dataset.action;
    hideAddMenu();
    if (act === 'new-folder') showCreateFolderModal();
    else if (act === 'add-files') chooseAndAdd(false);
    else if (act === 'add-folders') chooseAndAdd(true);
    else if (act === 'add-note') openNoteModal();
    else if (act === 'paste-clipboard') importFromClipboardAction();
    else if (act === 'import-csv') showCsvImportModal();
    else if (act === 'import-pack') pickAndOpenFlockPack();
    return;
  }
  if (!e.target.closest('#addMenu') && !e.target.closest('#addBtn')) hideAddMenu();

  const vItem = e.target.closest('#vaultMenu .dropdown-item');
  if (vItem) {
    const act = vItem.dataset.action;
    hideVaultMenu();
    if (act === 'create-vault') showCreateVaultModal();
    else if (act === 'rename-vault') showRenameVaultModal();
    else if (act === 'export-vault-backup') exportVaultBackupAction();
    else if (act === 'import-vault-backup') importVaultBackupAction();
    else if (act === 'restore-zk-backup') restoreZeroKnowledgeBackupAction();
    else if (act === 'delete-vault') showDeleteVaultConfirm();
    return;
  }
  if (!e.target.closest('#vaultMenu') && !e.target.closest('.vault-pill')) hideVaultMenu();

  const sub = e.target.closest('.submenu-item');
  if (sub) {
    if (sub.dataset.days !== undefined) {
      const days = parseInt(sub.dataset.days, 10);
      setTrashRetentionDays(days);
    } else if (sub.dataset.val !== undefined) {
      const val = parseInt(sub.dataset.val, 10);
      setAutoLock(val);
    }
    hideGearMenu();
    return;
  }
  const gItem = e.target.closest('#gearMenu .dropdown-item');
  if (gItem) {
    const action = gItem.dataset.action;
    if (action === 'changepw') { hideGearMenu(); showChangePasswordModal(); }
    else if (action === 'session-pin') { hideGearMenu(); showSessionPinModal(); }
    else if (action === 'shamir-shards') { hideGearMenu(); showShamirShardsModal(); }
    else if (action === 'duress-settings') { hideGearMenu(); showDuressSettingsModal(); }
    else if (action === 'toggle-biometrics') {
      state.biometricsEnabled = !state.biometricsEnabled;
      (async () => {
        try {
          await invoke('set_biometrics_enabled', { enabled: state.biometricsEnabled });
          const item = $('#gearBiometricsItem');
          if (item) item.textContent = `Touch ID 解锁：${state.biometricsEnabled ? '已开启' : '已关闭'}`;
          showToast(state.biometricsEnabled ? 'Touch ID / 生物识别解锁已开启' : 'Touch ID / 生物识别解锁已关闭');
        } catch (e) { showError('切换生物识别失败: ' + e); }
      })();
      hideGearMenu();
    }
    else if (action === 'toggle-screen-shield') {
      state.privacyScreenProtection = !state.privacyScreenProtection;
      (async () => {
        try {
          await invoke('set_privacy_screen_protection', { enabled: state.privacyScreenProtection });
          const item = $('#gearScreenShieldItem');
          if (item) item.textContent = `录屏截屏防窥遮罩：${state.privacyScreenProtection ? '已开启' : '已关闭'}`;
          showToast(state.privacyScreenProtection ? '录屏截屏防窥遮罩已开启（录屏/投屏中窗口变黑）' : '录屏截屏防窥遮罩已关闭');
        } catch (e) { showError('切换防窥遮罩失败: ' + e); }
      })();
      hideGearMenu();
    }
    else if (action === 'toggle-shred-source') {
      state.shredSourceEnabled = !state.shredSourceEnabled;
      (async () => {
        try {
          await invoke('set_shred_source', { enabled: state.shredSourceEnabled });
          const item = $('#gearShredSourceItem');
          if (item) item.textContent = `导入时物理粉碎原文件：${state.shredSourceEnabled ? '已开启' : '已关闭'}`;
          showToast(state.shredSourceEnabled ? '导入时物理粉碎原文件已开启' : '导入时原文件移入废纸篓');
        } catch (e) { showError('设置粉碎选项失败: ' + e); }
      })();
      hideGearMenu();
    }
    else if (action === 'toggle-strip-exif') {
      state.stripExifOnImport = !state.stripExifOnImport;
      (async () => {
        try {
          await invoke('set_strip_exif_on_import', { enabled: state.stripExifOnImport });
          const item = $('#gearStripExifItem');
          if (item) item.textContent = `导入时剥离 EXIF 隐私：${state.stripExifOnImport ? '已开启' : '已关闭'}`;
          showToast(state.stripExifOnImport ? '已开启导入照片自动抹除 EXIF/GPS 位置元数据' : '已关闭导入自动抹除 EXIF');
        } catch (e) { showError('设置 EXIF 剥离失败: ' + e); }
      })();
      hideGearMenu();
    }
    else if (action === 'health-check') { hideGearMenu(); showHealthCheckModal(); }
    else if (action === 'password-health') { hideGearMenu(); showPasswordHealthModal(); }
    else if (action === 'storage-analysis') { hideGearMenu(); showStorageAnalysisModal(); }
    else if (action === 'rebuild-ocr') { hideGearMenu(); rebuildSearchIndexAction(); }
    else if (action === 'auto-tag') { hideGearMenu(); autoTagAction(); }
    else if (action === 'zk-backup') { hideGearMenu(); showZeroKnowledgeBackupModal(); }
    else if (action === 'watch-folder') { hideGearMenu(); showWatchFolderModal(); }
    else if (action === 'audit-logs') { hideGearMenu(); showAuditLogsModal(); }
    else if (action === 'toggle-lang') { hideGearMenu(); toggleLanguage(); }
    else if (action === 'toggle-privacy-blur') {
      state.privacyBlurEnabled = !state.privacyBlurEnabled;
      localStorage.setItem('filelocker_privacy_blur', state.privacyBlurEnabled ? 'true' : 'false');
      const pbItem = $('#gearPrivacyBlurItem');
      if (pbItem) {
        pbItem.textContent = `失去焦点防窥模糊：${state.privacyBlurEnabled ? '已开启' : '已关闭'}`;
      }
      showToast(state.privacyBlurEnabled ? '防窥模糊已开启' : '防窥模糊已关闭');
      hideGearMenu();
    }
    else if (action === 'shred-temp') {
      hideGearMenu();
      (async () => {
        try {
          await invoke('clear_temp');
          showToast('已清理所有临时预览文件');
        } catch (err) { showError('清理失败: ' + err); }
      })();
    }
    else if (action === 'forget-pw') {
      hideGearMenu();
      showConfirm('确定要从系统钥匙串/凭据管理器中清除已保存的密码吗？\n清除后下次登录需手动输入密码。', async () => {
        try {
          await invoke('forget_saved_password');
          state.hasSavedPassword = false;
          if (state.currentVault) state.currentVault.has_saved_password = false;
          showToast('已清除系统凭据库中的密码');
          render();
        } catch (err) { showError('清除失败: ' + err); }
      });
    }
    else if (action === 'reset') { hideGearMenu(); showResetConfirm(); }
    else if (action === 'autolock' || action === 'trash-retention') { gItem.classList.toggle('open'); }
    return;
  }
  if (!e.target.closest('#gearMenu') && !e.target.closest('#gearBtn')) hideGearMenu();
  if (!e.target.closest('#sortMenu') && !e.target.closest('#sortBtn')) hideSortMenu();
  if (!e.target.closest('#moreToolsMenu') && !e.target.closest('#moreToolsBtn')) hideMoreToolsMenu();
  if (!e.target.closest('#lockMenu') && !e.target.closest('#lockMoreBtn')) hideLockMenu();
});

// ---- Add menu ----
function toggleAddMenu(e) {
  if (e) {
    e.stopPropagation();
    e.preventDefault();
  }
  const menu = $('#addMenu');
  if (menu.classList.contains('visible')) { hideAddMenu(); return; }
  hideAllMenus();
  const btn = e ? (e.currentTarget || e.target.closest('#addBtn')) : $('#addBtn');
  if (btn) btn.classList.add('open');
  const rect = btn.getBoundingClientRect();
  menu.classList.add('visible');
  const menuRect = menu.getBoundingClientRect();
  let x = rect.left;
  let y = rect.bottom + 6;
  if (x + menuRect.width > window.innerWidth) x = rect.right - menuRect.width;
  if (y + menuRect.height > window.innerHeight) y = rect.top - menuRect.height - 6;
  menu.style.left = x + 'px';
  menu.style.top = y + 'px';
}
function hideAddMenu() {
  const m = $('#addMenu');
  if (m) m.classList.remove('visible');
  const ab = $('#addBtn');
  if (ab) ab.classList.remove('open');
}

async function chooseAndAdd(directory) {
  hideAddMenu();
  try {
    state.pickingFile = true;
    const paths = await invoke('pick_paths', { directory: !!directory, multiple: true }).catch(() => null);
    if (paths && paths.length > 0) await addFilesByPaths(paths);
  } catch (err) { showError('添加失败: ' + err); }
  finally { setTimeout(() => { state.pickingFile = false; }, 500); }
}

// ---- Vault Switcher menu ----
function toggleVaultMenu(e) {
  if (e) {
    e.stopPropagation();
    e.preventDefault();
  }
  const menu = $('#vaultMenu');
  if (menu.classList.contains('visible')) { hideVaultMenu(); return; }
  hideAllMenus();

  const itemsContainer = $('#vaultListItems');
  itemsContainer.innerHTML = '';
  for (const v of state.vaults) {
    const isCurrent = state.currentVault && state.currentVault.id === v.id;
    const it = el('div', {
      class: 'dropdown-item' + (isCurrent ? ' active' : ''),
      onclick: () => switchVault(v.id)
    }, [
      el('span', { style: 'display:flex;align-items:center;gap:6px;' }, [
        el('span', { style: isCurrent ? 'color:var(--primary);font-weight:600;' : 'opacity:0;' }, '✓'),
        el('span', { style: isCurrent ? 'font-weight:600;' : '' }, v.name)
      ]),
      el('span', { style: 'font-size:11px;color:var(--text-secondary);' }, v.id === 'default' ? '默认' : '')
    ]);
    itemsContainer.appendChild(it);
  }

  const btn = e ? (e.currentTarget || e.target.closest('.vault-pill')) : $('#vaultPill');
  if (btn) btn.classList.add('open');
  const rect = btn.getBoundingClientRect();
  menu.classList.add('visible');
  const menuRect = menu.getBoundingClientRect();
  let x = rect.left;
  let y = rect.bottom + 6;
  if (x + menuRect.width > window.innerWidth) x = rect.right - menuRect.width;
  if (y + menuRect.height > window.innerHeight) y = rect.top - menuRect.height - 6;
  menu.style.left = x + 'px';
  menu.style.top = y + 'px';
}
function hideVaultMenu() {
  const m = $('#vaultMenu');
  if (m) m.classList.remove('visible');
  document.querySelectorAll('.vault-pill').forEach(p => p.classList.remove('open'));
}

function showCreateVaultModal() {
  const errDiv = el('div', { class: 'error-text' });
  const nameInput = el('input', { type: 'text', class: 'form-input', placeholder: '保险箱名称（如：工作机密）' });
  const pwMeter = createPasswordInputWithMeter('设置主密码（至少 8 位）');
  const pwd1 = pwMeter.input;
  const pwd2 = el('input', { type: 'password', class: 'form-input', placeholder: '确认主密码' });
  const rememberCb = el('input', { type: 'checkbox' });
  rememberCb.checked = false;

  const submit = async () => {
    const name = nameInput.value.trim();
    const p1 = pwd1.value, p2 = pwd2.value;
    const rem = rememberCb.checked;
    errDiv.textContent = '';
    if (!name) { errDiv.textContent = '请输入保险箱名称'; return; }
    const check = checkPasswordStrength(p1);
    if (!check.valid) { errDiv.textContent = check.text; return; }
    if (p1 !== p2) { errDiv.textContent = '两次输入的密码不一致'; return; }

    try {
      const res = await invoke('create_vault', {
        name,
        password: p1,
        remember: rem
      });
      state.currentVault = res.vault;
      state.pendingRecoveryCode = res.recovery_code;
      state.entries = [];
      state.hasSavedPassword = rem;
      await loadVaultsInfo();
      closeModal();
      state.screen = 'recovery-code';
      render();
    } catch (e) {
      errDiv.textContent = e || '创建保险箱失败';
    }
  };

  nameInput.addEventListener('keydown', e => { if (e.key === 'Enter') pwd1.focus(); });
  pwd1.addEventListener('keydown', e => { if (e.key === 'Enter') pwd2.focus(); });
  pwd2.addEventListener('keydown', e => { if (e.key === 'Enter') submit(); });

  const modal = el('div', { class: 'modal' }, [
    modalTitle('创建新保险箱', 'folder-plus'),
    el('div', { class: 'modal-desc' }, '每个保险箱拥有独立的数据目录、加密主密钥与密码保护。'),
    nameInput, ...pwMeter.elements, pwd2,
    el('label', { class: 'form-checkbox' }, [rememberCb, ' 记住此保险箱密码']),
    el('div', { class: 'form-checkbox-hint' }, '仅建议在个人专用电脑开启。'),
    errDiv,
    el('div', { class: 'modal-actions' }, [
      el('button', { class: 'btn btn-ghost', onclick: closeModal }, '取消'),
      el('button', { class: 'btn btn-primary', style: 'width:auto;padding:8px 20px;', onclick: submit }, '创建并切换')
    ])
  ]);
  showModal(modal);
  setTimeout(() => nameInput.focus(), 50);
}

function showRenameVaultModal() {
  if (!state.currentVault) return;
  const errDiv = el('div', { class: 'error-text' });
  const nameInput = el('input', {
    type: 'text',
    class: 'form-input',
    value: state.currentVault.name,
    placeholder: '新保险箱名称'
  });

  const submit = async () => {
    const newName = nameInput.value.trim();
    errDiv.textContent = '';
    if (!newName) { errDiv.textContent = '名称不能为空'; return; }
    if (newName === state.currentVault.name) { closeModal(); return; }
    try {
      await invoke('rename_vault', { vaultId: state.currentVault.id, newName });
      state.currentVault.name = newName;
      await loadVaultsInfo();
      closeModal();
      showToast('保险箱已重命名');
      render();
    } catch (e) {
      errDiv.textContent = e || '重命名失败';
    }
  };

  nameInput.addEventListener('keydown', e => { if (e.key === 'Enter') submit(); });

  const modal = el('div', { class: 'modal' }, [
    modalTitle('重命名当前保险箱', 'pencil'),
    el('div', { class: 'modal-desc' }, `为当前保险箱「${state.currentVault.name}」修改显示名称。`),
    nameInput,
    errDiv,
    el('div', { class: 'modal-actions' }, [
      el('button', { class: 'btn btn-ghost', onclick: closeModal }, '取消'),
      el('button', { class: 'btn btn-primary', style: 'width:auto;padding:8px 20px;', onclick: submit }, '确定')
    ])
  ]);
  showModal(modal);
  setTimeout(() => { nameInput.focus(); nameInput.select(); }, 50);
}

function showDeleteVaultConfirm() {
  if (!state.currentVault) return;
  if (state.vaults.length <= 1) {
    showError('至少需要保留一个保险箱，无法删除');
    return;
  }
  showConfirm(`确定要彻底删除保险箱「${state.currentVault.name}」吗？\n该保险箱下的所有加密文件及密码将被永久清除，且无法恢复！`, async () => {
    try {
      const nextVault = await invoke('delete_vault', { vaultId: state.currentVault.id });
      state.currentVault = nextVault;
      state.entries = [];
      state.thumbCache.clear();
      state.currentFolderId = null;
      state.internalDragging = false;
      state.selectedIds.clear();
      state.multiSelectMode = false;
      await loadVaultsInfo();
      showToast('保险箱已删除，已自动切换');
      if (nextVault.exists) {
        state.screen = 'unlock';
      } else {
        state.screen = 'setup';
      }
      render();
    } catch (e) {
      showError('删除失败: ' + e);
    }
  });
}

// ---- Gear menu ----
function toggleGearMenu(e) {
  if (e) {
    e.stopPropagation();
    e.preventDefault();
  }
  const menu = $('#gearMenu');
  if (menu.classList.contains('visible')) { hideGearMenu(); return; }
  hideAllMenus();
  const btn = e ? (e.currentTarget || e.target) : $('#gearBtn');
  const rect = btn.getBoundingClientRect();
  menu.classList.add('visible');
  $$('#autoLockSubmenu .submenu-item').forEach(it => {
    it.classList.toggle('active', parseInt(it.dataset.val, 10) === state.autoLockMinutes);
  });
  $$('#trashRetentionSubmenu .submenu-item').forEach(it => {
    it.classList.toggle('active', parseInt(it.dataset.days, 10) === state.trashRetentionDays);
  });
  const menuRect = menu.getBoundingClientRect();
  const pinItem = $('#gearSessionPinItem');
  if (pinItem) {
    pinItem.textContent = `会话快捷数字 PIN 解锁：${state.hasSessionPin ? '已开启' : '未开启'}`;
  }
  const bioItem = $('#gearBiometricsItem');
  if (bioItem) {
    if (!state.biometricsAvailable) {
      bioItem.style.display = 'none';
    } else {
      bioItem.style.display = 'block';
      bioItem.textContent = `Touch ID 解锁：${state.biometricsEnabled ? '已开启' : '已关闭'}`;
    }
  }
  const shieldItem = $('#gearScreenShieldItem');
  if (shieldItem) {
    shieldItem.textContent = `录屏截屏防窥遮罩：${state.privacyScreenProtection ? '已开启' : '已关闭'}`;
  }
  const shredItem = $('#gearShredSourceItem');
  if (shredItem) {
    shredItem.textContent = `导入时物理粉碎原文件：${state.shredSourceEnabled ? '已开启' : '已关闭'}`;
  }
  const exifItem = $('#gearStripExifItem');
  if (exifItem) {
    exifItem.textContent = `导入时剥离 EXIF 隐私：${state.stripExifOnImport ? '已开启' : '已关闭'}`;
  }
  const pbItem = $('#gearPrivacyBlurItem');
  if (pbItem) {
    pbItem.textContent = `失去焦点防窥模糊：${state.privacyBlurEnabled ? '已开启' : '已关闭'}`;
  }
  let x = rect.right - menuRect.width;
  let y = rect.bottom + 6;
  if (x < 10) x = 10;
  if (y + menuRect.height > window.innerHeight) y = rect.top - menuRect.height - 6;
  menu.style.left = x + 'px';
  menu.style.top = y + 'px';
}
function hideGearMenu() { $('#gearMenu').classList.remove('visible'); }

async function setAutoLock(mins) {
  try {
    await invoke('set_auto_lock_minutes', { mins });
    state.autoLockMinutes = mins;
    showToast(mins === 0 ? '自动锁定已关闭' : `自动锁定：${mins} 分钟`);
  } catch (e) { showError('设置失败: ' + e); }
}

async function setTrashRetentionDays(days) {
  try {
    const purged = await invoke('set_trash_retention_days', { days });
    state.trashRetentionDays = days;
    if (purged > 0) {
      state.entries = await invoke('list_entries');
      render();
      showToast(`回收站策略已更新为 ${days} 天，已自动物理粉碎 ${purged} 项过期文件`);
    } else {
      showToast(days === 0 ? '已关闭回收站自动粉碎' : `回收站文件将在 ${days} 天后自动物理粉碎`);
    }
  } catch (e) { showError('设置失败: ' + e); }
}

let lastPreviewSpaceClosedAt = 0;

// ---- Modals ----
function showModal(contentEl) {
  closeModal();
  const overlay = el('div', { class: 'modal-overlay', id: 'modalOverlay' });
  overlay.addEventListener('click', e => { if (e.target === overlay) closeModal(); });
  overlay.appendChild(contentEl);
  document.body.appendChild(overlay);
  state.modalOpen = true;
}
function closeModal() {
  if (typeof state.previewCleanup === 'function') {
    try { state.previewCleanup(); } catch {}
    state.previewCleanup = null;
  }
  const o = $('#modalOverlay');
  if (o) {
    o.querySelectorAll('video, audio').forEach(m => {
      try { m.pause(); m.src = ''; } catch {}
    });
    o.remove();
  }
  state.modalOpen = false;
}

// ===== 高阶安全与实用功能弹窗：EXIF剥离 / 完整性体检 / 空间去重 / 跨库零明文迁移 / 零知识备份 / 审计日志 =====

async function stripEntryExifAction(entry) {
  try {
    const updated = await invoke('strip_entry_exif', { id: entry.id });
    state.thumbCache.delete(entry.id);
    state.entries = await invoke('list_entries');
    showToast(`已无损抹除「${updated.name}」的 EXIF/GPS 隐私数据`);
    render();
  } catch (e) {
    showError('剥离 EXIF 失败: ' + e);
  }
}

async function showHealthCheckModal() {
  const body = el('div', { style: 'padding: 20px 0; text-align:center; color: var(--text-secondary);' }, '正在逐块认证校验保险箱密文完整性，请稍候…');
  const modal = el('div', { class: 'modal', style: 'max-width: 560px; width: 92%;' }, [
    modalTitle('保险箱数据健康体检', 'pulse'),
    body,
    el('div', { class: 'modal-actions' }, [
      el('button', { class: 'btn btn-ghost', onclick: closeModal }, '关闭')
    ])
  ]);
  showModal(modal);

  try {
    const rep = await invoke('audit_vault_integrity');
    modal.innerHTML = '';
    const statsGrid = el('div', { style: 'display:grid;grid-template-columns:repeat(4,1fr);gap:8px;margin:10px 0 14px;' }, [
      el('div', { style: 'padding:10px;border-radius:8px;background:var(--bg-secondary);text-align:center;' }, [
        el('div', { style: 'font-size:18px;font-weight:700;' }, String(rep.total_entries)),
        el('div', { style: 'font-size:11px;color:var(--text-secondary);' }, '总条目')
      ]),
      el('div', { style: 'padding:10px;border-radius:8px;background:rgba(52,199,89,0.12);text-align:center;' }, [
        el('div', { style: 'font-size:18px;font-weight:700;color:#248a3d;' }, String(rep.healthy_entries)),
        el('div', { style: 'font-size:11px;color:#248a3d;' }, '校验健康')
      ]),
      el('div', { style: `padding:10px;border-radius:8px;background:${rep.issues.length ? 'rgba(255,59,48,0.12)' : 'var(--bg-secondary)'};text-align:center;` }, [
        el('div', { style: `font-size:18px;font-weight:700;color:${rep.issues.length ? '#d70015' : 'var(--text)'};` }, String(rep.issues.length)),
        el('div', { style: 'font-size:11px;color:var(--text-secondary);' }, '坏损/缺失')
      ]),
      el('div', { style: 'padding:10px;border-radius:8px;background:var(--bg-secondary);text-align:center;' }, [
        el('div', { style: 'font-size:18px;font-weight:700;' }, formatSize(rep.orphan_bytes)),
        el('div', { style: 'font-size:11px;color:var(--text-secondary);' }, `孤立碎片 (${rep.orphan_files.length})`)
      ])
    ]);

    const detailBox = el('div', { style: 'max-height:220px;overflow-y:auto;border:1px solid var(--border);border-radius:8px;padding:10px;font-size:12.5px;' });
    if (rep.issues.length === 0 && rep.orphan_files.length === 0 && rep.missing_thumb_count === 0) {
      detailBox.appendChild(el('div', { style: 'color:#248a3d;text-align:center;padding:18px;' }, '所有加密文件块标签认证完整，无孤立碎片或缺失缩略图。'));
    } else {
      if (rep.issues.length > 0) {
        detailBox.appendChild(el('div', { style: 'font-weight:600;margin-bottom:6px;color:#d70015;' }, '发现异常条目：'));
        rep.issues.forEach(it => {
          detailBox.appendChild(el('div', { style: 'padding:4px 0;border-bottom:1px solid var(--border-light);' }, `${it.entry_name} — ${it.detail}`));
        });
      }
      if (rep.orphan_files.length > 0) {
        detailBox.appendChild(el('div', { style: 'font-weight:600;margin:8px 0 4px;' }, `孤立密文碎片 (${rep.orphan_files.length} 个，共 ${formatSize(rep.orphan_bytes)})：`));
        detailBox.appendChild(el('div', { style: 'color:var(--text-secondary);font-size:11.5px;' }, rep.orphan_files.slice(0, 8).join(', ') + (rep.orphan_files.length > 8 ? ' …' : '')));
      }
      if (rep.missing_thumb_count > 0) {
        detailBox.appendChild(el('div', { style: 'margin-top:8px;color:var(--text-secondary);' }, `另有 ${rep.missing_thumb_count} 张历史图片尚未预生成加密缩略图（可一键重建提升网格速度）。`));
      }
    }

    const rebuildCb = el('input', { type: 'checkbox' });
    rebuildCb.checked = rep.missing_thumb_count > 0;
    const cleanBrokenCb = el('input', { type: 'checkbox' });
    cleanBrokenCb.checked = false;

    const actionBtns = [
      el('button', { class: 'btn btn-ghost', onclick: closeModal }, '关闭')
    ];
    if (rep.orphan_files.length > 0 || rep.issues.length > 0 || rep.missing_thumb_count > 0) {
      actionBtns.push(el('button', {
        class: 'btn btn-primary',
        style: 'width:auto;padding:8px 18px;',
        onclick: async () => {
          try {
            const res = await invoke('cleanup_vault_orphans', {
              removeBrokenIds: cleanBrokenCb.checked ? rep.issues.map(i => i.entry_id) : [],
              orphanFiles: rep.orphan_files,
              rebuildThumbs: rebuildCb.checked
            });
            state.entries = await invoke('list_entries');
            state.thumbCache.clear();
            closeModal();
            render();
            showToast(`清理完成：释放 ${formatSize(res.reclaimed_bytes)}，清理坏记录 ${res.removed_broken_entries} 条，重建缩略图 ${res.rebuilt_thumbs} 张`);
          } catch (e) { showError('清理失败: ' + e); }
        }
      }, '一键清理与优化'));
    }

    const modalChildren = [
      modalTitle('保险箱数据健康体检', 'pulse'),
      el('div', { class: 'modal-desc' }, '已完成所有加密文件头、AES-GCM 分块认证与索引一致性扫描。'),
      statsGrid,
      detailBox,
    ];
    if (rep.missing_thumb_count > 0) {
      modalChildren.push(el('label', { class: 'form-checkbox', style: 'margin-top:10px;' }, [rebuildCb, ` 为 ${rep.missing_thumb_count} 张历史图片预生成加密缩略图`]));
    }
    if (rep.issues.length > 0) {
      modalChildren.push(el('label', { class: 'form-checkbox', style: 'margin-top:6px;color:#d70015;' }, [cleanBrokenCb, ` 从索引中移除 ${rep.issues.length} 条已损坏且无法找回的失效记录`]));
    }
    modalChildren.push(el('div', { class: 'modal-actions', style: 'margin-top:14px;' }, actionBtns));
    modal.append(...modalChildren);
  } catch (e) {
    modal.innerHTML = '';
    modal.append(
      modalTitle('保险箱数据健康体检', 'pulse'),
      el('div', { class: 'error-text' }, '体检失败: ' + e),
      el('div', { class: 'modal-actions' }, [el('button', { class: 'btn btn-ghost', onclick: closeModal }, '关闭')])
    );
  }
}

async function showStorageAnalysisModal() {
  const modal = el('div', { class: 'modal', style: 'max-width: 620px; width: 92%;' }, [
    modalTitle('空间占用分析与内容查重', 'chart'),
    el('div', { style: 'padding: 20px 0; text-align:center; color: var(--text-secondary);' }, '正在扫描分类空间占用与 SHA-256 重复内容…'),
    el('div', { class: 'modal-actions' }, [el('button', { class: 'btn btn-ghost', onclick: closeModal }, '关闭')])
  ]);
  showModal(modal);

  try {
    const data = await invoke('analyze_vault_storage');
    modal.innerHTML = '';
    const scrollBox = el('div', { style: 'max-height:360px;overflow-y:auto;padding-right:4px;' });

    const diskBytes = typeof data.total_disk_bytes === 'number' ? data.total_disk_bytes : 0;
    const savedPct = (diskBytes > 0 && data.total_bytes > diskBytes)
      ? Math.round((1 - diskBytes / data.total_bytes) * 100)
      : 0;
    const compSummary = diskBytes > 0
      ? (savedPct >= 2
          ? ` · 密文磁盘 ${formatSize(diskBytes)}（智能压缩节省 ${savedPct}%）`
          : ` · 密文磁盘 ${formatSize(diskBytes)}`)
      : '';
    scrollBox.appendChild(el('div', { style: 'font-weight:600;font-size:13px;margin-bottom:8px;' }, `分类占用（共 ${data.total_entries} 项 · ${formatSize(data.total_bytes)}${compSummary}）`));
    const maxBytes = Math.max(1, data.total_bytes);
    data.categories.forEach(c => {
      const pct = Math.max(2, Math.round((c.bytes / maxBytes) * 100));
      scrollBox.appendChild(el('div', { style: 'display:flex;align-items:center;gap:10px;margin-bottom:6px;font-size:12px;' }, [
        el('span', { style: 'width:52px;font-weight:500;' }, c.category),
        el('div', { class: 'stat-bar-track' }, el('div', { class: 'stat-bar-fill', style: `width:${pct}%;` })),
        el('span', { style: 'width:110px;text-align:right;color:var(--text-secondary);font-variant-numeric:tabular-nums;' }, `${c.count} 项 · ${formatSize(c.bytes)}`)
      ]));
    });

    const dupIds = new Set();
    const simIds = new Set();
    scrollBox.appendChild(el('div', { style: 'font-weight:600;font-size:13px;margin:14px 0 8px;' },
      data.duplicate_groups.length > 0
        ? `发现 ${data.duplicate_groups.length} 组完全相同文件内容（可回收 ${formatSize(data.total_duplicate_wasted_bytes)}）`
        : '重复文件检查：未发现内容重复的冗余文件'
    ));
    data.duplicate_groups.forEach(grp => {
      const grpWrap = el('div', { style: 'border:1px solid var(--border);border-radius:8px;padding:8px;margin-bottom:8px;background:var(--bg-secondary);font-size:12px;' });
      grpWrap.appendChild(el('div', { style: 'color:var(--text-secondary);margin-bottom:6px;' }, `大小 ${formatSize(grp.size)} · SHA-256 ${grp.hash.slice(0, 12)}…（共 ${grp.entries.length} 份）`));
      grp.entries.forEach((e, idx) => {
        const cb = el('input', { type: 'checkbox' });
        cb.checked = idx > 0;
        if (idx > 0) dupIds.add(e.id);
        cb.addEventListener('change', () => {
          if (cb.checked) dupIds.add(e.id);
          else dupIds.delete(e.id);
        });
        const pathLabel = getEntryPathLabel(e);
        grpWrap.appendChild(el('label', { style: 'display:flex;align-items:center;gap:8px;padding:3px 0;cursor:pointer;' }, [
          cb,
          el('span', { style: 'flex:1;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;' }, e.name + (pathLabel ? ` (${pathLabel})` : '')),
          el('span', { style: 'color:var(--text-secondary);font-size:11px;' }, idx === 0 ? '保留原件' : '副本')
        ]));
      });
      scrollBox.appendChild(grpWrap);
    });

    const simGroups = Array.isArray(data.similar_image_groups) ? data.similar_image_groups : [];
    scrollBox.appendChild(el('div', { style: 'font-weight:600;font-size:13px;margin:14px 0 8px;' },
      simGroups.length > 0
        ? `发现 ${simGroups.length} 组视觉相似图片（感知哈希连拍/缩放近似）`
        : '相似照片检查：未发现高度相似图片'
    ));
    simGroups.forEach(grp => {
      const grpWrap = el('div', { style: 'border:1px solid var(--border);border-radius:8px;padding:8px;margin-bottom:8px;background:var(--bg-secondary);font-size:12px;' });
      grpWrap.appendChild(el('div', { style: 'color:var(--text-secondary);margin-bottom:6px;' }, `感知哈希簇 ${grp.hash} · 共 ${grp.entries.length} 张近似照片`));
      grp.entries.forEach((e, idx) => {
        const cb = el('input', { type: 'checkbox' });
        cb.checked = idx > 0;
        if (idx > 0) simIds.add(e.id);
        cb.addEventListener('change', () => {
          if (cb.checked) simIds.add(e.id);
          else simIds.delete(e.id);
        });
        const pathLabel = getEntryPathLabel(e);
        grpWrap.appendChild(el('label', { style: 'display:flex;align-items:center;gap:8px;padding:3px 0;cursor:pointer;' }, [
          cb,
          el('span', { style: 'flex:1;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;' }, `${e.name} (${formatSize(e.size)})${pathLabel ? ` · ${pathLabel}` : ''}`),
          el('span', { style: 'color:var(--text-secondary);font-size:11px;' }, idx === 0 ? '保留首张' : '近似图')
        ]));
      });
      scrollBox.appendChild(grpWrap);
    });

    if (data.top_largest.length > 0) {
      scrollBox.appendChild(el('div', { style: 'font-weight:600;font-size:13px;margin:12px 0 6px;' }, '体积最大条目 Top 10'));
      data.top_largest.forEach((e, i) => {
        scrollBox.appendChild(el('div', { style: 'display:flex;justify-content:space-between;font-size:12px;padding:4px 0;border-bottom:1px solid var(--border-light);' }, [
          el('span', { style: 'overflow:hidden;text-overflow:ellipsis;white-space:nowrap;max-width:410px;' }, `${i + 1}. ${e.name}`),
          el('span', { style: 'color:var(--text-secondary);font-variant-numeric:tabular-nums;' }, formatSize(e.size))
        ]));
      });
    }

    const footerBtns = [el('button', { class: 'btn btn-ghost', onclick: closeModal }, '关闭')];
    if (data.duplicate_groups.length > 0 || simGroups.length > 0) {
      footerBtns.push(el('button', {
        id: 'cleanRedundantBtn',
        class: 'btn btn-danger',
        style: 'width:auto;padding:8px 16px;',
        onclick: async () => {
          const ids = Array.from(new Set([...dupIds, ...simIds]));
          if (ids.length === 0) { showError('请至少勾选一个重复副本或近似图片'); return; }
          try {
            await invoke('move_to_trash', { ids });
            state.entries = await invoke('list_entries');
            closeModal();
            render();
            showToast(`已将 ${ids.length} 个重复或相似图片移入回收站`);
          } catch (e) { showError('清理失败: ' + e); }
        }
      }, '将选中冗余移入回收站'));
    }

    modal.append(
      modalTitle('空间占用分析与内容查重', 'chart'),
      scrollBox,
      el('div', { class: 'modal-actions', style: 'margin-top:14px;' }, footerBtns)
    );
  } catch (e) {
    modal.innerHTML = '';
    modal.append(
      modalTitle('空间占用分析与内容查重', 'chart'),
      el('div', { class: 'error-text' }, '分析失败: ' + e),
      el('div', { class: 'modal-actions' }, [el('button', { class: 'btn btn-ghost', onclick: closeModal }, '关闭')])
    );
  }
}

function showCrossVaultMoveModal(ids) {
  if (!ids || ids.length === 0) return;
  const currentId = state.currentVault ? state.currentVault.id : 'default';
  const candidates = state.vaults.filter(v => v.id !== currentId && v.exists);
  if (candidates.length === 0) {
    showError('请先通过左上角保险箱菜单创建至少另一个已设置密码的保险箱');
    return;
  }

  const select = el('select', { class: 'form-input', style: 'margin-bottom:10px;' }, candidates.map(v => el('option', { value: v.id }, v.name)));
  const pwdInput = el('input', { type: 'password', class: 'form-input', placeholder: '输入目标保险箱主密码以授权加密写入' });
  const delSrcCb = el('input', { type: 'checkbox' });
  delSrcCb.checked = true;
  const errDiv = el('div', { class: 'error-text' });

  const submit = async () => {
    errDiv.textContent = '';
    const pwd = pwdInput.value;
    if (!pwd) { errDiv.textContent = '请输入目标保险箱密码'; return; }
    try {
      const moved = await invoke('move_entries_between_vaults', {
        ids,
        targetVaultId: select.value,
        targetPassword: pwd,
        deleteSource: delSrcCb.checked
      });
      state.selectedIds.clear();
      state.entries = await invoke('list_entries');
      closeModal();
      render();
      showToast(`已零明文加密迁移 ${moved} 个项目到目标保险箱`);
    } catch (e) {
      errDiv.textContent = String(e || '迁移失败');
    }
  };
  pwdInput.addEventListener('keydown', e => { if (e.key === 'Enter') submit(); });

  const modal = el('div', { class: 'modal' }, [
    modalTitle('跨保险箱零明文迁移', 'move'),
    el('div', { class: 'modal-desc' }, `将选中的 ${ids.length} 项（若含文件夹将连同内部目录树）直接在内存流式重加密转入目标保险箱，全程 0 明文落盘。`),
    select,
    pwdInput,
    el('label', { class: 'form-checkbox' }, [delSrcCb, ' 迁移完成后从当前保险箱安全擦除源条目']),
    errDiv,
    el('div', { class: 'modal-actions', style: 'margin-top:14px;' }, [
      el('button', { class: 'btn btn-ghost', onclick: closeModal }, '取消'),
      el('button', { class: 'btn btn-primary', style: 'width:auto;padding:8px 18px;', onclick: submit }, '开始加密迁移')
    ])
  ]);
  showModal(modal);
  setTimeout(() => pwdInput.focus(), 50);
}

function showCsvImportModal() {
  let selectedCsvPath = '';
  const pathLabel = el('div', {
    id: 'csvPickedPathLabel',
    style: 'flex:1;font-size:12px;color:var(--text-secondary);overflow:hidden;text-overflow:ellipsis;white-space:nowrap;'
  }, '尚未选择 .csv 密码导出文件');

  const pickBtn = el('button', {
    id: 'pickCsvFileBtn',
    class: 'btn btn-outline',
    style: 'width:auto;padding:6px 12px;font-size:12px;',
    onclick: async () => {
      try {
        const paths = await invoke('pick_paths', { directory: false, multiple: false });
        if (paths && paths.length > 0) {
          selectedCsvPath = paths[0];
          pathLabel.textContent = selectedCsvPath;
          pathLabel.style.color = 'var(--text)';
        }
      } catch (e) { showError('选择文件失败: ' + e); }
    }
  }, '选择 CSV 文件…');

  const vdirs = state.entries.filter(e => !e.is_deleted && e.kind === 'vdir');
  const folderSelect = el('select', { class: 'form-input', id: 'csvTargetFolderSelect', style: 'margin:10px 0;' }, [
    el('option', { value: '' }, '保存到当前位置 / 根目录'),
    ...vdirs.map(d => el('option', { value: d.id }, `目录：${d.name}`))
  ]);
  if (state.currentFolderId && vdirs.some(d => d.id === state.currentFolderId)) {
    folderSelect.value = state.currentFolderId;
  }

  const cleanCb = el('input', { type: 'checkbox', id: 'csvCleanSourceCb' });
  cleanCb.checked = !!state.shredSourceEnabled;
  const errDiv = el('div', { class: 'error-text' });

  const submit = async () => {
    errDiv.textContent = '';
    if (!selectedCsvPath) { errDiv.textContent = '请先选择从浏览器导出的 CSV 文件'; return; }
    try {
      const parentId = folderSelect.value || null;
      const res = await invoke('import_passwords_csv', {
        csvPath: selectedCsvPath,
        parentId,
        cleanSource: cleanCb.checked
      });
      state.entries = await invoke('list_entries');
      closeModal();
      render();
      showToast(`已成功导入 ${res.imported_count} 张账号密码卡片 (${res.format_detected})`, 4000);
    } catch (e) {
      errDiv.textContent = String(e || '导入失败');
    }
  };

  const modal = el('div', { class: 'modal', id: 'csvImportModal', style: 'max-width:460px;width:92%;' }, [
    modalTitle('从浏览器 / 密码管理器批量导入', 'key'),
    el('div', { class: 'modal-desc' }, '支持 Chrome、Safari、Edge、Bitwarden、1Password 导出的 CSV，自动转化为高强度加密账号密码卡片并写入本地索引。'),
    el('div', { style: 'display:flex;align-items:center;gap:10px;padding:10px;border:0.5px solid var(--border);border-radius:8px;background:var(--bg-secondary);' }, [
      pickBtn,
      pathLabel
    ]),
    folderSelect,
    el('label', { class: 'form-checkbox' }, [cleanCb, ' 导入成功后安全清理原明文 CSV 文件']),
    errDiv,
    el('div', { class: 'modal-actions', style: 'margin-top:14px;' }, [
      el('button', { class: 'btn btn-ghost', onclick: closeModal }, '取消'),
      el('button', { id: 'confirmCsvImportBtn', class: 'btn btn-primary', style: 'width:auto;padding:8px 18px;', onclick: submit }, '开始加密导入')
    ])
  ]);
  showModal(modal);
}

function showCommandPalette() {
  if (state.screen !== 'main') return;
  let query = '';
  let activeIndex = 0;
  let flatItems = [];

  const inputEl = el('input', {
    id: 'cmdkInput',
    class: 'cmdk-input',
    type: 'text',
    placeholder: '搜索文件、目录、笔记正文、OCR 文字或快捷指令…'
  });
  const listEl = el('div', { class: 'cmdk-list', id: 'cmdkList' });

  const buildItems = () => {
    const q = query.trim().toLowerCase();
    const groups = [];

    const actions = [
      { id: 'act-quick-access', title: '快速取用账号密码与动态码', meta: '⌘⇧K', icon: 'bolt', kw: 'quick access totp otp password 快速 取用 验证码', run: () => showQuickAccessModal() },
      { id: 'act-session-pin', title: '设置会话快捷数字 PIN 解锁', meta: '安全', icon: 'key', kw: 'pin quick unlock 数字 pin 快捷 解锁', run: () => showSessionPinModal() },
      { id: 'act-pw-health', title: '账号口令安全体检（弱密码/复用）', meta: '安全', icon: 'shield', kw: 'password audit health weak reuse 口令 密码 体检', run: () => showPasswordHealthModal() },
      { id: 'act-autotag', title: '按智能规则一键自动分类打标', meta: '整理', icon: 'sparkles', kw: 'auto tag classify 分类 自动 打标 标签', run: () => autoTagAction() },
      { id: 'act-shamir', title: '生成恢复密钥门限分片 (2-of-3)', meta: '安全', icon: 'key', kw: 'shamir shard recovery 分片 恢复', run: () => showShamirShardsModal() },
      { id: 'act-note', title: '新建机密便签 / 卡片', meta: '动作', icon: 'note', kw: 'note card 便签 密码', run: () => openNoteModal() },
      { id: 'act-folder', title: '新建虚拟文件夹', meta: '动作', icon: 'folder-plus', kw: 'folder dir 目录 文件夹', run: () => showCreateFolderModal() },
      { id: 'act-csv', title: '从浏览器 CSV 导入密码卡片', meta: '导入', icon: 'key', kw: 'csv chrome safari password import 导入', run: () => showCsvImportModal() },
      { id: 'act-storage', title: '空间分析与相似图片查重', meta: '工具', icon: 'chart', kw: 'storage dedup dhash 相似 空间 查重', run: () => showStorageAnalysisModal() },
      { id: 'act-ocr', title: '构建全文与 OCR 检索索引', meta: '工具', icon: 'search', kw: 'ocr index 全文 索引', run: () => rebuildSearchIndexAction() },
      { id: 'act-backup', title: '密文增量备份与校验', meta: '安全', icon: 'cloud', kw: 'backup 备份', run: () => showZeroKnowledgeBackupModal() },
      { id: 'act-lang', title: state.lang === 'en' ? '切换界面语言为简体中文' : 'Switch Interface Language to English', meta: '偏好', icon: 'refresh', kw: 'lang language english chinese 语言 英文', run: () => toggleLanguage() },
      { id: 'act-lock', title: '立即锁定当前保险箱', meta: '⌘L', icon: 'lock', kw: 'lock 锁屏 锁定', run: () => doLock() }
    ];

    const views = [
      { id: 'view-all', title: t('全部文件'), meta: '视图', icon: 'files', kw: 'all 全部', run: () => { state.currentTab = 'files'; state.filterType = 'all'; state.currentFolderId = null; state.filterTag = ''; render(); } },
      { id: 'view-reminders', title: t('到期提醒'), meta: '智能视图', icon: 'bell', kw: 'reminder expiry renewal 到期 续期 提醒', run: () => { state.currentTab = 'files'; state.filterType = 'reminders'; state.currentFolderId = null; render(); } },
      { id: 'view-untagged', title: t('未打标签'), meta: '智能视图', icon: 'tag', kw: 'untagged 未标签', run: () => { state.currentTab = 'files'; state.filterType = 'untagged'; state.currentFolderId = null; render(); } },
      { id: 'view-large', title: t('大文件 (>10MB)'), meta: '智能视图', icon: 'chart', kw: 'large 大文件', run: () => { state.currentTab = 'files'; state.filterType = 'large'; state.currentFolderId = null; render(); } },
      { id: 'view-expiring', title: t('即将自毁'), meta: '智能视图', icon: 'clock', kw: 'expiring 自毁 过期', run: () => { state.currentTab = 'files'; state.filterType = 'expiring'; state.currentFolderId = null; render(); } },
      { id: 'view-trash', title: t('回收站'), meta: '视图', icon: 'trash', kw: 'trash 回收站', run: () => { state.currentTab = 'trash'; render(); } }
    ];

    const activeEntries = Array.isArray(state.entries) ? state.entries.filter(e => !e.is_deleted) : [];
    const entryItems = [];
    for (const e of activeEntries) {
      const hay = `${e.name} ${e.memo || ''} ${(e.tags || []).join(' ')} ${e.indexed_text || ''}`.toLowerCase();
      if (!q || hay.includes(q)) {
        const isDir = e.kind === 'vdir';
        entryItems.push({
          id: `entry-${e.id}`,
          title: e.name,
          meta: isDir ? '文件夹' : (getEntryPathLabel(e) || formatSize(e.size || 0)),
          icon: isDir ? 'folder' : (e.kind === 'note' ? 'note' : 'files'),
          run: () => isDir ? openVirtualFolder(e.id) : previewOrOpenEntry(e)
        });
      }
      if (entryItems.length >= 16) break;
    }

    const matchItem = it => !q || it.title.toLowerCase().includes(q) || it.kw.toLowerCase().includes(q);
    if (entryItems.length > 0) groups.push({ label: q ? '匹配的文件与目录' : '文件与目录', items: entryItems });
    const matchedViews = views.filter(matchItem);
    if (matchedViews.length > 0) groups.push({ label: '导航视图', items: matchedViews });
    const matchedActs = actions.filter(matchItem);
    if (matchedActs.length > 0) groups.push({ label: '快捷指令', items: matchedActs });

    const curVaultId = state.currentVault ? state.currentVault.id : '';
    const vaultItems = (state.vaults || [])
      .filter(v => v.id !== curVaultId && (!q || v.name.toLowerCase().includes(q)))
      .map(v => ({
        id: `vault-${v.id}`,
        title: `切换到保险箱：${v.name}`,
        meta: v.is_unlocked ? '已解锁' : '需解锁',
        icon: 'shield',
        run: () => switchVaultAction(v.id)
      }));
    if (vaultItems.length > 0) groups.push({ label: '多保险箱切换', items: vaultItems });

    return groups;
  };

  const renderPalette = () => {
    listEl.innerHTML = '';
    flatItems = [];
    const groups = buildItems();
    if (groups.length === 0) {
      listEl.appendChild(el('div', { style: 'padding:24px;text-align:center;font-size:13px;color:var(--text-secondary);' }, '未找到匹配的指令或加密条目'));
      return;
    }
    let idxCounter = 0;
    const total = groups.reduce((acc, g) => acc + g.items.length, 0);
    if (activeIndex >= total) activeIndex = Math.max(0, total - 1);

    for (const grp of groups) {
      listEl.appendChild(el('div', { class: 'cmdk-section' }, grp.label));
      for (const it of grp.items) {
        const myIdx = idxCounter++;
        flatItems.push(it);
        listEl.appendChild(el('div', {
          class: 'cmdk-item' + (myIdx === activeIndex ? ' active' : ''),
          'data-cmdk-id': it.id,
          onclick: () => {
            closeModal();
            it.run();
          }
        }, [
          el('span', { style: 'display:inline-flex;opacity:0.85;', html: sfIcon(it.icon || 'files', 15, 1.8) }),
          el('span', { class: 'cmdk-item-title' }, it.title),
          it.meta ? el('span', { class: 'cmdk-meta' }, it.meta) : null
        ]));
      }
    }
  };

  inputEl.addEventListener('input', e => {
    query = e.target.value;
    activeIndex = 0;
    renderPalette();
  });
  inputEl.addEventListener('keydown', e => {
    if (e.key === 'ArrowDown') {
      e.preventDefault();
      if (flatItems.length > 0) {
        activeIndex = (activeIndex + 1) % flatItems.length;
        renderPalette();
      }
    } else if (e.key === 'ArrowUp') {
      e.preventDefault();
      if (flatItems.length > 0) {
        activeIndex = (activeIndex - 1 + flatItems.length) % flatItems.length;
        renderPalette();
      }
    } else if (e.key === 'Enter') {
      e.preventDefault();
      const chosen = flatItems[activeIndex];
      if (chosen) {
        closeModal();
        chosen.run();
      }
    }
  });

  renderPalette();
  const modal = el('div', { class: 'modal cmdk-modal', id: 'cmdkModal' }, [
    el('div', { class: 'cmdk-input-wrap' }, [
      el('span', { style: 'display:inline-flex;color:var(--text-secondary);', html: sfIcon('search', 16, 2) }),
      inputEl,
      el('span', { class: 'cmdk-kbd' }, 'ESC')
    ]),
    listEl
  ]);
  showModal(modal);
  setTimeout(() => inputEl.focus(), 20);
}

async function showZeroKnowledgeBackupModal() {
  const modal = el('div', { class: 'modal', style: 'max-width: 540px; width: 92%;' }, [
    modalTitle('密文增量自动备份', 'cloud'),
    el('div', { style: 'padding:16px 0;color:var(--text-secondary);text-align:center;' }, '正在读取备份配置…')
  ]);
  showModal(modal);

  try {
    const cfg = await invoke('get_backup_config');
    modal.innerHTML = '';
    const dirInput = el('input', {
      class: 'form-input',
      style: 'flex:1;margin-bottom:0;',
      value: cfg.target_dir || '',
      placeholder: '选择外部移动硬盘 / NAS / iCloud Drive 等同步目录'
    });
    const pickBtn = el('button', {
      class: 'btn btn-outline',
      style: 'width:auto;padding:8px 12px;',
      onclick: async () => {
        const picked = await invoke('pick_paths', { directory: true, multiple: false }).catch(() => null);
        if (picked && picked.length > 0) dirInput.value = picked[0];
      }
    }, '选择目录…');
    const autoCb = el('input', { type: 'checkbox' });
    autoCb.checked = !!cfg.auto_enabled;
    const statusLine = el('div', { style: 'font-size:12px;color:var(--text-secondary);margin-top:8px;' },
      cfg.last_backup_at ? `上次同步时间：${formatDate(cfg.last_backup_at)}` : '尚未执行过增量备份同步'
    );
    const verifyReportBox = el('div', { id: 'backupVerifyReport', style: 'margin-top:10px;' });
    const errDiv = el('div', { class: 'error-text' });

    const renderBackupVerifyReport = (rep) => {
      verifyReportBox.innerHTML = '';
      const totalMissing = (rep.missing_blobs || 0) + (rep.missing_thumbs || 0);
      const totalCorrupt = (rep.corrupted_blobs || 0) + (rep.corrupted_thumbs || 0);
      const box = el('div', {
        style: `padding:10px 12px;border-radius:10px;border:1px solid ${rep.valid ? 'rgba(52,199,89,0.35)' : 'rgba(255,59,48,0.4)'};background:${rep.valid ? 'rgba(52,199,89,0.08)' : 'rgba(255,59,48,0.08)'};font-size:12px;line-height:1.55;`
      });
      box.appendChild(el('div', {
        style: `font-weight:600;display:flex;align-items:center;gap:6px;color:${rep.valid ? '#248A3D' : '#D70015'};margin-bottom:4px;`
      }, [
        el('span', { html: sfIcon(rep.valid ? 'check-circle' : 'shield', 14, 2), style: 'display:inline-flex;' }),
        el('span', {}, rep.valid
          ? `校验通过：${rep.ok_blobs} / ${rep.checked_blobs} 个密文块 AES-GCM 标签完好`
          : `校验发现异常：损坏 ${totalCorrupt}，缺失 ${totalMissing}`)
      ]));
      const detailParts = [
        `完好 ${rep.ok_blobs}/${rep.checked_blobs}`,
        `孤立冗余 ${rep.orphan_blobs || 0}`,
        `本地待同步 ${rep.pending_sync_count || 0}`
      ];
      box.appendChild(el('div', { style: 'color:var(--text-secondary);font-variant-numeric:tabular-nums;' },
        `${detailParts.join(' · ')} · 校验于 ${formatDate(rep.verified_at)}`
      ));
      if (Array.isArray(rep.errors) && rep.errors.length > 0) {
        const errList = el('ul', { style: 'margin:6px 0 0 16px;padding:0;color:#D70015;font-size:11.5px;max-height:110px;overflow-y:auto;' });
        rep.errors.slice(0, 10).forEach(msg => errList.appendChild(el('li', {}, msg)));
        box.appendChild(errList);
      }
      verifyReportBox.appendChild(box);
    };

    const saveOnly = async () => {
      errDiv.textContent = '';
      try {
        await invoke('set_backup_config', {
          targetDir: dirInput.value.trim() || null,
          autoEnabled: autoCb.checked
        });
        showToast('密文增量备份配置已保存');
      } catch (e) { errDiv.textContent = String(e); }
    };

    const runSyncNow = async () => {
      errDiv.textContent = '';
      const dir = dirInput.value.trim();
      if (!dir) { errDiv.textContent = '请先选择或输入备份目标目录'; return; }
      try {
        await invoke('set_backup_config', { targetDir: dir, autoEnabled: autoCb.checked });
        statusLine.textContent = '正在执行增量密文镜像同步…';
        const res = await invoke('sync_zero_knowledge_backup', { targetDir: dir });
        statusLine.textContent = `已同步至 ${res.target_dir}：更新 ${res.copied_files}，跳过 ${res.skipped_files}，裁剪 ${res.pruned_files}（传输 ${formatSize(res.synced_bytes)}）`;
        showToast(`密文增量备份成功（新增/更新 ${res.copied_files} 项）`);
      } catch (e) {
        errDiv.textContent = String(e);
      }
    };

    const verifyBtn = el('button', {
      class: 'btn btn-outline',
      id: 'verifyBackupBtn',
      style: 'width:auto;padding:8px 12px;'
    }, '校验完整性');
    verifyBtn.addEventListener('click', async () => {
      errDiv.textContent = '';
      const dir = dirInput.value.trim() || cfg.target_dir || null;
      if (!dir) { errDiv.textContent = '请先选择或输入要校验的备份目录'; return; }
      setButtonLoading(verifyBtn, true, '校验中…', '校验完整性');
      try {
        const rep = await invoke('verify_zero_knowledge_backup', { targetDir: dir });
        renderBackupVerifyReport(rep);
        showToast(rep.valid ? `备份校验通过（${rep.ok_blobs}/${rep.checked_blobs} 完好）` : '备份校验发现异常，请查看详情');
      } catch (e) {
        errDiv.textContent = String(e);
      } finally {
        setButtonLoading(verifyBtn, false, '', '校验完整性');
      }
    });

    modal.append(
      modalTitle('密文增量自动备份', 'cloud'),
      el('div', { class: 'modal-desc' }, '目标目录内仅保留经 AES-256-GCM 加密的密文块与加密索引，可放心存放在 iCloud Drive / OneDrive / U 盘中，无需担心云盘泄密。'),
      el('div', { style: 'display:flex;gap:8px;align-items:center;margin-bottom:10px;' }, [dirInput, pickBtn]),
      el('label', { class: 'form-checkbox' }, [autoCb, ' 解锁期间定时与锁屏时自动静默增量同步（支持外接盘重连自动续传）']),
      statusLine,
      verifyReportBox,
      errDiv,
      el('div', { class: 'modal-actions', style: 'margin-top:16px;flex-wrap:wrap;' }, [
        el('button', { class: 'btn btn-ghost', onclick: closeModal }, '关闭'),
        el('button', {
          class: 'btn btn-outline',
          style: 'width:auto;padding:8px 12px;',
          onclick: () => restoreZeroKnowledgeBackupAction(dirInput.value.trim() || null)
        }, '从目录恢复…'),
        verifyBtn,
        el('button', { class: 'btn btn-outline', style: 'width:auto;padding:8px 14px;', onclick: saveOnly }, '仅保存配置'),
        el('button', { class: 'btn btn-primary', style: 'width:auto;padding:8px 16px;', onclick: runSyncNow }, '立即增量同步')
      ])
    );
  } catch (e) {
    modal.innerHTML = '';
    modal.append(
      modalTitle('密文增量自动备份', 'cloud'),
      el('div', { class: 'error-text' }, '加载失败: ' + e),
      el('div', { class: 'modal-actions' }, [el('button', { class: 'btn btn-ghost', onclick: closeModal }, '关闭')])
    );
  }
}

async function showWatchFolderModal() {
  const modal = el('div', { class: 'modal', style: 'max-width: 540px; width: 92%;' }, [
    modalTitle('安全投递箱（热文件夹）', 'folder'),
    el('div', { style: 'padding:16px 0;color:var(--text-secondary);text-align:center;' }, '正在读取投递箱配置…')
  ]);
  showModal(modal);

  try {
    const cfg = await invoke('get_watch_folder_config');
    modal.innerHTML = '';

    if (cfg.is_duress_mode) {
      modal.append(
        modalTitle('安全投递箱（热文件夹）', 'folder'),
        el('div', { class: 'modal-desc' }, '当前处于伪装空间模式，安全投递箱后台自动导入已暂停。'),
        el('div', { class: 'modal-actions' }, [el('button', { class: 'btn btn-ghost', onclick: closeModal }, '关闭')])
      );
      return;
    }

    const dirInput = el('input', {
      class: 'form-input',
      id: 'watchFolderPathInput',
      style: 'flex:1;margin-bottom:0;',
      value: cfg.folder_path || '',
      placeholder: '选择任意本地文件夹作为自动加密投递入口'
    });
    const pickBtn = el('button', {
      class: 'btn btn-outline',
      style: 'width:auto;padding:8px 12px;',
      onclick: async () => {
        const picked = await invoke('pick_paths', { directory: true, multiple: false }).catch(() => null);
        if (picked && picked.length > 0) dirInput.value = picked[0];
      }
    }, '选择目录…');

    const enableCb = el('input', { type: 'checkbox', id: 'watchFolderEnableCb' });
    enableCb.checked = !!cfg.enabled;

    const targetSelect = el('select', { class: 'form-input', id: 'watchTargetFolderSelect', style: 'margin-bottom:8px;' });
    targetSelect.appendChild(el('option', { value: '' }, '全部文件根目录'));
    const vdirs = state.entries.filter(e => e.kind === 'vdir' && !e.is_deleted);
    for (const v of vdirs) {
      const pLabel = getEntryPathLabel(v);
      const display = pLabel ? `${pLabel} / ${v.name}` : v.name;
      targetSelect.appendChild(el('option', { value: v.id }, display));
    }
    targetSelect.value = cfg.target_folder_id || '';

    const statusLine = el('div', { style: 'font-size:12px;color:var(--text-secondary);margin-top:4px;' },
      cfg.last_scan_at ? `上次自动导入：${formatDate(cfg.last_scan_at)}` : '将任意文件拖入该目录后，保险箱将在解锁态自动完成加密入库并移入废纸篓或安全粉碎'
    );
    const scanReportLine = el('div', { id: 'watchFolderScanStatus', style: 'font-size:12px;color:var(--text-secondary);margin-top:6px;' });
    const errDiv = el('div', { class: 'error-text' });

    const saveConfig = async () => {
      errDiv.textContent = '';
      const updated = await invoke('set_watch_folder_config', {
        enabled: !!enableCb.checked,
        folderPath: dirInput.value.trim() || null,
        targetFolderId: targetSelect.value || null
      });
      return updated;
    };

    const saveBtn = el('button', {
      class: 'btn btn-primary',
      style: 'width:auto;padding:8px 16px;',
      onclick: async () => {
        try {
          const updated = await saveConfig();
          showToast(updated.enabled ? '安全投递箱已开启监控' : '安全投递箱配置已保存');
          closeModal();
        } catch (e) {
          errDiv.textContent = String(e);
        }
      }
    }, '保存设置');

    const scanNowBtn = el('button', {
      class: 'btn btn-outline',
      id: 'watchScanNowBtn',
      style: 'width:auto;padding:8px 14px;'
    }, '立即扫描导入');
    scanNowBtn.addEventListener('click', async () => {
      errDiv.textContent = '';
      const dir = dirInput.value.trim();
      if (!dir) { errDiv.textContent = '请先选择要扫描的投递箱文件夹'; return; }
      setButtonLoading(scanNowBtn, true, '扫描中…', '立即扫描导入');
      try {
        await invoke('set_watch_folder_config', {
          enabled: !!enableCb.checked,
          folderPath: dir,
          targetFolderId: targetSelect.value || null
        });
        const res = await invoke('scan_watch_folder_now');
        state.entries = await invoke('list_entries');
        if (state.screen === 'main') render();
        scanReportLine.textContent = `扫描完毕：共发现 ${res.scanned_files} 项，新加密导入 ${res.imported_count} 项，忽略临时/隐藏文件 ${res.skipped_ignored} 项`;
        showToast(res.imported_count > 0 ? `成功加密导入 ${res.imported_count} 项文件` : '投递箱内暂无待导入的新文件');
      } catch (e) {
        errDiv.textContent = String(e);
      } finally {
        setButtonLoading(scanNowBtn, false, '', '立即扫描导入');
      }
    });

    modal.append(
      modalTitle('安全投递箱（热文件夹）', 'folder'),
      el('div', { class: 'modal-desc' }, '开启后将每隔 3 秒检测投递目录，连续两次确认写入完成（自动跳过 .crdownload/.part 等下载中文件）后立即加密入库，无需手动拖拽。'),
      el('div', { style: 'display:flex;gap:8px;align-items:center;margin-bottom:10px;' }, [dirInput, pickBtn]),
      el('div', { style: 'font-size:12px;color:var(--text-secondary);margin-bottom:4px;' }, '导入后的目标库内文件夹：'),
      targetSelect,
      el('label', { class: 'form-checkbox', style: 'margin-bottom:6px;' }, [enableCb, ' 解锁保险箱期间自动监控并加密入库']),
      statusLine,
      scanReportLine,
      errDiv,
      el('div', { class: 'modal-actions', style: 'margin-top:14px;' }, [
        el('button', { class: 'btn btn-ghost', onclick: closeModal }, '关闭'),
        scanNowBtn,
        saveBtn
      ])
    );
  } catch (e) {
    modal.innerHTML = '';
    modal.append(
      modalTitle('安全投递箱（热文件夹）', 'folder'),
      el('div', { class: 'error-text' }, '加载失败: ' + e),
      el('div', { class: 'modal-actions' }, [el('button', { class: 'btn btn-ghost', onclick: closeModal }, '关闭')])
    );
  }
}

async function showAuditLogsModal() {
  const modal = el('div', { class: 'modal', style: 'max-width: 600px; width: 92%;' }, [
    modalTitle('库内安全审计日志', 'shield'),
    el('div', { style: 'padding:16px 0;color:var(--text-secondary);text-align:center;' }, '正在解密历史安全事件…')
  ]);
  showModal(modal);

  try {
    const logs = await invoke('list_audit_logs');
    modal.innerHTML = '';
    const listBox = el('div', { style: 'max-height:320px;overflow-y:auto;border:1px solid var(--border);border-radius:8px;padding:8px;margin-top:8px;' });
    if (!logs || logs.length === 0) {
      listBox.appendChild(el('div', { style: 'padding:20px;text-align:center;color:var(--text-secondary);font-size:13px;' }, '暂无安全审计记录'));
    } else {
      const evNames = {
        unlock: '解锁成功',
        unlock_failed: '异常尝试',
        duress: '胁迫触发',
        recovery: '恢复码重置',
        password_change: '更改密码',
        health_check: '库体检',
        backup: '增量备份',
        cross_move: '跨库迁移',
        exif_strip: 'EXIF脱敏',
        watch_import: '投递箱导入',
        audit_cleared: '日志清理'
      };
      logs.forEach(l => {
        listBox.appendChild(el('div', { style: 'display:flex;align-items:flex-start;gap:10px;padding:7px 4px;border-bottom:1px solid var(--border-light);font-size:12.5px;' }, [
          el('span', { class: `audit-badge ${l.severity || 'info'}` }, evNames[l.event] || l.event),
          el('div', { style: 'flex:1;min-width:0;' }, [
            el('div', { style: 'color:var(--text);word-break:break-word;' }, l.detail),
            el('div', { style: 'font-size:11px;color:var(--text-secondary);margin-top:2px;' }, formatDate(l.timestamp))
          ])
        ]));
      });
    }

    modal.append(
      modalTitle('库内安全审计日志', 'shield'),
      el('div', { class: 'modal-desc' }, '全部日志使用主密钥加密保存于本地 audit.enc，涵盖主库成功/失败解锁、异常试错、胁迫触发、改密及备份记录。'),
      listBox,
      el('div', { class: 'modal-actions', style: 'margin-top:14px;' }, [
        el('button', {
          class: 'btn btn-outline',
          style: 'width:auto;padding:8px 14px;color:var(--danger);',
          onclick: async () => {
            try {
              await invoke('clear_audit_logs');
              showToast('已清空历史安全审计日志');
              showAuditLogsModal();
            } catch (e) { showError('清理失败: ' + e); }
          }
        }, '清空历史记录'),
        el('button', { class: 'btn btn-primary', style: 'width:auto;padding:8px 18px;', onclick: closeModal }, '完成')
      ])
    );
  } catch (e) {
    modal.innerHTML = '';
    modal.append(
      modalTitle('库内安全审计日志', 'shield'),
      el('div', { class: 'error-text' }, '读取审计日志失败: ' + e),
      el('div', { class: 'modal-actions' }, [el('button', { class: 'btn btn-ghost', onclick: closeModal }, '关闭')])
    );
  }
}

function showConfirm(message, onConfirm) {
  const modal = el('div', { class: 'modal' }, [
    modalTitle('确认操作', 'shield', true),
    el('div', { class: 'modal-desc' }, message),
    el('div', { class: 'modal-actions' }, [
      el('button', { class: 'btn btn-ghost', onclick: closeModal }, '取消'),
      el('button', {
        class: 'btn btn-danger',
        onclick: () => { closeModal(); onConfirm(); }
      }, '确定')
    ])
  ]);
  showModal(modal);
}

function showChangePasswordModal() {
  const errDiv = el('div', { class: 'error-text' });
  const oldP = el('input', { type: 'password', class: 'form-input', placeholder: '当前密码' });
  const pwMeter = createPasswordInputWithMeter('新主密码（至少 8 位）');
  const newP = pwMeter.input;
  const newP2 = el('input', { type: 'password', class: 'form-input', placeholder: '确认新密码' });

  const submitBtn = el('button', { class: 'btn btn-primary', style: 'width:auto;', onclick: () => submit() }, '确认修改');
  const submit = async () => {
    errDiv.textContent = '';
    const o = oldP.value, n = newP.value, n2 = newP2.value;
    if (!o) { errDiv.textContent = '请输入当前密码'; return; }
      const check = checkPasswordStrength(n);
      if (!check.valid) { errDiv.textContent = check.text; return; }
      if (n !== n2) { errDiv.textContent = '两次输入的新密码不一致'; return; }
      setButtonLoading(submitBtn, true, '正在加密更新…', '确认修改', [oldP, newP, newP2]);
      await waitNextPaint();
      try {
        const code = await invoke('change_password', { old: o, new: n });
        closeModal();
        state.pendingRecoveryCode = code;
        state.screen = 'recovery-code';
        render();
      } catch (e) {
        errDiv.textContent = e || '修改失败';
        setButtonLoading(submitBtn, false, '', '确认修改', [oldP, newP, newP2]);
      }
    };

  oldP.addEventListener('keydown', e => { if (e.key === 'Enter') newP.focus(); });
  newP.addEventListener('keydown', e => { if (e.key === 'Enter') newP2.focus(); });
  newP2.addEventListener('keydown', e => { if (e.key === 'Enter') submit(); });

  const modal = el('div', { class: 'modal' }, [
    modalTitle('修改主密码', 'lock'),
    el('div', { class: 'modal-desc' }, '密码修改成功后将重新包装加密主密钥，并生成新的安全恢复码。'),
    oldP, ...pwMeter.elements, newP2,
    errDiv,
    el('div', { class: 'modal-actions' }, [
      el('button', { class: 'btn btn-ghost', onclick: closeModal }, '取消'),
      submitBtn
    ])
  ]);
  showModal(modal);
  setTimeout(() => oldP.focus(), 50);
}

function showResetConfirm() {
  const vaultName = state.currentVault ? state.currentVault.name : '当前保险箱';
  showConfirm(`确定要清空「${vaultName}」吗？该保险箱内的所有加密文件将被删除，此操作不可恢复！`, async () => {
    try {
      await invoke('reset_vault');
      state.entries = [];
      state.thumbCache.clear();
      state.currentFolderId = null;
      state.internalDragging = false;
      state.hasSavedPassword = false;
      await loadVaultsInfo();
      state.screen = 'setup';
      render();
      showToast('保险箱已清空');
    } catch (e) { showError('清空失败: ' + e); }
  });
}

// ---- Init ----
async function init() {
  render();
  try {
    await loadVaultsInfo();
    state.biometricsAvailable = await invoke('is_biometrics_available').catch(() => false);
    state.biometricsEnabled = await invoke('get_biometrics_enabled').catch(() => true);
    state.hasSessionPin = await invoke('has_session_pin').catch(() => false);
    state.trashRetentionDays = await invoke('get_trash_retention_days').catch(() => 30);
    const exists = state.currentVault ? state.currentVault.exists : await invoke('vault_exists');
    if (exists) {
      state.screen = 'unlock';
    } else {
      state.screen = 'setup';
    }
    state.autoLockMinutes = await invoke('get_auto_lock_minutes');
  } catch (e) {
    state.screen = 'setup';
  }
  render();
  startIdleMonitor();
  initDragDropListener();
  initAutoLockListener();
  initAutoSaveListener();
  initWatchFolderListener();
  initTrayActionListeners();
  initOperationProgressListener();
}

async function toggleStarEntries(ids, forceState = null) {
  if (!ids || ids.length === 0) return;
  try {
    const selected = state.entries.filter(e => ids.includes(e.id));
    const nextStarred = forceState !== null ? !!forceState : !selected.every(e => !!e.is_starred);
    await invoke('set_entries_starred', { ids, starred: nextStarred });
    state.entries = await invoke('list_entries');
    showToast(nextStarred ? `已星标收藏 ${ids.length} 项` : `已取消 ${ids.length} 项星标`);
    render();
  } catch (e) { showError('星标操作失败: ' + e); }
}

function updateInspectorPane(targetPane = null) {
  const pane = targetPane || $('#inspectorPane');
  if (!pane) return;
  if (!state.inspectorOpen || state.currentTab === 'trash') {
    pane.style.display = 'none';
    return;
  }
  pane.style.display = '';
  pane.innerHTML = '';

  if (state.selectedIds.size !== 1) {
    const summaryText = state.selectedIds.size > 1
      ? `已多选 ${state.selectedIds.size} 个条目`
      : '选中单个条目以查看详情、备注与历史版本';
    pane.appendChild(el('div', {
      style: 'flex:1;display:flex;flex-direction:column;align-items:center;justify-content:center;text-align:center;color:var(--text-secondary);gap:8px;padding:16px;'
    }, [
      el('span', { html: sfIcon('info', 28, 1.5), style: 'opacity:0.55;display:inline-flex;' }),
      el('div', { style: 'font-size:12.5px;line-height:1.5;' }, summaryText)
    ]));
    return;
  }

  const targetId = Array.from(state.selectedIds)[0];
  const entry = state.entries.find(e => e.id === targetId && !e.is_deleted);
  if (!entry) return;

  const thumbBox = el('div', { class: 'inspector-thumb' });
  const cachedThumb = state.thumbCache.get(entry.id);
  if (cachedThumb) {
    thumbBox.appendChild(el('img', { src: cachedThumb, alt: entry.name }));
  } else {
    thumbBox.innerHTML = fileTypeArtwork(entry, 52);
    if (isSupportedImageEntry(entry) && entry.size <= 40 * 1024 * 1024) {
      invoke('read_entry_thumbnail', { id: entry.id }).then(url => {
        if (typeof url === 'string' && url) {
          state.thumbCache.set(entry.id, url);
          if (thumbBox.isConnected) {
            thumbBox.innerHTML = '';
            thumbBox.appendChild(el('img', { src: url, alt: entry.name }));
          }
        }
      }).catch(() => {});
    }
  }

  const starToggleBtn = el('button', {
    class: 'icon-btn',
    title: entry.is_starred ? '取消星标收藏' : '星标收藏',
    style: entry.is_starred ? 'color:#FF9F0A;' : '',
    html: sfIcon('star', 16, 1.9),
    onclick: () => toggleStarEntries([entry.id], !entry.is_starred)
  });

  const displayTitle = entry.kind === 'note' ? entry.name.replace(/\.note$/, '') : entry.name;
  const headerRow = el('div', { style: 'display:flex;align-items:flex-start;justify-content:space-between;gap:8px;' }, [
    el('div', { style: 'font-size:13.5px;font-weight:600;word-break:break-all;line-height:1.35;' }, displayTitle),
    starToggleBtn
  ]);

  const kvList = el('div');
  const addKv = (k, v) => {
    if (v === undefined || v === null || v === '') return;
    kvList.appendChild(el('div', { class: 'inspector-kv' }, [
      el('span', { class: 'inspector-kv-label' }, k),
      el('span', { class: 'inspector-kv-val' }, v)
    ]));
  };
  addKv('分类', getCategory(entry));
  addKv('大小', entry.kind === 'vdir' ? `${countFolderChildren(entry.id)} 项` : formatSize(entry.size));
  addKv('位置', getEntryPathLabel(entry) || '根目录');
  addKv('存入时间', formatCompactDate(entry.added_at));
  if (entry.last_accessed_at) addKv('最近访问', formatCompactDate(entry.last_accessed_at));
  if (entry.remind_at) addKv('续期提醒', formatCompactDate(entry.remind_at) + (entry.remind_note ? ` (${entry.remind_note})` : ''));
  if (entry.expires_at) addKv('定时自毁', formatCompactDate(entry.expires_at));
  if (entry.content_hash) addKv('SHA-256', entry.content_hash.slice(0, 14) + '…');

  const memoArea = el('textarea', {
    class: 'form-input',
    id: 'inspectorMemoInput',
    style: 'min-height:74px;font-size:12px;line-height:1.5;resize:vertical;margin-bottom:4px;',
    placeholder: '为文件添加自定义备注、合同关键日期或说明（支持全文检索）…',
    value: entry.memo || ''
  });
  memoArea.value = entry.memo || '';

  const saveMemoBtn = el('button', {
    class: 'btn btn-secondary',
    id: 'saveMemoBtn',
    style: 'width:auto;padding:5px 12px;font-size:12px;align-self:flex-end;',
    onclick: async () => {
      try {
        await invoke('set_entry_memo', { id: entry.id, memo: memoArea.value });
        state.entries = await invoke('list_entries');
        showToast('备注已加密保存');
        updateInspectorPane();
      } catch (e) { showError('保存备注失败: ' + e); }
    }
  }, '保存备注');

  const revCount = Array.isArray(entry.revisions) ? entry.revisions.length : 0;
  const actionsWrap = el('div', { style: 'display:flex;flex-wrap:wrap;gap:6px;margin-top:4px;' });
  if (entry.kind !== 'vdir') {
    actionsWrap.appendChild(el('button', {
      class: 'btn btn-outline',
      style: 'width:auto;padding:5px 10px;font-size:12px;',
      onclick: () => previewOrOpenEntry(entry)
    }, '无痕预览'));
    actionsWrap.appendChild(el('button', {
      class: 'btn btn-outline',
      id: 'inspectorRevisionsBtn',
      style: 'width:auto;padding:5px 10px;font-size:12px;',
      onclick: () => showRevisionsModal(entry)
    }, `历史版本 (${revCount})`));
  }
  if (isSupportedImageEntry(entry) || (entry.kind === 'file' && entry.name.toLowerCase().endsWith('.pdf'))) {
    actionsWrap.appendChild(el('button', {
      class: 'btn btn-outline',
      style: 'width:auto;padding:5px 10px;font-size:12px;',
      onclick: () => showWatermarkExportModal(entry)
    }, '加水印导出…'));
  }
  actionsWrap.appendChild(el('button', {
    class: 'btn btn-outline',
    id: 'inspectorReminderBtn',
    style: 'width:auto;padding:5px 10px;font-size:12px;',
    onclick: () => showReminderModal(entry)
  }, '到期提醒…'));

  pane.append(
    thumbBox,
    headerRow,
    kvList,
    el('div', { style: 'font-size:12px;font-weight:600;color:var(--text-secondary);margin-top:4px;' }, '文件备注'),
    memoArea,
    saveMemoBtn,
    actionsWrap
  );
}

function showBatchRenameModal(ids) {
  const targets = ids
    .map(id => state.entries.find(e => e.id === id && !e.is_deleted))
    .filter(Boolean);
  if (targets.length === 0) return;

  const modal = el('div', { class: 'modal', style: 'max-width: 560px; width: 92%;' });
  let mode = 'template';
  const modeSeg = el('div', { class: 'seg-group', style: 'margin-bottom:12px;' });
  const prefixInp = el('input', { class: 'form-input', style: 'flex:1;margin-bottom:0;', placeholder: '前缀（如：报销发票_）', value: '文件_' });
  const suffixInp = el('input', { class: 'form-input', style: 'flex:1;margin-bottom:0;', placeholder: '后缀（可选）', value: '' });
  const findInp = el('input', { class: 'form-input', style: 'flex:1;margin-bottom:0;', placeholder: '查找原文本' });
  const replInp = el('input', { class: 'form-input', style: 'flex:1;margin-bottom:0;', placeholder: '替换为' });
  const startNumInp = el('input', { type: 'number', class: 'form-input', style: 'width:90px;margin-bottom:0;', value: '1', min: '0' });
  const padInp = el('input', { type: 'number', class: 'form-input', style: 'width:80px;margin-bottom:0;', value: '3', min: '1', max: '6' });
  const extSelect = el('select', { class: 'form-input', style: 'width:130px;margin-bottom:0;' }, [
    el('option', { value: 'keep' }, '保留原后缀'),
    el('option', { value: 'lower' }, '后缀全小写'),
    el('option', { value: 'upper' }, '后缀全大写')
  ]);

  const templateRow = el('div', { style: 'display:flex;gap:8px;align-items:center;margin-bottom:8px;flex-wrap:wrap;' }, [
    prefixInp,
    el('span', { style: 'font-size:12px;color:var(--text-secondary);' }, '起始'),
    startNumInp,
    el('span', { style: 'font-size:12px;color:var(--text-secondary);' }, '位数'),
    padInp,
    suffixInp
  ]);
  const replaceRow = el('div', { style: 'display:none;gap:8px;align-items:center;margin-bottom:8px;' }, [findInp, replInp]);
  const previewBox = el('div', { style: 'max-height:175px;overflow-y:auto;border:0.5px solid var(--border);border-radius:8px;padding:8px 10px;background:var(--bg-secondary);font-size:12px;' });
  const errDiv = el('div', { class: 'error-text' });

  const computeNamePreview = (entry, idx) => {
    let stem = entry.name;
    let ext = '';
    if (entry.kind === 'note' && entry.name.endsWith('.note')) {
      stem = entry.name.slice(0, -5);
      ext = '.note';
    } else if (entry.kind !== 'vdir') {
      const dot = entry.name.lastIndexOf('.');
      if (dot > 0) {
        stem = entry.name.slice(0, dot);
        ext = entry.name.slice(dot);
      }
    }
    if (entry.kind !== 'vdir' && ext !== '.note') {
      if (extSelect.value === 'lower') ext = ext.toLowerCase();
      else if (extSelect.value === 'upper') ext = ext.toUpperCase();
    }
    let nextStem = stem;
    if (mode === 'replace') {
      const f = findInp.value;
      nextStem = f ? stem.split(f).join(replInp.value) : stem;
    } else if (mode === 'affix') {
      nextStem = `${prefixInp.value}${stem}${suffixInp.value}`;
    } else {
      const start = Math.max(0, parseInt(startNumInp.value || '1', 10) || 0);
      const pad = Math.min(6, Math.max(1, parseInt(padInp.value || '3', 10) || 3));
      const numStr = String(start + idx).padStart(pad, '0');
      nextStem = `${prefixInp.value}${numStr}${suffixInp.value}`;
    }
    return `${nextStem.replace(/[/\\]/g, '_').trim()}${ext}`;
  };

  const renderPreview = () => {
    previewBox.innerHTML = '';
    targets.slice(0, 30).forEach((e, idx) => {
      const nextName = computeNamePreview(e, idx);
      previewBox.appendChild(el('div', { style: 'display:flex;justify-content:space-between;gap:8px;padding:3px 0;border-bottom:0.5px solid var(--border-light);' }, [
        el('span', { style: 'color:var(--text-secondary);overflow:hidden;text-overflow:ellipsis;white-space:nowrap;max-width:44%;' }, e.name),
        el('span', { style: 'color:var(--text);font-weight:500;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;max-width:52%;' }, nextName)
      ]));
    });
  };

  const modeBtns = [];
  for (const [mKey, mLabel] of [['template', '模板 + 递增编号'], ['affix', '添加前后缀'], ['replace', '查找替换']]) {
    const b = el('button', {
      class: 'seg-btn' + (mode === mKey ? ' active' : ''),
      onclick: () => {
        mode = mKey;
        modeBtns.forEach(x => x.btn.classList.toggle('active', x.key === mode));
        templateRow.style.display = mode === 'replace' ? 'none' : 'flex';
        startNumInp.style.display = mode === 'template' ? '' : 'none';
        padInp.style.display = mode === 'template' ? '' : 'none';
        replaceRow.style.display = mode === 'replace' ? 'flex' : 'none';
        renderPreview();
      }
    }, mLabel);
    modeBtns.push({ key: mKey, btn: b });
    modeSeg.appendChild(b);
  }

  [prefixInp, suffixInp, findInp, replInp, startNumInp, padInp, extSelect].forEach(elNode => {
    elNode.addEventListener('input', renderPreview);
    elNode.addEventListener('change', renderPreview);
  });
  renderPreview();

  const applyBtn = el('button', {
    class: 'btn btn-primary',
    id: 'applyBatchRenameBtn',
    style: 'width:auto;padding:8px 18px;',
    onclick: async () => {
      errDiv.textContent = '';
      try {
        await invoke('batch_rename_entries', {
          ids: targets.map(t => t.id),
          mode,
          prefix: prefixInp.value,
          suffix: suffixInp.value,
          findText: findInp.value,
          replaceText: replInp.value,
          startNumber: Math.max(0, parseInt(startNumInp.value || '1', 10) || 0),
          padWidth: Math.min(6, Math.max(1, parseInt(padInp.value || '3', 10) || 3)),
          extCase: extSelect.value || 'keep'
        });
        state.entries = await invoke('list_entries');
        closeModal();
        showToast(`已完成 ${targets.length} 项批量重命名`);
        render();
      } catch (e) { errDiv.textContent = String(e); }
    }
  }, '应用重命名');

  modal.append(
    modalTitle('规则批量重命名', 'pencil'),
    el('div', { class: 'modal-desc' }, `为已选中的 ${targets.length} 项统一规范命名，若出现重名会自动校验阻止覆盖。`),
    modeSeg,
    templateRow,
    replaceRow,
    el('div', { style: 'display:flex;align-items:center;gap:8px;margin-bottom:10px;font-size:12px;color:var(--text-secondary);' }, ['扩展名处理：', extSelect]),
    previewBox,
    errDiv,
    el('div', { class: 'modal-actions', style: 'margin-top:14px;' }, [
      el('button', { class: 'btn btn-ghost', onclick: closeModal }, '取消'),
      applyBtn
    ])
  );
  showModal(modal);
}

function showWatermarkExportModal(entry) {
  const isPdf = entry.kind === 'file' && entry.name.toLowerCase().endsWith('.pdf');
  const modal = el('div', { class: 'modal', style: 'max-width: 480px; width: 92%;' });
  const textInp = el('input', {
    class: 'form-input',
    id: 'watermarkTextInput',
    value: '仅供办理相关业务使用，他用无效',
    placeholder: '输入防盗用水印文字…'
  });
  let colorMode = 'crimson';
  const colorBtns = [];
  const colorBox = el('div', { style: 'display:flex;gap:8px;margin-bottom:10px;' });
  for (const [cKey, cLabel] of [['crimson', '红色印章风'], ['slate', '深灰水印'], ['white', '半透白字']]) {
    const b = el('button', {
      class: 'filter-chip' + (colorMode === cKey ? ' active' : ''),
      onclick: () => {
        colorMode = cKey;
        colorBtns.forEach(x => x.btn.className = 'filter-chip' + (x.key === colorMode ? ' active' : ''));
      }
    }, cLabel);
    colorBtns.push({ key: cKey, btn: b });
    colorBox.appendChild(b);
  }
  const opacityInp = el('input', { type: 'range', min: '15', max: '80', value: '35', style: 'width:140px;' });
  const opacityLabel = el('span', { style: 'font-size:12px;color:var(--text-secondary);font-variant-numeric:tabular-nums;' }, '35%');
  opacityInp.addEventListener('input', () => { opacityLabel.textContent = `${opacityInp.value}%`; });
  const tiledCb = el('input', { type: 'checkbox' });
  tiledCb.checked = true;
  const pdfPwInp = isPdf
    ? el('input', {
        type: 'password',
        id: 'watermarkPdfPasswordInput',
        class: 'form-input',
        placeholder: '可选：设置导出 PDF 的原生打开密码（留空则不设打开密码）'
      })
    : null;
  const errDiv = el('div', { class: 'error-text' });

  const exportBtn = el('button', {
    class: 'btn btn-primary',
    id: 'confirmWatermarkExportBtn',
    style: 'width:auto;padding:8px 18px;',
    onclick: async () => {
      errDiv.textContent = '';
      const wmText = textInp.value.trim();
      if (!wmText) { errDiv.textContent = '请输入水印文字内容'; return; }
      const stem = entry.name.replace(/\.[^.]+$/, '');
      const defaultName = isPdf ? `${stem}_水印防伪版.pdf` : `${stem}_水印版.jpg`;
      const destPath = await invoke('pick_save_path', { defaultName }).catch(() => null);
      if (!destPath) return;
      try {
        const opacity = (parseInt(opacityInp.value || '35', 10) || 35) / 100;
        if (isPdf) {
          await invoke('export_pdf_with_watermark', {
            id: entry.id,
            destPath,
            text: wmText,
            colorMode,
            opacity,
            tiled: !!tiledCb.checked,
            openPassword: (pdfPwInp && pdfPwInp.value.trim()) ? pdfPwInp.value.trim() : null
          });
          closeModal();
          showToast('已导出防篡改栅格化水印 PDF');
        } else {
          await invoke('export_image_with_watermark', {
            id: entry.id,
            destPath,
            text: wmText,
            colorMode,
            opacity,
            tiled: !!tiledCb.checked
          });
          closeModal();
          showToast('已导出带防盗用水印图片');
        }
      } catch (e) { errDiv.textContent = String(e); }
    }
  }, '选择保存位置并导出…');

  modal.append(
    modalTitle(isPdf ? 'PDF 防篡改栅格化水印导出' : '加防盗用水印导出', 'stamp'),
    el('div', { class: 'modal-desc' }, isPdf
      ? `将「${entry.name}」在内存中逐页渲染为防拆改图像层、铺满斜向水印并合成只读 PDF 导出，彻底防止第三方用 PDF 编辑器去掉水印。`
      : `在内存中为「${entry.name}」叠加斜向防盗用文字水印后导出，完全不修改保险箱内部原件。`),
    textInp,
    colorBox,
    el('div', { style: 'display:flex;align-items:center;gap:10px;margin-bottom:8px;font-size:12.5px;' }, ['透明度：', opacityInp, opacityLabel]),
    el('label', { class: 'form-checkbox' }, [tiledCb, ' 斜向平铺满整页内容（防裁剪涂抹，推荐证件与合同使用）']),
    pdfPwInp,
    errDiv,
    el('div', { class: 'modal-actions', style: 'margin-top:14px;' }, [
      el('button', { class: 'btn btn-ghost', onclick: closeModal }, '取消'),
      exportBtn
    ])
  );
  showModal(modal);
}

function showIdCardCollageModal(imageIds) {
  if (!imageIds || imageIds.length === 0 || imageIds.length > 2) return;
  const modal = el('div', { class: 'modal', id: 'idCardCollageModal', style: 'max-width: 500px; width: 92%;' });
  const wmInp = el('input', {
    class: 'form-input',
    id: 'collageWatermarkInput',
    value: '仅供办理相关业务使用，他用无效',
    placeholder: '可选防盗用水印文字（留空则无水印导出白底 A4 拼图）'
  });
  let outFormat = 'pdf';
  let enhanceMode = 'orig';
  const pdfPwInp = el('input', {
    type: 'password',
    id: 'collagePdfPasswordInput',
    class: 'form-input',
    placeholder: '可选：设置导出 PDF 的原生打开密码（留空不设密码）'
  });
  const fmtPdfBtn = el('button', {
    class: 'seg-btn active',
    id: 'collageFmtPdfBtn',
    onclick: () => { outFormat = 'pdf'; syncFmt(); }
  }, '导出 A4 PDF (.pdf)');
  const fmtJpgBtn = el('button', {
    class: 'seg-btn',
    id: 'collageFmtJpgBtn',
    onclick: () => { outFormat = 'jpg'; syncFmt(); }
  }, '导出高清图片 (.jpg)');
  const syncFmt = () => {
    fmtPdfBtn.classList.toggle('active', outFormat === 'pdf');
    fmtJpgBtn.classList.toggle('active', outFormat === 'jpg');
    pdfPwInp.style.display = outFormat === 'pdf' ? '' : 'none';
  };
  const enhanceBtns = [];
  const enhanceSeg = el('div', { class: 'seg-group', id: 'collageEnhanceSeg', style: 'margin-bottom:10px;' });
  for (const [ek, elbl] of [['orig', '原色照片'], ['bw', '黑白扫描增强'], ['gray', '护眼灰度增强']]) {
    const b = el('button', {
      class: 'seg-btn' + (enhanceMode === ek ? ' active' : ''),
      onclick: () => {
        enhanceMode = ek;
        enhanceBtns.forEach(x => x.btn.classList.toggle('active', x.key === enhanceMode));
      }
    }, elbl);
    enhanceBtns.push({ key: ek, btn: b });
    enhanceSeg.appendChild(b);
  }
  const tiledCb = el('input', { type: 'checkbox' });
  tiledCb.checked = true;
  const errDiv = el('div', { class: 'error-text' });

  const confirmBtn = el('button', {
    id: 'confirmIdCollageBtn',
    class: 'btn btn-primary',
    style: 'width:auto;padding:8px 18px;',
    onclick: async () => {
      errDiv.textContent = '';
      const defaultName = outFormat === 'pdf' ? '身份证件A4复印件.pdf' : '身份证件A4复印件.jpg';
      const destPath = await invoke('pick_save_path', { defaultName }).catch(() => null);
      if (!destPath) return;
      try {
        await invoke('export_id_card_a4_collage', {
          ids: imageIds,
          destPath,
          watermarkText: wmInp.value.trim() || null,
          colorMode: 'crimson',
          opacity: 0.34,
          tiled: !!tiledCb.checked,
          outputFormat: outFormat,
          scanEnhanceMode: enhanceMode === 'orig' ? null : enhanceMode,
          openPassword: (outFormat === 'pdf' && pdfPwInp.value.trim()) ? pdfPwInp.value.trim() : null
        });
        closeModal();
        showToast('已导出标准 A4 证件合版复印件');
      } catch (e) { errDiv.textContent = String(e); }
    }
  }, '选择位置并生成…');

  modal.append(
    modalTitle('证件正反面标准 A4 合版拼图', 'photo'),
    el('div', { class: 'modal-desc' }, `已选中 ${imageIds.length} 张证件照，将自动居中排版到 150 DPI 标准 A4 白底纸面上，支持扫描增强过滤纸面暗影、防盗水印及 PDF 密码保护。`),
    el('div', { class: 'seg-group', style: 'margin-bottom:10px;' }, [fmtPdfBtn, fmtJpgBtn]),
    enhanceSeg,
    wmInp,
    pdfPwInp,
    el('label', { class: 'form-checkbox' }, [tiledCb, ' 斜向平铺全页防盗用文字水印']),
    errDiv,
    el('div', { class: 'modal-actions', style: 'margin-top:14px;' }, [
      el('button', { class: 'btn btn-ghost', onclick: closeModal }, '取消'),
      confirmBtn
    ])
  );
  showModal(modal);
}

function showReminderModal(entry) {
  const modal = el('div', { class: 'modal', id: 'reminderModal', style: 'max-width: 440px; width: 92%;' });
  const pad2 = n => String(n).padStart(2, '0');
  const formatDateValue = ts => {
    const d = new Date(ts);
    return `${d.getFullYear()}-${pad2(d.getMonth() + 1)}-${pad2(d.getDate())}`;
  };
  const defaultTs = entry.remind_at || (Date.now() + 30 * 86400 * 1000);
  const dateInp = el('input', {
    type: 'date',
    id: 'reminderDateInput',
    class: 'form-input',
    value: formatDateValue(defaultTs)
  });
  dateInp.value = formatDateValue(defaultTs);

  const daysSel = el('select', { class: 'form-input', id: 'reminderDaysSelect' }, [
    el('option', { value: '7' }, '提前 7 天提醒'),
    el('option', { value: '15' }, '提前 15 天提醒'),
    el('option', { value: '30' }, '提前 30 天提醒'),
    el('option', { value: '60' }, '提前 60 天提醒'),
    el('option', { value: '90' }, '提前 90 天提醒（适合护照/身份证）')
  ]);
  daysSel.value = String(entry.remind_days_before || 30);

  const noteInp = el('input', {
    class: 'form-input',
    id: 'reminderNoteInput',
    placeholder: '提醒备注（如：身份证换证 / 租房合同续签）',
    value: entry.remind_note || ''
  });
  noteInp.value = entry.remind_note || '';
  const errDiv = el('div', { class: 'error-text' });

  const saveBtn = el('button', {
    id: 'saveReminderBtn',
    class: 'btn btn-primary',
    style: 'width:auto;padding:8px 18px;',
    onclick: async () => {
      errDiv.textContent = '';
      if (!dateInp.value) { errDiv.textContent = '请选择证件或合同的到期日期'; return; }
      const ts = new Date(`${dateInp.value}T09:00:00`).getTime();
      if (!Number.isFinite(ts)) { errDiv.textContent = '日期格式无效'; return; }
      try {
        await invoke('set_entry_reminder', {
          id: entry.id,
          remindAt: ts,
          daysBefore: parseInt(daysSel.value, 10) || 30,
          remindNote: noteInp.value.trim() || null
        });
        state.entries = await invoke('list_entries');
        state.reminderBannerDismissed = false;
        closeModal();
        render();
        showToast('已设置到期续期提醒（仅提醒，绝不删除原件）');
      } catch (e) { errDiv.textContent = String(e); }
    }
  }, '保存提醒');

  const clearBtn = el('button', {
    id: 'clearReminderBtn',
    class: 'btn btn-outline',
    style: 'width:auto;padding:8px 12px;' + (entry.remind_at ? '' : 'display:none;'),
    onclick: async () => {
      try {
        await invoke('set_entry_reminder', { id: entry.id, remindAt: null, daysBefore: null, remindNote: null });
        state.entries = await invoke('list_entries');
        closeModal();
        render();
        showToast('已取消该条目的到期提醒');
      } catch (e) { errDiv.textContent = String(e); }
    }
  }, '清除提醒');

  modal.append(
    modalTitle('设置到期续期提醒', 'bell'),
    el('div', { class: 'modal-desc' }, `为「${entry.name}」设定证件换领、合同续签或保单续期日。与“限时自毁”不同，本功能仅作提醒，绝不会删除您的文件。`),
    dateInp,
    daysSel,
    noteInp,
    errDiv,
    el('div', { class: 'modal-actions', style: 'margin-top:14px;' }, [
      el('button', { class: 'btn btn-ghost', onclick: closeModal }, '取消'),
      clearBtn,
      saveBtn
    ])
  );
  showModal(modal);
}

async function showPasswordHealthModal() {
  const modal = el('div', { class: 'modal', id: 'passwordHealthModal', style: 'max-width: 580px; width: 92%;' }, [
    modalTitle('账号口令安全体检', 'shield'),
    el('div', { style: 'padding:20px 0;text-align:center;color:var(--text-secondary);' }, '正在纯离线分析加密账号卡片的口令强度、复用率与改密周期…'),
    el('div', { class: 'modal-actions' }, [el('button', { class: 'btn btn-ghost', onclick: closeModal }, '关闭')])
  ]);
  showModal(modal);

  try {
    const rep = await invoke('audit_password_health');
    modal.innerHTML = '';
    const summary = el('div', {
      style: 'display:grid;grid-template-columns:repeat(4,1fr);gap:8px;margin-bottom:14px;'
    });
    const mkStat = (label, val, danger = false) => el('div', {
      style: `padding:10px;border-radius:10px;background:var(--bg-secondary);border:0.5px solid var(--border);text-align:center;`
    }, [
      el('div', { style: `font-size:18px;font-weight:700;font-variant-numeric:tabular-nums;color:${danger && val > 0 ? 'var(--danger)' : 'var(--text)'};` }, String(val)),
      el('div', { style: 'font-size:11px;color:var(--text-secondary);margin-top:2px;' }, label)
    ]);
    summary.append(
      mkStat('已扫描卡片', rep.scanned_cards),
      mkStat('弱口令', rep.weak_count, true),
      mkStat('密码复用组', rep.reused_groups, true),
      mkStat('超1年未改', rep.old_count, true)
    );

    const listBox = el('div', { style: 'max-height:280px;overflow-y:auto;border:0.5px solid var(--border);border-radius:10px;padding:6px 10px;' });
    if (!rep.issues || rep.issues.length === 0) {
      listBox.appendChild(el('div', { style: 'padding:24px;text-align:center;color:var(--text-secondary);font-size:13px;' },
        rep.scanned_cards === 0
          ? '库内暂无结构化账号密码卡片（可通过新建隐私卡片或导入浏览器 CSV 添加）'
          : `安全状况良好：${rep.scanned_cards} 张账号卡片均未发现弱口令、重复复用或长期未改密风险`
      ));
    } else {
      rep.issues.forEach(iss => {
        const badgeColor = iss.severity === 'high' ? 'var(--danger)' : '#FF9F0A';
        const row = el('div', {
          style: 'display:flex;align-items:center;gap:10px;padding:8px 4px;border-bottom:0.5px solid var(--border-light);font-size:12.5px;'
        }, [
          el('span', {
            style: `padding:2px 7px;border-radius:6px;font-size:11px;font-weight:600;color:#fff;background:${badgeColor};flex-shrink:0;`
          }, iss.issue_type === 'reused' ? '复用' : (iss.issue_type === 'weak' ? '弱口令' : '陈旧')),
          el('div', { style: 'flex:1;min-width:0;' }, [
            el('div', { style: 'font-weight:600;' }, iss.entry_name),
            el('div', { style: 'font-size:11.5px;color:var(--text-secondary);margin-top:2px;' }, iss.detail)
          ]),
          el('button', {
            class: 'btn btn-outline',
            style: 'width:auto;padding:4px 10px;font-size:11.5px;',
            onclick: () => {
              const target = state.entries.find(e => e.id === iss.entry_id);
              closeModal();
              if (target) openNoteModal(target);
            }
          }, '立即修改')
        ]);
        listBox.appendChild(row);
      });
    }

    modal.append(
      modalTitle('账号口令安全体检（零联网离线扫描）', 'shield'),
      summary,
      listBox,
      el('div', { class: 'modal-actions', style: 'margin-top:14px;' }, [
        el('button', { class: 'btn btn-ghost', onclick: closeModal }, '关闭')
      ])
    );
  } catch (e) {
    modal.innerHTML = '';
    modal.append(
      modalTitle('账号口令安全体检', 'shield'),
      el('div', { class: 'error-text' }, '扫描失败: ' + e),
      el('div', { class: 'modal-actions' }, [el('button', { class: 'btn btn-ghost', onclick: closeModal }, '关闭')])
    );
  }
}

async function showQuickAccessModal() {
  if (state.screen !== 'main') return;
  let qaTimer = null;
  const modal = el('div', { class: 'modal', id: 'quickAccessModal', style: 'max-width: 560px; width: 92%;' }, [
    modalTitle('快速取用账号密码与动态验证码', 'bolt'),
    el('div', { style: 'padding:18px 0;text-align:center;color:var(--text-secondary);' }, '正在加载快速取用卡片…')
  ]);
  showModal(modal);
  state.previewCleanup = () => {
    if (qaTimer) {
      clearInterval(qaTimer);
      qaTimer = null;
    }
  };

  try {
    const cards = await invoke('quick_access_cards');
    if (!$('#quickAccessModal')) return;
    modal.innerHTML = '';
    const searchInp = el('input', {
      id: 'quickAccessInput',
      class: 'form-input',
      style: 'margin-bottom:10px;',
      placeholder: '搜索账号名称、网站、用户名或字段名…'
    });
    const listWrap = el('div', { id: 'quickAccessList', style: 'max-height:360px;overflow-y:auto;padding-right:2px;' });
    let totpUpdaters = [];

    const renderCards = () => {
      listWrap.innerHTML = '';
      totpUpdaters = [];
      const q = searchInp.value.trim().toLowerCase();
      const matched = (Array.isArray(cards) ? cards : []).filter(c => {
        if (!q) return true;
        if ((c.name || '').toLowerCase().includes(q)) return true;
        return Array.isArray(c.fields) && c.fields.some(f => (f.label || '').toLowerCase().includes(q));
      });
      if (matched.length === 0) {
        listWrap.appendChild(el('div', { style: 'padding:24px;text-align:center;color:var(--text-secondary);font-size:12.5px;' }, '未找到匹配的机密便签或账号卡片'));
        return;
      }
      matched.forEach(card => {
        const cardBox = el('div', { class: 'qa-card', 'data-qa-id': card.id });
        const head = el('div', { style: 'display:flex;align-items:center;justify-content:space-between;gap:8px;' }, [
          el('div', { style: 'font-weight:600;font-size:13.5px;display:flex;align-items:center;gap:6px;' }, [
            card.is_starred ? el('span', { html: sfIcon('star', 13, 2), style: 'color:#FF9F0A;display:inline-flex;' }) : null,
            card.name
          ]),
          el('button', {
            class: 'btn btn-ghost',
            style: 'width:auto;padding:2px 8px;font-size:11.5px;',
            onclick: () => {
              const target = state.entries.find(e => e.id === card.id);
              closeModal();
              if (target) openNoteModal(target);
            }
          }, '编辑卡片')
        ]);
        const grid = el('div', { class: 'qa-field-grid' });
        (card.fields || []).forEach(f => {
          const btn = el('button', {
            class: 'qa-field-btn' + (f.is_totp ? ' totp-btn' : ''),
            'data-field-index': String(f.index),
            title: `点击安全复制「${f.label}」（30s 后自动清剪贴板）`,
            onclick: async () => {
              try {
                const copiedLbl = await invoke('copy_quick_access_field', { id: card.id, fieldIndex: f.index, timeoutSecs: 30 });
                startClipboardCountdown(30, copiedLbl || f.label);
              } catch (err) { showError('复制失败: ' + err); }
            }
          }, [
            el('span', { html: sfIcon(f.is_totp ? 'clock' : (f.secret ? 'key' : 'copy'), 12, 1.9), style: 'display:inline-flex;opacity:0.8;' }),
            el('span', { style: 'font-weight:500;' }, f.label),
            el('span', { class: 'qa-field-val', style: 'color:var(--text-secondary);font-family:monospace;font-size:11.5px;' }, f.is_totp ? '计算中…' : f.preview)
          ]);
          grid.appendChild(btn);

          if (f.is_totp) {
            const valEl = btn.querySelector('.qa-field-val');
            const updateTotp = async () => {
              try {
                const res = await invoke('compute_entry_totp', { id: card.id, fieldIndex: f.index });
                if (valEl && res && res.code) {
                  const codeStr = res.code.length === 6 ? `${res.code.slice(0, 3)} ${res.code.slice(3)}` : res.code;
                  valEl.textContent = `${codeStr} (${res.remaining_secs}s)`;
                  valEl.style.color = res.remaining_secs <= 5 ? 'var(--danger)' : 'var(--primary)';
                }
              } catch {}
            };
            totpUpdaters.push(updateTotp);
            updateTotp();
          }
        });
        cardBox.append(head, grid);
        listWrap.appendChild(cardBox);
      });
    };

    searchInp.addEventListener('input', renderCards);
    renderCards();
    qaTimer = setInterval(() => {
      if (!modal.isConnected) {
        clearInterval(qaTimer);
        qaTimer = null;
        return;
      }
      totpUpdaters.forEach(fn => fn());
    }, 1000);

    modal.append(
      modalTitle('快速取用账号密码与动态验证码', 'bolt'),
      el('div', { class: 'modal-desc' }, '敏感口令默认保持掩码保护，点击任意字段即刻后台解密/计算动态码写入防窥剪贴板并在 30 秒后自动清除。'),
      searchInp,
      listWrap,
      el('div', { class: 'modal-actions', style: 'margin-top:12px;' }, [
        el('button', { class: 'btn btn-ghost', onclick: closeModal }, '关闭')
      ])
    );
    setTimeout(() => searchInp.focus(), 20);
  } catch (e) {
    modal.innerHTML = '';
    modal.append(
      modalTitle('快速取用', 'bolt'),
      el('div', { class: 'error-text' }, '加载失败: ' + e),
      el('div', { class: 'modal-actions' }, [el('button', { class: 'btn btn-ghost', onclick: closeModal }, '关闭')])
    );
  }
}

function showShamirShardsModal() {
  const modal = el('div', { class: 'modal', id: 'shamirShardsModal', style: 'max-width: 540px; width: 92%;' });
  let threshold = 2;
  let total = 3;
  const p23Btn = el('button', {
    class: 'seg-btn active',
    id: 'shardPreset23Btn',
    onclick: () => { threshold = 2; total = 3; syncPreset(); }
  }, '2-of-3（日常/家庭推荐）');
  const p35Btn = el('button', {
    class: 'seg-btn',
    id: 'shardPreset35Btn',
    onclick: () => { threshold = 3; total = 5; syncPreset(); }
  }, '3-of-5（高安全托管）');
  const syncPreset = () => {
    p23Btn.classList.toggle('active', threshold === 2 && total === 3);
    p35Btn.classList.toggle('active', threshold === 3 && total === 5);
  };
  const resultBox = el('div', { id: 'shamirShardsResult', style: 'margin-top:12px;' });
  const errDiv = el('div', { class: 'error-text' });

  const genBtn = el('button', {
    id: 'generateShardsBtn',
    class: 'btn btn-primary',
    style: 'width:auto;padding:8px 18px;',
    onclick: async () => {
      errDiv.textContent = '';
      try {
        const res = await invoke('generate_recovery_shards', { threshold, total });
        resultBox.innerHTML = '';
        resultBox.appendChild(el('div', { style: 'font-size:12px;color:var(--text-secondary);margin-bottom:8px;' },
          `已生成 ${res.shards.length} 份密钥分片（凑齐任意 ${res.threshold} 份即可恢复主密码，单独 1 份无法解密任何内容）：`
        ));
        res.shards.forEach((shardStr, idx) => {
          const row = el('div', { class: 'shard-box' }, [
            el('span', { style: 'font-size:11.5px;font-weight:600;color:var(--primary);flex-shrink:0;' }, `#${idx + 1}`),
            el('div', { class: 'shard-code' }, shardStr),
            el('button', {
              class: 'btn btn-outline',
              style: 'width:auto;padding:4px 10px;font-size:11.5px;',
              onclick: () => copySensitiveWithNotice(shardStr, `第 ${idx + 1} 号恢复分片`)
            }, '复制分片')
          ]);
          resultBox.appendChild(row);
        });
      } catch (e) { errDiv.textContent = String(e); }
    }
  }, '立即生成门限恢复分片');

  modal.append(
    modalTitle('Shamir 密钥门限分片备份', 'key'),
    el('div', { class: 'modal-desc' }, '采用 GF(2^8) Shamir 门限秘密共享将主密钥拆分为多份分片。您可以分散存放在 U 盘、银行卡盒、可信亲友处，彻底消除“单份恢复码丢失或被盗”的风险。'),
    el('div', { class: 'seg-group', style: 'margin-bottom:10px;' }, [p23Btn, p35Btn]),
    genBtn,
    resultBox,
    errDiv,
    el('div', { class: 'modal-actions', style: 'margin-top:14px;' }, [
      el('button', { class: 'btn btn-ghost', onclick: closeModal }, '关闭')
    ])
  );
  showModal(modal);
}

function showBatchPdfExportModal(imageIds) {
  if (!imageIds || imageIds.length === 0) return;
  const modal = el('div', { class: 'modal', style: 'max-width: 500px; width: 92%;' });
  const mergeCb = el('input', { type: 'checkbox' });
  mergeCb.checked = imageIds.length >= 2;
  const wmInp = el('input', {
    class: 'form-input',
    id: 'pdfWatermarkInput',
    placeholder: '可选防盗用水印文字（留空则无水印直接导出原图 PDF）'
  });
  const errDiv = el('div', { class: 'error-text' });

  const exportBtn = el('button', {
    class: 'btn btn-primary',
    id: 'confirmPdfExportBtn',
    style: 'width:auto;padding:8px 18px;',
    onclick: async () => {
      errDiv.textContent = '';
      const destPath = await invoke('pick_save_path', { defaultName: `证件合集_${imageIds.length}图.pdf` }).catch(() => null);
      if (!destPath) return;
      try {
        await invoke('export_images_as_pdf', {
          ids: imageIds,
          destPath,
          watermarkText: wmInp.value.trim() || null,
          colorMode: 'crimson',
          opacity: 0.32,
          tiledWatermark: true,
          mergeTwoPerPage: !!mergeCb.checked
        });
        closeModal();
        showToast(`已将 ${imageIds.length} 张图片合成 PDF 导出`);
      } catch (e) { errDiv.textContent = String(e); }
    }
  }, '生成并导出 PDF…');

  modal.append(
    modalTitle('多图拼版与水印合成 PDF', 'doc'),
    el('div', { class: 'modal-desc' }, `已选中 ${imageIds.length} 张图片，可纯内存合成为 A4 排版 PDF 并支持同时叠加防盗用水印。`),
    wmInp,
    el('label', { class: 'form-checkbox' }, [mergeCb, ' 每页上下拼合 2 张图片（推荐身份证正反面同页打印提交）']),
    errDiv,
    el('div', { class: 'modal-actions', style: 'margin-top:14px;' }, [
      el('button', { class: 'btn btn-ghost', onclick: closeModal }, '取消'),
      exportBtn
    ])
  );
  showModal(modal);
}

// ===== 5 大高价值实用与会话效率能力工具集 =====
function isTextPreviewableEntry(entry) {
  if (!entry || entry.kind !== 'file' || !entry.name) return false;
  const ext = entry.name.split('.').pop().toLowerCase();
  return ['txt', 'md', 'markdown', 'json', 'csv', 'tsv', 'log', 'yaml', 'yml', 'toml', 'ini', 'conf', 'xml', 'html', 'js', 'ts', 'py', 'rs', 'sh', 'sql'].includes(ext);
}

function applyShiftRangeSelection(targetId) {
  const list = state.filteredEntries || [];
  const aIdx = list.findIndex(e => e.id === state.lastAnchorId);
  const bIdx = list.findIndex(e => e.id === targetId);
  if (aIdx === -1 || bIdx === -1) return false;
  const [lo, hi] = aIdx <= bIdx ? [aIdx, bIdx] : [bIdx, aIdx];
  state.multiSelectMode = true;
  for (let i = lo; i <= hi; i++) {
    state.selectedIds.add(list[i].id);
  }
  render();
  return true;
}

function bindMarqueeSelection(container) {
  if (!container || container.dataset.marqueeBound) return;
  container.dataset.marqueeBound = '1';
  container.addEventListener('mousedown', e => {
    if (e.button !== 0 || state.screen !== 'main' || state.modalOpen) return;
    if (e.target && typeof e.target.closest === 'function') {
      if (e.target.closest('.file-item, .grid-card, button, input, .empty-state, .no-results')) return;
    }
    const startX = typeof e.clientX === 'number' ? e.clientX : 0;
    const startY = typeof e.clientY === 'number' ? e.clientY : 0;
    const additive = !!(e.shiftKey || e.metaKey || e.ctrlKey);
    const baseSelection = additive ? new Set(state.selectedIds) : new Set();
    let active = false;
    let rectEl = null;

    const rectsIntersect = (r1, r2) => !(r2.right < r1.left || r2.left > r1.right || r2.bottom < r1.top || r2.top > r1.bottom);

    const onMove = ev => {
      const cx = typeof ev.clientX === 'number' ? ev.clientX : startX;
      const cy = typeof ev.clientY === 'number' ? ev.clientY : startY;
      const dx = cx - startX;
      const dy = cy - startY;
      if (!active && Math.hypot(dx, dy) < 5) return;
      if (!active) {
        active = true;
        state.multiSelectMode = true;
        rectEl = el('div', { class: 'marquee-rect', id: 'marqueeRect' });
        document.body.appendChild(rectEl);
      }
      const left = Math.min(startX, cx);
      const top = Math.min(startY, cy);
      const width = Math.abs(dx);
      const height = Math.abs(dy);
      rectEl.style.left = `${left}px`;
      rectEl.style.top = `${top}px`;
      rectEl.style.width = `${width}px`;
      rectEl.style.height = `${height}px`;
      const box = { left, top, right: left + width, bottom: top + height };

      state.selectedIds = new Set(baseSelection);
      const nodes = container.querySelectorAll('.file-item, .grid-card');
      nodes.forEach(node => {
        const nid = node.dataset ? node.dataset.id : node.getAttribute('data-id');
        if (!nid) return;
        const nr = typeof node.getBoundingClientRect === 'function' ? node.getBoundingClientRect() : null;
        const hit = nr ? rectsIntersect(box, nr) : true;
        if (hit) state.selectedIds.add(nid);
        node.classList.toggle('selected', state.selectedIds.has(nid));
      });
      updateCountLabel();
    };

    const onUp = () => {
      document.removeEventListener('mousemove', onMove);
      document.removeEventListener('mouseup', onUp);
      if (rectEl && rectEl.parentNode) rectEl.remove();
      if (active) {
        render();
      }
    };

    document.addEventListener('mousemove', onMove);
    document.addEventListener('mouseup', onUp);
  });
}

function printInMemoryContent({ title, kind, imgSrc = '', text = '' }) {
  const stage = $('#printStage');
  if (!stage) {
    showError('打印舞台容器未就绪');
    return;
  }
  stage.innerHTML = '';
  const heading = el('div', {
    style: 'font-size:13pt;font-weight:600;margin-bottom:10px;border-bottom:1px solid #ddd;padding-bottom:6px;'
  }, title || 'FileLocker 安全打印');
  stage.appendChild(heading);
  if (kind === 'image' && imgSrc) {
    stage.appendChild(el('img', { src: imgSrc, alt: title || 'print image' }));
  } else {
    stage.appendChild(el('pre', {}, String(text || '')));
  }
  const cleanupPrint = () => { stage.innerHTML = ''; };
  if (typeof window !== 'undefined' && typeof window.addEventListener === 'function') {
    window.addEventListener('afterprint', cleanupPrint, { once: true });
  }
  setTimeout(cleanupPrint, 3000);
  if (typeof window !== 'undefined' && typeof window.print === 'function') {
    window.print();
    showToast('已拉起纯内存安全打印（零临时明文落盘）');
  } else {
    showToast('已准备内存打印内容（当前运行环境无打印驱动）');
  }
}

async function autoTagAction(targetIds = null) {
  try {
    const res = await invoke('auto_tag_entries', { ids: targetIds });
    state.entries = await invoke('list_entries');
    if (res && res.updated_count > 0) {
      showToast(`已自动为 ${res.updated_count} 项资产匹配补全 ${res.assigned_tags} 个分类标签`);
    } else {
      showToast('全部已有可匹配资产均已完成智能标签分类');
    }
    if (state.screen === 'main') render();
  } catch (e) {
    showError('自动打标失败: ' + e);
  }
}

function showSessionPinModal() {
  const modal = el('div', { class: 'modal', id: 'sessionPinModal', style: 'max-width: 440px; width: 92%;' });
  const pin1 = el('input', {
    type: 'password',
    id: 'sessionPinInput',
    class: 'form-input',
    maxlength: '12',
    inputmode: 'numeric',
    placeholder: '设置 4~12 位纯数字快捷 PIN（如 6 位数字）'
  });
  const pin2 = el('input', {
    type: 'password',
    id: 'sessionPinConfirmInput',
    class: 'form-input',
    maxlength: '12',
    inputmode: 'numeric',
    placeholder: '再次输入确认数字 PIN'
  });
  const errDiv = el('div', { class: 'error-text' });

  const saveBtn = el('button', {
    id: 'saveSessionPinBtn',
    class: 'btn btn-primary',
    style: 'width:auto;padding:8px 18px;',
    onclick: async () => {
      errDiv.textContent = '';
      const p1 = (pin1.value || '').trim();
      const p2 = (pin2.value || '').trim();
      if (!/^\d{4,12}$/.test(p1)) {
        errDiv.textContent = '快捷 PIN 必须为 4 至 12 位纯数字';
        return;
      }
      if (p1 !== p2) {
        errDiv.textContent = '两次输入的数字 PIN 不一致';
        return;
      }
      try {
        await invoke('set_session_pin', { pin: p1 });
        state.hasSessionPin = true;
        closeModal();
        showToast('已开启会话快捷数字 PIN（仅驻留物理内存，退防或 3 次输错即毁）');
      } catch (e) {
        errDiv.textContent = String(e);
      }
    }
  }, '开启会话 PIN');

  const clearBtn = state.hasSessionPin
    ? el('button', {
        id: 'clearSessionPinBtn',
        class: 'btn btn-outline',
        style: 'width:auto;padding:8px 14px;color:var(--danger);',
        onclick: async () => {
          try {
            await invoke('clear_session_pin');
            state.hasSessionPin = false;
            closeModal();
            showToast('已从内存清除当前会话快捷 PIN');
          } catch (e) {
            errDiv.textContent = String(e);
          }
        }
      }, '立即清除内存 PIN')
    : null;

  modal.append(
    modalTitle('会话快捷数字 PIN 解锁', 'key'),
    el('div', { class: 'modal-desc' }, '开启后，在当前应用未退出的同一工作会话内重新锁定时，可凭 4~12 位数字 PIN 秒级解锁，彻底免除钥匙串授权弹窗打扰。PIN 绝不写入硬盘，且连续输错 3 次、紧急锁屏 (⌘⇧L) 或退出程序后立即清零。'),
    pin1,
    pin2,
    errDiv,
    el('div', { class: 'modal-actions', style: 'margin-top:14px;' }, [
      clearBtn,
      el('button', { class: 'btn btn-ghost', onclick: closeModal }, '取消'),
      saveBtn
    ].filter(Boolean))
  );
  showModal(modal);
  setTimeout(() => pin1.focus(), 50);
}

async function showPdfSplitModal(entry) {
  const modal = el('div', { class: 'modal', id: 'pdfSplitModal', style: 'max-width: 480px; width: 92%;' });
  const pageCountBadge = el('span', { class: 'binder-badge', id: 'pdfTotalPagesBadge' }, '正在解析总页数…');
  const rangeInp = el('input', {
    class: 'form-input',
    id: 'pdfSplitRangeInput',
    value: '1',
    placeholder: '输入提取页码（例如：1, 3-5, 8 或 all）'
  });
  const wmInp = el('input', {
    class: 'form-input',
    id: 'pdfSplitWmInput',
    placeholder: '可选：顺便叠加全页斜纹水印（留空则无损直出原始矢量页）'
  });
  const pwInp = el('input', {
    type: 'password',
    class: 'form-input',
    id: 'splitPdfPasswordInput',
    placeholder: '可选：设置导出 PDF 的原生打开密码（留空则不加密）'
  });
  const errDiv = el('div', { class: 'error-text' });

  const quickRow = el('div', { style: 'display:flex;gap:6px;flex-wrap:wrap;margin-bottom:10px;' }, [
    el('button', { class: 'filter-chip', onclick: () => { rangeInp.value = '1'; } }, '仅第 1 页'),
    el('button', { class: 'filter-chip', onclick: () => { rangeInp.value = '1-2'; } }, '前 2 页'),
    el('button', { class: 'filter-chip', onclick: () => { rangeInp.value = 'all'; } }, '全部页面（加密导出）')
  ]);

  const exportBtn = el('button', {
    id: 'confirmPdfSplitBtn',
    class: 'btn btn-primary',
    style: 'width:auto;padding:8px 18px;',
    onclick: async () => {
      errDiv.textContent = '';
      const spec = rangeInp.value.trim();
      if (!spec) { errDiv.textContent = '请输入需要提取的页码范围'; return; }
      const stem = entry.name.replace(/\.pdf$/i, '');
      const destPath = await invoke('pick_save_path', { defaultName: `${stem}_第${spec.replace(/[, ]+/g, '_')}页.pdf` }).catch(() => null);
      if (!destPath) return;
      try {
        await invoke('export_pdf_page_range', {
          id: entry.id,
          destPath,
          pageSpec: spec,
          watermarkText: wmInp.value.trim() || null,
          colorMode: 'crimson',
          opacity: 0.32,
          tiled: true,
          openPassword: pwInp.value.trim() || null
        });
        closeModal();
        showToast('已按页码拆分导出新 PDF 文档');
      } catch (e) {
        errDiv.textContent = String(e);
      }
    }
  }, '拆分并导出 PDF…');

  modal.append(
    modalTitle('PDF 按页拆分与原生密码加密', 'scissors'),
    el('div', { style: 'display:flex;align-items:center;justify-content:space-between;gap:8px;margin-bottom:8px;font-size:12.5px;color:var(--text-secondary);' }, [
      el('span', { style: 'overflow:hidden;text-overflow:ellipsis;white-space:nowrap;' }, entry.name),
      pageCountBadge
    ]),
    rangeInp,
    quickRow,
    wmInp,
    pwInp,
    errDiv,
    el('div', { class: 'modal-actions', style: 'margin-top:14px;' }, [
      el('button', { class: 'btn btn-ghost', onclick: closeModal }, '取消'),
      exportBtn
    ])
  );
  showModal(modal);
  try {
    const pages = await invoke('get_pdf_page_count', { id: entry.id });
    pageCountBadge.textContent = `共 ${pages} 页`;
  } catch (e) {
    pageCountBadge.textContent = '页数读取失败';
  }
}

function showMixedPdfBinderModal(ids) {
  const ordered = ids
    .map(id => state.entries.find(e => e.id === id && !e.is_deleted))
    .filter(Boolean);
  if (ordered.length === 0) return;

  const modal = el('div', { class: 'modal', id: 'mixedPdfBinderModal', style: 'max-width: 540px; width: 92%;' });
  const listEl = el('div', { class: 'binder-list', id: 'binderOrderList' });
  const wmInp = el('input', {
    class: 'form-input',
    id: 'binderWatermarkInput',
    placeholder: '可选防盗用水印文字（留空则无水印直合并 PDF + 图片页面）'
  });
  const pwInp = el('input', {
    type: 'password',
    class: 'form-input',
    id: 'binderPdfPasswordInput',
    placeholder: '可选：设置导出合订 PDF 的原生打开密码（留空则不设密码）'
  });
  const tiledCb = el('input', { type: 'checkbox' });
  tiledCb.checked = true;
  const errDiv = el('div', { class: 'error-text' });

  const renderRows = () => {
    listEl.innerHTML = '';
    ordered.forEach((item, idx) => {
      const isPdf = item.name.toLowerCase().endsWith('.pdf');
      const upBtn = el('button', {
        class: 'btn btn-ghost',
        style: 'padding:2px 7px;font-size:12px;',
        disabled: idx === 0,
        onclick: () => {
          if (idx === 0) return;
          const tmp = ordered[idx - 1];
          ordered[idx - 1] = ordered[idx];
          ordered[idx] = tmp;
          renderRows();
        }
      }, '↑');
      const downBtn = el('button', {
        class: 'btn btn-ghost',
        style: 'padding:2px 7px;font-size:12px;',
        disabled: idx === ordered.length - 1,
        onclick: () => {
          if (idx >= ordered.length - 1) return;
          const tmp = ordered[idx + 1];
          ordered[idx + 1] = ordered[idx];
          ordered[idx] = tmp;
          renderRows();
        }
      }, '↓');
      listEl.appendChild(el('div', { class: 'binder-row', 'data-id': item.id }, [
        el('span', { style: 'width:20px;color:var(--text-secondary);font-variant-numeric:tabular-nums;' }, `${idx + 1}.`),
        el('span', { class: 'binder-badge' }, isPdf ? 'PDF' : 'IMG'),
        el('span', { style: 'flex:1;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;', title: item.name }, item.name),
        upBtn,
        downBtn
      ]));
    });
  };
  renderRows();

  const exportBtn = el('button', {
    id: 'confirmMixedBinderBtn',
    class: 'btn btn-primary',
    style: 'width:auto;padding:8px 18px;',
    onclick: async () => {
      errDiv.textContent = '';
      const destPath = await invoke('pick_save_path', { defaultName: `材料合订本_${ordered.length}份.pdf` }).catch(() => null);
      if (!destPath) return;
      try {
        await invoke('export_mixed_binder_pdf', {
          ids: ordered.map(x => x.id),
          destPath,
          watermarkText: wmInp.value.trim() || null,
          colorMode: 'crimson',
          opacity: 0.34,
          tiled: !!tiledCb.checked,
          openPassword: pwInp.value.trim() || null
        });
        closeModal();
        showToast(`已将 ${ordered.length} 份 PDF/图片资产混排合订导出为 PDF`);
      } catch (e) {
        errDiv.textContent = String(e);
      }
    }
  }, '生成合订 PDF…');

  modal.append(
    modalTitle('混合 PDF 与图片材料合订导出', 'layers'),
    el('div', { class: 'modal-desc' }, '调整以下文档与证件照片的合并顺序（支持求职履历、学历报告、合同学历及身份证照片一站式合订），并支持叠防水印及设置原生 PDF 打开密码。'),
    listEl,
    wmInp,
    pwInp,
    el('label', { class: 'form-checkbox' }, [tiledCb, ' 斜向平铺全页防盗用文字水印（输入水印文字时生效）']),
    errDiv,
    el('div', { class: 'modal-actions', style: 'margin-top:14px;' }, [
      el('button', { class: 'btn btn-ghost', onclick: closeModal }, '取消'),
      exportBtn
    ])
  );
  showModal(modal);
}

async function showScanEnhanceModal(entry, initialMode = 'bw') {
  let mode = initialMode === 'gray' ? 'gray' : 'bw';
  const modal = el('div', { class: 'modal', id: 'scanEnhanceModal', style: 'max-width: 560px; width: 92%;' });
  const imgEl = el('img', {
    id: 'scanEnhancePreviewImg',
    style: 'max-width:100%;max-height:240px;object-fit:contain;border-radius:6px;display:block;margin:0 auto;'
  });
  const previewWrap = el('div', {
    style: 'min-height:140px;background:var(--bg-secondary);border:0.5px solid var(--border);border-radius:10px;padding:10px;display:flex;align-items:center;justify-content:center;margin-bottom:10px;'
  }, [imgEl]);
  const bwBtn = el('button', {
    id: 'scanModeBwBtn',
    class: 'seg-btn' + (mode === 'bw' ? ' active' : ''),
    onclick: () => { mode = 'bw'; loadPreview(); }
  }, '黑白扫描文档');
  const grayBtn = el('button', {
    id: 'scanModeGrayBtn',
    class: 'seg-btn' + (mode === 'gray' ? ' active' : ''),
    onclick: () => { mode = 'gray'; loadPreview(); }
  }, '护眼灰度增强');
  const wmInp = el('input', {
    class: 'form-input',
    id: 'scanEnhanceWmInput',
    placeholder: '可选：叠加斜纹防盗水印后再导出'
  });
  const errDiv = el('div', { class: 'error-text' });

  const loadPreview = async () => {
    bwBtn.classList.toggle('active', mode === 'bw');
    grayBtn.classList.toggle('active', mode === 'gray');
    errDiv.textContent = '';
    try {
      const dataUrl = await invoke('preview_enhanced_scan_image', { id: entry.id, mode });
      imgEl.src = dataUrl;
    } catch (e) {
      errDiv.textContent = String(e);
    }
  };

  const exportBtn = el('button', {
    id: 'confirmScanEnhanceExportBtn',
    class: 'btn btn-primary',
    style: 'width:auto;padding:8px 18px;',
    onclick: async () => {
      errDiv.textContent = '';
      const stem = entry.name.replace(/\.[^.]+$/, '');
      const destPath = await invoke('pick_save_path', { defaultName: `${stem}_扫描件_${mode}.jpg` }).catch(() => null);
      if (!destPath) return;
      try {
        await invoke('export_enhanced_scan_image', {
          id: entry.id,
          destPath,
          mode,
          watermarkText: wmInp.value.trim() || null,
          colorMode: 'crimson',
          opacity: 0.34,
          tiled: true
        });
        closeModal();
        showToast('已导出清晰化扫描增强图片');
      } catch (e) {
        errDiv.textContent = String(e);
      }
    }
  }, '导出扫描增强件…');

  modal.append(
    modalTitle('拍照文档扫描件清晰化增强', 'sparkles'),
    el('div', { class: 'modal-desc' }, '纯离线局部光照漂白与文字对比度增强，自动拉白暗黄纸面阴影并锐化文字边缘（绝不修改库内原件）。'),
    el('div', { class: 'seg-group', style: 'margin-bottom:10px;' }, [bwBtn, grayBtn]),
    previewWrap,
    wmInp,
    errDiv,
    el('div', { class: 'modal-actions', style: 'margin-top:14px;' }, [
      el('button', { class: 'btn btn-ghost', onclick: closeModal }, '取消'),
      exportBtn
    ])
  );
  showModal(modal);
  loadPreview();
}

async function detectQrFromEntryAction(entry) {
  const modal = el('div', { class: 'modal', id: 'qrDetectModal', style: 'max-width: 480px; width: 92%;' }, [
    modalTitle('离线二维码识别', 'qr'),
    el('div', { style: 'padding:18px 0;text-align:center;color:var(--text-secondary);font-size:13px;' }, '正在内存图像中离线扫描二维码（零联网）…')
  ]);
  showModal(modal);
  try {
    const codes = await invoke('detect_entry_qr_codes', { id: entry.id });
    modal.innerHTML = '';
    if (!codes || codes.length === 0) {
      modal.append(
        modalTitle('未发现二维码', 'qr'),
        el('div', { class: 'modal-desc' }, `未在「${entry.name}」中识别到清晰可解析的二维码图形。`),
        el('div', { class: 'modal-actions' }, [el('button', { class: 'btn btn-primary', style: 'width:auto;', onclick: closeModal }, '关闭')])
      );
      return;
    }
    const listBox = el('div', { style: 'max-height:240px;overflow-y:auto;' });
    codes.forEach((val, idx) => {
      listBox.appendChild(el('div', { class: 'shard-box' }, [
        el('div', { class: 'shard-code' }, val),
        el('button', {
          class: 'btn btn-secondary',
          style: 'width:auto;padding:5px 10px;font-size:12px;flex-shrink:0;',
          onclick: () => copySensitiveWithNotice(val, codes.length > 1 ? `二维码 #${idx + 1}` : '二维码内容')
        }, '安全复制')
      ]));
    });
    modal.append(
      modalTitle(`识别到 ${codes.length} 个二维码`, 'qr'),
      el('div', { class: 'modal-desc' }, '点击右侧按钮即可通过 30 秒自动清空剪贴板安全复制。'),
      listBox,
      el('div', { class: 'modal-actions', style: 'margin-top:12px;' }, [
        el('button', { class: 'btn btn-ghost', onclick: closeModal }, '关闭')
      ])
    );
  } catch (e) {
    modal.innerHTML = '';
    modal.append(
      modalTitle('识别失败', 'qr'),
      el('div', { class: 'error-text' }, String(e)),
      el('div', { class: 'modal-actions' }, [el('button', { class: 'btn btn-ghost', onclick: closeModal }, '关闭')])
    );
  }
}

async function showQrGenerateModal({ entry = null, text = null } = {}) {
  const modal = el('div', { class: 'modal', id: 'qrGenerateModal', style: 'max-width: 440px; width: 92%;' }, [
    modalTitle('离线二维码生成', 'qr'),
    el('div', { style: 'padding:18px 0;text-align:center;color:var(--text-secondary);font-size:13px;' }, '正在本地内存生成高清二维码…')
  ]);
  showModal(modal);
  try {
    const dataUrl = await invoke('generate_entry_qr_code', {
      id: text ? null : (entry ? entry.id : null),
      text: text || null
    });
    modal.innerHTML = '';
    const imgEl = el('img', { id: 'generatedQrImg', src: dataUrl, alt: '离线加密二维码' });
    const titleStr = entry ? entry.name.replace(/\.note$/, '') : '机密文本二维码';
    modal.append(
      modalTitle('纯离线二维码分享', 'qr'),
      el('div', { class: 'modal-desc' }, `以下二维码仅在本机内存渲染生成，绝不上传第三方服务器。使用同一设备或手机离线相机即可扫码取用「${titleStr}」。`),
      el('div', { class: 'qr-preview-box' }, [imgEl]),
      el('div', { class: 'modal-actions', style: 'margin-top:12px;' }, [
        el('button', { class: 'btn btn-ghost', onclick: closeModal }, '关闭')
      ])
    );
  } catch (e) {
    modal.innerHTML = '';
    modal.append(
      modalTitle('二维码生成失败', 'qr'),
      el('div', { class: 'error-text' }, String(e)),
      el('div', { class: 'modal-actions' }, [el('button', { class: 'btn btn-ghost', onclick: closeModal }, '关闭')])
    );
  }
}

async function showRevisionsModal(entry) {
  const modal = el('div', { class: 'modal', style: 'max-width: 520px; width: 92%;' }, [
    modalTitle('历史版本快照', 'history'),
    el('div', { style: 'padding:16px 0;color:var(--text-secondary);text-align:center;' }, '正在读取历史加密版本…')
  ]);
  showModal(modal);

  try {
    const revs = await invoke('list_entry_revisions', { id: entry.id });
    modal.innerHTML = '';
    const listBox = el('div', { style: 'max-height:280px;overflow-y:auto;border:0.5px solid var(--border);border-radius:8px;padding:6px 10px;' });
    if (!revs || revs.length === 0) {
      listBox.appendChild(el('div', { style: 'padding:24px;text-align:center;color:var(--text-secondary);font-size:12.5px;' }, '暂无历史快照（每次修改保存便签或原地编辑同步前会自动保留最近 5 版快照）'));
    } else {
      revs.forEach((rev, idx) => {
        const restoreBtn = el('button', {
          class: 'btn btn-secondary',
          style: 'width:auto;padding:4px 10px;font-size:11.5px;',
          onclick: async () => {
            try {
              await invoke('restore_entry_revision', { id: entry.id, revId: rev.rev_id });
              state.entries = await invoke('list_entries');
              closeModal();
              showToast('已回滚至所选历史版本（原版本已自动备存）');
              render();
            } catch (err) { showError('恢复失败: ' + err); }
          }
        }, '恢复此版');
        const delBtn = el('button', {
          class: 'btn btn-ghost',
          style: 'width:auto;padding:4px 8px;font-size:11.5px;color:var(--danger);',
          onclick: async () => {
            try {
              await invoke('delete_entry_revision', { id: entry.id, revId: rev.rev_id });
              state.entries = await invoke('list_entries');
              showRevisionsModal(state.entries.find(x => x.id === entry.id) || entry);
            } catch (err) { showError('删除快照失败: ' + err); }
          }
        }, '删除');
        listBox.appendChild(el('div', { style: 'display:flex;align-items:center;justify-content:space-between;gap:10px;padding:8px 0;border-bottom:0.5px solid var(--border-light);font-size:12.5px;' }, [
          el('div', {}, [
            el('div', { style: 'font-weight:500;' }, `版本 #${revs.length - idx} · ${formatDate(rev.saved_at)}`),
            el('div', { style: 'font-size:11.5px;color:var(--text-secondary);' }, `${formatSize(rev.size)}${rev.note ? ' · ' + rev.note : ''}`)
          ]),
          el('div', { style: 'display:flex;gap:6px;' }, [restoreBtn, delBtn])
        ]));
      });
    }
    modal.append(
      modalTitle('历史版本快照', 'history'),
      el('div', { class: 'modal-desc' }, `为「${entry.name.replace(/\.note$/, '')}」保留的最近加密修订历史，回滚前会自动保留当前版本以免丢失。`),
      listBox,
      el('div', { class: 'modal-actions', style: 'margin-top:14px;' }, [
        el('button', { class: 'btn btn-ghost', onclick: closeModal }, '关闭')
      ])
    );
  } catch (e) {
    modal.innerHTML = '';
    modal.append(
      modalTitle('历史版本快照', 'history'),
      el('div', { class: 'error-text' }, '读取失败: ' + e),
      el('div', { class: 'modal-actions' }, [el('button', { class: 'btn btn-ghost', onclick: closeModal }, '关闭')])
    );
  }
}

async function rebuildSearchIndexAction() {
  const modal = el('div', { class: 'modal', style: 'max-width: 440px; width: 90%;' }, [
    modalTitle('构建全文与离线 OCR 索引', 'search'),
    el('div', { style: 'padding:18px 0;text-align:center;color:var(--text-secondary);font-size:13px;' }, '正在纯离线解密提取文本与识别图片文字（全程 0 联网、结果加密存盘）…')
  ]);
  showModal(modal);
  try {
    const res = await invoke('rebuild_search_index');
    state.entries = await invoke('list_entries');
    modal.innerHTML = '';
    modal.append(
      modalTitle('索引构建完成', 'check-circle'),
      el('div', { class: 'modal-desc' }, `本次共扫描 ${res.processed} 项历史条目，新增可用文本/OCR 索引 ${res.updated} 项，跳过已有索引或超限文件 ${res.skipped} 项。现在可直接在顶部搜索框搜索文档与图片中的文字。`),
      el('div', { class: 'modal-actions' }, [
        el('button', { class: 'btn btn-primary', style: 'width:auto;padding:8px 18px;', onclick: () => { closeModal(); render(); } }, '完成')
      ])
    );
  } catch (e) {
    modal.innerHTML = '';
    modal.append(
      modalTitle('构建索引失败', 'search'),
      el('div', { class: 'error-text' }, String(e)),
      el('div', { class: 'modal-actions' }, [el('button', { class: 'btn btn-ghost', onclick: closeModal }, '关闭')])
    );
  }
}

async function importFromClipboardAction() {
  try {
    const res = await invoke('import_from_clipboard', { parentId: state.currentFolderId || null });
    state.entries = await invoke('list_entries');
    const kindLabel = res.kind === 'image' ? '剪贴板图片' : '剪贴板文本便签';
    showToast(`已将${kindLabel}「${res.entry.name.replace(/\.note$/, '')}」加密存入`);
    if (state.screen === 'main') render();
  } catch (e) {
    showError('剪贴板导入失败: ' + e);
  }
}

async function initTrayActionListeners() {
  try {
    await listen('tray-quick-note', () => {
      if (state.screen === 'main') {
        openNoteModal();
      } else {
        state.pendingTrayAction = 'quick-note';
        showToast('请先解锁保险箱，随后将自动打开新建便签');
      }
    });
    await listen('tray-quick-access', () => {
      if (state.screen === 'main') {
        showQuickAccessModal();
      } else {
        state.pendingTrayAction = 'quick-access';
        showToast('请先解锁保险箱，随后将打开快速取用面板');
      }
    });
    await listen('vault-auto-backup-synced', e => {
      const res = e && e.payload ? e.payload : null;
      if (res && res.copied_files > 0) {
        showToast(`后台已自动增量加密同步 ${res.copied_files} 项到备份目录`);
      }
    });
    await listen('tray-need-unlock-clipboard', () => {
      state.pendingTrayAction = 'quick-clipboard';
      showToast('请先解锁保险箱，解锁后将自动加密存入剪贴板内容');
    });
    await listen('vault-clipboard-imported', async (e) => {
      const res = e && e.payload ? e.payload : null;
      try {
        state.entries = await invoke('list_entries');
        if (state.screen === 'main') render();
        if (res && res.entry) {
          showToast(`已将剪贴板内容「${res.entry.name.replace(/\.note$/, '')}」加密存入`);
        }
      } catch {}
    });
    await listen('tray-clipboard-empty', () => {
      showToast('当前系统剪贴板中没有可导入的图片或文本');
    });
  } catch {}
}

function computeGridColumnCount() {
  const grid = $('.grid-container');
  if (!grid || !grid.children || grid.children.length === 0) return 1;
  const cards = Array.from(grid.children);
  if (cards.length >= 2 && typeof cards[0].getBoundingClientRect === 'function') {
    const top0 = Math.round(cards[0].getBoundingClientRect().top);
    let cols = 0;
    for (const c of cards) {
      if (Math.round(c.getBoundingClientRect().top) <= top0 + 4) cols++;
      else break;
    }
    if (cols >= 1) return cols;
  }
  const width = grid.clientWidth || (grid.parentNode && grid.parentNode.clientWidth) || 720;
  return Math.max(1, Math.floor((width + 12) / 168));
}

function selectSingleEntryByIndex(idx) {
  if (!Array.isArray(state.filteredEntries) || idx < 0 || idx >= state.filteredEntries.length) return;
  const target = state.filteredEntries[idx];
  if (!target) return;
  state.selectedIds.clear();
  state.selectedIds.add(target.id);
  const lc = $('#listContainer');
  if (lc && state.viewMode !== 'grid' && state.filteredEntries.length > 35) {
    const clientH = lc.clientHeight || 500;
    const itemTop = idx * VIRTUAL_ROW_HEIGHT;
    const itemBottom = itemTop + VIRTUAL_ROW_HEIGHT;
    if (itemTop < lc.scrollTop) {
      lc.scrollTop = itemTop;
      if (typeof lc.onscroll === 'function') lc.onscroll();
    } else if (itemBottom > lc.scrollTop + clientH) {
      lc.scrollTop = itemBottom - clientH;
      if (typeof lc.onscroll === 'function') lc.onscroll();
    }
  }
  let matchedEl = null;
  $$('.file-item, .grid-card').forEach(node => {
    const match = node.dataset.id === target.id;
    node.classList.toggle('selected', match);
    if (match) matchedEl = node;
  });
  if (matchedEl && typeof matchedEl.scrollIntoView === 'function') {
    matchedEl.scrollIntoView({ block: 'nearest' });
  }
  updateCountLabel();
  updateInspectorPane();
}

// Keyboard shortcuts
document.addEventListener('keydown', e => {
  const modalActive = state.modalOpen || !!$('.modal-overlay');
  if (e.key === 'Escape') {
    hideAllMenus();
    if (modalActive) {
      closeModal();
      document.querySelectorAll('.modal-overlay').forEach(o => o.remove());
    }
    return;
  }
  const keyLower = (e.key || '').toLowerCase();
  const activeTag = (document.activeElement && document.activeElement.tagName) || '';
  const inTextField = ['INPUT', 'TEXTAREA', 'SELECT'].includes(activeTag);

  // Cmd/Ctrl+Shift+L for Boss Key (Panic Lock)
  if ((e.metaKey || e.ctrlKey) && e.shiftKey && keyLower === 'l') {
    e.preventDefault();
    doPanicLock();
    return;
  }
  // Cmd/Ctrl+Shift+K for Quick Access (Account Cards & Live 2FA TOTP)
  if ((e.metaKey || e.ctrlKey) && e.shiftKey && keyLower === 'k' && state.screen === 'main') {
    e.preventDefault();
    if ($('#quickAccessModal')) closeModal();
    else showQuickAccessModal();
    return;
  }
  // Cmd/Ctrl+L to lock
  if ((e.metaKey || e.ctrlKey) && !e.shiftKey && keyLower === 'l' && state.screen === 'main') {
    e.preventDefault();
    doLock();
    return;
  }
  // Cmd/Ctrl+K for Spotlight Command Palette
  if ((e.metaKey || e.ctrlKey) && !e.shiftKey && keyLower === 'k' && state.screen === 'main') {
    e.preventDefault();
    if ($('#cmdkModal')) {
      closeModal();
    } else if (!modalActive) {
      showCommandPalette();
    }
    return;
  }
  // Cmd/Ctrl+F to search
  if ((e.metaKey || e.ctrlKey) && !e.shiftKey && keyLower === 'f' && state.screen === 'main') {
    e.preventDefault();
    const box = $('#searchBox');
    const tb = $('.topbar');
    const s = $('.search-input');
    if (box) box.classList.add('expanded');
    if (tb) tb.classList.add('search-focused');
    if (s) { s.focus(); s.select(); }
    return;
  }
  // Cmd/Ctrl+I to toggle Finder Inspector pane
  if ((e.metaKey || e.ctrlKey) && !e.shiftKey && keyLower === 'i' && state.screen === 'main') {
    if (inTextField || modalActive) return;
    e.preventDefault();
    state.inspectorOpen = !state.inspectorOpen;
    localStorage.setItem('filelocker_inspector', state.inspectorOpen ? 'true' : 'false');
    render();
    return;
  }
  // Cmd/Ctrl+A to select all (only when not editing an input or modal)
  if ((e.metaKey || e.ctrlKey) && !e.shiftKey && keyLower === 'a' && state.screen === 'main') {
    if (inTextField || modalActive) return;
    e.preventDefault();
    state.multiSelectMode = true;
    state.filteredEntries.forEach(item => state.selectedIds.add(item.id));
    render();
    return;
  }
  if (state.screen !== 'main' || modalActive || inTextField) return;

  // F2 to rename selected file
  if (e.key === 'F2') {
    if (state.selectedIds.size === 1) {
      e.preventDefault();
      const id = Array.from(state.selectedIds)[0];
      const entry = state.entries.find(x => x.id === id);
      if (entry) showRenameModal(entry);
    }
    return;
  }
  // Space to toggle macOS Quick Look preview
  if (e.key === ' ') {
    if (Date.now() - lastPreviewSpaceClosedAt < 80) return;
    if (state.selectedIds.size === 1) {
      e.preventDefault();
      const id = Array.from(state.selectedIds)[0];
      const entry = state.entries.find(x => x.id === id);
      if (entry) previewOrOpenEntry(entry);
    }
    return;
  }
  // Arrow keys for Finder-style selection navigation
  if (['ArrowUp', 'ArrowDown', 'ArrowLeft', 'ArrowRight'].includes(e.key)) {
    const items = state.filteredEntries;
    if (!items || items.length === 0) return;
    const isGrid = state.currentTab !== 'trash' && state.viewMode === 'grid';
    if (!isGrid && (e.key === 'ArrowLeft' || e.key === 'ArrowRight')) return;
    e.preventDefault();
    const cols = isGrid ? computeGridColumnCount() : 1;
    let delta = 0;
    if (e.key === 'ArrowLeft') delta = -1;
    else if (e.key === 'ArrowRight') delta = 1;
    else if (e.key === 'ArrowUp') delta = -cols;
    else if (e.key === 'ArrowDown') delta = cols;

    let curIdx = -1;
    if (state.selectedIds.size > 0) {
      const selectedArr = Array.from(state.selectedIds);
      const lastId = selectedArr[selectedArr.length - 1];
      curIdx = items.findIndex(x => x.id === lastId);
    }
    const nextIdx = curIdx === -1
      ? (delta < 0 ? items.length - 1 : 0)
      : Math.max(0, Math.min(items.length - 1, curIdx + delta));
    selectSingleEntryByIndex(nextIdx);
    return;
  }
  // Delete / Backspace to delete selected
  if (e.key === 'Delete' || e.key === 'Backspace') {
    if (state.selectedIds.size > 0) {
      e.preventDefault();
      if (state.selectedIds.size === 1) {
        const id = Array.from(state.selectedIds)[0];
        const entry = state.entries.find(x => x.id === id);
        if (entry) deleteEntry(entry);
      } else {
        deleteSelected();
      }
    }
  }
});

init();
