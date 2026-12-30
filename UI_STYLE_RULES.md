# FileLocker Apple / macOS 原生视觉与 UI 设计规范 (UI_STYLE_RULES.md)

本规范定义了 FileLocker 前端的视觉设计语言、布局规范、图标体系与组件实现准则。**所有后续 UI 改动、弹窗新增、功能扩展与窗口配置修改都必须严格遵循本规范。**

---

## 一、窗口与桌面原生一体化规范

1. **Tauri 窗口标题栏配置**（[src-tauri/tauri.conf.json](src-tauri/tauri.conf.json)）：
   - 必须保留 `"titleBarStyle": "Overlay"` 与 `"hiddenTitle": true`，保证 macOS 红绿灯与内容区融为一体。
   - 默认窗口尺寸维持 `1020x680`（最小 `780x500`）。
2. **平台区分与红绿灯避让**：
   - 前端启动时通过 [src/app.js](src/app.js) 识别 macOS 并在 `document.documentElement` 挂载 `.is-mac` 类。
   - 左侧栏顶部拖拽垫片 `.sidebar-top-drag` 仅在 `html.is-mac` 下生效 `height: 36px`，确保 Windows 端不产生多余空白。
   - 所有可拖拽区域（`.auth-container`、`.sidebar-top-drag`、`.topbar`）上的交互子控件必须具备 `-webkit-app-region: no-drag`。

---

## 二、Finder 风格空间布局体系

1. **双栏主工作区（`.main-shell`）**：
   - **左侧毛玻璃导航边栏（`#sidebar` / `.sidebar`）**：固定宽度，采用 `var(--bg-sidebar)` + `backdrop-filter: blur(24px)`，集中承载：
     - 顶部保险箱切换胶囊（`#vaultPill`）
     - 「资料库」分类过滤（全部文件、机密便签、图片、文档、音视频、其他）与数量徽章
     - 动态「标签」分组（`#tag`）
     - 底部固定「回收站」入口（含待清空/危险高亮态）
   - **右侧工作区（`.main-workspace`）**：由上至下仅保留单一主工具栏（`.topbar`，`52px`）→ 条件性提示条/面包屑（`.filter-bar` / `.breadcrumb-bar`）→ 内容列表或相册网格（`#listContainer`）→ 批量操作栏（`.action-bar`）→ 底部状态栏（`.status-bar`）。
   - **禁止工具栏堆叠**：严禁在 `.topbar` 下重新堆叠 `sort-bar`、`filter-bar` 等多层独立筛选条。新增筛选维度或分类入口必须优先收拢进左侧 `.sidebar` 或 `.topbar` 分段控件。

---

## 三、色彩、材质与明暗模式令牌

所有颜色、材质、边框与阴影必须引用 [src/index.html](src/index.html) `:root` 语义 CSS 变量，**严禁硬编码固定亮色/暗色背景或边框**：

- **强调与状态色**：`--primary` (`#007AFF` / dark `#0A84FF`)、`--primary-hover`、`--danger` (`#FF3B30` / dark `#FF453A`)
- **表面与毛玻璃材质**：`--bg`、`--bg-secondary`、`--bg-sidebar`、`--bg-glass`、`--bg-toolbar`
- **发丝边框与分割线**：优先使用 `0.5px` 细边框与 `var(--border)`、`var(--border-light)`
- **文字层级**：`--text`、`--text-secondary`；字号基准 `13.5px`，强制启用 `-webkit-font-smoothing: antialiased` 与等宽数字 `font-variant-numeric: tabular-nums`
- **系统菜单与浮层阴影**：下拉菜单、右键上下文菜单（`.context-menu`、`.dropdown-menu`、`.submenu`）与弹窗（`.modal`）必须采用 `--bg-glass` 毛玻璃 + `backdrop-filter` + `--shadow-menu` / `--shadow-md`，菜单项悬停/激活态对齐 macOS 蓝底白字高亮效果。

---

## 四、图标与视觉纯洁性规范（禁止 Emoji 杂乱混用）

1. **交互按钮与功能图标**：
   - 工具栏按钮、边栏分类、行内操作按钮、空态提示必须使用 [src/app.js](src/app.js) 中的 `sfIcon(name, size, strokeWidth)`（单色 SF Symbols 风格线性 SVG，`stroke="currentColor"` 以自动适配明暗模式和悬停态）。
   - **禁止**在 UI 按钮、菜单项、面包屑或状态标签中使用系统 Emoji（如 ⚙️、🔍、📁、🗑️、✏️、🔒 等）。若新增图标类型，应扩展 `SF_ICON_PATHS`。
2. **文件与文件夹拟物图标**：
   - 列表视图与相册网格缺省占位图标必须调用 `fileTypeArtwork(entry, size)`（macOS 蓝/紫文件夹、Notes 黄顶便签、折角文档牌 SVG），列表行 `.file-icon` 背景保持透明。
3. **认证与引导大图标**：
   - 初始化、解锁、恢复码与空库引导页徽章图标统一调用 `authBadgeSvg(kind)`（圆角矩形渐变应用徽章 + 高光描边）。

---

## 五、排版、时间格式与弹窗交互细节

1. **紧凑时间戳**：文件列表与网格卡片元信息必须优先使用 `formatCompactDate(ts)`（如 `今天 09:28`、`昨天 HH:MM`、`MM/DD HH:MM`），防止卡片换行截断；并通过 `title` 属性挂载 `formatDate(ts)` 完整时间用于悬停查看。
2. **macOS Sheet 动效与表单**：弹窗统一使用 `.modal` 弹出动画与聚焦光晕输入框（`.form-input:focus`），按钮保持紧凑胶囊或圆角矩形（`--radius: 9px`）。
3. **测试选择器稳定性**：所有重构或新增 UI 控件必须保留既有测试与命令钩子 ID/类名（`#app`、`#sidebar`、`#listContainer`、`#vaultPill`、`#gearBtn`、`#addBtn`、`#webdavBtn`、`#countLabel`、`#contextMenu`、`#modalOverlay`、`.main-shell`、`.file-item`、`.grid-card`、`.breadcrumb-bar .crumb-item` 等），并通过 [scripts/test_frontend_ui.js](scripts/test_frontend_ui.js) 回归验证。
