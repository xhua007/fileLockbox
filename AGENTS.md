# FileLocker 项目开发与协作规范 (AGENTS.md)

本文件是 AI 编程助手（Antigravity）与人类开发者在维护本项目代码时**必须无条件执行的最高准则**。

---

## 核心铁律：严格遵守版本兼容规范

在对本项目的加解密、存储结构、前端模型或系统集成进行任何修改时，**必须严格遵守根目录下的 [COMPATIBILITY_RULES.md](COMPATIBILITY_RULES.md)**：

### 1. 持久化数据与文件加密
- **严禁删除历史解密代码**：严禁删除对历史 v0（单 blob）、v1（早期分块）、v2（当前带 AAD 分块）的只读解密逻辑。
- **引入新协议必须加魔数**：若开发压缩分块或新加密格式，必须递增魔数（如 `FLCK_CHUNK\x03\x00`），并在读取时自适应识别。

### 2. 数据结构模型 (Serde)
- **新增字段强制默认值**：向 `Keyring`、`VaultEntry`、`Config`、`IndexData` 等持久化结构新增字段时，必须使用 `#[serde(default)]` 或 `Option<T>`。
- **字段重命名强制别名**：重命名任何落盘字段时，必须添加 `#[serde(alias = "...")]` 兼容旧版命名（如历史驼峰命名与下划线命名）。

### 3. KDF 与密钥安全升级
- **读取包容**：解密主密钥时，必须根据 Keyring 中记录的实际参数派生密钥，禁止因参数旧（如 100k/120k）直接报错。
- **解锁后单向升级**：只有在用户输入正确密码并解锁成功后，才在后台以最新安全基线重新包装 Keyring 并刷盘。**绝不降级**。

### 4. 目录与系统迁移
- 若发生存储路径变更或钥匙串服务名变更，必须在应用启动期（`run_startup_migrations`）内置无感自动迁移管道，严禁依赖用户手动操作。

---

## 提交与修改前后必须执行的验证清单

在修改任何 Rust 或前端代码后，必须在终端执行以下检查并确保 100% 通过：
1. **语法检查**：`cargo check --manifest-path src-tauri/Cargo.toml`
2. **自动化兼容测试**：`cargo test --manifest-path src-tauri/Cargo.toml`（必须全绿通过，不能破坏任何回归用例）
3. **前端代码静态检查**：`node -c src/app.js`
4. **前端 UI 渲染与交互回归测试**：`node scripts/test_frontend_ui.js`（或通过 `npm test` / `./scripts/check_compatibility.sh` 统一执行）

