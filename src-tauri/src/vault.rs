use crate::biometrics;
use crate::crypto;
use crate::fs as vfs;
use crate::keychain;
use crate::media;
use crate::models::{
    ActiveEditSession, AppConfig, AuditLogEntry, AutoTagResult, BackupSyncResult,
    BackupVerifyResult, ClipboardImportResult, ClipboardPayloadData, CreateVaultResult,
    CsvImportResult, DuplicateGroup, EntryRevision, Keyring, OcrReindexResult,
    PasswordHealthIssue, PasswordHealthReport, QuickAccessCard, QuickAccessField, RedactRect,
    ShamirShardsResult, StorageCategoryStat, TotpCodeResult, VaultCleanupResult, VaultEntry,
    VaultHealthIssue, VaultHealthReport, VaultInfo, VaultProfile, VaultStorageAnalysis,
    WatchFolderConfigInfo, WatchFolderScanResult,
};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use chrono::Utc;
use directories::ProjectDirs;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::cell::Cell;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::io::{Cursor, Write};
use std::path::{Path, PathBuf};
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};
use zip::{write::FileOptions, CompressionMethod, ZipWriter};

#[derive(Clone, Debug)]
pub struct ActiveEditTracking {
    pub entry_id: String,
    pub file_name: String,
    pub temp_path: PathBuf,
    pub opened_at: i64,
    pub last_mtime: u64,
    pub last_size: u64,
}

/// 纯内存会话快捷数字 PIN 状态：仅驻留当前应用进程 RAM（绝不落盘），
/// 在连续输错 3 次、紧急锁屏、切换/重置保险箱或进程退出时立即清零。
#[derive(Default)]
pub struct SessionPinState {
    pub salt: [u8; 16],
    pub hash: Option<[u8; 32]>,
    pub mk: Option<crypto::ProtectedMasterKey>,
    pub attempts: u32,
    pub vault_id: Option<String>,
}

impl SessionPinState {
    pub fn clear(&mut self) {
        self.salt.zeroize();
        if let Some(ref mut h) = self.hash {
            h.zeroize();
        }
        self.hash = None;
        self.mk = None;
        self.attempts = 0;
        self.vault_id = None;
    }
}

impl Drop for SessionPinState {
    fn drop(&mut self) {
        self.clear();
    }
}

impl std::fmt::Debug for SessionPinState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionPinState")
            .field("configured", &self.hash.is_some())
            .field("attempts", &self.attempts)
            .field("vault_id", &self.vault_id)
            .finish()
    }
}

#[derive(Debug)]
pub struct VaultManager {
    pub entries: Vec<VaultEntry>,
    /// 主密钥使用 ProtectedMasterKey 锁定在物理内存（mlock），防止 swap 到磁盘，离开作用域时自动清零与解锁。
    pub master_key: Option<crypto::ProtectedMasterKey>,
    pub is_unlocked: bool,
    pub data_base: PathBuf,
    pub current_vault_id: String,
    pub current_vault_name: String,
    pub vault_dir: PathBuf,
    pub data_dir: PathBuf,
    pub temp_dir: PathBuf,
    pub config_path: PathBuf,
    pub auto_lock_minutes: u64,
    pub failed_attempts: u32,
    pub lockout_until: Option<i64>,
    pub recovery_failed_attempts: u32,
    pub recovery_lockout_until: Option<i64>,
    /// 最近一次有效操作的时间戳（秒）。存放在 Cell 中以便 `&self` 方法也能刷新，
    /// 由 Rust 侧后台线程据此执行权威的空闲自动锁定。
    pub last_activity: Cell<i64>,
    /// 导入文件后是否安全粉碎原文件（而非移入系统废纸篓保留明文）
    pub shred_source: bool,
    /// 窗口防截屏/防录屏遮罩保护开关
    pub privacy_screen_protection: bool,
    /// 是否启用 Touch ID / 生物识别快速解锁
    pub biometrics_enabled: bool,
    /// 回收站保留天数（0 表示关闭自动物理粉碎，默认 30 天）
    pub trash_retention_days: u32,
    /// 当前是否处于胁迫伪装解锁模式（内存态标识，绝不持久化暴露）
    pub is_duress_mode: bool,
    /// 进入伪装模式前暂存的真实目录路径 (vault_dir, data_dir, temp_dir)
    pub real_paths: Option<(PathBuf, PathBuf, PathBuf)>,
    /// 当前正在原地编辑的文件跟踪会话（entry_id -> ActiveEditTracking）
    pub active_edits: std::collections::HashMap<String, ActiveEditTracking>,
    /// 安全投递箱防半写入抖动状态表（路径 -> (字节大小, 修改时间毫秒)）
    pub watch_pending_sizes: std::collections::HashMap<PathBuf, (u64, u128)>,
    /// 纯内存会话快捷数字 PIN 状态（不落盘、防爆破 3 次即毁）
    pub session_pin: SessionPinState,
}

/// 防爆破状态：落盘保存，重启应用后仍然生效，避免「关掉再开」重置失败计数。
#[derive(Serialize, Deserialize, Default, Clone)]
struct GuardState {
    #[serde(default)]
    failed_attempts: u32,
    #[serde(default)]
    lockout_until: Option<i64>,
    #[serde(default)]
    recovery_failed_attempts: u32,
    #[serde(default)]
    recovery_lockout_until: Option<i64>,
    #[serde(default)]
    pending_audit_events: Vec<AuditLogEntry>,
}

/// security.json：按保险箱 id 隔离的防爆破状态集合。
#[derive(Serialize, Deserialize, Default, Clone)]
struct GuardFile {
    #[serde(default)]
    vaults: BTreeMap<String, GuardState>,
    /// HMAC-SHA256 签名（Base64），防本地恶意篡改重置
    #[serde(default)]
    hmac: Option<String>,
}

pub fn app_data_dir() -> PathBuf {
    ProjectDirs::from("com", "filelocker", "FileLocker")
        .expect("无法定位应用数据目录")
        .data_dir()
        .to_path_buf()
}

/// 密码强度策略（与前端展示规则保持一致，但由 Rust 侧强制执行，
/// 防止绕过前端直接调用命令设置弱密码）。
fn validate_password_strength(password: &str) -> Result<(), String> {
    if password.chars().count() < 8 {
        return Err("密码至少需要 8 位".into());
    }
    let lower = password.to_lowercase();
    for weak in ["12345678", "password", "qwerty", "admin"] {
        if lower.starts_with(weak) {
            return Err("密码过于简单，容易被字典工具破解".into());
        }
    }
    if let Some(first) = password.chars().next() {
        if password.chars().all(|c| c == first) {
            return Err("密码过于简单（全部为相同字符）".into());
        }
    }
    if password.chars().all(|c| c.is_ascii_digit()) {
        return Err("密码不能为纯数字".into());
    }
    Ok(())
}

/// 尽力擦除文件：先把内容覆写为 0 并 `sync_all`，再从文件系统删除。
///
/// 注意：这只是**尽力而为**的清理，不代表物理介质上的数据一定被覆盖。
/// 在 SSD（TRIM / 磨损均衡）、写时复制文件系统（APFS / Btrfs）、
/// 开启快照或日志的文件系统上，覆写同一逻辑偏移无法保证抹掉底层旧数据。
/// 因此安全边界应建立在加密上：本应用落盘的 blob 均为密文，
/// 删除后不残留可读明文；此函数仅用于收尾清理临时解密出的明文。
fn best_effort_erase_file(path: &Path) -> std::io::Result<()> {
    let meta = fs::symlink_metadata(path)?;
    // 符号链接只删除链接本身，避免顺着链接覆写外部文件。
    if meta.file_type().is_symlink() {
        return fs::remove_file(path);
    }
    let len = meta.len();
    if len > 0 {
        if let Ok(mut f) = fs::OpenOptions::new().write(true).open(path) {
            use std::io::Write;
            let chunk_size = 64 * 1024;
            let zeros = vec![0u8; chunk_size];
            let mut written = 0u64;
            while written < len {
                let to_write = (chunk_size as u64).min(len - written) as usize;
                let _ = f.write_all(&zeros[..to_write]);
                written += to_write as u64;
            }
            let _ = f.sync_all();
        }
    }
    fs::remove_file(path)
}

fn best_effort_erase_dir(dir: &Path) {
    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            // 使用 DirEntry::file_type（不跟随符号链接），避免符号链接环导致无限递归。
            let is_dir = entry.file_type().map(|t| t.is_dir()).unwrap_or(false);
            if is_dir {
                best_effort_erase_dir(&p);
                let _ = fs::remove_dir(&p);
            } else {
                let _ = best_effort_erase_file(&p);
            }
        }
    }
}

/// 创建应用私有目录，并在 Unix 上收紧为 0700（仅当前用户可进入/读写）。
fn create_private_dir(dir: &Path) -> std::io::Result<()> {
    fs::create_dir_all(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

/// 创建临时目录，并在 Unix 上收紧为 0700，在 macOS 上添加 .metadata_never_index 防 Spotlight / mds 索引缓存。
fn ensure_temp_dir_hidden(dir: &Path) -> std::io::Result<()> {
    create_private_dir(dir)?;
    #[cfg(target_os = "macos")]
    {
        let no_index = dir.join(".metadata_never_index");
        if !no_index.exists() {
            let _ = fs::write(&no_index, b"");
        }
    }
    Ok(())
}

/// 以 0600 权限预创建目标文件，随后的写入/解密不会改变该权限，
/// 避免临时明文在创建瞬间落入同机其他用户可读的宽权限文件。
fn create_private_file(path: &Path) -> std::io::Result<()> {
    fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

/// 删除临时明文：文件先尽力覆写再删除，目录递归清理。
fn remove_plain_path(path: &Path) {
    if path.is_dir() {
        best_effort_erase_dir(path);
        let _ = fs::remove_dir(path);
    } else if path.exists() {
        let _ = best_effort_erase_file(path);
    }
}

/// 加密索引落盘的 JSON 外层结构（整个 entries 数组一次加密）。
#[derive(Serialize, Deserialize)]
struct IndexData {
    /// 单调递增的索引代次。与钥匙串中的锚点比对，可发现旧索引被整体替换回来的回滚攻击。
    /// 旧版本索引没有该字段，默认 0。
    #[serde(default)]
    generation: u64,
    entries: Vec<VaultEntry>,
    /// 密码学随机长度混淆填充（64..256 字节），阻断根据密文尺寸推断条目数与文件名字长的侧信道分析
    #[serde(default)]
    padding: Option<Vec<u8>>,
}

/// 校验索引代次相对锚点没有倒退。
fn check_index_generation(generation: u64, anchor: Option<u64>) -> Result<(), String> {
    if let Some(anchor) = anchor {
        if generation < anchor {
            return Err(format!(
                "检测到索引版本回滚（索引代次 {generation} < 期望 {anchor}），已拒绝加载。\
                 若你并未手动还原过数据目录，请警惕本地文件被替换"
            ));
        }
    }
    Ok(())
}

/// 代次锚点：优先使用系统钥匙串（位于应用数据目录之外，不易与索引一起被回滚）。
/// 单元测试中禁用钥匙串锚点，避免测试之间（以及与本机真实保险箱之间）互相干扰。
fn load_generation_anchor(vault_id: &str) -> Option<u64> {
    #[cfg(all(not(test), not(debug_assertions)))]
    {
        keychain::load_index_generation(vault_id).ok()
    }
    #[cfg(any(test, debug_assertions))]
    {
        let _ = vault_id;
        None
    }
}

fn store_generation_anchor(vault_id: &str, generation: u64) {
    #[cfg(all(not(test), not(debug_assertions)))]
    {
        let _ = keychain::store_index_generation(vault_id, generation);
    }
    #[cfg(any(test, debug_assertions))]
    {
        let _ = (vault_id, generation);
    }
}

const KEYRING_VERSION: u32 = 3;
const DEFAULT_AUTO_LOCK_MINUTES: u64 = 5;
const DEFAULT_TRASH_RETENTION_DAYS: u32 = 30;

/// 原子写入文件：写入同目录下的临时文件并执行 sync_all 刷盘，再原子重命名替换目标。
/// 避免系统崩溃或断电导致目标文件损坏或截断为 0 字节。
fn atomic_write(path: &Path, data: &[u8]) -> Result<(), String> {
    let parent = path
        .parent()
        .ok_or_else(|| "无法获取目标路径父目录".to_string())?;
    let tmp_path = parent.join(format!(".{}.tmp", Uuid::new_v4()));

    {
        use std::io::Write;
        let mut file =
            fs::File::create(&tmp_path).map_err(|e| format!("创建临时写入文件失败: {e}"))?;
        file.write_all(data)
            .map_err(|e| format!("写入临时数据失败: {e}"))?;
        file.sync_all()
            .map_err(|e| format!("临时文件刷盘同步失败: {e}"))?;
    }

    if let Err(e) = fs::rename(&tmp_path, path) {
        #[cfg(target_os = "windows")]
        {
            let _ = fs::remove_file(path);
            if fs::rename(&tmp_path, path).is_ok() {
                return Ok(());
            }
        }
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("原子重命名替换文件失败: {e}"));
    }
    Ok(())
}

fn atomic_replace(src: &Path, dst: &Path) -> Result<(), String> {
    if let Err(e) = fs::rename(src, dst) {
        #[cfg(target_os = "windows")]
        {
            let _ = fs::remove_file(dst);
            if fs::rename(src, dst).is_ok() {
                return Ok(());
            }
        }
        let _ = fs::remove_file(src);
        return Err(format!("原子替换目标文件失败: {e}"));
    }
    Ok(())
}

fn vaults_path(data_base: &Path) -> PathBuf {
    data_base.join("vaults.json")
}

/// 生产构建下只保留文件名，避免错误信息把本机绝对路径暴露到前端或日志。
fn redact_path(p: &Path) -> String {
    if cfg!(debug_assertions) {
        p.display().to_string()
    } else {
        p.file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| "<未知路径>".to_string())
    }
}

/// 元数据文件头：存在则说明内容是 AES-GCM 密文（密钥来自系统钥匙串）。
const META_MAGIC: &[u8] = b"FLCK_META\x01";

/// 元数据加密密钥。单元测试与开发调试构建（ad-hoc/无固定证书签名）回退为无弹窗派生，避免启动白屏期触发系统钥匙串弹窗。
fn metadata_key() -> Option<[u8; 32]> {
    #[cfg(all(not(test), not(debug_assertions)))]
    {
        keychain::load_or_create_metadata_key().ok()
    }
    #[cfg(any(test, debug_assertions))]
    {
        None
    }
}

fn load_meta_json<T: serde::de::DeserializeOwned>(path: &Path) -> Option<T> {
    let bytes = fs::read(path).ok()?;
    if let Some(enc) = bytes.strip_prefix(META_MAGIC) {
        if let Some(key) = metadata_key() {
            if let Ok(plain) = crypto::decrypt(enc, &key) {
                return serde_json::from_slice(&plain).ok();
            }
        }
    }
    // 兼容明文文件
    serde_json::from_slice(&bytes).ok()
}

/// 元数据落盘：优先使用来自钥匙串的元数据密钥执行 AES-256-GCM 加密，并写入 FLCK_META\x01 魔数头。
/// 若钥匙串不可用（例如测试环境或无密匙服务的无头服务器），回退写入标准明文 JSON，确保 100% 可用性。
fn save_meta_json<T: Serialize + ?Sized>(path: &Path, value: &T) -> Result<(), String> {
    let json = serde_json::to_vec(value).map_err(|e| format!("序列化元数据失败: {e}"))?;
    if let Some(key) = metadata_key() {
        if let Ok(enc) = crypto::encrypt(&json, &key) {
            let mut out = Vec::with_capacity(META_MAGIC.len() + enc.len());
            out.extend_from_slice(META_MAGIC);
            out.extend_from_slice(&enc);
            return atomic_write(path, &out);
        }
    }
    atomic_write(path, &json)
}

fn load_vault_profiles(data_base: &Path) -> Vec<VaultProfile> {
    let p = vaults_path(data_base);
    if let Some(profiles) = load_meta_json::<Vec<VaultProfile>>(&p) {
        if !profiles.is_empty() {
            return profiles;
        }
    }

    // 默认保险箱档案（向后完全兼容已有保险箱）
    let default_profile = VaultProfile {
        id: "default".to_string(),
        name: "默认保险箱".to_string(),
        created_at: Utc::now().timestamp_millis(),
    };
    let profiles = vec![default_profile];
    // 文件存在但读不出来（例如钥匙串暂时不可用）时不要覆盖，避免把已加密的档案冲掉。
    if !p.exists() {
        let _ = save_vault_profiles(data_base, &profiles);
    }
    profiles
}

fn save_vault_profiles(data_base: &Path, profiles: &[VaultProfile]) -> Result<(), String> {
    save_meta_json(&vaults_path(data_base), profiles)
}

fn vault_dir_for(data_base: &Path, id: &str) -> PathBuf {
    if id == "default" || id.is_empty() {
        data_base.join("vault")
    } else {
        data_base.join("vaults").join(id)
    }
}

/// 若备份恢复后的目标目录不存在伪装空间（decoy/index.enc），清理 keyring 中遗留的胁迫包装，
/// 避免触发「胁迫密码校验通过但伪装索引不存在/不匹配」的错配状态。
fn strip_orphaned_duress_in_keyring(vault_dir: &Path) {
    if vault_dir.join("decoy").join("index.enc").exists() {
        return;
    }
    let kr_path = vault_dir.join("keyring.json");
    if let Ok(bytes) = fs::read(&kr_path) {
        if let Ok(mut kr) = serde_json::from_slice::<Keyring>(&bytes) {
            if kr.duress_wrap.is_some() || kr.duress_salt.is_some() {
                kr.duress_wrap = None;
                kr.duress_salt = None;
                kr.duress_memory_kib = None;
                kr.duress_iterations = None;
                kr.duress_parallelism = None;
                if let Ok(updated) = serde_json::to_vec(&kr) {
                    let _ = atomic_write(&kr_path, &updated);
                }
            }
        }
    }
}

impl VaultManager {
    pub fn new() -> Self {
        let data_base = app_data_dir();
        let config_path = data_base.join("config.json");

        let app_config = load_config(&config_path);
        let auto_lock_minutes = app_config
            .as_ref()
            .and_then(|c| c.auto_lock_minutes)
            .unwrap_or(DEFAULT_AUTO_LOCK_MINUTES);
        let shred_source = app_config
            .as_ref()
            .and_then(|c| c.shred_source_after_import)
            .unwrap_or(true);
        let privacy_screen_protection = app_config
            .as_ref()
            .and_then(|c| c.privacy_screen_protection)
            .unwrap_or(false);
        let biometrics_enabled = app_config
            .as_ref()
            .and_then(|c| c.biometrics_enabled)
            .unwrap_or(true);
        let trash_retention_days = app_config
            .as_ref()
            .and_then(|c| c.trash_retention_days)
            .unwrap_or(DEFAULT_TRASH_RETENTION_DAYS);

        let profiles = load_vault_profiles(&data_base);
        let target_vault_id = app_config
            .as_ref()
            .and_then(|c| c.current_vault_id.clone())
            .unwrap_or_else(|| "default".to_string());

        let active_profile = profiles
            .iter()
            .find(|p| p.id == target_vault_id)
            .cloned()
            .unwrap_or_else(|| {
                profiles.first().cloned().unwrap_or(VaultProfile {
                    id: "default".to_string(),
                    name: "默认保险箱".to_string(),
                    created_at: Utc::now().timestamp_millis(),
                })
            });

        let vault_dir = vault_dir_for(&data_base, &active_profile.id);
        let data_dir = vault_dir.join("data");
        let temp_dir = vault_dir.join("tmp");

        let _ = create_private_dir(&data_dir);
        let _ = ensure_temp_dir_hidden(&temp_dir);

        let vm = VaultManager {
            entries: Vec::new(),
            master_key: None,
            is_unlocked: false,
            data_base,
            current_vault_id: active_profile.id,
            current_vault_name: active_profile.name,
            vault_dir,
            data_dir,
            temp_dir,
            config_path,
            auto_lock_minutes,
            failed_attempts: 0,
            lockout_until: None,
            recovery_failed_attempts: 0,
            recovery_lockout_until: None,
            last_activity: Cell::new(Utc::now().timestamp()),
            shred_source,
            privacy_screen_protection,
            biometrics_enabled,
            trash_retention_days,
            is_duress_mode: false,
            real_paths: None,
            active_edits: std::collections::HashMap::new(),
            watch_pending_sizes: std::collections::HashMap::new(),
            session_pin: SessionPinState::default(),
        };

        // 启动时主动清理上次异常断电或退出遗留的临时解密明文文件
        let _ = vm.clear_temp();

        vm
    }

    fn salt_path(&self) -> PathBuf {
        self.vault_dir.join("salt.bin")
    }
    fn index_path(&self) -> PathBuf {
        self.vault_dir.join("index.enc")
    }
    fn keyring_path(&self) -> PathBuf {
        self.vault_dir.join("keyring.json")
    }
    fn audit_path(&self) -> PathBuf {
        self.vault_dir.join("audit.enc")
    }

    pub fn vault_exists(&self) -> bool {
        self.salt_path().exists() && self.index_path().exists()
    }

    fn guard_path(&self) -> PathBuf {
        self.data_base.join("security.json")
    }
}

/// 派生防篡改 security.json 的 HMAC 密钥。正式签名版本托管于系统钥匙串，调试构建使用本地派生以免启动拦截。
fn guard_hmac_key(data_base: &Path) -> [u8; 32] {
    #[cfg(all(not(test), not(debug_assertions)))]
    {
        if let Ok(key) = keychain::load_or_create_guard_hmac_key() {
            return key;
        }
    }
    use sha2::Digest;
    let mut hasher = sha2::Sha256::new();
    hasher.update(b"filelocker_guard_hmac_salt_v1:");
    hasher.update(data_base.to_string_lossy().as_bytes());
    hasher.finalize().into()
}

impl VaultManager {
    fn load_guard(&self) -> GuardState {
        let now = Utc::now().timestamp();
        let key = guard_hmac_key(&self.data_base);

        let state_from_file = if let Ok(bytes) = fs::read(self.guard_path()) {
            if let Ok(f) = serde_json::from_slice::<GuardFile>(&bytes) {
                let valid = if let Some(ref sig_b64) = f.hmac {
                    if let Ok(sig_bytes) = STANDARD.decode(sig_b64.trim()) {
                        if sig_bytes.len() == 32 {
                            let mut exp = [0u8; 32];
                            exp.copy_from_slice(&sig_bytes);
                            let vaults_bytes = serde_json::to_vec(&f.vaults).unwrap_or_default();
                            crypto::verify_hmac_sha256(&key, &vaults_bytes, &exp)
                        } else {
                            false
                        }
                    } else {
                        false
                    }
                } else {
                    // 向后兼容：旧版 security.json 没有 hmac，允许首次加载
                    true
                };

                if !valid {
                    // ⚠️ 检测到本地恶意篡改！HMAC 不匹配
                    // 实施惩罚性冷却 300 秒，禁止利用篡改重置计数
                    let mut penalty = GuardState::default();
                    penalty.failed_attempts = 10;
                    penalty.lockout_until = Some(now + 300);
                    return penalty;
                }

                f.vaults
                    .get(&self.current_vault_id)
                    .cloned()
                    .unwrap_or_default()
            } else {
                GuardState::default()
            }
        } else {
            GuardState::default()
        };

        // 双锚点校验：检查钥匙串中的外部锁定锚点（防直接删除 security.json 绕过）
        #[cfg(all(not(test), not(debug_assertions)))]
        {
            if let Some(anchor) = keychain::load_lockout_anchor(&self.current_vault_id) {
                if anchor > now {
                    // 钥匙串中仍处于锁定冷却期，但本地文件无锁定或已被清除
                    if state_from_file
                        .lockout_until
                        .map(|u| u < anchor)
                        .unwrap_or(true)
                    {
                        let mut enforced = state_from_file;
                        enforced.failed_attempts = enforced.failed_attempts.max(3);
                        enforced.lockout_until = Some(anchor);
                        return enforced;
                    }
                }
            }
        }

        state_from_file
    }

    /// 把当前内存中的防爆破计数写回 security.json（按保险箱 id 隔离，HMAC 签名防篡改）。
    fn persist_guard(&self) {
        let key = guard_hmac_key(&self.data_base);
        let mut file = fs::read(self.guard_path())
            .ok()
            .and_then(|b| serde_json::from_slice::<GuardFile>(&b).ok())
            .unwrap_or_default();
        let prev_pending = file
            .vaults
            .get(&self.current_vault_id)
            .map(|g| g.pending_audit_events.clone())
            .unwrap_or_default();
        file.vaults.insert(
            self.current_vault_id.clone(),
            GuardState {
                failed_attempts: self.failed_attempts,
                lockout_until: self.lockout_until,
                recovery_failed_attempts: self.recovery_failed_attempts,
                recovery_lockout_until: self.recovery_lockout_until,
                pending_audit_events: prev_pending,
            },
        );
        let vaults_bytes = serde_json::to_vec(&file.vaults).unwrap_or_default();
        let mac = crypto::compute_hmac_sha256(&key, &vaults_bytes);
        file.hmac = Some(STANDARD.encode(mac));
        if let Ok(bytes) = serde_json::to_vec(&file) {
            let _ = atomic_write(&self.guard_path(), &bytes);
        }

        // 双锚点同步到钥匙串：如果处于锁定状态，备份锁定时间戳；解除后清除
        #[cfg(all(not(test), not(debug_assertions)))]
        {
            let active = self
                .lockout_until
                .into_iter()
                .chain(self.recovery_lockout_until)
                .max();
            if let Some(until) = active {
                let _ = keychain::store_lockout_anchor(&self.current_vault_id, until);
            } else {
                keychain::clear_lockout_anchor(&self.current_vault_id);
            }
        }
    }

    /// 以落盘数据为准刷新计数，确保重启应用或多保险箱切换后冷却状态不被绕过。
    fn refresh_guard(&mut self) {
        let g = self.load_guard();
        self.failed_attempts = g.failed_attempts;
        self.lockout_until = g.lockout_until;
        self.recovery_failed_attempts = g.recovery_failed_attempts;
        self.recovery_lockout_until = g.recovery_lockout_until;
    }

    /// 在未解锁（或伪装）阶段将安全告警事件记录到 HMAC 保护的 security.json 中，待主人下次真实解锁时转入加密 audit.enc
    fn record_pending_audit(&self, event: &str, severity: &str, detail: &str) {
        let key = guard_hmac_key(&self.data_base);
        let mut file = fs::read(self.guard_path())
            .ok()
            .and_then(|b| serde_json::from_slice::<GuardFile>(&b).ok())
            .unwrap_or_default();
        let mut g = file
            .vaults
            .get(&self.current_vault_id)
            .cloned()
            .unwrap_or_else(|| GuardState {
                failed_attempts: self.failed_attempts,
                lockout_until: self.lockout_until,
                recovery_failed_attempts: self.recovery_failed_attempts,
                recovery_lockout_until: self.recovery_lockout_until,
                pending_audit_events: Vec::new(),
            });
        g.pending_audit_events.push(AuditLogEntry {
            id: Uuid::new_v4().to_string(),
            timestamp: Utc::now().timestamp_millis(),
            event: event.to_string(),
            severity: severity.to_string(),
            detail: detail.to_string(),
        });
        if g.pending_audit_events.len() > 50 {
            let overflow = g.pending_audit_events.len() - 50;
            g.pending_audit_events.drain(..overflow);
        }
        file.vaults.insert(self.current_vault_id.clone(), g);
        let vaults_bytes = serde_json::to_vec(&file.vaults).unwrap_or_default();
        let mac = crypto::compute_hmac_sha256(&key, &vaults_bytes);
        file.hmac = Some(STANDARD.encode(mac));
        if let Ok(bytes) = serde_json::to_vec(&file) {
            let _ = atomic_write(&self.guard_path(), &bytes);
        }
    }

    /// 将安全审计记录追加到受 master_key 加密保护的 `audit.enc`（伪装模式下跳过以防泄露）
    fn append_audit_log(&self, event: &str, severity: &str, detail: impl Into<String>) {
        if !self.is_unlocked || self.is_duress_mode {
            return;
        }
        let mk = match self.master_key.as_ref() {
            Some(k) => k,
            None => return,
        };
        let mut logs = self.read_audit_logs_with_key(mk).unwrap_or_default();
        logs.push(AuditLogEntry {
            id: Uuid::new_v4().to_string(),
            timestamp: Utc::now().timestamp_millis(),
            event: event.to_string(),
            severity: severity.to_string(),
            detail: detail.into(),
        });
        if logs.len() > 500 {
            let overflow = logs.len() - 500;
            logs.drain(..overflow);
        }
        if let Ok(json) = serde_json::to_vec(&logs) {
            if let Ok(enc) = crypto::encrypt(&json, mk) {
                let _ = atomic_write(&self.audit_path(), &enc);
            }
        }
    }

    fn flush_pending_audit_events(&self) {
        if !self.is_unlocked || self.is_duress_mode {
            return;
        }
        let key = guard_hmac_key(&self.data_base);
        let mut file = match fs::read(self.guard_path())
            .ok()
            .and_then(|b| serde_json::from_slice::<GuardFile>(&b).ok())
        {
            Some(f) => f,
            None => return,
        };
        let pending = match file.vaults.get_mut(&self.current_vault_id) {
            Some(g) if !g.pending_audit_events.is_empty() => {
                std::mem::take(&mut g.pending_audit_events)
            }
            _ => return,
        };
        let vaults_bytes = serde_json::to_vec(&file.vaults).unwrap_or_default();
        let mac = crypto::compute_hmac_sha256(&key, &vaults_bytes);
        file.hmac = Some(STANDARD.encode(mac));
        if let Ok(bytes) = serde_json::to_vec(&file) {
            let _ = atomic_write(&self.guard_path(), &bytes);
        }

        if let Some(mk) = self.master_key.as_ref() {
            let mut logs = self.read_audit_logs_with_key(mk).unwrap_or_default();
            logs.extend(pending);
            if logs.len() > 500 {
                let overflow = logs.len() - 500;
                logs.drain(..overflow);
            }
            if let Ok(json) = serde_json::to_vec(&logs) {
                if let Ok(enc) = crypto::encrypt(&json, mk) {
                    let _ = atomic_write(&self.audit_path(), &enc);
                }
            }
        }
    }

    fn read_audit_logs_with_key(&self, key: &[u8; 32]) -> Result<Vec<AuditLogEntry>, String> {
        let path = self.audit_path();
        if !path.exists() {
            return Ok(Vec::new());
        }
        let enc = fs::read(&path).map_err(|e| format!("读取审计日志失败: {e}"))?;
        let plain = crypto::decrypt(&enc, key)?;
        serde_json::from_slice::<Vec<AuditLogEntry>>(&plain)
            .map_err(|e| format!("解析审计日志失败: {e}"))
    }

    pub fn list_audit_logs(&self) -> Result<Vec<AuditLogEntry>, String> {
        let mk = self.require_unlocked()?;
        if self.is_duress_mode {
            return Ok(Vec::new());
        }
        let mut logs = self.read_audit_logs_with_key(&mk)?;
        logs.sort_by(|a, b| b.timestamp.cmp(&a.timestamp));
        Ok(logs)
    }

    pub fn clear_audit_logs(&mut self) -> Result<(), String> {
        let mk = self.require_unlocked()?;
        if self.is_duress_mode {
            return Ok(());
        }
        let logs: Vec<AuditLogEntry> = vec![AuditLogEntry {
            id: Uuid::new_v4().to_string(),
            timestamp: Utc::now().timestamp_millis(),
            event: "audit_cleared".to_string(),
            severity: "info".to_string(),
            detail: "主人已手动清空历史安全审计日志".to_string(),
        }];
        let json = serde_json::to_vec(&logs).map_err(|e| format!("序列化审计日志失败: {e}"))?;
        let enc = crypto::encrypt(&json, &mk)?;
        atomic_write(&self.audit_path(), &enc)?;
        Ok(())
    }

    fn lockout_cooldown(attempts: u32) -> i64 {
        match attempts {
            0..=2 => 0,
            3..=4 => 5,
            5..=7 => 30,
            8..=9 => 60,
            _ => 300,
        }
    }

    /// 记录一次有效操作时间；Rust 侧后台线程据此判断空闲超时。
    fn touch(&self) {
        self.last_activity.set(Utc::now().timestamp());
    }

    /// 前端用户活动心跳（mousemove/keydown 等），让 Rust 权威自动锁
    /// 能感知"用户仍在操作"，而不是仅统计会触发命令的操作。
    pub fn touch_activity(&self) {
        if self.is_unlocked {
            self.touch();
        }
    }

    /// 权威空闲自动锁定：由后台线程周期调用，不依赖前端计时器。
    pub fn enforce_auto_lock(&mut self) {
        if !self.is_unlocked || self.auto_lock_minutes == 0 {
            return;
        }
        let idle = Utc::now().timestamp() - self.last_activity.get();
        if idle >= (self.auto_lock_minutes as i64) * 60 {
            if !self.is_duress_mode {
                let (_, auto_bk, dir_opt) = self.get_backup_config();
                if auto_bk && dir_opt.is_some() {
                    let _ = self.sync_zero_knowledge_backup(None);
                }
            }
            self.lock();
        }
    }

    fn require_unlocked(&self) -> Result<Zeroizing<[u8; 32]>, String> {
        if !self.is_unlocked {
            return Err("保险箱尚未解锁".into());
        }
        self.touch();
        // 返回 `Zeroizing` 副本：调用方用完后栈上的字节会被自动清零，不会长期残留。
        self.master_key
            .as_ref()
            .map(|k| Zeroizing::new(**k))
            .ok_or_else(|| "主密钥缺失".into())
    }

    /// 首次设置密码：生成随机 master_key，用密码/恢复码分别包装后落盘。
    pub fn set_password(&mut self, password: &str, remember: bool) -> Result<String, String> {
        if password.is_empty() {
            return Err("密码不能为空".into());
        }
        validate_password_strength(password)?;
        create_private_dir(&self.data_dir).map_err(|e| format!("创建数据目录失败: {e}"))?;

        // 随机主密钥
        let master_key: [u8; 32] = crypto::random_bytes(32).try_into().expect("长度必为 32");

        // 密码盐 + KEK 包装（Argon2id）
        let password_salt = crypto::random_bytes(crypto::SALT_LEN);
        let mut password_kek = crypto::derive_key_argon2id(
            password,
            &password_salt,
            crypto::ARGON2_DEFAULT_MEMORY_KIB,
            crypto::ARGON2_DEFAULT_ITERATIONS,
            crypto::ARGON2_DEFAULT_PARALLELISM,
        )?;
        let password_wrap = crypto::encrypt(&master_key, &password_kek)?;
        crypto::zeroize_slice(&mut password_kek);

        // 恢复码（Argon2id）
        let recovery_code = crypto::generate_recovery_code();
        let recovery_salt = crypto::random_bytes(crypto::SALT_LEN);
        let mut recovery_kek = crypto::derive_key_recovery_argon2id(
            &recovery_code,
            &recovery_salt,
            crypto::ARGON2_DEFAULT_MEMORY_KIB,
            crypto::ARGON2_DEFAULT_ITERATIONS,
            crypto::ARGON2_DEFAULT_PARALLELISM,
        )?;
        let recovery_wrap = crypto::encrypt(&master_key, &recovery_kek)?;
        crypto::zeroize_slice(&mut recovery_kek);

        let prev_duress = fs::read(self.keyring_path())
            .ok()
            .and_then(|b| serde_json::from_slice::<Keyring>(&b).ok());

        let keyring_json =
            serde_json::to_vec(&Keyring {
                version: KEYRING_VERSION,
                password_wrap,
                recovery_salt,
                recovery_wrap,
                iterations: Some(crypto::ARGON2_DEFAULT_ITERATIONS),
                recovery_iterations: Some(crypto::ARGON2_DEFAULT_ITERATIONS),
                kdf_type: Some(crypto::KDF_TYPE_ARGON2ID.to_string()),
                memory_kib: Some(crypto::ARGON2_DEFAULT_MEMORY_KIB),
                parallelism: Some(crypto::ARGON2_DEFAULT_PARALLELISM),
                recovery_kdf_type: Some(crypto::KDF_TYPE_ARGON2ID.to_string()),
                recovery_memory_kib: Some(crypto::ARGON2_DEFAULT_MEMORY_KIB),
                recovery_parallelism: Some(crypto::ARGON2_DEFAULT_PARALLELISM),
                device_wrap: None,
                duress_wrap: prev_duress.as_ref().and_then(|k| k.duress_wrap.clone()),
                duress_salt: prev_duress.as_ref().and_then(|k| k.duress_salt.clone()),
                duress_memory_kib: prev_duress.as_ref().and_then(|k| k.duress_memory_kib),
                duress_iterations: prev_duress.as_ref().and_then(|k| k.duress_iterations),
                duress_parallelism: prev_duress.as_ref().and_then(|k| k.duress_parallelism),
            })
            .map_err(|e| format!("序列化 keyring 失败: {e}"))?;
        atomic_write(&self.keyring_path(), &keyring_json)?;
        atomic_write(&self.salt_path(), &password_salt)?;

        // 空索引
        self.entries = Vec::new();
        self.master_key = Some(crypto::ProtectedMasterKey::new(master_key));
        self.is_unlocked = true;
        self.failed_attempts = 0;
        self.lockout_until = None;
        self.recovery_failed_attempts = 0;
        self.recovery_lockout_until = None;
        self.persist_guard();
        self.touch();
        self.save_index()?;

        if remember {
            // 若当前保险箱已保存有效 device_wrap，避免每次密码解锁都重复覆写系统钥匙串导致触发额外权限弹窗
            if !self.has_saved_password() {
                let _ = self.remember_device_credentials(&master_key);
            }
        } else if self.has_saved_password() {
            self.forget_device_credentials();
        }

        Ok(recovery_code)
    }

    /// 用密码解锁（包含防暴力破解指数冷却保护）。
    pub fn unlock(&mut self, password: &str, remember: bool) -> Result<Vec<VaultEntry>, String> {
        if !self.vault_exists() {
            return Err("保险箱尚未设置密码".into());
        }

        // 以落盘状态为准，避免重启应用绕过安全冷却。
        self.refresh_guard();
        let now = Utc::now().timestamp();
        if let Some(lockout) = self.lockout_until {
            if now < lockout {
                let remaining = lockout - now;
                return Err(format!(
                    "输错密码次数过多，安全保护中，请等待 {remaining} 秒后再试"
                ));
            } else {
                self.lockout_until = None;
            }
        }

        let unlock_res = if self.keyring_path().exists() {
            self.unwrap_with_password(password)
        } else {
            let salt = fs::read(self.salt_path()).map_err(|e| format!("读取 salt 失败: {e}"))?;
            let master_key = crypto::derive_key_password(password, &salt);
            self.load_index_with_key(&master_key).map(|_| master_key)
        };

        let mut duress_mk: Option<[u8; 32]> = None;
        let master_key = match unlock_res {
            Ok(mk) => {
                self.failed_attempts = 0;
                self.lockout_until = None;
                self.persist_guard();
                mk
            }
            Err(_) => {
                // 若真实密码失败，悄悄检查是否匹配「胁迫密码」
                if let Ok(d_mk) = self.try_unwrap_duress(password) {
                    self.failed_attempts = 0;
                    self.lockout_until = None;
                    self.persist_guard();
                    duress_mk = Some(d_mk);
                    d_mk
                } else {
                    self.failed_attempts += 1;
                    let cooldown = Self::lockout_cooldown(self.failed_attempts);
                    if cooldown > 0 {
                        // 以判定失败的当前时刻起算，避免 KDF 耗时（尤其是旧设备/调试构建）侵蚀冷却窗口。
                        self.lockout_until = Some(Utc::now().timestamp() + cooldown);
                    }
                    self.persist_guard();
                    self.record_pending_audit(
                        "unlock_failed",
                        if self.failed_attempts >= 3 { "alert" } else { "warn" },
                        &format!("密码解锁失败（连续第 {} 次尝试）", self.failed_attempts),
                    );
                    if cooldown > 0 {
                        return Err(format!(
                            "密码错误！已连续输错 {} 次，安全保护触发，请等待 {} 秒后再试",
                            self.failed_attempts, cooldown
                        ));
                    } else {
                        let tries_left = 3 - self.failed_attempts;
                        return Err(format!(
                            "密码错误！剩余 {} 次尝试后将触发安全冷却延迟",
                            tries_left
                        ));
                    }
                }
            }
        };

        if let Some(d_mk) = duress_mk {
            let real_vault = self.vault_dir.clone();
            let real_data = self.data_dir.clone();
            let real_temp = self.temp_dir.clone();
            let decoy_vault = real_vault.join("decoy");
            let decoy_data = decoy_vault.join("data");
            let decoy_temp = decoy_vault.join("tmp");
            let _ = create_private_dir(&decoy_data);
            let _ = ensure_temp_dir_hidden(&decoy_temp);

            self.real_paths = Some((real_vault.clone(), real_data.clone(), real_temp.clone()));
            self.vault_dir = decoy_vault;
            self.data_dir = decoy_data;
            self.temp_dir = decoy_temp;
            self.is_duress_mode = true;

            match self.load_index_with_key(&d_mk) {
                Ok(entries) => {
                    self.record_pending_audit(
                        "duress",
                        "alert",
                        "检测到有人使用胁迫密码解锁进入伪装空间",
                    );
                    self.entries = entries;
                    self.master_key = Some(crypto::ProtectedMasterKey::new(d_mk));
                    self.is_unlocked = true;
                    self.clear_session_pin();
                    self.touch();
                    let _ = self.purge_expired_trash();
                    let _ = self.purge_expired_entries();
                    // 伪装解锁绝不改写系统钥匙串中保存的真实凭据
                    return Ok(self.entries.clone());
                }
                Err(_) => {
                    // 加载伪装索引失败时必须完整回滚路径与模式标记，防止后续真实密码或恢复码操作误指向 decoy 目录
                    self.vault_dir = real_vault;
                    self.data_dir = real_data;
                    self.temp_dir = real_temp;
                    self.real_paths = None;
                    self.is_duress_mode = false;
                    return Err(
                        "检测到输入的是胁迫/伪装密码，但伪装空间索引未能解密（可能因迁移或备份恢复导致密钥不同步）；请使用真实主密码解锁后重新设置胁迫密码".into(),
                    );
                }
            }
        }

        if let Some((real_vault, real_data, real_temp)) = self.real_paths.take() {
            self.vault_dir = real_vault;
            self.data_dir = real_data;
            self.temp_dir = real_temp;
        }
        self.is_duress_mode = false;
        self.entries = self.load_index_with_key(&master_key)?;
        self.master_key = Some(crypto::ProtectedMasterKey::new(master_key));
        self.is_unlocked = true;
        self.touch();
        let _ = self.purge_expired_trash();
        let _ = self.purge_expired_entries();
        self.flush_pending_audit_events();
        self.append_audit_log("unlock", "info", "使用主密码成功解锁保险箱");

        if remember {
            // 若当前保险箱已保存有效 device_wrap，避免每次密码解锁都重复覆写系统钥匙串导致触发额外权限弹窗
            if !self.has_saved_password() {
                let _ = self.remember_device_credentials(&master_key);
            }
        } else if self.has_saved_password() {
            self.forget_device_credentials();
        }
        Ok(self.entries.clone())
    }

    fn try_unwrap_duress(&self, password: &str) -> Result<[u8; 32], String> {
        if !self.keyring_path().exists() {
            return Err("未配置 keyring".into());
        }
        let keyring_bytes =
            fs::read(self.keyring_path()).map_err(|e| format!("读取 keyring 失败: {e}"))?;
        let keyring: Keyring = serde_json::from_slice(&keyring_bytes)
            .map_err(|e| format!("解析 keyring 失败: {e}"))?;

        let wrap = keyring
            .duress_wrap
            .as_ref()
            .ok_or_else(|| "未设置胁迫密码".to_string())?;
        let salt = keyring
            .duress_salt
            .as_ref()
            .ok_or_else(|| "缺少胁迫盐值".to_string())?;
        let mem = keyring
            .duress_memory_kib
            .unwrap_or(crypto::ARGON2_DEFAULT_MEMORY_KIB);
        let iters = keyring
            .duress_iterations
            .unwrap_or(crypto::ARGON2_DEFAULT_ITERATIONS);
        let para = keyring
            .duress_parallelism
            .unwrap_or(crypto::ARGON2_DEFAULT_PARALLELISM);

        let mut kek = crypto::derive_key_argon2id(password, salt, mem, iters, para)?;
        let mk_res = crypto::decrypt(wrap, &kek);
        crypto::zeroize_slice(&mut kek);
        let mk_vec = mk_res.map_err(|_| "胁迫密码不匹配".to_string())?;
        if mk_vec.len() != 32 {
            return Err("胁迫主密钥长度无效".into());
        }
        let mut mk = [0u8; 32];
        mk.copy_from_slice(&mk_vec);
        Ok(mk)
    }

    fn unwrap_with_password(&self, password: &str) -> Result<[u8; 32], String> {
        let salt = fs::read(self.salt_path()).map_err(|e| format!("读取 salt 失败: {e}"))?;
        let keyring_bytes =
            fs::read(self.keyring_path()).map_err(|e| format!("读取 keyring 失败: {e}"))?;
        let keyring: Keyring = serde_json::from_slice(&keyring_bytes)
            .map_err(|e| format!("解析 keyring 失败: {e}"))?;

        let kdf_type = keyring
            .kdf_type
            .as_deref()
            .unwrap_or(crypto::KDF_TYPE_PBKDF2);
        let iters = keyring
            .iterations
            .unwrap_or(crypto::LEGACY_PBKDF2_ITERATIONS);
        let recovery_iters = keyring
            .recovery_iterations
            .or(keyring.iterations)
            .unwrap_or(crypto::LEGACY_PBKDF2_ITERATIONS);

        let mut kek = if kdf_type == crypto::KDF_TYPE_ARGON2ID {
            let mem = keyring
                .memory_kib
                .unwrap_or(crypto::ARGON2_DEFAULT_MEMORY_KIB);
            let p_iters = keyring
                .iterations
                .unwrap_or(crypto::ARGON2_DEFAULT_ITERATIONS);
            let par = keyring
                .parallelism
                .unwrap_or(crypto::ARGON2_DEFAULT_PARALLELISM);
            crypto::derive_key_argon2id(password, &salt, mem, p_iters, par)?
        } else {
            crypto::derive_key_password_with_iter(password, &salt, iters)
        };

        let mk_bytes = crypto::decrypt(&keyring.password_wrap, &kek)?;
        crypto::zeroize_slice(&mut kek);
        if mk_bytes.len() != 32 {
            return Err("主密钥长度无效".into());
        }
        let mut mk = [0u8; 32];
        mk.copy_from_slice(&mk_bytes);

        // 仅单向升级：若旧版本使用 PBKDF2 或未升级至 Argon2id，成功解锁后单向机会性升级至 Argon2id。
        // 恢复码包装在不知道恢复码的情况下无法同步升级，因此原样保留其旧参数与类型。
        if kdf_type != crypto::KDF_TYPE_ARGON2ID {
            let rec_kdf = keyring
                .recovery_kdf_type
                .clone()
                .or_else(|| keyring.kdf_type.clone())
                .unwrap_or_else(|| crypto::KDF_TYPE_PBKDF2.to_string());
            let new_kek = crypto::derive_key_argon2id(
                password,
                &salt,
                crypto::ARGON2_DEFAULT_MEMORY_KIB,
                crypto::ARGON2_DEFAULT_ITERATIONS,
                crypto::ARGON2_DEFAULT_PARALLELISM,
            );
            if let Ok(mut new_kek) = new_kek {
                let upgraded = crypto::encrypt(&mk, &new_kek);
                crypto::zeroize_slice(&mut new_kek);
                if let Ok(new_wrap) = upgraded {
                    let mut updated = keyring.clone();
                    updated.version = KEYRING_VERSION;
                    updated.password_wrap = new_wrap;
                    updated.kdf_type = Some(crypto::KDF_TYPE_ARGON2ID.to_string());
                    updated.memory_kib = Some(crypto::ARGON2_DEFAULT_MEMORY_KIB);
                    updated.iterations = Some(crypto::ARGON2_DEFAULT_ITERATIONS);
                    updated.parallelism = Some(crypto::ARGON2_DEFAULT_PARALLELISM);
                    updated.recovery_kdf_type = Some(rec_kdf);
                    updated.recovery_iterations = Some(recovery_iters);
                    if let Ok(bytes) = serde_json::to_vec(&updated) {
                        let _ = atomic_write(&self.keyring_path(), &bytes);
                    }
                }
            }
        }

        Ok(mk)
    }

    fn unwrap_with_recovery(&self, code: &str) -> Result<[u8; 32], String> {
        let keyring_bytes =
            fs::read(self.keyring_path()).map_err(|e| format!("读取 keyring 失败: {e}"))?;
        let keyring: Keyring = serde_json::from_slice(&keyring_bytes)
            .map_err(|e| format!("解析 keyring 失败: {e}"))?;

        let rec_kdf = keyring
            .recovery_kdf_type
            .as_deref()
            .or(keyring.kdf_type.as_deref())
            .unwrap_or(crypto::KDF_TYPE_PBKDF2);

        let mut kek = if rec_kdf == crypto::KDF_TYPE_ARGON2ID {
            let mem = keyring
                .recovery_memory_kib
                .or(keyring.memory_kib)
                .unwrap_or(crypto::ARGON2_DEFAULT_MEMORY_KIB);
            let iters = keyring
                .recovery_iterations
                .or(keyring.iterations)
                .unwrap_or(crypto::ARGON2_DEFAULT_ITERATIONS);
            let par = keyring
                .recovery_parallelism
                .or(keyring.parallelism)
                .unwrap_or(crypto::ARGON2_DEFAULT_PARALLELISM);
            crypto::derive_key_recovery_argon2id(code, &keyring.recovery_salt, mem, iters, par)?
        } else {
            let iters = keyring
                .recovery_iterations
                .or(keyring.iterations)
                .unwrap_or(crypto::LEGACY_PBKDF2_ITERATIONS);
            crypto::derive_key_recovery_with_iter(code, &keyring.recovery_salt, iters)
        };

        let mut decrypted = crypto::decrypt(&keyring.recovery_wrap, &kek);
        crypto::zeroize_slice(&mut kek);

        // 向后兼容兜底：旧版 keyring 若缺失 recovery_kdf_type（主密码升级为 argon2id 时恢复码仍可能是 PBKDF2）
        // 或历史 PBKDF2 迭代基线为 100k / 120k / 600k，依次兼容验证而不降低新库安全参数。
        if decrypted.is_err()
            && (keyring.recovery_kdf_type.is_none()
                || rec_kdf == crypto::KDF_TYPE_PBKDF2
                || keyring.version < KEYRING_VERSION)
        {
            let mut pbkdf2_candidates = Vec::new();
            for cand in [
                keyring.recovery_iterations,
                keyring.iterations,
                Some(crypto::LEGACY_PBKDF2_ITERATIONS),
                Some(120_000),
                Some(100_000),
            ]
            .into_iter()
            .flatten()
            {
                if !pbkdf2_candidates.contains(&cand) {
                    pbkdf2_candidates.push(cand);
                }
            }
            for iters in pbkdf2_candidates {
                let mut legacy_kek =
                    crypto::derive_key_recovery_with_iter(code, &keyring.recovery_salt, iters);
                let attempt = crypto::decrypt(&keyring.recovery_wrap, &legacy_kek);
                crypto::zeroize_slice(&mut legacy_kek);
                if attempt.is_ok() {
                    decrypted = attempt;
                    break;
                }
            }
        }

        let mk_bytes = decrypted?;
        if mk_bytes.len() != 32 {
            return Err("主密钥长度无效".into());
        }
        let mut mk = [0u8; 32];
        mk.copy_from_slice(&mk_bytes);
        Ok(mk)
    }

    /// 将旧版本保险箱升级为 keyring 体系。返回新生成的恢复码。
    #[allow(dead_code)]
    fn upgrade_to_keyring(&self, master_key: &[u8; 32], password: &str) -> Result<String, String> {
        let password_salt =
            fs::read(self.salt_path()).map_err(|e| format!("读取 salt 失败: {e}"))?;
        let mut password_kek = crypto::derive_key_argon2id(
            password,
            &password_salt,
            crypto::ARGON2_DEFAULT_MEMORY_KIB,
            crypto::ARGON2_DEFAULT_ITERATIONS,
            crypto::ARGON2_DEFAULT_PARALLELISM,
        )?;
        let password_wrap = crypto::encrypt(master_key, &password_kek)?;
        crypto::zeroize_slice(&mut password_kek);

        let recovery_code = crypto::generate_recovery_code();
        let recovery_salt = crypto::random_bytes(crypto::SALT_LEN);
        let mut recovery_kek = crypto::derive_key_recovery_argon2id(
            &recovery_code,
            &recovery_salt,
            crypto::ARGON2_DEFAULT_MEMORY_KIB,
            crypto::ARGON2_DEFAULT_ITERATIONS,
            crypto::ARGON2_DEFAULT_PARALLELISM,
        )?;
        let recovery_wrap = crypto::encrypt(master_key, &recovery_kek)?;
        crypto::zeroize_slice(&mut recovery_kek);

        let prev_duress = fs::read(self.keyring_path())
            .ok()
            .and_then(|b| serde_json::from_slice::<Keyring>(&b).ok());

        let keyring = Keyring {
            version: KEYRING_VERSION,
            password_wrap,
            recovery_salt,
            recovery_wrap,
            iterations: Some(crypto::ARGON2_DEFAULT_ITERATIONS),
            recovery_iterations: Some(crypto::ARGON2_DEFAULT_ITERATIONS),
            kdf_type: Some(crypto::KDF_TYPE_ARGON2ID.to_string()),
            memory_kib: Some(crypto::ARGON2_DEFAULT_MEMORY_KIB),
            parallelism: Some(crypto::ARGON2_DEFAULT_PARALLELISM),
            recovery_kdf_type: Some(crypto::KDF_TYPE_ARGON2ID.to_string()),
            recovery_memory_kib: Some(crypto::ARGON2_DEFAULT_MEMORY_KIB),
            recovery_parallelism: Some(crypto::ARGON2_DEFAULT_PARALLELISM),
            device_wrap: prev_duress.as_ref().and_then(|k| k.device_wrap.clone()),
            duress_wrap: prev_duress.as_ref().and_then(|k| k.duress_wrap.clone()),
            duress_salt: prev_duress.as_ref().and_then(|k| k.duress_salt.clone()),
            duress_memory_kib: prev_duress.as_ref().and_then(|k| k.duress_memory_kib),
            duress_iterations: prev_duress.as_ref().and_then(|k| k.duress_iterations),
            duress_parallelism: prev_duress.as_ref().and_then(|k| k.duress_parallelism),
        };
        let bytes = serde_json::to_vec(&keyring).map_err(|e| format!("序列化失败: {e}"))?;
        atomic_write(&self.keyring_path(), &bytes)?;
        Ok(recovery_code)
    }

    pub fn lock(&mut self) {
        // `Zeroizing` 在释放时自动清零，无需手动擦除。
        self.master_key = None;
        self.entries.clear();
        self.is_unlocked = false;
        self.active_edits.clear();
        self.watch_pending_sizes.clear();
        let _ = self.clear_temp();
        if let Some((real_vault, real_data, real_temp)) = self.real_paths.take() {
            self.vault_dir = real_vault;
            self.data_dir = real_data;
            self.temp_dir = real_temp;
        }
        self.is_duress_mode = false;
    }

    /// 检查当前保险箱是否已在内存中开启了会话快捷数字 PIN
    pub fn has_session_pin(&self) -> bool {
        !self.is_duress_mode
            && self.session_pin.hash.is_some()
            && self.session_pin.mk.is_some()
            && self.session_pin.vault_id.as_deref() == Some(self.current_vault_id.as_str())
    }

    /// 立即从内存清除并归零会话快捷数字 PIN
    pub fn clear_session_pin(&mut self) {
        self.session_pin.clear();
    }

    /// 设置当前会话快捷数字 PIN（仅在解锁态且非伪装空间生效，纯内存保存，不写盘、不依赖钥匙串）
    pub fn set_session_pin(&mut self, pin: &str) -> Result<(), String> {
        let mk = self.require_unlocked()?;
        if self.is_duress_mode {
            return Err("伪装空间不支持设置快捷会话 PIN".into());
        }
        let clean = pin.trim();
        if !(4..=12).contains(&clean.len()) || !clean.bytes().all(|b| b.is_ascii_digit()) {
            return Err("快捷会话 PIN 码须为 4 至 12 位纯数字".into());
        }
        let salt_vec = crypto::random_bytes(16);
        let mut salt = [0u8; 16];
        salt.copy_from_slice(&salt_vec);
        let mut hash = crypto::derive_key_password_with_iter(clean, &salt, 10_000);
        self.session_pin.clear();
        self.session_pin.salt = salt;
        self.session_pin.hash = Some(hash);
        self.session_pin.mk = Some(crypto::ProtectedMasterKey::new(*mk));
        self.session_pin.attempts = 0;
        self.session_pin.vault_id = Some(self.current_vault_id.clone());
        salt.zeroize();
        hash.zeroize();
        self.append_audit_log(
            "session_pin",
            "info",
            "已开启当前会话快捷数字 PIN（仅驻留物理内存，退防或锁屏 3 次失败自动销毁）",
        );
        Ok(())
    }

    /// 使用内存中的会话快捷数字 PIN 快速解锁（超过 3 次错误立即销毁 PIN 回退主密码）
    pub fn unlock_with_pin(&mut self, pin: &str) -> Result<Vec<VaultEntry>, String> {
        if !self.vault_exists() {
            return Err("保险箱尚未设置密码".into());
        }
        if !self.has_session_pin() {
            return Err("当前未开启或已失效会话快捷 PIN，请使用主密码解锁".into());
        }
        let expected = self
            .session_pin
            .hash
            .ok_or_else(|| "会话快捷 PIN 未就绪".to_string())?;
        let clean = pin.trim();
        let mut matched =
            !clean.is_empty() && clean.bytes().all(|b| b.is_ascii_digit()) && (4..=12).contains(&clean.len());
        if matched {
            let mut candidate =
                crypto::derive_key_password_with_iter(clean, &self.session_pin.salt, 10_000);
            let diff = expected
                .iter()
                .zip(candidate.iter())
                .fold(0u8, |acc, (a, b)| acc | (a ^ b));
            candidate.zeroize();
            matched = diff == 0;
        }
        if !matched {
            self.session_pin.attempts += 1;
            if self.session_pin.attempts >= 3 {
                self.clear_session_pin();
                self.record_pending_audit(
                    "unlock_failed",
                    "alert",
                    "会话快捷 PIN 连续输错 3 次，已自动销毁内存 PIN",
                );
                return Err(
                    "PIN 码连续输错 3 次，会话快捷 PIN 已自动清除，请使用主密码解锁".into(),
                );
            }
            let left = 3 - self.session_pin.attempts;
            return Err(format!("PIN 码错误，还剩 {left} 次尝试机会"));
        }

        let mk = **self
            .session_pin
            .mk
            .as_ref()
            .ok_or_else(|| "内存会话密钥缺失".to_string())?;
        self.session_pin.attempts = 0;

        if let Some((real_vault, real_data, real_temp)) = self.real_paths.take() {
            self.vault_dir = real_vault;
            self.data_dir = real_data;
            self.temp_dir = real_temp;
        }
        self.is_duress_mode = false;
        self.entries = self.load_index_with_key(&mk)?;
        self.master_key = Some(crypto::ProtectedMasterKey::new(mk));
        self.is_unlocked = true;
        self.failed_attempts = 0;
        self.lockout_until = None;
        self.persist_guard();
        self.touch();
        let _ = self.purge_expired_trash();
        let _ = self.purge_expired_entries();
        self.flush_pending_audit_events();
        self.append_audit_log("unlock", "info", "使用会话快捷 PIN 快速解锁保险箱");
        Ok(self.entries.clone())
    }

    /// 为当前保险箱生成高熵随机设备密钥（32 字节），先写入系统钥匙串再更新 keyring.json 的 device_wrap；
    /// 若用户拒绝钥匙串访问或写入失败，绝不写入孤立的 device_wrap，避免下次启动循环弹出钥匙串授权框。
    fn remember_device_credentials(&self, master_key: &[u8; 32]) -> Result<(), String> {
        let mut dev_key = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut dev_key);
        let wrap = crypto::encrypt(master_key, &dev_key)?;

        let save_res = keychain::save_device_key(&self.current_vault_id, &dev_key);
        crypto::zeroize_slice(&mut dev_key);
        save_res?;

        if self.keyring_path().exists() {
            let bytes =
                fs::read(self.keyring_path()).map_err(|e| format!("读取 keyring 失败: {e}"))?;
            let mut keyring: Keyring =
                serde_json::from_slice(&bytes).map_err(|e| format!("解析 keyring 失败: {e}"))?;
            keyring.device_wrap = Some(wrap);
            let updated =
                serde_json::to_vec(&keyring).map_err(|e| format!("序列化 keyring 失败: {e}"))?;
            atomic_write(&self.keyring_path(), &updated)?;
        }

        Ok(())
    }

    /// 清除设备记住的凭据（先剥离 keyring 包装标记，再尽力清理钥匙串；即使钥匙串被拒绝也不再重复触发弹窗）
    fn forget_device_credentials(&self) {
        if self.keyring_path().exists() {
            if let Ok(bytes) = fs::read(self.keyring_path()) {
                if let Ok(mut keyring) = serde_json::from_slice::<Keyring>(&bytes) {
                    if keyring.device_wrap.is_some() {
                        keyring.device_wrap = None;
                        if let Ok(updated) = serde_json::to_vec(&keyring) {
                            let _ = atomic_write(&self.keyring_path(), &updated);
                        }
                    }
                }
            }
        }
        let _ = keychain::delete_device_key(&self.current_vault_id);
        let _ = keychain::delete_password(&self.current_vault_id);
    }

    pub fn has_saved_password(&self) -> bool {
        // 仅通过磁盘 keyring.json 的 device_wrap 标志判断，不在启动渲染前静默探测系统钥匙串以免弹出授权框
        if let Ok(bytes) = fs::read(self.keyring_path()) {
            if let Ok(keyring) = serde_json::from_slice::<Keyring>(&bytes) {
                if keyring.device_wrap.is_some() {
                    return true;
                }
            }
        }
        false
    }

    /// 使用系统钥匙串中已记住的凭据免密解锁。
    ///
    /// 零明文安全架构：优先使用保存在钥匙串中的设备密钥解密 keyring.device_wrap；
    /// 向后兼容：兼容旧版本存储的明文密码，在首次解锁成功后自动升级为设备密钥并删除明文密码。
    pub fn unlock_with_keychain(&mut self) -> Result<Vec<VaultEntry>, String> {
        // 1. 优先尝试高安全的设备密钥通道（零明文暴露）
        if let Ok(dev_key) = keychain::load_device_key(&self.current_vault_id) {
            if self.keyring_path().exists() {
                let bytes =
                    fs::read(self.keyring_path()).map_err(|e| format!("读取 keyring 失败: {e}"))?;
                let keyring: Keyring = serde_json::from_slice(&bytes)
                    .map_err(|e| format!("解析 keyring 失败: {e}"))?;
                if let Some(ref wrap) = keyring.device_wrap {
                    let mk_bytes = match crypto::decrypt(wrap, &dev_key) {
                        Ok(bytes) => bytes,
                        Err(_) => {
                            // 设备密钥与本地 device_wrap 不匹配时清理失效凭据，引导用户使用主密码解锁
                            self.forget_device_credentials();
                            return Err("设备免密凭据已失效，请手动输入主密码解锁".into());
                        }
                    };
                    if mk_bytes.len() != 32 {
                        return Err("设备包装密钥长度无效".into());
                    }
                    let mut mk = [0u8; 32];
                    mk.copy_from_slice(&mk_bytes);

                    self.entries = self.load_index_with_key(&mk)?;
                    self.master_key = Some(crypto::ProtectedMasterKey::new(mk));
                    self.is_unlocked = true;
                    self.failed_attempts = 0;
                    self.lockout_until = None;
                    self.recovery_failed_attempts = 0;
                    self.recovery_lockout_until = None;
                    self.persist_guard();
                    self.touch();
                    let _ = self.purge_expired_trash();
                    let _ = self.purge_expired_entries();
                    self.flush_pending_audit_events();
                    self.append_audit_log("unlock", "info", "通过系统免密/生物识别安全通道解锁保险箱");
                    return Ok(self.entries.clone());
                }
            }
        }

        // 2. 向后兼容：旧版本遗留在钥匙串中的明文密码
        let pwd = keychain::load_password(&self.current_vault_id)?;
        let entries = self.unlock(&pwd, false)?;

        // 解锁成功后执行单向静默升级：生成设备密钥，替代钥匙串中的明文密码
        if let Some(ref protected_mk) = self.master_key {
            let mk = **protected_mk;
            if self.remember_device_credentials(&mk).is_ok() {
                let _ = keychain::delete_password(&self.current_vault_id);
            }
        }

        Ok(entries)
    }

    pub fn list_entries(&self) -> Result<Vec<VaultEntry>, String> {
        if !self.is_unlocked {
            return Err("保险箱尚未解锁".into());
        }
        Ok(self.entries.clone())
    }

    /// 条目行内重命名（仅同一所属目录下不允许重名）
    pub fn rename_entry(&mut self, id: &str, new_name: &str) -> Result<VaultEntry, String> {
        let _mk = self.require_unlocked()?;
        let trimmed = new_name.trim();
        if trimmed.is_empty() {
            return Err("条目名称不能为空".to_string());
        }
        if trimmed.contains('/') || trimmed.contains('\\') || trimmed.contains('\0') {
            return Err("条目名称不能包含路径分隔符".to_string());
        }
        let target_parent = self
            .entries
            .iter()
            .find(|e| e.id == id)
            .map(|e| e.parent_id.clone())
            .ok_or_else(|| "条目不存在".to_string())?;
        if self.entries.iter().any(|e| {
            e.id != id && !e.is_deleted && e.parent_id == target_parent && e.name == trimmed
        }) {
            return Err("同级目录下已存在相同名称的条目".to_string());
        }
        let entry = self
            .entries
            .iter_mut()
            .find(|e| e.id == id)
            .ok_or_else(|| "条目不存在".to_string())?;
        entry.name = trimmed.to_string();
        let updated = entry.clone();
        self.save_index()?;
        Ok(updated)
    }

    /// 多保险箱：获取当前保险箱状态
    pub fn get_current_vault_info(&self) -> VaultInfo {
        VaultInfo {
            id: self.current_vault_id.clone(),
            name: self.current_vault_name.clone(),
            exists: self.vault_exists(),
            is_unlocked: self.is_unlocked,
            has_saved_password: self.has_saved_password(),
        }
    }

    /// 多保险箱：列出所有保险箱概要
    pub fn list_vaults(&self) -> Result<Vec<VaultInfo>, String> {
        let profiles = load_vault_profiles(&self.data_base);
        let list = profiles
            .into_iter()
            .map(|p| {
                let vdir = vault_dir_for(&self.data_base, &p.id);
                let exists = vdir.join("salt.bin").exists() && vdir.join("index.enc").exists();
                let is_unlocked = if p.id == self.current_vault_id {
                    self.is_unlocked
                } else {
                    false
                };
                let has_saved_password = if p.id == self.current_vault_id {
                    self.has_saved_password()
                } else {
                    false
                };
                VaultInfo {
                    id: p.id,
                    name: p.name,
                    exists,
                    is_unlocked,
                    has_saved_password,
                }
            })
            .collect();
        Ok(list)
    }

    /// 多保险箱：切换当前保险箱
    pub fn switch_vault(&mut self, target_id: &str) -> Result<VaultInfo, String> {
        if target_id == self.current_vault_id {
            return Ok(self.get_current_vault_info());
        }

        let profiles = load_vault_profiles(&self.data_base);
        let target = profiles
            .iter()
            .find(|p| p.id == target_id)
            .ok_or_else(|| format!("未找到保险箱: {target_id}"))?;

        // 切换前先安全锁定当前保险箱并清除会话 PIN
        self.lock();
        self.clear_session_pin();

        self.current_vault_id = target.id.clone();
        self.current_vault_name = target.name.clone();
        self.vault_dir = vault_dir_for(&self.data_base, &target.id);
        self.data_dir = self.vault_dir.join("data");
        self.temp_dir = self.vault_dir.join("tmp");

        let _ = create_private_dir(&self.data_dir);
        let _ = ensure_temp_dir_hidden(&self.temp_dir);
        let _ = self.clear_temp();

        // 切换后以目标保险箱的落盘状态刷新防爆破计数
        self.refresh_guard();
        self.touch();

        // 更新应用配置中的当前活跃保险箱
        let mut cfg = load_config(&self.config_path).unwrap_or_default();
        cfg.current_vault_id = Some(target.id.clone());
        let _ = save_meta_json(&self.config_path, &cfg);

        Ok(self.get_current_vault_info())
    }

    /// 多保险箱：创建全新保险箱
    pub fn create_vault(
        &mut self,
        name: &str,
        password: &str,
        remember: bool,
    ) -> Result<CreateVaultResult, String> {
        let trimmed = name.trim();
        if trimmed.is_empty() {
            return Err("保险箱名称不能为空".into());
        }
        let mut profiles = load_vault_profiles(&self.data_base);
        if profiles.iter().any(|p| p.name == trimmed) {
            return Err("已存在同名保险箱，请使用不同名称".into());
        }

        let new_id = format!("vault_{}", Uuid::new_v4().simple());
        let new_profile = VaultProfile {
            id: new_id.clone(),
            name: trimmed.to_string(),
            created_at: Utc::now().timestamp_millis(),
        };
        profiles.push(new_profile);
        save_vault_profiles(&self.data_base, &profiles)?;

        // 切换到新保险箱
        self.switch_vault(&new_id)?;

        // 初始化密码与主密钥
        let recovery_code = self.set_password(password, remember)?;

        Ok(CreateVaultResult {
            vault: self.get_current_vault_info(),
            recovery_code,
        })
    }

    /// 多保险箱：重命名保险箱
    pub fn rename_vault(&mut self, vault_id: &str, new_name: &str) -> Result<(), String> {
        let trimmed = new_name.trim();
        if trimmed.is_empty() {
            return Err("保险箱名称不能为空".into());
        }
        let mut profiles = load_vault_profiles(&self.data_base);
        if profiles
            .iter()
            .any(|p| p.id != vault_id && p.name == trimmed)
        {
            return Err("已存在同名保险箱".into());
        }

        let profile = profiles
            .iter_mut()
            .find(|p| p.id == vault_id)
            .ok_or_else(|| "保险箱不存在".to_string())?;
        profile.name = trimmed.to_string();
        save_vault_profiles(&self.data_base, &profiles)?;

        if self.current_vault_id == vault_id {
            self.current_vault_name = trimmed.to_string();
        }
        Ok(())
    }

    /// 多保险箱：删除保险箱（保留至少一个）
    pub fn delete_vault(&mut self, vault_id: &str) -> Result<VaultInfo, String> {
        // 破坏性操作：必须处于已解锁状态，避免锁定态下被静默清空数据。
        self.require_unlocked()?;
        let mut profiles = load_vault_profiles(&self.data_base);
        if profiles.len() <= 1 {
            return Err("至少需要保留一个保险箱，无法删除".into());
        }

        let pos = profiles
            .iter()
            .position(|p| p.id == vault_id)
            .ok_or_else(|| "保险箱不存在".to_string())?;
        let removed = profiles.remove(pos);

        // 如果要删除的是当前正在使用的保险箱，先锁定并清理会话 PIN
        if self.current_vault_id == vault_id {
            self.lock();
            self.clear_session_pin();
        }

        // 删除目标保险箱数据目录与钥匙串密码
        let target_vdir = vault_dir_for(&self.data_base, &removed.id);
        if target_vdir.exists() {
            let _ = fs::remove_dir_all(&target_vdir);
        }
        let _ = keychain::delete_password(&removed.id);
        let _ = keychain::delete_device_key(&removed.id);
        let _ = keychain::delete_index_generation(&removed.id);
        keychain::clear_lockout_anchor(&removed.id);

        save_vault_profiles(&self.data_base, &profiles)?;

        // 若删除了当前激活的保险箱，自动切换到剩余的第一个保险箱
        if self.current_vault_id == vault_id {
            let next_id = profiles[0].id.clone();
            self.switch_vault(&next_id)?;
        }

        Ok(self.get_current_vault_info())
    }

    /// 添加文件/文件夹：支持超大文件流式分块加密，内存占用恒定 ~4MB，支持任意 GB 级大文件。
    pub fn add_files(&mut self, paths: Vec<String>) -> Result<Vec<VaultEntry>, String> {
        self.add_files_in_folder_with_progress(paths, None, false, |_| {})
    }

    /// 添加文件/文件夹：支持多核 CPU 并发流式分块加密与进度上报，内存占用恒定 ~4MB，支持任意 GB 级大文件。
    pub fn add_files_with_progress<F>(
        &mut self,
        paths: Vec<String>,
        on_progress: F,
    ) -> Result<Vec<VaultEntry>, String>
    where
        F: FnMut(crate::models::OperationProgress) + Send + Sync,
    {
        self.add_files_in_folder_with_progress(paths, None, false, on_progress)
    }

    /// 递归遍历磁盘文件夹并创建对应的库内多级虚拟文件夹（vdir），同时收集需要加密的底层文件。
    fn collect_dir_tree_for_vdir(
        dir_path: &Path,
        parent_id: Option<String>,
        existing: &[VaultEntry],
        new_vdirs: &mut Vec<VaultEntry>,
        file_tasks: &mut Vec<(String, PathBuf, String, bool, Option<String>)>,
    ) -> Result<(), String> {
        let dir_name = dir_path
            .file_name()
            .ok_or_else(|| format!("目录无名称: {}", redact_path(dir_path)))?
            .to_string_lossy()
            .to_string();

        // 若目标层级下已有同名虚拟目录则直接合并复用，否则新建
        let existing_vdir_id = existing
            .iter()
            .chain(new_vdirs.iter())
            .find(|e| {
                !e.is_deleted && e.kind == "vdir" && e.parent_id == parent_id && e.name == dir_name
            })
            .map(|e| e.id.clone());

        let this_vdir_id = if let Some(eid) = existing_vdir_id {
            eid
        } else {
            let vid = Uuid::new_v4().to_string();
            new_vdirs.push(VaultEntry {
                id: vid.clone(),
                name: dir_name,
                size: 0,
                added_at: Utc::now().timestamp_millis(),
                kind: "vdir".to_string(),
                original_path: None,
                cipher_path: String::new(),
                is_deleted: false,
                deleted_at: None,
                tags: Vec::new(),
                expires_at: None,
                parent_id: parent_id.clone(),
                thumb_path: None,
                content_hash: None,
                is_starred: false,
                last_accessed_at: None,
                memo: None,
                indexed_text: None,
                revisions: Vec::new(),
                image_dhash: None,
                remind_at: None,
                remind_days_before: None,
                remind_note: None,
            });
            vid
        };

        let rd = fs::read_dir(dir_path).map_err(|e| format!("读取目录失败: {e}"))?;
        for entry_res in rd {
            let entry = entry_res.map_err(|e| format!("遍历目录项失败: {e}"))?;
            let child_path = entry.path();
            let child_name = entry.file_name().to_string_lossy().to_string();
            if is_ignored_temp_file_name(&child_name) {
                continue;
            }
            if child_path.is_dir() {
                Self::collect_dir_tree_for_vdir(
                    &child_path,
                    Some(this_vdir_id.clone()),
                    existing,
                    new_vdirs,
                    file_tasks,
                )?;
            } else if child_path.is_file() {
                file_tasks.push((
                    child_path.to_string_lossy().to_string(),
                    child_path,
                    child_name,
                    false,
                    Some(this_vdir_id.clone()),
                ));
            }
        }
        Ok(())
    }

    /// 添加文件/文件夹到指定库内虚拟目录（支持可选将真实文件夹展开为多级库内目录树）。
    pub fn add_files_in_folder_with_progress<F>(
        &mut self,
        paths: Vec<String>,
        parent_id: Option<String>,
        expand_dirs: bool,
        mut on_progress: F,
    ) -> Result<Vec<VaultEntry>, String>
    where
        F: FnMut(crate::models::OperationProgress) + Send + Sync,
    {
        let mk = self.require_unlocked()?;
        if let Some(ref pid) = parent_id {
            if !self
                .entries
                .iter()
                .any(|e| e.id == *pid && e.kind == "vdir" && !e.is_deleted)
            {
                return Err("目标虚拟文件夹不存在".into());
            }
        }
        create_private_dir(&self.data_dir).map_err(|e| format!("创建 data 目录失败: {e}"))?;

        let mut valid_paths: Vec<(String, PathBuf, String, bool, Option<String>)> =
            Vec::with_capacity(paths.len());
        let mut new_vdirs: Vec<VaultEntry> = Vec::new();
        let mut source_roots_to_clean: Vec<PathBuf> = Vec::new();
        let mut skipped = 0usize;
        let tmp_canon = self.temp_dir.canonicalize().ok();

        for p_str in paths {
            let p = PathBuf::from(&p_str);
            if !p.exists() {
                return Err(format!("文件不存在: {}", redact_path(&p)));
            }

            // 从应用 tmp 目录拖入的文件（本应用临时解密出的副本）跳过。
            if let Some(ref tc) = tmp_canon {
                if let Ok(p_canon) = p.canonicalize() {
                    if p_canon.starts_with(tc) {
                        skipped += 1;
                        continue;
                    }
                }
            }

            let name = p
                .file_name()
                .ok_or_else(|| format!("路径无文件名: {}", redact_path(&p)))?
                .to_string_lossy()
                .to_string();
            let is_dir = p.is_dir();
            if !is_dir && is_ignored_temp_file_name(&name) {
                skipped += 1;
                continue;
            }
            if is_dir && expand_dirs {
                source_roots_to_clean.push(p.clone());
                Self::collect_dir_tree_for_vdir(
                    &p,
                    parent_id.clone(),
                    &self.entries,
                    &mut new_vdirs,
                    &mut valid_paths,
                )?;
            } else {
                source_roots_to_clean.push(p.clone());
                valid_paths.push((p_str, p, name, is_dir, parent_id.clone()));
            }
        }

        if valid_paths.is_empty() && new_vdirs.is_empty() {
            return Ok(Vec::new());
        }

        if valid_paths.is_empty() {
            // 仅创建了空目录树
            self.entries.extend(new_vdirs.iter().cloned());
            self.save_index()?;
            return Ok(new_vdirs);
        }

        struct EncryptedItem {
            p_str: String,
            name: String,
            blob_name: String,
            blob_path: PathBuf,
            thumb_name: Option<String>,
            thumb_full_path: Option<PathBuf>,
            content_hash: Option<String>,
            indexed_text: Option<String>,
            image_dhash: Option<u64>,
            size: u64,
            kind: String,
            target_parent_id: Option<String>,
        }

        let strip_exif = self.get_strip_exif_on_import();
        let total_files = valid_paths.len();
        let existing = self.entries.clone();
        let concurrency = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(4)
            .min(valid_paths.len())
            .min(16);

        let tasks = std::sync::Mutex::new(valid_paths.into_iter().enumerate().collect::<Vec<_>>());
        let results = std::sync::Mutex::new(Vec::new());
        let on_progress_mutex = std::sync::Mutex::new(&mut on_progress);
        let data_dir = &self.data_dir;
        let temp_dir = &self.temp_dir;
        let mk_bytes = *mk;

        std::thread::scope(|s| {
            for _ in 0..concurrency {
                s.spawn(|| loop {
                    let item = {
                        let mut lock = tasks.lock().unwrap();
                        lock.pop()
                    };
                    let (idx, (p_str, p, name, is_dir, target_parent_id)) = match item {
                        Some(val) => val,
                        None => break,
                    };

                    let blob_name = format!("{}.bin", Uuid::new_v4());
                    let blob_path = data_dir.join(&blob_name);
                    let mut thumb_name_out: Option<String> = None;
                    let mut thumb_full_out: Option<PathBuf> = None;
                    let mut hash_out: Option<String> = None;
                    let mut indexed_text_out: Option<String> = None;
                    let mut dhash_out: Option<u64> = None;

                    let res = if is_dir {
                        let zip_path = temp_dir.join(format!("zip-{}.tmp", Uuid::new_v4()));
                        if let Err(e) = zip_directory_to_file(&p, &zip_path) {
                            let _ = fs::remove_file(&zip_path);
                            Err(e)
                        } else {
                            let enc_res = crypto::encrypt_file_stream_smart_with_progress(
                                &zip_path,
                                &blob_path,
                                &mk_bytes,
                                false,
                                |done, total| {
                                    if let Ok(mut cb) = on_progress_mutex.lock() {
                                        let percent = if total > 0 {
                                            (done as f32 / total as f32) * 100.0
                                        } else {
                                            100.0
                                        };
                                        cb(crate::models::OperationProgress {
                                            stage: "encrypt".to_string(),
                                            current_file: idx + 1,
                                            total_files,
                                            file_name: name.clone(),
                                            processed_bytes: done,
                                            total_bytes: total,
                                            percent,
                                            is_finished: false,
                                        });
                                    }
                                },
                            );
                            let _ = best_effort_erase_file(&zip_path);
                            enc_res.map(|s| ("folder".to_string(), s))
                        }
                    } else {
                        let ext = p
                            .extension()
                            .and_then(|e| e.to_str())
                            .unwrap_or("")
                            .to_ascii_lowercase();
                        let src_len = fs::metadata(&p).map(|m| m.len()).unwrap_or(0);
                        let is_thumb_img = matches!(
                            ext.as_str(),
                            "png" | "jpg" | "jpeg" | "gif" | "webp" | "bmp" | "tif" | "tiff" | "heic" | "heif"
                        );
                        let can_load_img = (is_thumb_img || (strip_exif && media::is_exif_strippable_ext(&ext)))
                            && src_len <= 40 * 1024 * 1024;

                        let compress = crypto::should_compress_path(&p);
                        if can_load_img {
                            if let Ok(raw_bytes) = fs::read(&p) {
                                let cleaned = if strip_exif && media::is_exif_strippable_ext(&ext) {
                                    media::strip_image_metadata_bytes(&ext, &raw_bytes)
                                } else {
                                    None
                                };
                                let final_bytes = cleaned.as_deref().unwrap_or(&raw_bytes);
                                hash_out = Some(crypto::sha256_bytes(final_bytes));
                                indexed_text_out =
                                    media::extract_searchable_text(&ext, final_bytes, false);
                                dhash_out = if is_thumb_img {
                                    media::compute_image_dhash(final_bytes)
                                } else {
                                    None
                                };

                                if is_thumb_img {
                                    if let Some(thumb_jpeg) = media::generate_image_thumbnail_jpeg(final_bytes, 320) {
                                        let tn = format!("{}.thumb.bin", Uuid::new_v4());
                                        let tp = data_dir.join(&tn);
                                        if crypto::encrypt_bytes_to_file(&thumb_jpeg, &tp, &mk_bytes).is_ok() {
                                            thumb_name_out = Some(tn);
                                            thumb_full_out = Some(tp);
                                        }
                                    }
                                }

                                let enc_res = if cleaned.is_some() {
                                    crypto::encrypt_bytes_to_file_smart(
                                        final_bytes,
                                        &blob_path,
                                        &mk_bytes,
                                        compress,
                                    )
                                } else {
                                    crypto::encrypt_file_stream_smart_with_progress(
                                        &p,
                                        &blob_path,
                                        &mk_bytes,
                                        compress,
                                        |done, total| {
                                            if let Ok(mut cb) = on_progress_mutex.lock() {
                                                let percent = if total > 0 {
                                                    (done as f32 / total as f32) * 100.0
                                                } else {
                                                    100.0
                                                };
                                                cb(crate::models::OperationProgress {
                                                    stage: "encrypt".to_string(),
                                                    current_file: idx + 1,
                                                    total_files,
                                                    file_name: name.clone(),
                                                    processed_bytes: done,
                                                    total_bytes: total,
                                                    percent,
                                                    is_finished: false,
                                                });
                                            }
                                        },
                                    )
                                };
                                enc_res.map(|s| ("file".to_string(), s))
                            } else {
                                hash_out = crypto::sha256_file(&p).ok();
                                crypto::encrypt_file_stream_smart_with_progress(
                                    &p,
                                    &blob_path,
                                    &mk_bytes,
                                    compress,
                                    |_, _| {},
                                )
                                .map(|s| ("file".to_string(), s))
                            }
                        } else {
                            if is_video_thumb_ext(&ext) {
                                if let Some(vthumb) = media::generate_video_thumbnail_jpeg(&p, 320) {
                                    let tn = format!("{}.thumb.bin", Uuid::new_v4());
                                    let tp = data_dir.join(&tn);
                                    if crypto::encrypt_bytes_to_file(&vthumb, &tp, &mk_bytes).is_ok() {
                                        thumb_name_out = Some(tn);
                                        thumb_full_out = Some(tp);
                                    }
                                }
                            } else if is_searchable_doc_ext(&ext) && src_len <= 30 * 1024 * 1024 {
                                if let Ok(raw_doc) = fs::read(&p) {
                                    indexed_text_out =
                                        media::extract_searchable_text(&ext, &raw_doc, false);
                                }
                            }
                            hash_out = crypto::sha256_file(&p).ok();
                            crypto::encrypt_file_stream_smart_with_progress(
                                &p,
                                &blob_path,
                                &mk_bytes,
                                compress,
                                |done, total| {
                                    if let Ok(mut cb) = on_progress_mutex.lock() {
                                        let percent = if total > 0 {
                                            (done as f32 / total as f32) * 100.0
                                        } else {
                                            100.0
                                        };
                                        cb(crate::models::OperationProgress {
                                            stage: "encrypt".to_string(),
                                            current_file: idx + 1,
                                            total_files,
                                            file_name: name.clone(),
                                            processed_bytes: done,
                                            total_bytes: total,
                                            percent,
                                            is_finished: false,
                                        });
                                    }
                                },
                            )
                            .map(|s| ("file".to_string(), s))
                        }
                    };

                    let mut res_lock = results.lock().unwrap();
                    match res {
                        Ok((kind, size)) => {
                            res_lock.push(Ok(EncryptedItem {
                                p_str,
                                name,
                                blob_name,
                                blob_path,
                                thumb_name: thumb_name_out,
                                thumb_full_path: thumb_full_out,
                                content_hash: hash_out,
                                indexed_text: indexed_text_out,
                                image_dhash: dhash_out,
                                size,
                                kind,
                                target_parent_id,
                            }));
                        }
                        Err(e) => {
                            if let Some(ref tfp) = thumb_full_out {
                                let _ = fs::remove_file(tfp);
                            }
                            res_lock.push(Err(e));
                        }
                    }
                });
            }
        });

        let items = results.into_inner().unwrap();
        let mut added: Vec<VaultEntry> = new_vdirs;
        for item_res in items {
            let item = match item_res {
                Ok(it) => it,
                Err(err) => {
                    for entry in &added {
                        if !entry.cipher_path.is_empty() {
                            let _ = fs::remove_file(self.data_dir.join(&entry.cipher_path));
                        }
                        if let Some(ref tn) = entry.thumb_path {
                            let _ = fs::remove_file(self.data_dir.join(tn));
                        }
                    }
                    return Err(err);
                }
            };

            let is_dup = existing.iter().chain(added.iter()).any(|e| {
                !e.is_deleted
                    && e.parent_id == item.target_parent_id
                    && e.name == item.name
                    && e.size == item.size
            });
            if is_dup {
                let _ = fs::remove_file(&item.blob_path);
                if let Some(ref tfp) = item.thumb_full_path {
                    let _ = fs::remove_file(tfp);
                }
                skipped += 1;
                continue;
            }

            let auto_tags =
                Self::suggest_auto_tags(&item.name, item.indexed_text.as_deref());
            let entry = VaultEntry {
                id: Uuid::new_v4().to_string(),
                name: item.name,
                size: item.size,
                added_at: Utc::now().timestamp_millis(),
                kind: item.kind,
                original_path: Some(item.p_str),
                cipher_path: item.blob_name,
                is_deleted: false,
                deleted_at: None,
                tags: auto_tags,
                expires_at: None,
                parent_id: item.target_parent_id,
                thumb_path: item.thumb_name,
                content_hash: item.content_hash,
                is_starred: false,
                last_accessed_at: None,
                memo: None,
                indexed_text: item.indexed_text,
                revisions: Vec::new(),
                image_dhash: item.image_dhash,
                remind_at: None,
                remind_days_before: None,
                remind_note: None,
            };
            added.push(entry);
        }

        // 所有条目成功入库后，再对最外层用户拖入/选择的源路径执行安全粉碎或移入系统废纸篓
        for root_p in source_roots_to_clean {
            if let Ok(vault_canon) = self.vault_dir.canonicalize() {
                if let Ok(p_canon) = root_p.canonicalize() {
                    if p_canon.starts_with(&vault_canon) {
                        continue;
                    }
                }
            }
            if self.shred_source {
                if root_p.is_dir() {
                    best_effort_erase_dir(&root_p);
                } else {
                    let _ = best_effort_erase_file(&root_p);
                }
            } else {
                let _ = vfs::move_to_trash(&root_p);
            }
        }

        self.entries.extend(added.iter().cloned());
        self.save_index()?;

        let _ = skipped;
        Ok(added)
    }

    /// 在指定目录下找到一个不冲突的目标路径（同名时附加 " 2", " 3"...）。
    fn unique_path(dir: &Path, name: &str) -> PathBuf {
        let candidate = dir.join(name);
        if !candidate.exists() {
            return candidate;
        }
        let stem = Path::new(name)
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or(name);
        let ext = Path::new(name)
            .extension()
            .and_then(|s| s.to_str())
            .map(|s| format!(".{s}"))
            .unwrap_or_default();
        let mut idx = 2;
        loop {
            let new_name = format!("{stem} {idx}{ext}");
            let cand = dir.join(new_name);
            if !cand.exists() {
                return cand;
            }
            idx += 1;
        }
    }

    /// 文件夹条目：解密后是 zip 字节。直接在内存中使用 Cursor 解压到 target_dir/name，无临时磁盘文件产生。
    fn extract_folder_to(data: &[u8], name: &str, target_dir: &Path) -> Result<PathBuf, String> {
        fs::create_dir_all(target_dir).map_err(|e| format!("创建目标目录失败: {e}"))?;
        let final_dir = Self::unique_path(target_dir, name);
        fs::create_dir_all(&final_dir).map_err(|e| format!("创建目录失败: {e}"))?;

        let cursor = Cursor::new(data);
        let mut archive =
            zip::ZipArchive::new(cursor).map_err(|e| format!("打开 zip 失败: {e}"))?;
        archive
            .extract(&final_dir)
            .map_err(|e| format!("解压文件夹失败: {e}"))?;
        Ok(final_dir)
    }

    /// 内存无痕预览：针对常见图片（含 HEIC 转码）、文本、Office(.docx/.xlsx)、PDF、音视频流在 RAM 中直接解密，
    /// 0 字节写入磁盘，彻底避免外部 App 缓存、系统 Spotlight 索引与物理磁盘残留。
    pub fn read_entry_preview(&self, id: &str) -> Result<crate::models::EntryPreviewData, String> {
        self.read_entry_preview_with_options(id, false)
    }

    pub fn read_entry_preview_with_options(
        &self,
        id: &str,
        prefer_stream: bool,
    ) -> Result<crate::models::EntryPreviewData, String> {
        let entry = self
            .entries
            .iter()
            .find(|e| e.id == id)
            .cloned()
            .ok_or_else(|| "条目不存在".to_string())?;
        let mk = self.require_unlocked()?;
        let blob_path = self.data_dir.join(&entry.cipher_path);

        if entry.kind == "vdir" {
            return Ok(crate::models::EntryPreviewData {
                id: entry.id,
                name: entry.name,
                kind: "folder".to_string(),
                mime_type: "application/x-directory".to_string(),
                data_base64: None,
                text_content: None,
                size: entry.size,
                stream_url: None,
                archive_entries: None,
            });
        }

        if entry.kind == "note" {
            let bytes = crypto::decrypt_file_to_bytes(&blob_path, &mk)?;
            let text = String::from_utf8_lossy(&bytes).to_string();
            return Ok(crate::models::EntryPreviewData {
                id: entry.id,
                name: entry.name,
                kind: "text".to_string(),
                mime_type: "text/markdown".to_string(),
                data_base64: None,
                text_content: Some(text),
                size: entry.size,
                stream_url: None,
                archive_entries: None,
            });
        }

        let name_lower = entry.name.to_lowercase();
        let ext = Path::new(&name_lower)
            .extension()
            .and_then(|s| s.to_str())
            .unwrap_or("");

        let is_web_image = matches!(
            ext,
            "png" | "jpg" | "jpeg" | "gif" | "svg" | "webp" | "bmp" | "ico"
        );
        let is_transcode_image = matches!(ext, "heic" | "heif" | "tif" | "tiff");
        let is_office = matches!(ext, "docx" | "xlsx" | "pptx");
        let is_text = matches!(
            ext,
            "txt"
                | "md"
                | "markdown"
                | "json"
                | "js"
                | "jsx"
                | "ts"
                | "tsx"
                | "rs"
                | "py"
                | "c"
                | "cpp"
                | "h"
                | "hpp"
                | "html"
                | "htm"
                | "css"
                | "scss"
                | "log"
                | "csv"
                | "tsv"
                | "xml"
                | "toml"
                | "yaml"
                | "yml"
                | "ini"
                | "sh"
                | "bash"
                | "zsh"
                | "sql"
                | "env"
                | "gitignore"
        );
        let is_pdf = ext == "pdf";
        let is_audio = matches!(ext, "mp3" | "wav" | "ogg" | "m4a" | "aac" | "flac");
        let is_video = matches!(ext, "mp4" | "m4v" | "mov" | "webm");

        let max_text_size = 5 * 1024 * 1024;
        let max_media_size = 40 * 1024 * 1024;

        if is_web_image && entry.size <= max_media_size {
            let data = crypto::decrypt_file_to_bytes(&blob_path, &mk)?;
            let mime = match ext {
                "png" => "image/png",
                "jpg" | "jpeg" => "image/jpeg",
                "gif" => "image/gif",
                "svg" => "image/svg+xml",
                "webp" => "image/webp",
                "bmp" => "image/bmp",
                "ico" => "image/x-icon",
                _ => "image/png",
            };
            let b64 = STANDARD.encode(&data);
            return Ok(crate::models::EntryPreviewData {
                id: entry.id,
                name: entry.name,
                kind: "image".to_string(),
                mime_type: mime.to_string(),
                data_base64: Some(b64),
                text_content: None,
                size: entry.size,
                stream_url: None,
                archive_entries: None,
            });
        }

        if is_transcode_image && entry.size <= max_media_size {
            let data = crypto::decrypt_file_to_bytes(&blob_path, &mk)?;
            if let Some(jpeg) = media::transcode_image_to_jpeg(&data, 2560) {
                return Ok(crate::models::EntryPreviewData {
                    id: entry.id,
                    name: entry.name,
                    kind: "image".to_string(),
                    mime_type: "image/jpeg".to_string(),
                    data_base64: Some(STANDARD.encode(&jpeg)),
                    text_content: None,
                    size: entry.size,
                    stream_url: None,
                    archive_entries: None,
                });
            }
        }

        if is_office && entry.size <= 20 * 1024 * 1024 {
            let data = crypto::decrypt_file_to_bytes(&blob_path, &mk)?;
            if let Some(text) = media::extract_office_preview_text(ext, &data) {
                return Ok(crate::models::EntryPreviewData {
                    id: entry.id,
                    name: entry.name,
                    kind: "text".to_string(),
                    mime_type: "text/plain".to_string(),
                    data_base64: None,
                    text_content: Some(text),
                    size: entry.size,
                    stream_url: None,
                    archive_entries: None,
                });
            }
        }

        if is_text && entry.size <= max_text_size {
            let data = crypto::decrypt_file_to_bytes(&blob_path, &mk)?;
            let text = String::from_utf8_lossy(&data).to_string();
            return Ok(crate::models::EntryPreviewData {
                id: entry.id,
                name: entry.name,
                kind: "text".to_string(),
                mime_type: "text/plain".to_string(),
                data_base64: None,
                text_content: Some(text),
                size: entry.size,
                stream_url: None,
                archive_entries: None,
            });
        }

        if is_pdf {
            if prefer_stream && entry.size > 4 * 1024 * 1024 {
                return Ok(crate::models::EntryPreviewData {
                    id: entry.id,
                    name: entry.name,
                    kind: "pdf".to_string(),
                    mime_type: "application/pdf".to_string(),
                    data_base64: None,
                    text_content: None,
                    size: entry.size,
                    stream_url: None,
                    archive_entries: None,
                });
            }
            if entry.size <= max_media_size {
                let data = crypto::decrypt_file_to_bytes(&blob_path, &mk)?;
                let b64 = STANDARD.encode(&data);
                return Ok(crate::models::EntryPreviewData {
                    id: entry.id,
                    name: entry.name,
                    kind: "pdf".to_string(),
                    mime_type: "application/pdf".to_string(),
                    data_base64: Some(b64),
                    text_content: None,
                    size: entry.size,
                    stream_url: None,
                    archive_entries: None,
                });
            }
        }

        if is_audio {
            let mime = match ext {
                "mp3" => "audio/mpeg",
                "wav" => "audio/wav",
                "ogg" => "audio/ogg",
                "m4a" | "aac" => "audio/mp4",
                "flac" => "audio/flac",
                _ => "audio/mpeg",
            };
            if prefer_stream {
                return Ok(crate::models::EntryPreviewData {
                    id: entry.id,
                    name: entry.name,
                    kind: "audio".to_string(),
                    mime_type: mime.to_string(),
                    data_base64: None,
                    text_content: None,
                    size: entry.size,
                    stream_url: None,
                    archive_entries: None,
                });
            }
            if entry.size <= max_media_size {
                let data = crypto::decrypt_file_to_bytes(&blob_path, &mk)?;
                return Ok(crate::models::EntryPreviewData {
                    id: entry.id,
                    name: entry.name,
                    kind: "audio".to_string(),
                    mime_type: mime.to_string(),
                    data_base64: Some(STANDARD.encode(&data)),
                    text_content: None,
                    size: entry.size,
                    stream_url: None,
                    archive_entries: None,
                });
            }
        }

        if is_video {
            let mime = match ext {
                "webm" => "video/webm",
                "mov" => "video/quicktime",
                _ => "video/mp4",
            };
            if prefer_stream {
                return Ok(crate::models::EntryPreviewData {
                    id: entry.id,
                    name: entry.name,
                    kind: "video".to_string(),
                    mime_type: mime.to_string(),
                    data_base64: None,
                    text_content: None,
                    size: entry.size,
                    stream_url: None,
                    archive_entries: None,
                });
            }
            if entry.size <= max_media_size {
                let data = crypto::decrypt_file_to_bytes(&blob_path, &mk)?;
                return Ok(crate::models::EntryPreviewData {
                    id: entry.id,
                    name: entry.name,
                    kind: "video".to_string(),
                    mime_type: mime.to_string(),
                    data_base64: Some(STANDARD.encode(&data)),
                    text_content: None,
                    size: entry.size,
                    stream_url: None,
                    archive_entries: None,
                });
            }
        }

        if (entry.kind == "folder" || ext == "zip") && entry.size <= 80 * 1024 * 1024 {
            let data = crypto::decrypt_file_to_bytes(&blob_path, &mk)?;
            if let Ok(archive_list) = media::inspect_zip_archive(&data) {
                return Ok(crate::models::EntryPreviewData {
                    id: entry.id,
                    name: entry.name,
                    kind: "archive".to_string(),
                    mime_type: "application/zip".to_string(),
                    data_base64: None,
                    text_content: None,
                    size: entry.size,
                    stream_url: None,
                    archive_entries: Some(archive_list),
                });
            }
        }

        if entry.kind == "folder" {
            return Ok(crate::models::EntryPreviewData {
                id: entry.id,
                name: entry.name,
                kind: "folder".to_string(),
                mime_type: "application/x-directory".to_string(),
                data_base64: None,
                text_content: None,
                size: entry.size,
                stream_url: None,
                archive_entries: None,
            });
        }

        Ok(crate::models::EntryPreviewData {
            id: entry.id,
            name: entry.name,
            kind: "unsupported".to_string(),
            mime_type: "application/octet-stream".to_string(),
            data_base64: None,
            text_content: None,
            size: entry.size,
            stream_url: None,
            archive_entries: None,
        })
    }

    /// 从加密 `.zip` 或打包文件夹中纯内存提取单个成员文件导出至目标路径（不整包落盘解压）
    pub fn extract_archive_member_to_path(
        &mut self,
        id: &str,
        member_path: &str,
        dest_path: &str,
    ) -> Result<(), String> {
        let mk = self.require_unlocked()?;
        let pos = self
            .entries
            .iter()
            .position(|e| e.id == id && !e.is_deleted)
            .ok_or_else(|| "条目不存在".to_string())?;
        let blob_path = self.data_dir.join(&self.entries[pos].cipher_path);
        let archive_bytes = crypto::decrypt_file_to_bytes(&blob_path, &mk)?;
        let member_bytes = media::extract_zip_member(&archive_bytes, member_path)?;
        atomic_write(Path::new(dest_path), &member_bytes)?;
        self.entries[pos].last_accessed_at = Some(Utc::now().timestamp_millis());
        let _ = self.save_index();
        Ok(())
    }

    /// 读取图片缩略图（优先使用独立加密的 `.thumb.bin`；若旧条目尚未生成，则纯内存惰性生成并落盘密文缩略图）
    pub fn read_entry_thumbnail(&mut self, id: &str) -> Result<Option<String>, String> {
        let mk = self.require_unlocked()?;
        let pos = self
            .entries
            .iter()
            .position(|e| e.id == id && !e.is_deleted)
            .ok_or_else(|| "条目不存在".to_string())?;

        if let Some(ref tp_rel) = self.entries[pos].thumb_path {
            if !tp_rel.is_empty() {
                let tp = self.data_dir.join(tp_rel);
                if tp.exists() {
                    if let Ok(bytes) = crypto::decrypt_file_to_bytes(&tp, &mk) {
                        return Ok(Some(format!(
                            "data:image/jpeg;base64,{}",
                            STANDARD.encode(&bytes)
                        )));
                    }
                }
            }
        }

        let entry = self.entries[pos].clone();
        if entry.kind == "vdir" || entry.kind == "folder" || entry.size > 40 * 1024 * 1024 {
            return Ok(None);
        }
        let lower = entry.name.to_lowercase();
        let ext = Path::new(&lower)
            .extension()
            .and_then(|s| s.to_str())
            .unwrap_or("");
        let is_img = matches!(
            ext,
            "png" | "jpg" | "jpeg" | "gif" | "webp" | "bmp" | "tif" | "tiff" | "heic" | "heif" | "svg"
        );
        if !is_img {
            return Ok(None);
        }

        let blob_path = self.data_dir.join(&entry.cipher_path);
        let data = crypto::decrypt_file_to_bytes(&blob_path, &mk)?;
        if let Some(jpeg) = media::generate_image_thumbnail_jpeg(&data, 320) {
            let tn = format!("{}.thumb.bin", Uuid::new_v4());
            let tp = self.data_dir.join(&tn);
            if crypto::encrypt_bytes_to_file(&jpeg, &tp, &mk).is_ok() {
                self.entries[pos].thumb_path = Some(tn);
                let _ = self.save_index();
            }
            return Ok(Some(format!(
                "data:image/jpeg;base64,{}",
                STANDARD.encode(&jpeg)
            )));
        }

        if data.len() <= 2 * 1024 * 1024
            && matches!(ext, "png" | "jpg" | "jpeg" | "gif" | "webp" | "bmp" | "svg")
        {
            let mime = match ext {
                "png" => "image/png",
                "jpg" | "jpeg" => "image/jpeg",
                "gif" => "image/gif",
                "webp" => "image/webp",
                "svg" => "image/svg+xml",
                "bmp" => "image/bmp",
                _ => "image/png",
            };
            return Ok(Some(format!(
                "data:{mime};base64,{}",
                STANDARD.encode(&data)
            )));
        }
        Ok(None)
    }

    pub fn open_entry(&self, id: &str) -> Result<(), String> {
        let entry = self
            .entries
            .iter()
            .find(|e| e.id == id)
            .cloned()
            .ok_or_else(|| "条目不存在".to_string())?;
        if entry.kind == "vdir" {
            return Err("虚拟文件夹请直接双击进入浏览，如需使用外部程序打开请先导出".into());
        }
        let mk = self.require_unlocked()?;
        let blob_path = self.data_dir.join(&entry.cipher_path);
        ensure_temp_dir_hidden(&self.temp_dir).map_err(|e| format!("创建临时目录失败: {e}"))?;

        let target = if entry.kind == "folder" {
            let data = crypto::decrypt_file_to_bytes(&blob_path, &mk)?;
            let work = self.temp_dir.join(Uuid::new_v4().to_string());
            ensure_temp_dir_hidden(&work).map_err(|e| format!("创建临时目录失败: {e}"))?;
            match Self::extract_folder_to(&data, &entry.name, &work) {
                Ok(dir) => dir,
                Err(e) => {
                    remove_plain_path(&work);
                    return Err(e);
                }
            }
        } else {
            let target_path = Self::unique_path(&self.temp_dir, &entry.name);
            create_private_file(&target_path).map_err(|e| format!("创建临时文件失败: {e}"))?;
            crypto::decrypt_file_stream(&blob_path, &target_path, &mk)?;
            target_path
        };

        if let Err(e) = vfs::open_path(&target) {
            // 打开失败时清理已解密出的临时明文，避免残留
            remove_plain_path(&target);
            return Err(e);
        }
        Ok(())
    }

    /// 递归将库内虚拟目录（vdir）解密导出为本地真实目录层级
    fn export_vdir_to_dir(
        &self,
        vdir_entry: &VaultEntry,
        target_parent_dir: &Path,
        mk: &[u8; 32],
    ) -> Result<(), String> {
        let dir_path = Self::unique_path(target_parent_dir, &vdir_entry.name);
        fs::create_dir_all(&dir_path).map_err(|e| format!("创建导出目录失败: {e}"))?;

        let children: Vec<VaultEntry> = self
            .entries
            .iter()
            .filter(|e| !e.is_deleted && e.parent_id.as_deref() == Some(&vdir_entry.id))
            .cloned()
            .collect();

        for child in children {
            if child.kind == "vdir" {
                self.export_vdir_to_dir(&child, &dir_path, mk)?;
            } else if child.kind == "folder" {
                let blob = self.data_dir.join(&child.cipher_path);
                let data = crypto::decrypt_file_to_bytes(&blob, mk)?;
                Self::extract_folder_to(&data, &child.name, &dir_path)?;
            } else {
                let blob = self.data_dir.join(&child.cipher_path);
                let out_name = if child.kind == "note" {
                    format!("{}.md", child.name.trim_end_matches(".note"))
                } else {
                    child.name.clone()
                };
                let p = Self::unique_path(&dir_path, &out_name);
                crypto::decrypt_file_stream(&blob, &p, mk)?;
            }
        }
        Ok(())
    }

    pub fn export_entry(&self, id: &str, target_path: &str) -> Result<(), String> {
        let entry = self
            .entries
            .iter()
            .find(|e| e.id == id)
            .cloned()
            .ok_or_else(|| "条目不存在".to_string())?;
        let mk = self.require_unlocked()?;
        let blob_path = self.data_dir.join(&entry.cipher_path);
        let target = PathBuf::from(target_path);
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("创建目录失败: {e}"))?;
        }

        if entry.kind == "vdir" {
            let parent = target
                .parent()
                .ok_or_else(|| "目标路径无父目录".to_string())?;
            let custom_name = target
                .file_name()
                .map(|s| s.to_string_lossy().to_string())
                .unwrap_or_else(|| entry.name.clone());
            let mut renamed = entry.clone();
            renamed.name = custom_name;
            self.export_vdir_to_dir(&renamed, parent, &mk)?;
        } else if entry.kind == "folder" {
            let data = crypto::decrypt_file_to_bytes(&blob_path, &mk)?;
            let parent = target
                .parent()
                .ok_or_else(|| "目标路径无父目录".to_string())?;
            let name = target
                .file_name()
                .map(|s| s.to_string_lossy().to_string())
                .unwrap_or_else(|| entry.name.clone());
            let dir_name = name.strip_suffix(".zip").unwrap_or(&name).to_string();
            Self::extract_folder_to(&data, &dir_name, parent)?;
        } else {
            crypto::decrypt_file_stream(&blob_path, &target, &mk)?;
        }
        Ok(())
    }

    pub fn export_entries_to_dir(&self, ids: &[String], dir: &str) -> Result<(), String> {
        self.export_entries_to_dir_with_progress(ids, dir, |_| {})
    }

    pub fn export_entries_to_dir_with_progress<F>(
        &self,
        ids: &[String],
        dir: &str,
        mut on_progress: F,
    ) -> Result<(), String>
    where
        F: FnMut(crate::models::OperationProgress),
    {
        let mk = self.require_unlocked()?;
        let target_dir = PathBuf::from(dir);
        fs::create_dir_all(&target_dir).map_err(|e| format!("创建目录失败: {e}"))?;
        let total_files = ids.len();

        for (idx, id) in ids.iter().enumerate() {
            let entry = match self.entries.iter().find(|e| e.id == *id).cloned() {
                Some(e) => e,
                None => continue,
            };
            let blob_path = self.data_dir.join(&entry.cipher_path);
            let entry_name = entry.name.clone();
            if entry.kind == "vdir" {
                self.export_vdir_to_dir(&entry, &target_dir, &mk)?;
                on_progress(crate::models::OperationProgress {
                    stage: "export".to_string(),
                    current_file: idx + 1,
                    total_files,
                    file_name: entry_name,
                    processed_bytes: 1,
                    total_bytes: 1,
                    percent: 100.0,
                    is_finished: false,
                });
            } else if entry.kind == "folder" {
                let data = crypto::decrypt_file_to_bytes(&blob_path, &mk)?;
                Self::extract_folder_to(&data, &entry.name, &target_dir)?;
                on_progress(crate::models::OperationProgress {
                    stage: "export".to_string(),
                    current_file: idx + 1,
                    total_files,
                    file_name: entry_name,
                    processed_bytes: entry.size,
                    total_bytes: entry.size,
                    percent: 100.0,
                    is_finished: false,
                });
            } else {
                let p = Self::unique_path(&target_dir, &entry.name);
                crypto::decrypt_file_stream_with_progress(&blob_path, &p, &mk, |done, total| {
                    let percent = if total > 0 {
                        (done as f32 / total as f32) * 100.0
                    } else {
                        100.0
                    };
                    on_progress(crate::models::OperationProgress {
                        stage: "export".to_string(),
                        current_file: idx + 1,
                        total_files,
                        file_name: entry_name.clone(),
                        processed_bytes: done,
                        total_bytes: total,
                        percent,
                        is_finished: false,
                    });
                })?;
            }
        }
        Ok(())
    }

    pub fn restore_entry(&mut self, id: &str) -> Result<(), String> {
        let entry = self
            .entries
            .iter()
            .find(|e| e.id == id)
            .cloned()
            .ok_or_else(|| "条目不存在".to_string())?;
        let mk = self.require_unlocked()?;
        let blob_path = self.data_dir.join(&entry.cipher_path);

        let target_dir = if let Some(op) = &entry.original_path {
            let orig = PathBuf::from(op);
            let parent = orig.parent().map(|p| p.to_path_buf());
            if let Some(pr) = parent {
                if pr.exists() && pr.is_dir() {
                    pr
                } else {
                    default_documents_dir()?
                }
            } else {
                default_documents_dir()?
            }
        } else {
            default_documents_dir()?
        };

        if entry.kind == "vdir" {
            self.export_vdir_to_dir(&entry, &target_dir, &mk)?;
            let ids_to_del = self.collect_descendant_ids(&[id.to_string()]);
            for did in &ids_to_del {
                self.delete_stored_entry(did);
            }
            let _ = self.save_index();
            return Ok(());
        }

        if entry.kind == "folder" {
            let data = crypto::decrypt_file_to_bytes(&blob_path, &mk)?;
            Self::extract_folder_to(&data, &entry.name, &target_dir)?;
        } else {
            let p = Self::unique_path(&target_dir, &entry.name);
            crypto::decrypt_file_stream(&blob_path, &p, &mk)?;
        }
        self.delete_stored_entry(id);
        let _ = self.save_index();
        Ok(())
    }

    /// 收集指定条目 ID 及其在所有子虚拟文件夹内的全部后代 ID。
    fn collect_descendant_ids(&self, root_ids: &[String]) -> Vec<String> {
        let mut result: Vec<String> = Vec::new();
        let mut queue: std::collections::VecDeque<String> = std::collections::VecDeque::new();
        for id in root_ids {
            if !result.contains(id) {
                result.push(id.clone());
                queue.push_back(id.clone());
            }
        }
        while let Some(curr) = queue.pop_front() {
            for e in &self.entries {
                if e.parent_id.as_deref() == Some(curr.as_str()) && !result.contains(&e.id) {
                    result.push(e.id.clone());
                    queue.push_back(e.id.clone());
                }
            }
        }
        result
    }

    /// 创建库内虚拟文件夹（层级结构全部加密保存于索引中，不泄漏明文目录名）。
    pub fn create_virtual_folder(
        &mut self,
        name: &str,
        parent_id: Option<String>,
    ) -> Result<VaultEntry, String> {
        self.require_unlocked()?;
        let trimmed = name.trim();
        if trimmed.is_empty() {
            return Err("文件夹名称不能为空".into());
        }
        if trimmed.contains('/') || trimmed.contains('\\') || trimmed.contains('\0') {
            return Err("文件夹名称不能包含路径分隔符".into());
        }
        if let Some(ref pid) = parent_id {
            if !self
                .entries
                .iter()
                .any(|e| e.id == *pid && e.kind == "vdir" && !e.is_deleted)
            {
                return Err("父级虚拟文件夹不存在".into());
            }
        }
        if self
            .entries
            .iter()
            .any(|e| !e.is_deleted && e.parent_id == parent_id && e.name == trimmed)
        {
            return Err("同级目录下已存在相同名称的条目".into());
        }

        let entry = VaultEntry {
            id: Uuid::new_v4().to_string(),
            name: trimmed.to_string(),
            size: 0,
            added_at: Utc::now().timestamp_millis(),
            kind: "vdir".to_string(),
            original_path: None,
            cipher_path: String::new(),
            is_deleted: false,
            deleted_at: None,
            tags: Vec::new(),
            expires_at: None,
            parent_id,
            thumb_path: None,
            content_hash: None,
            is_starred: false,
            last_accessed_at: None,
            memo: None,
            indexed_text: None,
            revisions: Vec::new(),
            image_dhash: None,
            remind_at: None,
            remind_days_before: None,
            remind_note: None,
        };
        self.entries.push(entry.clone());
        self.save_index()?;
        Ok(entry)
    }

    /// 将选中的条目/文件夹移动到目标虚拟文件夹（传 None 表示移动到根目录），内置防环检测与重名检查。
    pub fn move_entries_to_folder(
        &mut self,
        ids: &[String],
        target_parent_id: Option<String>,
    ) -> Result<(), String> {
        self.require_unlocked()?;
        if ids.is_empty() {
            return Ok(());
        }
        if let Some(ref tid) = target_parent_id {
            if !self
                .entries
                .iter()
                .any(|e| e.id == *tid && e.kind == "vdir" && !e.is_deleted)
            {
                return Err("目标虚拟文件夹不存在".into());
            }
            // 防环检查：target_parent_id 的所有祖先中不能出现待移动的目录本身
            let mut cursor = Some(tid.clone());
            while let Some(curr) = cursor {
                if ids.contains(&curr) {
                    return Err("不能将文件夹移动到其自身或子文件夹内部".into());
                }
                cursor = self
                    .entries
                    .iter()
                    .find(|e| e.id == curr)
                    .and_then(|e| e.parent_id.clone());
            }
        }

        for id in ids {
            let moving_name = match self.entries.iter().find(|e| &e.id == id) {
                Some(e) => e.name.clone(),
                None => continue,
            };
            let conflict = self.entries.iter().any(|e| {
                !e.is_deleted
                    && !ids.contains(&e.id)
                    && e.parent_id == target_parent_id
                    && e.name == moving_name
            });
            if conflict {
                return Err(format!("目标位置已存在同名条目：{moving_name}"));
            }
        }

        let mut changed = false;
        for entry in self.entries.iter_mut() {
            if ids.contains(&entry.id) && entry.parent_id != target_parent_id {
                entry.parent_id = target_parent_id.clone();
                changed = true;
            }
        }
        if changed {
            self.save_index()?;
        }
        Ok(())
    }

    pub fn delete_entry(&mut self, id: &str) -> Result<(), String> {
        self.require_unlocked()?;
        let is_in_trash = {
            let entry = self
                .entries
                .iter()
                .find(|e| e.id == id)
                .ok_or_else(|| "条目不存在".to_string())?;
            entry.is_deleted
        };

        if !is_in_trash {
            self.move_to_trash(&[id.to_string()])
        } else {
            self.delete_stored_entry(id);
            self.save_index()?;
            Ok(())
        }
    }

    pub fn delete_entries(&mut self, ids: &[String]) -> Result<(), String> {
        self.require_unlocked()?;
        let mut to_trash = Vec::new();
        let mut to_shred = Vec::new();

        for entry in &self.entries {
            if ids.contains(&entry.id) {
                if entry.is_deleted {
                    to_shred.push(entry.id.clone());
                } else {
                    to_trash.push(entry.id.clone());
                }
            }
        }

        if !to_trash.is_empty() {
            self.move_to_trash(&to_trash)?;
        }
        if !to_shred.is_empty() {
            self.permanently_delete_entries(&to_shred)?;
        }
        Ok(())
    }

    /// 移入回收站（软删除；若包含虚拟文件夹则自动级联移入所有子条目）
    pub fn move_to_trash(&mut self, ids: &[String]) -> Result<(), String> {
        self.require_unlocked()?;
        let all_ids = self.collect_descendant_ids(ids);
        let now = Utc::now().timestamp_millis();
        let mut changed = false;
        for entry in self.entries.iter_mut() {
            if all_ids.contains(&entry.id) && !entry.is_deleted {
                entry.is_deleted = true;
                entry.deleted_at = Some(now);
                changed = true;
            }
        }
        if changed {
            self.save_index()?;
        }
        Ok(())
    }

    /// 从回收站还原条目（若还原目录则级联还原其子条目；若原父目录仍在回收站或已丢失则自动提升至根目录）
    pub fn restore_from_trash(&mut self, ids: &[String]) -> Result<(), String> {
        self.require_unlocked()?;
        let all_ids = self.collect_descendant_ids(ids);
        let active_dir_ids: std::collections::HashSet<String> = self
            .entries
            .iter()
            .filter(|e| e.kind == "vdir" && (!e.is_deleted || all_ids.contains(&e.id)))
            .map(|e| e.id.clone())
            .collect();

        let mut changed = false;
        for entry in self.entries.iter_mut() {
            if all_ids.contains(&entry.id) && entry.is_deleted {
                entry.is_deleted = false;
                entry.deleted_at = None;
                if let Some(ref pid) = entry.parent_id {
                    if !active_dir_ids.contains(pid) {
                        entry.parent_id = None;
                    }
                }
                changed = true;
            }
        }
        if changed {
            self.save_index()?;
        }
        Ok(())
    }

    /// 彻底物理粉碎指定条目（从磁盘擦除；包含虚拟文件夹时自动级联清理其全部后代条目）
    pub fn permanently_delete_entries(&mut self, ids: &[String]) -> Result<(), String> {
        self.require_unlocked()?;
        let all_ids = self.collect_descendant_ids(ids);
        for id in &all_ids {
            self.delete_stored_entry(id);
        }
        self.save_index()?;
        Ok(())
    }

    /// 一键清空回收站中全部条目（彻底物理粉碎）
    pub fn empty_trash(&mut self) -> Result<usize, String> {
        self.require_unlocked()?;
        let trash_ids: Vec<String> = self
            .entries
            .iter()
            .filter(|e| e.is_deleted)
            .map(|e| e.id.clone())
            .collect();
        let count = trash_ids.len();
        for id in &trash_ids {
            self.delete_stored_entry(id);
        }
        if count > 0 {
            self.save_index()?;
        }
        Ok(count)
    }

    /// 自动物理粉碎回收站中超过保留期限（trash_retention_days）的过期条目。
    pub fn purge_expired_trash(&mut self) -> Result<usize, String> {
        self.require_unlocked()?;
        if self.trash_retention_days == 0 {
            return Ok(0);
        }
        let retention_ms = (self.trash_retention_days as i64) * 24 * 3600 * 1000;
        let cutoff = Utc::now().timestamp_millis() - retention_ms;
        let expired_ids: Vec<String> = self
            .entries
            .iter()
            .filter(|e| e.is_deleted && e.deleted_at.map(|t| t <= cutoff).unwrap_or(false))
            .map(|e| e.id.clone())
            .collect();
        let count = expired_ids.len();
        for id in &expired_ids {
            self.delete_stored_entry(id);
        }
        if count > 0 {
            self.save_index()?;
        }
        Ok(count)
    }

    pub fn get_trash_retention_days(&self) -> u32 {
        self.trash_retention_days
    }

    pub fn set_trash_retention_days(&mut self, days: u32) -> Result<usize, String> {
        self.trash_retention_days = days;
        let mut cfg = load_config(&self.config_path).unwrap_or_default();
        cfg.trash_retention_days = Some(days);
        save_meta_json(&self.config_path, &cfg)?;
        if self.is_unlocked && days > 0 {
            return self.purge_expired_trash();
        }
        Ok(0)
    }

    fn normalize_tags(tags: Vec<String>) -> Vec<String> {
        let mut cleaned: Vec<String> = Vec::new();
        for raw in tags {
            let trimmed: String = raw.trim().chars().take(24).collect();
            if trimmed.is_empty() {
                continue;
            }
            if !cleaned.iter().any(|t| t == &trimmed) {
                cleaned.push(trimmed);
                if cleaned.len() >= 15 {
                    break;
                }
            }
        }
        cleaned
    }

    /// 为指定条目设置自定义标签（自动去重、裁剪空白与长度限制）。
    pub fn set_entry_tags(&mut self, id: &str, tags: Vec<String>) -> Result<VaultEntry, String> {
        self.require_unlocked()?;
        let cleaned = Self::normalize_tags(tags);
        let pos = self
            .entries
            .iter()
            .position(|e| e.id == id)
            .ok_or_else(|| "条目不存在".to_string())?;
        self.entries[pos].tags = cleaned;
        let updated = self.entries[pos].clone();
        self.save_index()?;
        Ok(updated)
    }

    /// 批量为多个条目设置自定义标签（`merge == true` 为追加合并且自动去重，否则为覆盖替换）。
    pub fn set_entries_tags(
        &mut self,
        ids: &[String],
        tags: Vec<String>,
        merge: bool,
    ) -> Result<Vec<VaultEntry>, String> {
        self.require_unlocked()?;
        let id_set: HashSet<&str> = ids.iter().map(|s| s.as_str()).collect();
        if id_set.is_empty() {
            return Ok(Vec::new());
        }
        let cleaned = Self::normalize_tags(tags);
        let mut updated = Vec::new();
        for entry in &mut self.entries {
            if !entry.is_deleted && id_set.contains(entry.id.as_str()) {
                if merge {
                    let mut combined = entry.tags.clone();
                    combined.extend(cleaned.iter().cloned());
                    entry.tags = Self::normalize_tags(combined);
                } else {
                    entry.tags = cleaned.clone();
                }
                updated.push(entry.clone());
            }
        }
        if !updated.is_empty() {
            self.save_index()?;
        }
        Ok(updated)
    }

    /// 设置条目的定时自毁时间戳（unix ms），传 None 表示取消自毁（永久保留）。
    pub fn set_entry_expiration(
        &mut self,
        id: &str,
        expires_at: Option<i64>,
    ) -> Result<VaultEntry, String> {
        self.require_unlocked()?;
        let pos = self
            .entries
            .iter()
            .position(|e| e.id == id)
            .ok_or_else(|| "条目不存在".to_string())?;
        self.entries[pos].expires_at = expires_at;
        let updated = self.entries[pos].clone();
        self.save_index()?;
        Ok(updated)
    }

    /// 批量为多个条目设置或清除定时自毁时间戳（unix ms）。
    pub fn set_entries_expiration(
        &mut self,
        ids: &[String],
        expires_at: Option<i64>,
    ) -> Result<Vec<VaultEntry>, String> {
        self.require_unlocked()?;
        let id_set: HashSet<&str> = ids.iter().map(|s| s.as_str()).collect();
        if id_set.is_empty() {
            return Ok(Vec::new());
        }
        let mut updated = Vec::new();
        for entry in &mut self.entries {
            if !entry.is_deleted && id_set.contains(entry.id.as_str()) {
                entry.expires_at = expires_at;
                updated.push(entry.clone());
            }
        }
        if !updated.is_empty() {
            self.save_index()?;
        }
        Ok(updated)
    }

    /// 扫描并彻底物理销毁已到达自毁时间的条目，返回被销毁的条目名称列表。
    pub fn purge_expired_entries(&mut self) -> Result<Vec<String>, String> {
        self.require_unlocked()?;
        let now = Utc::now().timestamp_millis();
        let expired: Vec<(String, String)> = self
            .entries
            .iter()
            .filter(|e| e.expires_at.map(|ts| now >= ts).unwrap_or(false))
            .map(|e| (e.id.clone(), e.name.clone()))
            .collect();
        if expired.is_empty() {
            return Ok(Vec::new());
        }
        let mut names = Vec::with_capacity(expired.len());
        for (id, name) in expired {
            self.delete_stored_entry(&id);
            names.push(name);
        }
        self.save_index()?;
        Ok(names)
    }

    /// 为重要证件或合同设置非破坏性到期续期提醒（到达到期日时仅做提前/逾期提醒，绝不删除文件）
    pub fn set_entry_reminder(
        &mut self,
        id: &str,
        remind_at: Option<i64>,
        days_before: Option<u32>,
        remind_note: Option<String>,
    ) -> Result<VaultEntry, String> {
        self.require_unlocked()?;
        let pos = self
            .entries
            .iter()
            .position(|e| e.id == id && !e.is_deleted)
            .ok_or_else(|| "条目不存在".to_string())?;
        let clean_note = remind_note
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let clamped_days = days_before.map(|d| d.min(365));
        self.entries[pos].remind_at = remind_at;
        self.entries[pos].remind_days_before = if remind_at.is_some() {
            Some(clamped_days.unwrap_or(30))
        } else {
            None
        };
        self.entries[pos].remind_note = if remind_at.is_some() {
            clean_note
        } else {
            None
        };
        let updated = self.entries[pos].clone();
        self.save_index()?;
        self.append_audit_log(
            "reminder",
            "info",
            if remind_at.is_some() {
                format!("为「{}」设置了到期续期提醒", updated.name)
            } else {
                format!("清除了「{}」的到期提醒", updated.name)
            },
        );
        Ok(updated)
    }

    /// 检查当前保险箱是否已配置胁迫密码（处于伪装解锁模式时一律返回 false，确保绝不泄露伪装身份）。
    pub fn has_duress_password(&self) -> bool {
        if self.is_duress_mode || !self.keyring_path().exists() {
            return false;
        }
        fs::read(self.keyring_path())
            .ok()
            .and_then(|b| serde_json::from_slice::<Keyring>(&b).ok())
            .and_then(|k| k.duress_wrap)
            .is_some()
    }

    /// 为当前真实保险箱设置或更新胁迫密码，并初始化独立的伪装保险箱空间。
    pub fn set_duress_password(&mut self, duress_password: &str) -> Result<(), String> {
        self.require_unlocked()?;
        if self.is_duress_mode {
            return Err("当前状态不允许设置胁迫密码".into());
        }
        if duress_password.chars().count() < 6 {
            return Err("胁迫密码至少需要 6 位字符".into());
        }
        if self.keyring_path().exists() && self.unwrap_with_password(duress_password).is_ok() {
            return Err("胁迫密码不能与真实主密码相同！".into());
        }

        // 生成全新的伪装空间主密钥与加密索引，避免与真实保险箱产生任何密钥关联
        let mut decoy_mk = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut decoy_mk);

        let decoy_vault = self.vault_dir.join("decoy");
        let decoy_data = decoy_vault.join("data");
        let decoy_temp = decoy_vault.join("tmp");
        let _ = fs::remove_dir_all(&decoy_vault);
        create_private_dir(&decoy_data).map_err(|e| format!("创建伪装空间失败: {e}"))?;
        ensure_temp_dir_hidden(&decoy_temp).map_err(|e| format!("创建伪装临时目录失败: {e}"))?;

        // 在伪装空间预先放入 1 份逼真的日常便签，防止空库引起怀疑
        let note_id = Uuid::new_v4().to_string();
        let note_blob_name = format!("{note_id}.bin");
        let note_text = "1. 牛奶、全麦面包、鸡蛋\n2. 缴纳本月物业费与水电\n3. 周末整理书房";
        crypto::encrypt_bytes_to_file(
            note_text.as_bytes(),
            &decoy_data.join(&note_blob_name),
            &decoy_mk,
        )?;
        let decoy_entries = vec![VaultEntry {
            id: note_id,
            name: "日常备忘录.note".into(),
            size: note_text.len() as u64,
            added_at: Utc::now().timestamp_millis(),
            kind: "note".into(),
            original_path: None,
            cipher_path: note_blob_name,
            is_deleted: false,
            deleted_at: None,
            tags: vec!["日常".into()],
            expires_at: None,
            parent_id: None,
            thumb_path: None,
            content_hash: None,
            is_starred: false,
            last_accessed_at: None,
            memo: None,
            indexed_text: Some(note_text.to_string()),
            revisions: Vec::new(),
            image_dhash: None,
            remind_at: None,
            remind_days_before: None,
            remind_note: None,
        }];

        let decoy_anchor = format!("{}__decoy", self.current_vault_id);
        let gen = load_generation_anchor(&decoy_anchor)
            .map(|g| g.saturating_add(1))
            .unwrap_or(1);
        let decoy_index = IndexData {
            generation: gen,
            entries: decoy_entries,
            padding: Some(crypto::random_bytes(64)),
        };
        let decoy_json =
            serde_json::to_vec(&decoy_index).map_err(|e| format!("序列化伪装索引失败: {e}"))?;
        let decoy_enc = crypto::encrypt(&decoy_json, &decoy_mk)?;
        atomic_write(&decoy_vault.join("index.enc.bak"), &decoy_enc)?;
        atomic_write(&decoy_vault.join("index.enc"), &decoy_enc)?;
        store_generation_anchor(&decoy_anchor, gen);

        // 用胁迫密码派生密钥包装伪装空间主密钥，写入 keyring.json
        let duress_salt = crypto::random_bytes(crypto::SALT_LEN);
        let mem = crypto::ARGON2_DEFAULT_MEMORY_KIB;
        let iters = crypto::ARGON2_DEFAULT_ITERATIONS;
        let para = crypto::ARGON2_DEFAULT_PARALLELISM;
        let mut duress_kek =
            crypto::derive_key_argon2id(duress_password, &duress_salt, mem, iters, para)?;
        let duress_wrap = crypto::encrypt(&decoy_mk, &duress_kek)?;
        crypto::zeroize_slice(&mut duress_kek);
        crypto::zeroize_slice(&mut decoy_mk);

        let bytes = fs::read(self.keyring_path()).map_err(|e| format!("读取 keyring 失败: {e}"))?;
        let mut keyring: Keyring =
            serde_json::from_slice(&bytes).map_err(|e| format!("解析 keyring 失败: {e}"))?;
        keyring.duress_wrap = Some(duress_wrap);
        keyring.duress_salt = Some(duress_salt);
        keyring.duress_memory_kib = Some(mem);
        keyring.duress_iterations = Some(iters);
        keyring.duress_parallelism = Some(para);

        let updated =
            serde_json::to_vec(&keyring).map_err(|e| format!("序列化 keyring 失败: {e}"))?;
        atomic_write(&self.keyring_path(), &updated)?;
        Ok(())
    }

    /// 清除当前保险箱的胁迫密码并彻底清理伪装空间目录。
    pub fn clear_duress_password(&mut self) -> Result<(), String> {
        self.require_unlocked()?;
        if self.is_duress_mode {
            return Err("当前状态不允许清除胁迫密码".into());
        }
        if self.keyring_path().exists() {
            let bytes =
                fs::read(self.keyring_path()).map_err(|e| format!("读取 keyring 失败: {e}"))?;
            let mut keyring: Keyring =
                serde_json::from_slice(&bytes).map_err(|e| format!("解析 keyring 失败: {e}"))?;
            keyring.duress_wrap = None;
            keyring.duress_salt = None;
            keyring.duress_memory_kib = None;
            keyring.duress_iterations = None;
            keyring.duress_parallelism = None;
            let updated =
                serde_json::to_vec(&keyring).map_err(|e| format!("序列化 keyring 失败: {e}"))?;
            atomic_write(&self.keyring_path(), &updated)?;
        }
        let decoy_vault = self.vault_dir.join("decoy");
        if decoy_vault.exists() {
            let _ = fs::remove_dir_all(&decoy_vault);
        }
        Ok(())
    }

    /// 递归把虚拟目录树写入 .flock 分享包的 zip 归档
    fn append_vdir_to_zip(
        &self,
        vdir: &VaultEntry,
        prefix: &str,
        zip: &mut ZipWriter<std::io::Cursor<&mut Vec<u8>>>,
        opts: FileOptions<'_, ()>,
        mk: &[u8; 32],
    ) -> Result<(), String> {
        let dir_prefix = if prefix.is_empty() {
            vdir.name.clone()
        } else {
            format!("{prefix}/{}", vdir.name)
        };
        let _ = zip.add_directory(&dir_prefix, opts);

        let children: Vec<&VaultEntry> = self
            .entries
            .iter()
            .filter(|e| !e.is_deleted && e.parent_id.as_deref() == Some(&vdir.id))
            .collect();

        for child in children {
            if child.kind == "vdir" {
                self.append_vdir_to_zip(child, &dir_prefix, zip, opts, mk)?;
            } else {
                let blob_path = self.data_dir.join(&child.cipher_path);
                let mut plain = crypto::decrypt_file_to_bytes(&blob_path, mk)?;
                if child.kind == "folder" {
                    let mut folder_zip = zip::ZipArchive::new(std::io::Cursor::new(&plain))
                        .map_err(|e| format!("读取文件夹归档失败: {e}"))?;
                    for i in 0..folder_zip.len() {
                        let mut inner = folder_zip
                            .by_index(i)
                            .map_err(|e| format!("读取压缩条目失败: {e}"))?;
                        let inner_name = inner.name().to_string();
                        if inner_name.contains("..") {
                            continue;
                        }
                        let arc_name = format!("{dir_prefix}/{}/{}", child.name, inner_name);
                        if inner.is_dir() {
                            zip.add_directory(&arc_name, opts)
                                .map_err(|e| format!("写入目录项失败: {e}"))?;
                        } else {
                            zip.start_file(&arc_name, opts)
                                .map_err(|e| format!("写入文件项失败: {e}"))?;
                            std::io::copy(&mut inner, zip)
                                .map_err(|e| format!("复制文件流失败: {e}"))?;
                        }
                    }
                } else {
                    let fname = if child.kind == "note" {
                        format!("{}.md", child.name.trim_end_matches(".note"))
                    } else {
                        child.name.clone()
                    };
                    let arc_name = format!("{dir_prefix}/{fname}");
                    zip.start_file(&arc_name, opts)
                        .map_err(|e| format!("写入加密包条目失败: {e}"))?;
                    zip.write_all(&plain)
                        .map_err(|e| format!("写入加密包内容失败: {e}"))?;
                }
                plain.zeroize();
            }
        }
        Ok(())
    }

    /// 将选中的一个或多个条目打包为独立便携加密包（.flock），使用传输口令保护。
    pub fn export_flock_pack(
        &self,
        ids: &[String],
        password: &str,
        out_path: &str,
    ) -> Result<(), String> {
        let mk = self.require_unlocked()?;
        if ids.is_empty() {
            return Err("请至少选择一个要分享的条目".into());
        }

        let mut zip_buf: Vec<u8> = Vec::new();
        let mut manifest_items = Vec::new();
        {
            let mut zip = ZipWriter::new(std::io::Cursor::new(&mut zip_buf));
            let opts =
                FileOptions::<'_, ()>::default().compression_method(CompressionMethod::Deflated);

            for id in ids {
                let entry = self
                    .entries
                    .iter()
                    .find(|e| &e.id == id)
                    .ok_or_else(|| format!("条目不存在: {id}"))?;

                if entry.kind == "vdir" {
                    self.append_vdir_to_zip(entry, "", &mut zip, opts, &mk)?;
                } else {
                    let blob_path = self.data_dir.join(&entry.cipher_path);
                    let mut plain = crypto::decrypt_file_to_bytes(&blob_path, &mk)?;

                    if entry.kind == "folder" {
                        let mut folder_zip = zip::ZipArchive::new(std::io::Cursor::new(&plain))
                            .map_err(|e| format!("读取文件夹归档失败: {e}"))?;
                        for i in 0..folder_zip.len() {
                            let mut inner = folder_zip
                                .by_index(i)
                                .map_err(|e| format!("读取压缩条目失败: {e}"))?;
                            let inner_name = inner.name().to_string();
                            if inner_name.contains("..") {
                                continue;
                            }
                            let arc_name = format!("{}/{}", entry.name, inner_name);
                            if inner.is_dir() {
                                zip.add_directory(&arc_name, opts)
                                    .map_err(|e| format!("写入目录项失败: {e}"))?;
                            } else {
                                zip.start_file(&arc_name, opts)
                                    .map_err(|e| format!("写入文件项失败: {e}"))?;
                                std::io::copy(&mut inner, &mut zip)
                                    .map_err(|e| format!("复制文件流失败: {e}"))?;
                            }
                        }
                    } else {
                        let file_name = if entry.kind == "note" {
                            format!("{}.md", entry.name.trim_end_matches(".note"))
                        } else {
                            entry.name.clone()
                        };
                        zip.start_file(&file_name, opts)
                            .map_err(|e| format!("写入加密包条目失败: {e}"))?;
                        zip.write_all(&plain)
                            .map_err(|e| format!("写入加密包内容失败: {e}"))?;
                    }
                    plain.zeroize();
                }

                manifest_items.push(crate::pack::FlockPackItem {
                    name: entry.name.clone(),
                    kind: entry.kind.clone(),
                    size: entry.size,
                });
            }
            zip.finish().map_err(|e| format!("完成打包归档失败: {e}"))?;
        }

        let manifest = crate::pack::FlockManifest {
            version: 1,
            created_at: Utc::now().timestamp_millis(),
            items: manifest_items,
        };
        let res = crate::pack::write_flock_pack_from_zip(
            &zip_buf,
            &manifest,
            password,
            Path::new(out_path),
        );
        zip_buf.zeroize();
        res
    }

    fn collect_plain_items_for_share(
        &self,
        entry: &VaultEntry,
        prefix: &str,
        out: &mut Vec<(String, Vec<u8>)>,
        total_bytes: &mut usize,
        mk: &[u8; 32],
    ) -> Result<(), String> {
        const MAX_HTML_BUNDLE_BYTES: usize = 150 * 1024 * 1024;
        if entry.kind == "vdir" {
            let folder_prefix = if prefix.is_empty() {
                entry.name.clone()
            } else {
                format!("{prefix}/{}", entry.name)
            };
            let children: Vec<VaultEntry> = self
                .entries
                .iter()
                .filter(|e| !e.is_deleted && e.parent_id.as_deref() == Some(entry.id.as_str()))
                .cloned()
                .collect();
            for ch in children {
                self.collect_plain_items_for_share(&ch, &folder_prefix, out, total_bytes, mk)?;
            }
            return Ok(());
        }

        let blob_path = self.data_dir.join(&entry.cipher_path);
        let mut plain = crypto::decrypt_file_to_bytes(&blob_path, mk)?;
        if entry.kind == "folder" {
            let dir_prefix = if prefix.is_empty() {
                entry.name.clone()
            } else {
                format!("{prefix}/{}", entry.name)
            };
            {
                let mut folder_zip = zip::ZipArchive::new(std::io::Cursor::new(&plain))
                    .map_err(|e| format!("读取文件夹归档失败: {e}"))?;
                for i in 0..folder_zip.len() {
                    let mut inner = folder_zip
                        .by_index(i)
                        .map_err(|e| format!("读取压缩条目失败: {e}"))?;
                    let inner_name = inner.name().to_string();
                    if inner.is_dir() || inner_name.contains("..") {
                        continue;
                    }
                    let mut buf = Vec::new();
                    std::io::Read::read_to_end(&mut inner, &mut buf)
                        .map_err(|e| format!("读取条目数据失败: {e}"))?;
                    *total_bytes = total_bytes.saturating_add(buf.len());
                    if *total_bytes > MAX_HTML_BUNDLE_BYTES {
                        buf.zeroize();
                        return Err("单文件 HTML 自解密包体积上限为 150 MB，超大容量请改用 .flock 格式".into());
                    }
                    out.push((format!("{dir_prefix}/{inner_name}"), buf));
                }
            }
            plain.zeroize();
        } else {
            let file_name = if entry.kind == "note" {
                format!("{}.md", entry.name.trim_end_matches(".note"))
            } else {
                entry.name.clone()
            };
            let rel_path = if prefix.is_empty() {
                file_name
            } else {
                format!("{prefix}/{file_name}")
            };
            *total_bytes = total_bytes.saturating_add(plain.len());
            if *total_bytes > MAX_HTML_BUNDLE_BYTES {
                plain.zeroize();
                return Err("单文件 HTML 自解密包体积上限为 150 MB，超大容量请改用 .flock 格式".into());
            }
            out.push((rel_path, plain));
        }
        Ok(())
    }

    /// 导出零客户端依赖、纯浏览器 WebCrypto 自解密的 `.html` 安全分享包
    pub fn export_self_decrypting_html(
        &self,
        ids: &[String],
        title: &str,
        password: &str,
        out_path: &str,
    ) -> Result<(), String> {
        let mk = self.require_unlocked()?;
        if ids.is_empty() {
            return Err("请至少选择一个要分享的条目".into());
        }
        let mut collected: Vec<(String, Vec<u8>)> = Vec::new();
        let mut total_bytes = 0usize;
        for id in ids {
            let entry = self
                .entries
                .iter()
                .find(|e| &e.id == id && !e.is_deleted)
                .ok_or_else(|| format!("条目不存在: {id}"))?;
            self.collect_plain_items_for_share(entry, "", &mut collected, &mut total_bytes, &mk)?;
        }
        if collected.is_empty() {
            return Err("所选内容中不包含可导出的文件".into());
        }
        let pack_title = if title.trim().is_empty() {
            "FileLocker_Share"
        } else {
            title.trim()
        };
        let res = crate::pack::write_self_decrypting_html(
            &collected,
            pack_title,
            password,
            Path::new(out_path),
        );
        for (_, mut buf) in collected {
            buf.zeroize();
        }
        if res.is_ok() {
            self.append_audit_log(
                "export_html",
                "info",
                format!("导出自解密单文件 HTML 分享包「{pack_title}」（{} 项）", ids.len()),
            );
        }
        res
    }

    /// 将 `.flock` 独立加密包解密后直接导入当前已解锁的保险箱（零临时明文残留）。
    pub fn import_flock_pack(
        &mut self,
        pack_path: &str,
        password: &str,
    ) -> Result<Vec<VaultEntry>, String> {
        self.require_unlocked()?;
        let work_dir =
            std::env::temp_dir().join(format!("filelocker_pack_import_{}", Uuid::new_v4()));
        ensure_temp_dir_hidden(&work_dir).map_err(|e| format!("创建隔离目录失败: {e}"))?;

        let prev_shred = self.shred_source;
        self.shred_source = true;
        let res = (|| -> Result<Vec<VaultEntry>, String> {
            let paths =
                crate::pack::extract_flock_pack_to_dir(Path::new(pack_path), password, &work_dir)?;
            let path_strs: Vec<String> = paths
                .into_iter()
                .map(|p| p.to_string_lossy().to_string())
                .collect();
            self.add_files(path_strs)
        })();
        self.shred_source = prev_shred;

        remove_plain_path(&work_dir);
        res
    }

    /// 导出当前保险箱的整库加密备份包（.flockvault）。
    pub fn export_vault_backup(&self, out_path: &str) -> Result<(), String> {
        self.require_unlocked()?;
        crate::pack::export_vault_backup(
            &self.vault_dir,
            &self.current_vault_name,
            self.entries.len(),
            Path::new(out_path),
        )
    }

    /// 从 `.flockvault` 整库加密备份恢复为新的独立保险箱并自动注册到保险箱列表。
    pub fn import_vault_backup(&mut self, backup_path: &str) -> Result<VaultInfo, String> {
        let new_id = Uuid::new_v4().to_string();
        let target_dir = vault_dir_for(&self.data_base, &new_id);
        let manifest = crate::pack::import_vault_backup(Path::new(backup_path), &target_dir)?;
        strip_orphaned_duress_in_keyring(&target_dir);

        let mut profiles = load_vault_profiles(&self.data_base);
        let mut final_name = manifest.vault_name.trim().to_string();
        if final_name.is_empty() {
            final_name = "恢复的保险箱".to_string();
        }
        if profiles.iter().any(|p| p.name == final_name) {
            final_name = format!("{final_name} (恢复)");
        }

        profiles.push(VaultProfile {
            id: new_id.clone(),
            name: final_name.clone(),
            created_at: Utc::now().timestamp_millis(),
        });
        save_vault_profiles(&self.data_base, &profiles)?;
        self.switch_vault(&new_id)?;
        Ok(self.get_current_vault_info())
    }

    /// 供本地 WebDAV 虚拟盘列出当前已解锁的活跃文件与便签映射名称。
    pub fn list_webdav_entries(&self) -> Result<Vec<(String, VaultEntry)>, String> {
        self.require_unlocked()?;
        let mut out = Vec::new();
        for e in &self.entries {
            if e.is_deleted || e.kind == "folder" || e.kind == "vdir" {
                continue;
            }
            let vname = if e.kind == "note" {
                format!("{}.md", e.name.trim_end_matches(".note"))
            } else {
                e.name.clone()
            };
            out.push((vname, e.clone()));
        }
        Ok(out)
    }

    /// 供 WebDAV 在内存中直接读取条目明文字节。
    pub fn read_webdav_bytes(&self, virtual_name: &str) -> Result<(VaultEntry, Vec<u8>), String> {
        let mk = self.require_unlocked()?;
        let list = self.list_webdav_entries()?;
        let (_, entry) = list
            .into_iter()
            .find(|(vname, _)| vname == virtual_name)
            .ok_or_else(|| "条目不存在".to_string())?;
        let blob_path = self.data_dir.join(&entry.cipher_path);
        let bytes = crypto::decrypt_file_to_bytes(&blob_path, &mk)?;
        Ok((entry, bytes))
    }

    /// 供 WebDAV 写入或更新文件（直接内存分块加密写回，0 明文落盘）。
    pub fn upsert_webdav_bytes(&mut self, virtual_name: &str, data: &[u8]) -> Result<(), String> {
        let mk = self.require_unlocked()?;
        let trimmed = virtual_name.trim();
        if trimmed.is_empty() || trimmed.contains('/') || trimmed.contains('\\') {
            return Err("非法文件名".into());
        }

        // 检查是否匹配现有活跃条目
        let existing_id = self
            .list_webdav_entries()?
            .into_iter()
            .find(|(vname, _)| vname == trimmed)
            .map(|(_, e)| e.id);

        if let Some(id) = existing_id {
            if let Some(pos) = self.entries.iter().position(|e| e.id == id) {
                let blob_path = self.data_dir.join(&self.entries[pos].cipher_path);
                let compress = crypto::should_compress_path(Path::new(trimmed));
                crypto::encrypt_bytes_to_file_smart(data, &blob_path, &mk, compress)?;
                self.entries[pos].size = data.len() as u64;
                self.entries[pos].content_hash = Some(crypto::sha256_bytes(data));
                let ext = Path::new(trimmed)
                    .extension()
                    .and_then(|s| s.to_str())
                    .unwrap_or("");
                if is_searchable_doc_ext(ext) {
                    self.entries[pos].indexed_text = media::extract_searchable_text(ext, data, false);
                }
                self.save_index()?;
                return Ok(());
            }
        }

        // 新增条目
        create_private_dir(&self.data_dir).map_err(|e| format!("创建 data 目录失败: {e}"))?;
        let new_id = Uuid::new_v4().to_string();
        let blob_name = format!("{new_id}.bin");
        let blob_path = self.data_dir.join(&blob_name);
        let compress = crypto::should_compress_path(Path::new(trimmed));
        crypto::encrypt_bytes_to_file_smart(data, &blob_path, &mk, compress)?;
        let ext = Path::new(trimmed)
            .extension()
            .and_then(|s| s.to_str())
            .unwrap_or("");
        let indexed_text = if is_searchable_doc_ext(ext) {
            media::extract_searchable_text(ext, data, false)
        } else {
            None
        };

        let entry = VaultEntry {
            id: new_id,
            name: trimmed.to_string(),
            size: data.len() as u64,
            added_at: Utc::now().timestamp_millis(),
            kind: "file".into(),
            original_path: None,
            cipher_path: blob_name,
            is_deleted: false,
            deleted_at: None,
            tags: Vec::new(),
            expires_at: None,
            parent_id: None,
            thumb_path: None,
            content_hash: Some(crypto::sha256_bytes(data)),
            is_starred: false,
            last_accessed_at: None,
            memo: None,
            indexed_text,
            revisions: Vec::new(),
            image_dhash: None,
            remind_at: None,
            remind_days_before: None,
            remind_note: None,
        };
        self.entries.push(entry);
        self.save_index()?;
        Ok(())
    }

    /// 新建或更新机密便签（Secure Note），支持指定所属虚拟文件夹
    pub fn save_note(
        &mut self,
        id: Option<String>,
        title: &str,
        content: &str,
    ) -> Result<VaultEntry, String> {
        self.save_note_in_folder(id, title, content, None)
    }

    pub fn save_note_in_folder(
        &mut self,
        id: Option<String>,
        title: &str,
        content: &str,
        parent_id: Option<String>,
    ) -> Result<VaultEntry, String> {
        let mk = self.require_unlocked()?;
        let trimmed_title = title.trim();
        let display_title = if trimmed_title.is_empty() {
            "无标题便签"
        } else {
            trimmed_title
        };

        let note_bytes = content.as_bytes();
        let note_size = note_bytes.len() as u64;

        if let Some(target_id) = id {
            let pos = self
                .entries
                .iter()
                .position(|e| e.id == target_id)
                .ok_or_else(|| "便签不存在".to_string())?;

            self.snapshot_entry_revision_at(pos, Some("便签保存前自动快照".into()), 0);

            let blob_path = self.data_dir.join(&self.entries[pos].cipher_path);
            crypto::encrypt_bytes_to_file_smart(note_bytes, &blob_path, &mk, true)?;

            let entry = &mut self.entries[pos];
            entry.name = format!("{display_title}.note");
            entry.size = note_size;
            entry.content_hash = Some(crypto::sha256_bytes(note_bytes));
            entry.indexed_text = media::extract_searchable_text("note", note_bytes, true);
            let updated = entry.clone();
            self.save_index()?;
            Ok(updated)
        } else {
            if let Some(ref pid) = parent_id {
                if !self
                    .entries
                    .iter()
                    .any(|e| e.id == *pid && e.kind == "vdir" && !e.is_deleted)
                {
                    return Err("目标虚拟文件夹不存在".into());
                }
            }
            let new_id = Uuid::new_v4().to_string();
            let blob_name = format!("{new_id}.bin");
            let blob_path = self.data_dir.join(&blob_name);

            crypto::encrypt_bytes_to_file_smart(note_bytes, &blob_path, &mk, true)?;

            let entry = VaultEntry {
                id: new_id,
                name: format!("{display_title}.note"),
                size: note_size,
                added_at: Utc::now().timestamp_millis(),
                kind: "note".into(),
                original_path: None,
                cipher_path: blob_name,
                is_deleted: false,
                deleted_at: None,
                tags: Vec::new(),
                expires_at: None,
                parent_id,
                thumb_path: None,
                content_hash: Some(crypto::sha256_bytes(note_bytes)),
                is_starred: false,
                last_accessed_at: None,
                memo: None,
                indexed_text: media::extract_searchable_text("note", note_bytes, true),
                revisions: Vec::new(),
                image_dhash: None,
                remind_at: None,
                remind_days_before: None,
                remind_note: None,
            };
            self.entries.push(entry.clone());
            self.save_index()?;
            Ok(entry)
        }
    }

    /// 读取机密便签明文文本
    pub fn read_note(&self, id: &str) -> Result<String, String> {
        let mk = self.require_unlocked()?;
        let entry = self
            .entries
            .iter()
            .find(|e| e.id == id)
            .ok_or_else(|| "条目不存在".to_string())?;

        let blob_path = self.data_dir.join(&entry.cipher_path);
        let bytes = crypto::decrypt_file_to_bytes(&blob_path, &mk)?;
        String::from_utf8(bytes).map_err(|e| format!("便签文本编码错误: {e}"))
    }

    fn delete_stored_entry(&mut self, id: &str) {
        if let Some(pos) = self.entries.iter().position(|e| e.id == id) {
            let entry = self.entries.remove(pos);
            if !entry.cipher_path.is_empty() {
                let blob = self.data_dir.join(&entry.cipher_path);
                let _ = best_effort_erase_file(&blob);
            }
            if let Some(ref tp) = entry.thumb_path {
                if !tp.is_empty() {
                    let _ = best_effort_erase_file(&self.data_dir.join(tp));
                }
            }
            for rev in &entry.revisions {
                if !rev.cipher_path.is_empty() {
                    let _ = best_effort_erase_file(&self.data_dir.join(&rev.cipher_path));
                }
            }
            let _ = self.finish_entry_edit(id);
        }
    }

    /// 一键清除当前保险箱已保存在系统钥匙串中的凭据
    pub fn forget_saved_password(&mut self) -> Result<(), String> {
        self.forget_device_credentials();
        self.clear_session_pin();
        Ok(())
    }

    pub fn change_password(&mut self, old: &str, new: &str) -> Result<String, String> {
        let mk = self.require_unlocked()?;
        validate_password_strength(new)?;
        if self.keyring_path().exists() {
            let salt = fs::read(self.salt_path()).map_err(|e| format!("读取 salt 失败: {e}"))?;
            let keyring_bytes =
                fs::read(self.keyring_path()).map_err(|e| format!("读取 keyring 失败: {e}"))?;
            let keyring: Keyring = serde_json::from_slice(&keyring_bytes)
                .map_err(|e| format!("解析 keyring 失败: {e}"))?;
            let kdf_type = keyring
                .kdf_type
                .as_deref()
                .unwrap_or(crypto::KDF_TYPE_PBKDF2);
            let mut kek = if kdf_type == crypto::KDF_TYPE_ARGON2ID {
                let mem = keyring
                    .memory_kib
                    .unwrap_or(crypto::ARGON2_DEFAULT_MEMORY_KIB);
                let iters = keyring
                    .iterations
                    .unwrap_or(crypto::ARGON2_DEFAULT_ITERATIONS);
                let par = keyring
                    .parallelism
                    .unwrap_or(crypto::ARGON2_DEFAULT_PARALLELISM);
                crypto::derive_key_argon2id(old, &salt, mem, iters, par)?
            } else {
                let iters = keyring
                    .iterations
                    .unwrap_or(crypto::LEGACY_PBKDF2_ITERATIONS);
                crypto::derive_key_password_with_iter(old, &salt, iters)
            };
            let _ = crypto::decrypt(&keyring.password_wrap, &kek)?;
            crypto::zeroize_slice(&mut kek);
        } else {
            let salt = fs::read(self.salt_path()).map_err(|e| format!("读取 salt 失败: {e}"))?;
            let mut kek = crypto::derive_key_password(old, &salt);
            let enc = fs::read(self.index_path()).map_err(|e| format!("读取索引失败: {e}"))?;
            let _ = crypto::decrypt(&enc, &kek)?;
            crypto::zeroize_slice(&mut kek);
        }

        let new_recovery = crypto::generate_recovery_code();
        self.rewrite_keyring(&mk, new, &new_recovery)?;
        self.clear_session_pin();
        if self.has_saved_password() {
            let _ = self.remember_device_credentials(&mk);
        }
        self.append_audit_log("password_change", "info", "已更改保险箱主密码并刷新恢复码");
        Ok(new_recovery)
    }

    pub fn recover_password(
        &mut self,
        recovery_code: &str,
        new_password: &str,
    ) -> Result<String, String> {
        if !self.vault_exists() {
            return Err("保险箱不存在".into());
        }
        if !self.keyring_path().exists() {
            return Err("该保险箱未设置恢复码，无法通过恢复码重置".into());
        }
        validate_password_strength(new_password)?;

        // 恢复码同样需要限流，否则可被无限次尝试而绕过密码侧的冷却保护。
        self.refresh_guard();
        let now = Utc::now().timestamp();
        if let Some(lockout) = self.recovery_lockout_until {
            if now < lockout {
                let remaining = lockout - now;
                return Err(format!(
                    "恢复码输错次数过多，安全保护中，请等待 {remaining} 秒后再试"
                ));
            } else {
                self.recovery_lockout_until = None;
            }
        }

        let mk = match self.unwrap_with_recovery(recovery_code) {
            Ok(mk) => {
                self.recovery_failed_attempts = 0;
                self.recovery_lockout_until = None;
                self.persist_guard();
                mk
            }
            Err(_) => {
                self.recovery_failed_attempts += 1;
                let cooldown = Self::lockout_cooldown(self.recovery_failed_attempts);
                if cooldown > 0 {
                    self.recovery_lockout_until = Some(Utc::now().timestamp() + cooldown);
                }
                self.persist_guard();
                self.record_pending_audit(
                    "unlock_failed",
                    "alert",
                    &format!("恢复码重置失败（连续第 {} 次尝试）", self.recovery_failed_attempts),
                );
                if cooldown > 0 {
                    return Err(format!(
                        "恢复码错误！已连续输错 {} 次，安全保护触发，请等待 {} 秒后再试",
                        self.recovery_failed_attempts, cooldown
                    ));
                }
                let tries_left = 3 - self.recovery_failed_attempts;
                return Err(format!(
                    "恢复码错误！剩余 {} 次尝试后将触发安全冷却延迟",
                    tries_left
                ));
            }
        };
        self.finalize_password_recovery(mk, new_password, "已通过恢复码重置主密码并解锁")
    }

    /// 生成 Shamir (k-of-n) 门限密钥分片，用于无单点失窃风险的纸质/多点备份恢复
    pub fn generate_recovery_shards(
        &self,
        threshold: u8,
        total: u8,
    ) -> Result<ShamirShardsResult, String> {
        let mk = self.require_unlocked()?;
        if self.is_duress_mode {
            return Err("伪装空间不支持导出真实门限恢复分片".into());
        }
        let shards = crypto::split_secret_shamir(&mk, threshold, total)?;
        self.append_audit_log(
            "recovery_shards",
            "warn",
            format!("已生成 {threshold}-of-{total} Shamir 密钥恢复分片"),
        );
        Ok(ShamirShardsResult {
            threshold,
            total,
            shards,
        })
    }

    /// 使用收集到的 Shamir 门限恢复分片重置主密码并直接解锁保险箱
    pub fn recover_password_with_shards(
        &mut self,
        shards: Vec<String>,
        new_password: &str,
    ) -> Result<String, String> {
        if !self.vault_exists() {
            return Err("保险箱不存在".into());
        }
        validate_password_strength(new_password)?;

        self.refresh_guard();
        let now = Utc::now().timestamp();
        if let Some(lockout) = self.recovery_lockout_until {
            if now < lockout {
                let remaining = lockout - now;
                return Err(format!(
                    "恢复验证输错次数过多，安全保护中，请等待 {remaining} 秒后再试"
                ));
            } else {
                self.recovery_lockout_until = None;
            }
        }

        let mk = match crypto::combine_shards_shamir(&shards) {
            Ok(mk) if self.load_index_with_key(&mk).is_ok() => {
                self.recovery_failed_attempts = 0;
                self.recovery_lockout_until = None;
                self.persist_guard();
                mk
            }
            Ok(mut mk) => {
                crypto::zeroize_slice(&mut mk);
                return Err("分片不属于当前选中的保险箱".into());
            }
            Err(err_msg) => {
                self.recovery_failed_attempts += 1;
                let cooldown = Self::lockout_cooldown(self.recovery_failed_attempts);
                if cooldown > 0 {
                    self.recovery_lockout_until = Some(Utc::now().timestamp() + cooldown);
                }
                self.persist_guard();
                self.record_pending_audit(
                    "unlock_failed",
                    "alert",
                    &format!("分片恢复重置失败（连续第 {} 次尝试）", self.recovery_failed_attempts),
                );
                if cooldown > 0 {
                    return Err(format!(
                        "{err_msg}；安全冷却已触发，请等待 {} 秒后再试",
                        cooldown
                    ));
                }
                return Err(err_msg);
            }
        };
        self.finalize_password_recovery(mk, new_password, "已通过 Shamir 门限分片重置主密码并解锁")
    }

    fn finalize_password_recovery(
        &mut self,
        mk: [u8; 32],
        new_password: &str,
        audit_msg: &str,
    ) -> Result<String, String> {
        let _ = self.load_index_with_key(&mk)?;
        let new_recovery = crypto::generate_recovery_code();
        self.rewrite_keyring(&mk, new_password, &new_recovery)?;
        self.clear_session_pin();
        if self.has_saved_password() {
            let _ = self.remember_device_credentials(&mk);
        }
        self.entries = self.load_index_with_key(&mk)?;
        self.master_key = Some(crypto::ProtectedMasterKey::new(mk));
        self.is_unlocked = true;
        self.failed_attempts = 0;
        self.lockout_until = None;
        self.persist_guard();
        self.touch();
        let _ = self.purge_expired_trash();
        let _ = self.purge_expired_entries();
        self.flush_pending_audit_events();
        self.append_audit_log("recovery", "warn", audit_msg);
        Ok(new_recovery)
    }

    fn rewrite_keyring(
        &self,
        master_key: &[u8; 32],
        password: &str,
        recovery_code: &str,
    ) -> Result<(), String> {
        let password_salt = crypto::random_bytes(crypto::SALT_LEN);
        let mut password_kek = crypto::derive_key_argon2id(
            password,
            &password_salt,
            crypto::ARGON2_DEFAULT_MEMORY_KIB,
            crypto::ARGON2_DEFAULT_ITERATIONS,
            crypto::ARGON2_DEFAULT_PARALLELISM,
        )?;
        let password_wrap = crypto::encrypt(master_key, &password_kek)?;
        crypto::zeroize_slice(&mut password_kek);

        let recovery_salt = crypto::random_bytes(crypto::SALT_LEN);
        let mut recovery_kek = crypto::derive_key_recovery_argon2id(
            recovery_code,
            &recovery_salt,
            crypto::ARGON2_DEFAULT_MEMORY_KIB,
            crypto::ARGON2_DEFAULT_ITERATIONS,
            crypto::ARGON2_DEFAULT_PARALLELISM,
        )?;
        let recovery_wrap = crypto::encrypt(master_key, &recovery_kek)?;
        crypto::zeroize_slice(&mut recovery_kek);

        let prev_duress = fs::read(self.keyring_path())
            .ok()
            .and_then(|b| serde_json::from_slice::<Keyring>(&b).ok());

        let keyring = Keyring {
            version: KEYRING_VERSION,
            password_wrap,
            recovery_salt,
            recovery_wrap,
            iterations: Some(crypto::ARGON2_DEFAULT_ITERATIONS),
            recovery_iterations: Some(crypto::ARGON2_DEFAULT_ITERATIONS),
            kdf_type: Some(crypto::KDF_TYPE_ARGON2ID.to_string()),
            memory_kib: Some(crypto::ARGON2_DEFAULT_MEMORY_KIB),
            parallelism: Some(crypto::ARGON2_DEFAULT_PARALLELISM),
            recovery_kdf_type: Some(crypto::KDF_TYPE_ARGON2ID.to_string()),
            recovery_memory_kib: Some(crypto::ARGON2_DEFAULT_MEMORY_KIB),
            recovery_parallelism: Some(crypto::ARGON2_DEFAULT_PARALLELISM),
            device_wrap: prev_duress.as_ref().and_then(|k| k.device_wrap.clone()),
            duress_wrap: prev_duress.as_ref().and_then(|k| k.duress_wrap.clone()),
            duress_salt: prev_duress.as_ref().and_then(|k| k.duress_salt.clone()),
            duress_memory_kib: prev_duress.as_ref().and_then(|k| k.duress_memory_kib),
            duress_iterations: prev_duress.as_ref().and_then(|k| k.duress_iterations),
            duress_parallelism: prev_duress.as_ref().and_then(|k| k.duress_parallelism),
        };
        let bytes = serde_json::to_vec(&keyring).map_err(|e| format!("序列化失败: {e}"))?;
        atomic_write(&self.keyring_path(), &bytes)?;
        atomic_write(&self.salt_path(), &password_salt)?;
        Ok(())
    }

    pub fn temporary_export_url(&self, id: &str) -> Result<String, String> {
        let entry = self
            .entries
            .iter()
            .find(|e| e.id == id)
            .cloned()
            .ok_or_else(|| "条目不存在".to_string())?;
        let mk = self.require_unlocked()?;
        let blob_path = self.data_dir.join(&entry.cipher_path);
        ensure_temp_dir_hidden(&self.temp_dir).map_err(|e| format!("创建临时目录失败: {e}"))?;

        let name = if entry.kind == "folder" {
            format!("{}.zip", entry.name)
        } else {
            entry.name.clone()
        };
        let target = Self::unique_path(&self.temp_dir, &name);
        if target.exists() {
            let _ = fs::remove_file(&target);
        }

        if entry.kind == "folder" {
            let data = crypto::decrypt_file_to_bytes(&blob_path, &mk)?;
            create_private_file(&target).map_err(|e| format!("创建临时文件失败: {e}"))?;
            if let Err(e) = fs::write(&target, &data) {
                remove_plain_path(&target);
                return Err(format!("写入临时文件失败: {e}"));
            }
        } else {
            create_private_file(&target).map_err(|e| format!("创建临时文件失败: {e}"))?;
            crypto::decrypt_file_stream(&blob_path, &target, &mk)?;
        }

        Ok(target.to_string_lossy().to_string())
    }

    pub fn clear_temp(&self) -> Result<(), String> {
        if self.temp_dir.exists() {
            best_effort_erase_dir(&self.temp_dir);
        }
        Ok(())
    }

    fn effective_anchor_id(&self) -> String {
        if self.is_duress_mode {
            format!("{}__decoy", self.current_vault_id)
        } else {
            self.current_vault_id.clone()
        }
    }

    pub fn save_index(&self) -> Result<(), String> {
        let mk = self
            .master_key
            .as_ref()
            .ok_or_else(|| "主密钥缺失".to_string())?;
        // 代次必须单调递增：以钥匙串锚点（其次现有索引）为基线 +1，
        // 这样即便攻击者把旧 index.enc / index.enc.bak 复制回来，也会因代次过小而拒绝加载。
        let generation = self.current_index_generation(mk).saturating_add(1);
        let padding_len = 64 + (rand::thread_rng().next_u32() % 192) as usize;
        let index = IndexData {
            generation,
            entries: self.entries.clone(),
            padding: Some(crypto::random_bytes(padding_len)),
        };
        let json = serde_json::to_vec(&index).map_err(|e| format!("序列化索引失败: {e}"))?;
        let enc = crypto::encrypt(&json, mk)?;

        // 备份与主索引写入同一代次的最新密文：否则恢复旧备份时会因代次小于锚点
        // 被回滚检测拒绝，备份等于不可用。先写备份再写主索引，最后更新锚点。
        atomic_write(&self.vault_dir.join("index.enc.bak"), &enc)?;
        atomic_write(&self.index_path(), &enc)?;
        // 先落索引、后更新锚点：中途崩溃时索引代次会领先锚点，加载时按索引修复锚点即可。
        store_generation_anchor(&self.effective_anchor_id(), generation);
        Ok(())
    }

    /// 当前索引应基于的代次：优先取钥匙串锚点，其次读取现有索引内记录的值。
    fn current_index_generation(&self, key: &[u8; 32]) -> u64 {
        if let Some(anchor) = load_generation_anchor(&self.effective_anchor_id()) {
            return anchor;
        }
        if let Ok(enc) = fs::read(self.index_path()) {
            if let Ok(json) = crypto::decrypt(&enc, key) {
                if let Ok(index) = serde_json::from_slice::<IndexData>(&json) {
                    return index.generation;
                }
            }
        }
        0
    }

    /// 校验索引代次未被回滚，接受后按需把锚点修复到索引当前代次。
    fn accept_index(&self, index: IndexData) -> Result<Vec<VaultEntry>, String> {
        let anchor_id = self.effective_anchor_id();
        let anchor = load_generation_anchor(&anchor_id);
        check_index_generation(index.generation, anchor)?;
        if anchor != Some(index.generation) {
            store_generation_anchor(&anchor_id, index.generation);
        }
        Ok(index.entries)
    }

    fn load_index_with_key(&self, key: &[u8; 32]) -> Result<Vec<VaultEntry>, String> {
        use sha2::Digest;
        let short_fp = |data: &[u8]| -> String {
            let h = sha2::Sha256::digest(data);
            format!("{:02x}{:02x}{:02x}", h[0], h[1], h[2])
        };

        let index_path = self.index_path();
        let read_res = fs::read(&index_path);
        let enc = match read_res {
            Ok(bytes) => bytes,
            Err(e) => {
                let bak_path = self.vault_dir.join("index.enc.bak");
                if bak_path.exists() {
                    fs::read(&bak_path).map_err(|_| format!("读取索引失败且无可用备份: {e}"))?
                } else {
                    return Err(format!("读取索引失败: {e}"));
                }
            }
        };

        match crypto::decrypt(&enc, key) {
            Ok(json) => {
                let index: IndexData =
                    serde_json::from_slice(&json).map_err(|e| format!("解析索引失败: {e}"))?;
                self.accept_index(index)
            }
            Err(primary_err) => {
                // 防御性重读一次主索引，排除文件句柄/磁盘同步瞬间竞态
                std::thread::sleep(std::time::Duration::from_millis(20));
                if let Ok(retry_enc) = fs::read(&index_path) {
                    if let Ok(json) = crypto::decrypt(&retry_enc, key) {
                        if let Ok(index) = serde_json::from_slice::<IndexData>(&json) {
                            return self.accept_index(index);
                        }
                    }
                }

                let bak_path = self.vault_dir.join("index.enc.bak");
                let mut bak_note = String::from("none");
                if bak_path.exists() {
                    if let Ok(bak_enc) = fs::read(&bak_path) {
                        bak_note = format!("{}B:{}", bak_enc.len(), short_fp(&bak_enc));
                        if let Ok(json) = crypto::decrypt(&bak_enc, key) {
                            if let Ok(index) = serde_json::from_slice::<IndexData>(&json) {
                                // 备份同样要通过代次校验，防止攻击者回滚整个目录。
                                let entries = self.accept_index(index)?;
                                let _ = fs::copy(&bak_path, &index_path);
                                return Ok(entries);
                            }
                        }
                    }
                }
                let diag = format!(
                    "vault={}, duress={}, key_fp={}, idx={}B:{}, bak={}",
                    self.current_vault_id,
                    self.is_duress_mode,
                    short_fp(key),
                    enc.len(),
                    short_fp(&enc),
                    bak_note
                );
                eprintln!("[FileLocker] load_index_with_key failed: {primary_err} ({diag})");
                Err(format!(
                    "主密码已验证，但索引文件解密失败（{primary_err}；{diag}）；请重新尝试或从备份恢复"
                ))
            }
        }
    }

    pub fn get_auto_lock_minutes(&self) -> u64 {
        self.auto_lock_minutes
    }

    pub fn set_auto_lock_minutes(&mut self, mins: u64) {
        self.auto_lock_minutes = mins;
        let mut cfg = load_config(&self.config_path).unwrap_or_default();
        cfg.auto_lock_minutes = Some(mins);
        let _ = save_meta_json(&self.config_path, &cfg);
    }

    pub fn get_shred_source(&self) -> bool {
        self.shred_source
    }

    pub fn set_shred_source(&mut self, enabled: bool) -> Result<(), String> {
        self.shred_source = enabled;
        let mut cfg = load_config(&self.config_path).unwrap_or_default();
        cfg.shred_source_after_import = Some(enabled);
        save_meta_json(&self.config_path, &cfg)?;
        Ok(())
    }

    pub fn get_privacy_screen_protection(&self) -> bool {
        self.privacy_screen_protection
    }

    pub fn set_privacy_screen_protection(&mut self, enabled: bool) -> Result<(), String> {
        self.privacy_screen_protection = enabled;
        let mut cfg = load_config(&self.config_path).unwrap_or_default();
        cfg.privacy_screen_protection = Some(enabled);
        save_meta_json(&self.config_path, &cfg)?;
        Ok(())
    }

    pub fn is_biometrics_available(&self) -> bool {
        biometrics::is_biometrics_available()
    }

    pub fn get_biometrics_enabled(&self) -> bool {
        self.biometrics_enabled
    }

    pub fn set_biometrics_enabled(&mut self, enabled: bool) -> Result<(), String> {
        self.biometrics_enabled = enabled;
        let mut cfg = load_config(&self.config_path).unwrap_or_default();
        cfg.biometrics_enabled = Some(enabled);
        save_meta_json(&self.config_path, &cfg)?;
        Ok(())
    }

    /// 使用生物识别（Touch ID / Windows Hello）快速解锁保险箱。
    /// 硬件身份核验通过后，自动解密设备钥匙串中的凭据完成解锁。
    pub fn unlock_with_biometrics(&mut self) -> Result<Vec<VaultEntry>, String> {
        self.touch();
        if !self.is_biometrics_available() {
            return Err("当前硬件设备不支持生物识别（Touch ID / Windows Hello）".into());
        }
        if !self.has_saved_password() {
            return Err(
                "尚未在系统钥匙串中记录当前保险箱凭据，请先使用密码解锁并勾选「记住密码」".into(),
            );
        }
        if keychain::is_keychain_denied() {
            return Err("本次会话已拒绝钥匙串访问，请直接输入主密码解锁".into());
        }
        biometrics::authenticate("解锁 FileLocker 个人安全保险箱")?;
        self.unlock_with_keychain()
    }

    /// 为原地编辑打开文件：解密到专用的受隔离编辑目录，使用系统默认应用程序打开，并开始自动同步追踪。
    pub fn open_entry_for_edit(&mut self, id: &str) -> Result<String, String> {
        self.touch();
        let entry = self
            .entries
            .iter()
            .find(|e| e.id == id)
            .cloned()
            .ok_or_else(|| "条目不存在".to_string())?;

        if entry.kind == "folder" || entry.kind == "vdir" {
            return Err("目录不支持直接原地编辑，请使用导出功能".to_string());
        }

        let mk = self.require_unlocked()?;
        let blob_path = self.data_dir.join(&entry.cipher_path);
        if !blob_path.exists() {
            return Err("密文文件缺失".to_string());
        }

        let edit_base = self.temp_dir.join("editing").join(&entry.id);
        ensure_temp_dir_hidden(&edit_base).map_err(|e| format!("创建编辑隔离目录失败: {e}"))?;
        let target_path = edit_base.join(&entry.name);

        create_private_file(&target_path).map_err(|e| format!("创建临时编辑文件失败: {e}"))?;
        crypto::decrypt_file_stream(&blob_path, &target_path, &mk)?;

        let meta = fs::metadata(&target_path).map_err(|e| format!("读取文件元数据失败: {e}"))?;
        let last_mtime = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let last_size = meta.len();
        let now = Utc::now().timestamp_millis();

        // 调用系统默认应用打开；在无头测试或特殊环境即便拉起应用受限，也继续开启追踪
        let _ = vfs::open_path(&target_path);

        self.active_edits.insert(
            id.to_string(),
            ActiveEditTracking {
                entry_id: id.to_string(),
                file_name: entry.name.clone(),
                temp_path: target_path.clone(),
                opened_at: now,
                last_mtime,
                last_size,
            },
        );

        Ok(target_path.to_string_lossy().to_string())
    }

    /// 检查所有正在原地编辑的会话，若检测到外部保存修改，则自动重新加密写回保险箱并更新索引。
    /// 返回本次成功同步重加密的 entry_id 列表。
    pub fn check_and_sync_edits(&mut self) -> Result<Vec<String>, String> {
        if !self.is_unlocked || self.active_edits.is_empty() {
            return Ok(Vec::new());
        }

        let mk = match self.master_key.as_ref() {
            Some(k) => k.clone(),
            None => return Ok(Vec::new()),
        };

        let mut synced_ids = Vec::new();
        let edit_entries: Vec<(String, PathBuf, u64, u64)> = self
            .active_edits
            .values()
            .map(|t| {
                (
                    t.entry_id.clone(),
                    t.temp_path.clone(),
                    t.last_mtime,
                    t.last_size,
                )
            })
            .collect();

        for (id, temp_path, last_mtime, last_size) in edit_entries {
            if !temp_path.exists() {
                continue;
            }
            if let Ok(meta) = fs::metadata(&temp_path) {
                let cur_mtime = meta
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                let cur_size = meta.len();

                // 外部软件执行了保存（mtime 递增或大小改变）
                if cur_mtime != last_mtime || cur_size != last_size {
                    if let Some(pos) = self.entries.iter().position(|e| e.id == id) {
                        let cipher_path = self.entries[pos].cipher_path.clone();
                        let blob_path = self.data_dir.join(&cipher_path);
                        let temp_blob = self.temp_dir.join(format!("{}.blob.tmp", Uuid::new_v4()));

                        // 尝试重新分块加密（自动应用智能透明压缩）
                        let compress = crypto::should_compress_path(&temp_path);
                        match crypto::encrypt_file_stream_smart_with_progress(
                            &temp_path,
                            &temp_blob,
                            &mk,
                            compress,
                            |_, _| {},
                        ) {
                            Ok(_) => {
                                self.snapshot_entry_revision_at(
                                    pos,
                                    Some("原地编辑自动同步前快照".into()),
                                    30_000,
                                );
                                if let Err(e) = atomic_replace(&temp_blob, &blob_path) {
                                    eprintln!("原地编辑原子替换密文失败: {e}");
                                    let _ = fs::remove_file(&temp_blob);
                                    continue;
                                }

                                self.entries[pos].size = cur_size;
                                self.entries[pos].added_at = Utc::now().timestamp_millis();
                                self.entries[pos].content_hash =
                                    crypto::sha256_file(&temp_path).ok();
                                let sync_ext = temp_path
                                    .extension()
                                    .and_then(|s| s.to_str())
                                    .unwrap_or("");
                                if is_searchable_doc_ext(sync_ext) && cur_size <= 20 * 1024 * 1024 {
                                    if let Ok(raw_b) = fs::read(&temp_path) {
                                        self.entries[pos].indexed_text =
                                            media::extract_searchable_text(sync_ext, &raw_b, false);
                                    }
                                }

                                if let Some(tracking) = self.active_edits.get_mut(&id) {
                                    tracking.last_mtime = cur_mtime;
                                    tracking.last_size = cur_size;
                                }

                                synced_ids.push(id);
                            }
                            Err(e) => {
                                eprintln!("原地编辑重加密暂缓（可能写入中）: {e}");
                                let _ = fs::remove_file(&temp_blob);
                            }
                        }
                    }
                }
            }
        }

        if !synced_ids.is_empty() {
            self.save_index()?;
        }

        Ok(synced_ids)
    }

    /// 完成某个文件的原地编辑：执行最后一次同步，随后使用安全粉碎（多轮覆写）彻底销毁明文文件并删除临时目录。
    pub fn finish_entry_edit(&mut self, id: &str) -> Result<(), String> {
        self.touch();
        let tracking = self
            .active_edits
            .remove(id)
            .ok_or_else(|| "未找到该条目的编辑会话".to_string())?;

        // 最后一次检查并保存潜在修改
        if self.is_unlocked && tracking.temp_path.exists() {
            if let Ok(meta) = fs::metadata(&tracking.temp_path) {
                let cur_mtime = meta
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                let cur_size = meta.len();

                if cur_mtime != tracking.last_mtime || cur_size != tracking.last_size {
                    if let Some(pos) = self.entries.iter().position(|e| e.id == *id) {
                        if let Some(mk) = self.master_key.as_ref() {
                            let cipher_path = self.entries[pos].cipher_path.clone();
                            let blob_path = self.data_dir.join(&cipher_path);
                            let temp_blob =
                                self.temp_dir.join(format!("{}.blob.tmp", Uuid::new_v4()));
                            let compress = crypto::should_compress_path(&tracking.temp_path);
                            if crypto::encrypt_file_stream_smart_with_progress(
                                &tracking.temp_path,
                                &temp_blob,
                                mk,
                                compress,
                                |_, _| {},
                            )
                            .is_ok()
                            {
                                self.snapshot_entry_revision_at(
                                    pos,
                                    Some("结束编辑保存前快照".into()),
                                    30_000,
                                );
                                if atomic_replace(&temp_blob, &blob_path).is_ok() {
                                    self.entries[pos].size = cur_size;
                                    self.entries[pos].added_at = Utc::now().timestamp_millis();
                                    self.entries[pos].content_hash =
                                        crypto::sha256_file(&tracking.temp_path).ok();
                                    let fin_ext = tracking
                                        .temp_path
                                        .extension()
                                        .and_then(|s| s.to_str())
                                        .unwrap_or("");
                                    if is_searchable_doc_ext(fin_ext) && cur_size <= 20 * 1024 * 1024 {
                                        if let Ok(raw_b) = fs::read(&tracking.temp_path) {
                                            self.entries[pos].indexed_text =
                                                media::extract_searchable_text(fin_ext, &raw_b, false);
                                        }
                                    }
                                    if let Some(old_tp) = self.entries[pos].thumb_path.take() {
                                        let _ = best_effort_erase_file(&self.data_dir.join(old_tp));
                                    }
                                    let _ = self.save_index();
                                }
                            }
                            let _ = fs::remove_file(&temp_blob);
                        }
                    }
                }
            }
        }

        // 安全粉碎销毁临时明文
        if tracking.temp_path.exists() {
            let _ = best_effort_erase_file(&tracking.temp_path);
        }
        if let Some(parent) = tracking.temp_path.parent() {
            if parent.exists() && parent != self.temp_dir {
                let _ = fs::remove_dir_all(parent);
            }
        }

        Ok(())
    }

    /// 列出当前所有活跃的原地编辑会话
    pub fn list_active_edits(&self) -> Vec<ActiveEditSession> {
        let now = Utc::now().timestamp_millis();
        self.active_edits
            .values()
            .map(|t| ActiveEditSession {
                entry_id: t.entry_id.clone(),
                file_name: t.file_name.clone(),
                opened_at: t.opened_at,
                last_synced_at: now,
                is_dirty: false,
            })
            .collect()
    }

    pub fn reset_vault(&mut self) -> Result<(), String> {
        // 破坏性操作：必须处于已解锁状态，避免锁定态下被静默清空数据。
        self.require_unlocked()?;
        if self.vault_dir.exists() {
            fs::remove_dir_all(&self.vault_dir).map_err(|e| format!("删除 vault 目录失败: {e}"))?;
        }
        let _ = keychain::delete_password(&self.current_vault_id);
        let _ = keychain::delete_device_key(&self.current_vault_id);
        // 与 delete_vault 一致：清空保险箱后同步移除索引代次锚点，
        // 否则下次新建同名保险箱会因锚点残留而误判「索引回滚」。
        let _ = keychain::delete_index_generation(&self.current_vault_id);
        keychain::clear_lockout_anchor(&self.current_vault_id);
        self.master_key = None;
        self.entries.clear();
        self.is_unlocked = false;
        self.clear_session_pin();
        self.active_edits.clear();
        self.watch_pending_sizes.clear();
        let _ = create_private_dir(&self.data_dir);
        let _ = ensure_temp_dir_hidden(&self.temp_dir);
        Ok(())
    }

    pub fn get_vault_size(&self) -> Result<u64, String> {
        fn dir_size(p: &Path) -> u64 {
            let mut total = 0u64;
            if let Ok(rd) = fs::read_dir(p) {
                for e in rd.flatten() {
                    let path = e.path();
                    if let Ok(meta) = e.metadata() {
                        if meta.is_dir() {
                            total += dir_size(&path);
                        } else {
                            total += meta.len();
                        }
                    }
                }
            }
            total
        }
        Ok(dir_size(&self.vault_dir))
    }

    pub fn get_strip_exif_on_import(&self) -> bool {
        load_config(&self.config_path)
            .and_then(|c| c.strip_exif_on_import)
            .unwrap_or(false)
    }

    pub fn set_strip_exif_on_import(&mut self, enabled: bool) -> Result<(), String> {
        let mut cfg = load_config(&self.config_path).unwrap_or_default();
        cfg.strip_exif_on_import = Some(enabled);
        save_meta_json(&self.config_path, &cfg)?;
        Ok(())
    }

    /// 对保险箱内单张照片原地无损剥离 EXIF / IPTC / XMP / GPS 隐私元数据并重加密
    pub fn strip_entry_exif_in_place(&mut self, id: &str) -> Result<VaultEntry, String> {
        let mk = self.require_unlocked()?;
        let pos = self
            .entries
            .iter()
            .position(|e| e.id == id && !e.is_deleted)
            .ok_or_else(|| "条目不存在".to_string())?;
        if self.entries[pos].kind != "file" {
            return Err("仅支持对普通图片文件剥离 EXIF 元数据".into());
        }
        let ext = Path::new(&self.entries[pos].name)
            .extension()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if !media::is_exif_strippable_ext(&ext) {
            return Err("当前仅支持对 JPEG / PNG 照片无损剥离 EXIF 元数据".into());
        }
        let blob_path = self.data_dir.join(&self.entries[pos].cipher_path);
        let plain = crypto::decrypt_file_to_bytes(&blob_path, &mk)?;
        let cleaned = match media::strip_image_metadata_bytes(&ext, &plain) {
            Some(c) => c,
            None => return Ok(self.entries[pos].clone()),
        };

        let temp_blob = self.temp_dir.join(format!("{}.exif.tmp", Uuid::new_v4()));
        crypto::encrypt_bytes_to_file(&cleaned, &temp_blob, &mk)?;
        atomic_replace(&temp_blob, &blob_path)?;

        self.entries[pos].size = cleaned.len() as u64;
        self.entries[pos].content_hash = Some(crypto::sha256_bytes(&cleaned));
        if let Some(old_tp) = self.entries[pos].thumb_path.take() {
            let _ = best_effort_erase_file(&self.data_dir.join(old_tp));
        }
        if let Some(jpeg) = media::generate_image_thumbnail_jpeg(&cleaned, 320) {
            let tn = format!("{}.thumb.bin", Uuid::new_v4());
            if crypto::encrypt_bytes_to_file(&jpeg, &self.data_dir.join(&tn), &mk).is_ok() {
                self.entries[pos].thumb_path = Some(tn);
            }
        }
        let updated = self.entries[pos].clone();
        self.save_index()?;
        self.append_audit_log(
            "exif_strip",
            "info",
            format!("已无损抹除图片「{}」的 EXIF/GPS 隐私元数据", updated.name),
        );
        Ok(updated)
    }

    /// 保险箱数据一致性与密码学完整性深度体检
    pub fn audit_vault_integrity(&self) -> Result<VaultHealthReport, String> {
        let mk = self.require_unlocked()?;
        let mut issues = Vec::new();
        let mut healthy_entries = 0usize;
        let mut missing_thumb_count = 0usize;
        let mut referenced_files: HashSet<String> = HashSet::new();

        for entry in &self.entries {
            if entry.kind == "vdir" || entry.cipher_path.is_empty() {
                healthy_entries += 1;
                continue;
            }
            referenced_files.insert(entry.cipher_path.clone());
            for rev in &entry.revisions {
                if !rev.cipher_path.is_empty() {
                    referenced_files.insert(rev.cipher_path.clone());
                }
            }
            if let Some(ref tp) = entry.thumb_path {
                if !tp.is_empty() {
                    referenced_files.insert(tp.clone());
                    if !self.data_dir.join(tp).exists() {
                        missing_thumb_count += 1;
                    }
                }
            } else if !entry.is_deleted {
                let lower = entry.name.to_ascii_lowercase();
                let ext = Path::new(&lower)
                    .extension()
                    .and_then(|s| s.to_str())
                    .unwrap_or("");
                if matches!(
                    ext,
                    "png" | "jpg" | "jpeg" | "gif" | "webp" | "bmp" | "tif" | "tiff" | "heic" | "heif"
                ) {
                    missing_thumb_count += 1;
                }
            }

            let blob_path = self.data_dir.join(&entry.cipher_path);
            if !blob_path.exists() {
                issues.push(VaultHealthIssue {
                    issue_type: "missing_blob".to_string(),
                    entry_id: entry.id.clone(),
                    entry_name: entry.name.clone(),
                    detail: format!("密文文件缺失（{}）", entry.cipher_path),
                });
                continue;
            }
            match crypto::verify_encrypted_file_integrity(&blob_path, &mk) {
                Ok(_) => healthy_entries += 1,
                Err(err) => issues.push(VaultHealthIssue {
                    issue_type: "corrupted_blob".to_string(),
                    entry_id: entry.id.clone(),
                    entry_name: entry.name.clone(),
                    detail: err,
                }),
            }
        }

        let mut orphan_files = Vec::new();
        let mut orphan_bytes = 0u64;
        if let Ok(rd) = fs::read_dir(&self.data_dir) {
            for item in rd.flatten() {
                let fname = item.file_name().to_string_lossy().to_string();
                if fname.starts_with('.') {
                    continue;
                }
                if !referenced_files.contains(&fname) {
                    if let Ok(meta) = item.metadata() {
                        if meta.is_file() {
                            orphan_bytes += meta.len();
                            orphan_files.push(fname);
                        }
                    }
                }
            }
        }
        orphan_files.sort();

        self.append_audit_log(
            "health_check",
            if issues.is_empty() { "info" } else { "warn" },
            format!(
                "完成完整性体检：总条目 {}，健康 {}，异常 {}，孤立碎片 {}",
                self.entries.len(),
                healthy_entries,
                issues.len(),
                orphan_files.len()
            ),
        );

        Ok(VaultHealthReport {
            checked_at: Utc::now().timestamp_millis(),
            total_entries: self.entries.len(),
            healthy_entries,
            missing_thumb_count,
            issues,
            orphan_files,
            orphan_bytes,
        })
    }

    /// 清理孤立密文碎片、移除无法修复的坏损索引项，并可顺便为缺失缩略图的历史图片重建密文缩略图
    pub fn cleanup_vault_orphans(
        &mut self,
        remove_broken_ids: Vec<String>,
        orphan_files: Vec<String>,
        rebuild_thumbs: bool,
    ) -> Result<VaultCleanupResult, String> {
        let mk = self.require_unlocked()?;
        let mut removed_orphans = 0usize;
        let mut reclaimed_bytes = 0u64;

        let mut referenced_files: HashSet<String> = HashSet::new();
        for e in &self.entries {
            if !e.cipher_path.is_empty() {
                referenced_files.insert(e.cipher_path.clone());
            }
            if let Some(ref tp) = e.thumb_path {
                if !tp.is_empty() {
                    referenced_files.insert(tp.clone());
                }
            }
            for rev in &e.revisions {
                if !rev.cipher_path.is_empty() {
                    referenced_files.insert(rev.cipher_path.clone());
                }
            }
        }

        for fname in orphan_files {
            if fname.contains('/') || fname.contains('\\') || fname.contains("..") {
                continue;
            }
            if referenced_files.contains(&fname) {
                continue;
            }
            let p = self.data_dir.join(&fname);
            if p.is_file() {
                let sz = fs::metadata(&p).map(|m| m.len()).unwrap_or(0);
                if best_effort_erase_file(&p).is_ok() {
                    removed_orphans += 1;
                    reclaimed_bytes += sz;
                }
            }
        }

        let broken_set: HashSet<String> = remove_broken_ids.into_iter().collect();
        let before_len = self.entries.len();
        if !broken_set.is_empty() {
            let ids_to_del: Vec<String> = self
                .entries
                .iter()
                .filter(|e| broken_set.contains(&e.id))
                .map(|e| e.id.clone())
                .collect();
            for id in ids_to_del {
                self.delete_stored_entry(&id);
            }
        }
        let removed_broken_entries = before_len.saturating_sub(self.entries.len());

        let mut rebuilt_thumbs = 0usize;
        if rebuild_thumbs {
            let candidate_ids: Vec<String> = self
                .entries
                .iter()
                .filter(|e| {
                    !e.is_deleted
                        && e.kind == "file"
                        && e.size <= 40 * 1024 * 1024
                        && e.thumb_path
                            .as_ref()
                            .map(|tp| tp.is_empty() || !self.data_dir.join(tp).exists())
                            .unwrap_or(true)
                })
                .filter(|e| {
                    let lower = e.name.to_ascii_lowercase();
                    matches!(
                        Path::new(&lower).extension().and_then(|s| s.to_str()).unwrap_or(""),
                        "png" | "jpg" | "jpeg" | "gif" | "webp" | "bmp" | "tif" | "tiff" | "heic" | "heif"
                    )
                })
                .map(|e| e.id.clone())
                .collect();

            for id in candidate_ids {
                if self.read_entry_thumbnail(&id).ok().flatten().is_some() {
                    rebuilt_thumbs += 1;
                }
            }
        }

        if removed_broken_entries > 0 {
            self.save_index()?;
        }
        self.append_audit_log(
            "health_check",
            "info",
            format!(
                "执行库清理：擦除孤立密文 {} 个，清理坏记录 {} 条，重建缩略图 {} 张",
                removed_orphans, removed_broken_entries, rebuilt_thumbs
            ),
        );
        let _ = mk;
        Ok(VaultCleanupResult {
            removed_orphans,
            reclaimed_bytes,
            removed_broken_entries,
            rebuilt_thumbs,
        })
    }

    fn category_for_entry(e: &VaultEntry) -> &'static str {
        if e.kind == "vdir" || e.kind == "folder" {
            return "文件夹";
        }
        if e.kind == "note" {
            return "便签";
        }
        let ext = Path::new(&e.name)
            .extension()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if matches!(
            ext.as_str(),
            "jpg" | "jpeg" | "png" | "gif" | "webp" | "svg" | "bmp" | "heic" | "heif" | "ico" | "tif" | "tiff"
        ) {
            return "图片";
        }
        if matches!(ext.as_str(), "mp4" | "mov" | "avi" | "mkv" | "webm" | "flv" | "m4v") {
            return "视频";
        }
        if matches!(ext.as_str(), "mp3" | "wav" | "flac" | "aac" | "m4a" | "ogg") {
            return "音频";
        }
        if matches!(
            ext.as_str(),
            "pdf" | "doc" | "docx" | "xls" | "xlsx" | "ppt" | "pptx" | "txt" | "md" | "markdown" | "csv" | "tsv" | "rtf"
        ) {
            return "文档";
        }
        if matches!(ext.as_str(), "zip" | "rar" | "7z" | "tar" | "gz" | "bz2" | "xz" | "dmg") {
            return "压缩包";
        }
        if matches!(
            ext.as_str(),
            "js" | "ts" | "jsx" | "tsx" | "py" | "rs" | "go" | "java" | "c" | "cpp" | "h" | "css" | "html" | "json" | "xml" | "yaml" | "yml" | "toml" | "sh" | "sql"
        ) {
            return "代码";
        }
        "其他"
    }

    /// 保险箱空间占用分析与内容 SHA-256 重复项查重
    pub fn analyze_vault_storage(&mut self) -> Result<VaultStorageAnalysis, String> {
        let mk = self.require_unlocked()?;
        let mut hash_updated = false;

        for pos in 0..self.entries.len() {
            if self.entries[pos].is_deleted
                || self.entries[pos].kind == "vdir"
                || self.entries[pos].cipher_path.is_empty()
            {
                continue;
            }
            if self.entries[pos].content_hash.is_none() {
                let blob_path = self.data_dir.join(&self.entries[pos].cipher_path);
                if blob_path.exists() {
                    if let Ok(h) = crypto::sha256_encrypted_file(&blob_path, &mk) {
                        self.entries[pos].content_hash = Some(h);
                        hash_updated = true;
                    }
                }
            }
            if self.entries[pos].image_dhash.is_none() && Self::category_for_entry(&self.entries[pos]) == "图片" {
                let mut computed_dhash = None;
                if let Some(ref tp) = self.entries[pos].thumb_path {
                    let tp_path = self.data_dir.join(tp);
                    if tp_path.is_file() {
                        if let Ok(tb) = crypto::decrypt_file_to_bytes(&tp_path, &mk) {
                            computed_dhash = media::compute_image_dhash(&tb);
                        }
                    }
                }
                if computed_dhash.is_none() && self.entries[pos].size <= 25 * 1024 * 1024 {
                    let bp = self.data_dir.join(&self.entries[pos].cipher_path);
                    if bp.is_file() {
                        if let Ok(raw) = crypto::decrypt_file_to_bytes(&bp, &mk) {
                            computed_dhash = media::compute_image_dhash(&raw);
                        }
                    }
                }
                if let Some(dh) = computed_dhash {
                    self.entries[pos].image_dhash = Some(dh);
                    hash_updated = true;
                }
            }
        }
        if hash_updated {
            let _ = self.save_index();
        }

        let active: Vec<VaultEntry> = self
            .entries
            .iter()
            .filter(|e| !e.is_deleted && e.kind != "vdir")
            .cloned()
            .collect();

        let total_bytes: u64 = active.iter().map(|e| e.size).sum();
        let mut total_disk_bytes: u64 = 0;
        let mut cat_map: BTreeMap<&'static str, (usize, u64)> = BTreeMap::new();
        let mut by_hash: HashMap<(u64, String), Vec<VaultEntry>> = HashMap::new();

        for e in &active {
            if !e.cipher_path.is_empty() {
                let disk_len = fs::metadata(self.data_dir.join(&e.cipher_path))
                    .map(|m| m.len())
                    .unwrap_or(e.size);
                total_disk_bytes = total_disk_bytes.saturating_add(disk_len);
            }
            let cat = Self::category_for_entry(e);
            let slot = cat_map.entry(cat).or_insert((0, 0));
            slot.0 += 1;
            slot.1 += e.size;

            if e.size > 0 {
                if let Some(ref h) = e.content_hash {
                    by_hash
                        .entry((e.size, h.clone()))
                        .or_default()
                        .push(e.clone());
                }
            }
        }

        let mut categories: Vec<StorageCategoryStat> = cat_map
            .into_iter()
            .map(|(category, (count, bytes))| StorageCategoryStat {
                category: category.to_string(),
                count,
                bytes,
            })
            .collect();
        categories.sort_by(|a, b| b.bytes.cmp(&a.bytes));

        let mut top_largest = active.clone();
        top_largest.sort_by(|a, b| b.size.cmp(&a.size));
        top_largest.truncate(10);

        let mut duplicate_groups = Vec::new();
        let mut total_duplicate_wasted_bytes = 0u64;
        for ((size, hash), mut grp) in by_hash {
            if grp.len() >= 2 {
                grp.sort_by(|a, b| a.added_at.cmp(&b.added_at));
                let wasted = size * ((grp.len() - 1) as u64);
                total_duplicate_wasted_bytes += wasted;
                duplicate_groups.push(DuplicateGroup {
                    hash,
                    size,
                    wasted_bytes: wasted,
                    entries: grp,
                });
            }
        }
        duplicate_groups.sort_by(|a, b| b.wasted_bytes.cmp(&a.wasted_bytes));

        // 视觉相似图片查重（基于 64 位 dHash 汉明距离 <= 6，过滤已落入精确相同字节分组的组）
        let img_candidates: Vec<(usize, u64)> = active
            .iter()
            .enumerate()
            .filter_map(|(idx, e)| e.image_dhash.map(|dh| (idx, dh)))
            .collect();
        let mut visited_img = vec![false; img_candidates.len()];
        let mut similar_image_groups = Vec::new();
        for i in 0..img_candidates.len() {
            if visited_img[i] {
                continue;
            }
            visited_img[i] = true;
            let base_dh = img_candidates[i].1;
            let mut cluster = vec![active[img_candidates[i].0].clone()];
            for j in (i + 1)..img_candidates.len() {
                if visited_img[j] {
                    continue;
                }
                if (base_dh ^ img_candidates[j].1).count_ones() <= 6 {
                    visited_img[j] = true;
                    cluster.push(active[img_candidates[j].0].clone());
                }
            }
            if cluster.len() >= 2 {
                // 若该组完全等于同一个 (size, content_hash)，已由 duplicate_groups 呈现，跳过以免重复展示
                let all_exact_same = cluster.windows(2).all(|w| {
                    w[0].size == w[1].size
                        && w[0].content_hash.is_some()
                        && w[0].content_hash == w[1].content_hash
                });
                if !all_exact_same {
                    cluster.sort_by(|a, b| b.size.cmp(&a.size));
                    let total_grp_size: u64 = cluster.iter().map(|e| e.size).sum();
                    let keep_size = cluster[0].size;
                    let wasted = total_grp_size.saturating_sub(keep_size);
                    similar_image_groups.push(DuplicateGroup {
                        hash: format!("dhash:{base_dh:016x}"),
                        size: keep_size,
                        wasted_bytes: wasted,
                        entries: cluster,
                    });
                }
            }
        }
        similar_image_groups.sort_by(|a, b| b.wasted_bytes.cmp(&a.wasted_bytes));

        Ok(VaultStorageAnalysis {
            total_entries: active.len(),
            total_bytes,
            total_disk_bytes,
            categories,
            top_largest,
            duplicate_groups,
            total_duplicate_wasted_bytes,
            similar_image_groups,
        })
    }

    /// 多保险箱间“零明文”流式直接迁移条目（支持单个文件、便签或嵌套虚拟文件夹子树，全程不落盘明文）
    pub fn move_entries_between_vaults(
        &mut self,
        ids: &[String],
        target_vault_id: &str,
        target_password: &str,
        delete_source: bool,
    ) -> Result<usize, String> {
        let src_mk = self.require_unlocked()?;
        if self.is_duress_mode {
            return Err("当前模式不支持跨保险箱迁移操作".into());
        }
        if ids.is_empty() {
            return Err("请至少选择要迁移的条目".into());
        }
        if target_vault_id == self.current_vault_id {
            return Err("不能迁移到当前所在的同一个保险箱".into());
        }
        let profiles = load_vault_profiles(&self.data_base);
        let target_profile = profiles
            .iter()
            .find(|p| p.id == target_vault_id)
            .cloned()
            .ok_or_else(|| "目标保险箱不存在".to_string())?;

        let target_vdir = vault_dir_for(&self.data_base, &target_profile.id);
        let target_ddir = target_vdir.join("data");
        let target_tdir = target_vdir.join("tmp");
        let mut target_vm = VaultManager {
            entries: Vec::new(),
            master_key: None,
            is_unlocked: false,
            data_base: self.data_base.clone(),
            current_vault_id: target_profile.id.clone(),
            current_vault_name: target_profile.name.clone(),
            vault_dir: target_vdir,
            data_dir: target_ddir,
            temp_dir: target_tdir,
            config_path: self.config_path.clone(),
            auto_lock_minutes: self.auto_lock_minutes,
            failed_attempts: 0,
            lockout_until: None,
            recovery_failed_attempts: 0,
            recovery_lockout_until: None,
            last_activity: Cell::new(Utc::now().timestamp()),
            shred_source: true,
            privacy_screen_protection: false,
            biometrics_enabled: false,
            trash_retention_days: 30,
            is_duress_mode: false,
            real_paths: None,
            active_edits: std::collections::HashMap::new(),
            watch_pending_sizes: std::collections::HashMap::new(),
            session_pin: SessionPinState::default(),
        };
        if !target_vm.vault_exists() {
            return Err("目标保险箱尚未设置密码，请先切换到目标库完成初始化".into());
        }
        target_vm.refresh_guard();
        let now = Utc::now().timestamp();
        if let Some(lockout) = target_vm.lockout_until {
            if now < lockout {
                return Err(format!(
                    "目标保险箱处于安全冷却中，请等待 {} 秒后再试",
                    lockout - now
                ));
            }
        }

        let target_mk = if target_vm.keyring_path().exists() {
            match target_vm.unwrap_with_password(target_password) {
                Ok(k) => {
                    target_vm.failed_attempts = 0;
                    target_vm.lockout_until = None;
                    target_vm.persist_guard();
                    k
                }
                Err(_) => {
                    target_vm.failed_attempts += 1;
                    let cd = Self::lockout_cooldown(target_vm.failed_attempts);
                    if cd > 0 {
                        target_vm.lockout_until = Some(Utc::now().timestamp() + cd);
                    }
                    target_vm.persist_guard();
                    target_vm.record_pending_audit(
                        "unlock_failed",
                        "warn",
                        "跨库迁移时目标密码校验失败",
                    );
                    return Err("目标保险箱主密码错误".into());
                }
            }
        } else {
            return Err("目标保险箱配置不完整（缺少 keyring）".into());
        };
        target_vm.entries = target_vm.load_index_with_key(&target_mk)?;
        target_vm.master_key = Some(crypto::ProtectedMasterKey::new(target_mk));
        target_vm.is_unlocked = true;

        let selected_roots: HashSet<String> = ids.iter().cloned().collect();
        let full_id_set = self.collect_descendant_ids(ids);
        let to_migrate: Vec<VaultEntry> = self
            .entries
            .iter()
            .filter(|e| !e.is_deleted && full_id_set.contains(&e.id))
            .cloned()
            .collect();
        if to_migrate.is_empty() {
            target_vm.lock();
            return Err("未找到可迁移的活跃条目".into());
        }

        let mut id_map: HashMap<String, String> = HashMap::new();
        for e in &to_migrate {
            id_map.insert(e.id.clone(), Uuid::new_v4().to_string());
        }

        let mut migrated_entries: Vec<VaultEntry> = Vec::with_capacity(to_migrate.len());
        let mut created_files: Vec<PathBuf> = Vec::new();
        let transfer_res = (|| -> Result<(), String> {
            for e in to_migrate.iter().filter(|e| e.kind == "vdir") {
                let new_id = id_map.get(&e.id).unwrap().clone();
                let new_parent = if selected_roots.contains(&e.id) {
                    None
                } else {
                    e.parent_id
                        .as_ref()
                        .and_then(|pid| id_map.get(pid).cloned())
                };
                let mut cloned = e.clone();
                cloned.id = new_id;
                cloned.parent_id = new_parent;
                if target_vm
                    .entries
                    .iter()
                    .chain(migrated_entries.iter())
                    .any(|x| !x.is_deleted && x.parent_id == cloned.parent_id && x.name == cloned.name)
                {
                    return Err(format!("目标保险箱中已存在同名目录「{}」", cloned.name));
                }
                migrated_entries.push(cloned);
            }

            for e in to_migrate.iter().filter(|e| e.kind != "vdir") {
                let new_id = id_map.get(&e.id).unwrap().clone();
                let new_parent = if selected_roots.contains(&e.id) {
                    None
                } else {
                    e.parent_id.as_ref().and_then(|pid| id_map.get(pid).cloned())
                };
                if target_vm
                    .entries
                    .iter()
                    .chain(migrated_entries.iter())
                    .any(|x| !x.is_deleted && x.parent_id == new_parent && x.name == e.name)
                {
                    return Err(format!("目标保险箱中已存在同名条目「{}」", e.name));
                }

                let src_blob = self.data_dir.join(&e.cipher_path);
                let new_blob_name = format!("{new_id}.bin");
                let dst_blob = target_vm.data_dir.join(&new_blob_name);
                crypto::reencrypt_file_stream(&src_blob, &src_mk, &dst_blob, &target_mk)?;
                created_files.push(dst_blob);

                let new_thumb_name = if let Some(ref old_tp) = e.thumb_path {
                    let src_thumb = self.data_dir.join(old_tp);
                    if src_thumb.exists() {
                        let tn = format!("{new_id}.thumb.bin");
                        let dst_thumb = target_vm.data_dir.join(&tn);
                        if crypto::reencrypt_file_stream(&src_thumb, &src_mk, &dst_thumb, &target_mk)
                            .is_ok()
                        {
                            created_files.push(dst_thumb);
                            Some(tn)
                        } else {
                            None
                        }
                    } else {
                        None
                    }
                } else {
                    None
                };

                let mut cloned = e.clone();
                cloned.id = new_id.clone();
                cloned.parent_id = new_parent;
                cloned.cipher_path = new_blob_name;
                cloned.thumb_path = new_thumb_name;
                let mut moved_revs = Vec::new();
                for rev in &e.revisions {
                    let src_rev = self.data_dir.join(&rev.cipher_path);
                    if src_rev.is_file() {
                        let new_rev_id = Uuid::new_v4().to_string();
                        let new_rev_blob = format!("rev_{new_rev_id}.bin");
                        let dst_rev = target_vm.data_dir.join(&new_rev_blob);
                        if crypto::reencrypt_file_stream(&src_rev, &src_mk, &dst_rev, &target_mk)
                            .is_ok()
                        {
                            created_files.push(dst_rev);
                            let mut rev_cloned = rev.clone();
                            rev_cloned.rev_id = new_rev_id;
                            rev_cloned.cipher_path = new_rev_blob;
                            moved_revs.push(rev_cloned);
                        }
                    }
                }
                cloned.revisions = moved_revs;
                migrated_entries.push(cloned);
            }
            Ok(())
        })();

        if let Err(err) = transfer_res {
            for p in created_files {
                let _ = best_effort_erase_file(&p);
            }
            target_vm.lock();
            return Err(err);
        }

        let moved_count = migrated_entries.len();
        target_vm.entries.extend(migrated_entries);
        target_vm.save_index()?;
        target_vm.append_audit_log(
            "cross_move",
            "info",
            format!("从保险箱「{}」转入 {} 个项目", self.current_vault_name, moved_count),
        );
        target_vm.lock();

        if delete_source {
            let del_ids: Vec<String> = to_migrate.iter().map(|e| e.id.clone()).collect();
            for id in del_ids {
                self.delete_stored_entry(&id);
            }
            self.save_index()?;
        }

        self.append_audit_log(
            "cross_move",
            "info",
            format!(
                "向「{}」零明文迁移 {} 个项目（源库{}）",
                target_profile.name,
                moved_count,
                if delete_source { "已移除" } else { "保留副本" }
            ),
        );
        Ok(moved_count)
    }

    pub fn get_backup_config(&self) -> (Option<String>, bool, Option<i64>) {
        let cfg = load_config(&self.config_path).unwrap_or_default();
        (
            cfg.backup_target_dir,
            cfg.auto_backup_enabled.unwrap_or(false),
            cfg.last_backup_at,
        )
    }

    pub fn set_backup_config(
        &mut self,
        target_dir: Option<String>,
        auto_enabled: bool,
    ) -> Result<(), String> {
        let cleaned_dir = target_dir
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let mut cfg = load_config(&self.config_path).unwrap_or_default();
        if let Some(ref dir) = cleaned_dir {
            let target_path = PathBuf::from(dir);
            if paths_overlap(&target_path, &self.vault_dir) {
                return Err("备份目录不能设在保险箱内部数据目录之中".into());
            }
            if let Some(ref wf) = cfg.watch_folder_path {
                if paths_overlap(&target_path, Path::new(wf)) {
                    return Err("备份目录不能与「安全投递箱」监控目录重叠".into());
                }
            }
        }
        cfg.backup_target_dir = cleaned_dir;
        cfg.auto_backup_enabled = Some(auto_enabled);
        save_meta_json(&self.config_path, &cfg)?;
        Ok(())
    }

    /// 执行当前保险箱的零知识增量镜像备份（目标目录中仅包含 AES-256-GCM 密文与索引，可安全托管于云盘/移动硬盘）
    pub fn sync_zero_knowledge_backup(
        &mut self,
        override_target_dir: Option<String>,
    ) -> Result<BackupSyncResult, String> {
        let _mk = self.require_unlocked()?;
        if self.is_duress_mode {
            return Err("当前模式不支持执行外部备份同步".into());
        }
        let cfg = load_config(&self.config_path).unwrap_or_default();
        let target_str = override_target_dir
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .or(cfg.backup_target_dir.clone())
            .ok_or_else(|| "请先设置密文增量备份的目标文件夹路径".to_string())?;

        let root_backup_dir = PathBuf::from(&target_str);
        if root_backup_dir == self.vault_dir || root_backup_dir.starts_with(&self.vault_dir) {
            return Err("备份目标不能指向保险箱内部数据目录".into());
        }

        let vault_backup_dir = root_backup_dir.join(format!("FileLocker_Backup_{}", self.current_vault_id));
        let backup_data_dir = vault_backup_dir.join("data");
        fs::create_dir_all(&backup_data_dir)
            .map_err(|e| format!("创建备份目录失败: {e}"))?;

        let mut copied_files = 0usize;
        let mut skipped_files = 0usize;
        let mut pruned_files = 0usize;
        let mut synced_bytes = 0u64;

        for meta_name in ["salt.bin", "keyring.json", "index.enc", "index.enc.bak"] {
            let src = self.vault_dir.join(meta_name);
            let dst = vault_backup_dir.join(meta_name);
            if src.exists() {
                if let Ok(bytes) = fs::read(&src) {
                    let same = fs::read(&dst).map(|b| b == bytes).unwrap_or(false);
                    if same {
                        skipped_files += 1;
                    } else {
                        atomic_write(&dst, &bytes)?;
                        copied_files += 1;
                        synced_bytes += bytes.len() as u64;
                    }
                }
            } else if dst.exists() {
                let _ = fs::remove_file(&dst);
            }
        }

        let mut active_blobs = HashSet::new();
        if let Ok(rd) = fs::read_dir(&self.data_dir) {
            for entry in rd.flatten() {
                let fname = entry.file_name().to_string_lossy().to_string();
                if fname.starts_with('.') {
                    continue;
                }
                let src = entry.path();
                if !src.is_file() {
                    continue;
                }
                active_blobs.insert(fname.clone());
                let dst = backup_data_dir.join(&fname);
                let src_meta = fs::metadata(&src).map_err(|e| format!("读取密文属性失败: {e}"))?;
                let is_unchanged = if let Ok(dst_meta) = fs::metadata(&dst) {
                    dst_meta.len() == src_meta.len()
                        && dst_meta.modified().ok() >= src_meta.modified().ok()
                } else {
                    false
                };
                if is_unchanged {
                    skipped_files += 1;
                } else {
                    fs::copy(&src, &dst).map_err(|e| format!("增量拷贝密文 {fname} 失败: {e}"))?;
                    copied_files += 1;
                    synced_bytes += src_meta.len();
                }
            }
        }

        if let Ok(rd) = fs::read_dir(&backup_data_dir) {
            for entry in rd.flatten() {
                let fname = entry.file_name().to_string_lossy().to_string();
                if !active_blobs.contains(&fname) && entry.path().is_file() {
                    if fs::remove_file(entry.path()).is_ok() {
                        pruned_files += 1;
                    }
                }
            }
        }

        if copied_files > 0 || pruned_files > 0 {
            self.append_audit_log(
                "backup",
                "info",
                format!(
                    "完成密文增量备份至「{}」：新增/更新 {}，跳过 {}，裁剪 {}",
                    vault_backup_dir.to_string_lossy(),
                    copied_files,
                    skipped_files,
                    pruned_files
                ),
            );
        }

        let audit_src = self.vault_dir.join("audit.enc");
        let audit_dst = vault_backup_dir.join("audit.enc");
        if audit_src.exists() {
            if let Ok(bytes) = fs::read(&audit_src) {
                let same = fs::read(&audit_dst).map(|b| b == bytes).unwrap_or(false);
                if same {
                    skipped_files += 1;
                } else {
                    atomic_write(&audit_dst, &bytes)?;
                    copied_files += 1;
                    synced_bytes += bytes.len() as u64;
                }
            }
        } else if audit_dst.exists() {
            let _ = fs::remove_file(&audit_dst);
        }

        let synced_at = Utc::now().timestamp_millis();
        let mut updated_cfg = load_config(&self.config_path).unwrap_or_default();
        updated_cfg.backup_target_dir = Some(target_str.clone());
        updated_cfg.last_backup_at = Some(synced_at);
        let _ = save_meta_json(&self.config_path, &updated_cfg);

        Ok(BackupSyncResult {
            target_dir: vault_backup_dir.to_string_lossy().to_string(),
            copied_files,
            skipped_files,
            pruned_files,
            synced_bytes,
            synced_at,
        })
    }

    /// 零明文校验外部加密备份镜像（`FileLocker_Backup_<id>`）的加密结构与每一条数据块的 AES-256-GCM 认证标签完整性
    pub fn verify_zero_knowledge_backup(
        &mut self,
        override_target_dir: Option<String>,
    ) -> Result<BackupVerifyResult, String> {
        let mk = self.require_unlocked()?;
        if self.is_duress_mode {
            return Err("当前模式不支持执行外部备份校验".into());
        }
        let cfg = load_config(&self.config_path).unwrap_or_default();
        let target_str = override_target_dir
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .or(cfg.backup_target_dir.clone())
            .ok_or_else(|| "请先设置密文增量备份的目标文件夹路径".to_string())?;

        let raw_dir = PathBuf::from(&target_str);
        let vault_backup_dir = if raw_dir.join("salt.bin").exists()
            || raw_dir.join("index.enc").exists()
            || raw_dir
                .file_name()
                .and_then(|n| n.to_str())
                .map(|s| s.starts_with("FileLocker_Backup_"))
                .unwrap_or(false)
        {
            raw_dir
        } else {
            raw_dir.join(format!("FileLocker_Backup_{}", self.current_vault_id))
        };

        if !vault_backup_dir.is_dir() {
            return Err("备份目录下未找到当前保险箱的加密镜像（FileLocker_Backup_*），请先执行一次密文增量备份".into());
        }

        let mut errors: Vec<String> = Vec::new();
        let mut checked_blobs = 0usize;
        let mut ok_blobs = 0usize;
        let mut missing_blobs = 0usize;
        let mut corrupted_blobs = 0usize;
        let mut missing_thumbs = 0usize;
        let mut corrupted_thumbs = 0usize;
        let mut orphan_blobs = 0usize;
        let mut pending_sync_count = 0usize;

        let salt_path = vault_backup_dir.join("salt.bin");
        match fs::read(&salt_path) {
            Ok(b) if b.len() == 16 => {}
            Ok(b) => errors.push(format!("salt.bin 长度异常 ({} B，应为 16 B)", b.len())),
            Err(e) => errors.push(format!("缺少或无法读取 salt.bin: {e}")),
        }

        let kr_path = vault_backup_dir.join("keyring.json");
        match fs::read(&kr_path) {
            Ok(b) => {
                if serde_json::from_slice::<Keyring>(&b).is_err() {
                    errors.push("keyring.json 格式损坏或无法解析".into());
                }
            }
            Err(e) => errors.push(format!("缺少或无法读取 keyring.json: {e}")),
        }

        let idx_path = vault_backup_dir.join("index.enc");
        let parsed_index: Option<IndexData> = match fs::read(&idx_path) {
            Ok(enc) => match crypto::decrypt(&enc, &mk) {
                Ok(json) => match serde_json::from_slice::<IndexData>(&json) {
                    Ok(idx) => Some(idx),
                    Err(e) => {
                        errors.push(format!("备份索引 index.enc 反序列化失败: {e}"));
                        None
                    }
                },
                Err(e) => {
                    errors.push(format!("备份索引 index.enc 解密校验失败（密钥不匹配或已被篡改）: {e}"));
                    None
                }
            },
            Err(e) => {
                errors.push(format!("缺少或无法读取备份索引 index.enc: {e}"));
                None
            }
        };

        let backup_data_dir = vault_backup_dir.join("data");
        let mut expected_files: HashSet<String> = HashSet::new();
        if let Some(ref idx) = parsed_index {
            for entry in &idx.entries {
                if entry.kind == "vdir" || entry.cipher_path.is_empty() {
                    continue;
                }
                expected_files.insert(entry.cipher_path.clone());
                checked_blobs += 1;
                let blob_path = backup_data_dir.join(&entry.cipher_path);
                if !blob_path.is_file() {
                    missing_blobs += 1;
                    errors.push(format!("缺少密文数据块「{}」({})", entry.name, entry.cipher_path));
                } else {
                    match crypto::verify_encrypted_file_integrity(&blob_path, &mk) {
                        Ok(_) => ok_blobs += 1,
                        Err(e) => {
                            corrupted_blobs += 1;
                            errors.push(format!(
                                "密文损坏或认证标签不匹配「{}」({}): {e}",
                                entry.name, entry.cipher_path
                            ));
                        }
                    }
                }
                if let Some(ref tp) = entry.thumb_path {
                    expected_files.insert(tp.clone());
                    let tpath = backup_data_dir.join(tp);
                    if !tpath.is_file() {
                        missing_thumbs += 1;
                        errors.push(format!("缺少密文缩略图「{}」({tp})", entry.name));
                    } else if let Err(e) = crypto::verify_encrypted_file_integrity(&tpath, &mk) {
                        corrupted_thumbs += 1;
                        errors.push(format!("密文缩略图损坏「{}」({tp}): {e}", entry.name));
                    }
                }
                for rev in &entry.revisions {
                    if !rev.cipher_path.is_empty() {
                        expected_files.insert(rev.cipher_path.clone());
                    }
                }
            }
        }

        if let Ok(rd) = fs::read_dir(&backup_data_dir) {
            for ent in rd.flatten() {
                if !ent.path().is_file() {
                    continue;
                }
                let fname = ent.file_name().to_string_lossy().to_string();
                if fname.starts_with('.') {
                    continue;
                }
                if !expected_files.contains(&fname) {
                    orphan_blobs += 1;
                }
            }
        }

        if let Ok(rd) = fs::read_dir(&self.data_dir) {
            for ent in rd.flatten() {
                let src = ent.path();
                if !src.is_file() {
                    continue;
                }
                let fname = ent.file_name().to_string_lossy().to_string();
                if fname.starts_with('.') {
                    continue;
                }
                let dst = backup_data_dir.join(&fname);
                let in_sync = match (fs::metadata(&src), fs::metadata(&dst)) {
                    (Ok(sm), Ok(dm)) => {
                        dm.len() == sm.len() && dm.modified().ok() >= sm.modified().ok()
                    }
                    _ => false,
                };
                if !in_sync {
                    pending_sync_count += 1;
                }
            }
        }
        if let (Ok(live_idx), Ok(bak_idx)) = (fs::read(self.index_path()), fs::read(&idx_path)) {
            if live_idx != bak_idx {
                pending_sync_count += 1;
            }
        }

        let valid = errors.is_empty()
            && missing_blobs == 0
            && corrupted_blobs == 0
            && missing_thumbs == 0
            && corrupted_thumbs == 0;
        if errors.len() > 50 {
            errors.truncate(50);
        }
        let verified_at = Utc::now().timestamp_millis();
        self.append_audit_log(
            "backup",
            if valid { "info" } else { "warn" },
            format!(
                "完成零明文备份完整性校验：结果={}，通过 {} / {} 个数据块，损坏 {}，缺失 {}，待增量同步 {}",
                if valid { "全部完好" } else { "发现异常" },
                ok_blobs,
                checked_blobs,
                corrupted_blobs + corrupted_thumbs,
                missing_blobs + missing_thumbs,
                pending_sync_count
            ),
        );

        Ok(BackupVerifyResult {
            valid,
            target_dir: vault_backup_dir.to_string_lossy().to_string(),
            checked_blobs,
            ok_blobs,
            missing_blobs,
            corrupted_blobs,
            missing_thumbs,
            corrupted_thumbs,
            orphan_blobs,
            pending_sync_count,
            errors,
            verified_at,
        })
    }

    /// 读取「安全投递箱（热文件夹）」当前配置
    pub fn get_watch_folder_config(&self) -> WatchFolderConfigInfo {
        let cfg = load_config(&self.config_path).unwrap_or_default();
        let folder_path = cfg.watch_folder_path.filter(|s| !s.trim().is_empty());
        let folder_exists = folder_path
            .as_ref()
            .map(|p| Path::new(p).is_dir())
            .unwrap_or(false);
        WatchFolderConfigInfo {
            enabled: cfg.watch_folder_enabled.unwrap_or(false),
            folder_path,
            target_folder_id: cfg.watch_folder_target_folder_id,
            last_scan_at: cfg.watch_folder_last_scan_at,
            is_duress_mode: self.is_duress_mode,
            folder_exists,
        }
    }

    /// 更新「安全投递箱（热文件夹）」配置
    pub fn set_watch_folder_config(
        &mut self,
        enabled: bool,
        folder_path: Option<String>,
        target_folder_id: Option<String>,
    ) -> Result<WatchFolderConfigInfo, String> {
        let cleaned_path = folder_path
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        if enabled && cleaned_path.is_none() {
            return Err("开启安全投递箱前请先选择要监控的本地文件夹".into());
        }
        let mut cfg = load_config(&self.config_path).unwrap_or_default();
        if let Some(ref p_str) = cleaned_path {
            let p = Path::new(p_str);
            if !p.is_dir() {
                return Err("所选投递箱路径不是有效文件夹，请重新选择".into());
            }
            if paths_overlap(p, &self.data_base) || paths_overlap(p, &self.vault_dir) {
                return Err("安全投递箱目录不能与保险箱内部加密目录重叠".into());
            }
            if let Some(ref bk) = cfg.backup_target_dir {
                if paths_overlap(p, Path::new(bk)) {
                    return Err("安全投递箱目录不能与密文增量备份目录重叠".into());
                }
            }
        }
        let cleaned_target = target_folder_id
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        if let Some(ref tid) = cleaned_target {
            if self.is_unlocked
                && !self
                    .entries
                    .iter()
                    .any(|e| e.id == *tid && e.kind == "vdir" && !e.is_deleted)
            {
                return Err("指定的目标库内文件夹不存在或已被移入回收站".into());
            }
        }
        cfg.watch_folder_path = cleaned_path;
        cfg.watch_folder_enabled = Some(enabled);
        cfg.watch_folder_target_folder_id = cleaned_target;
        save_meta_json(&self.config_path, &cfg)?;
        self.watch_pending_sizes.clear();
        Ok(self.get_watch_folder_config())
    }

    /// 扫描安全投递箱目录并自动加密导入已稳定写入的文件/文件夹（严格跳过临时下载后缀与半写入状态）
    pub fn scan_watch_folder(&mut self, force_immediate: bool) -> Result<WatchFolderScanResult, String> {
        self.require_unlocked()?;
        let now = Utc::now().timestamp_millis();
        if self.is_duress_mode {
            return Ok(WatchFolderScanResult {
                scanned_files: 0,
                imported_count: 0,
                skipped_unstable: 0,
                skipped_ignored: 0,
                errors: Vec::new(),
                imported_names: Vec::new(),
                scanned_at: now,
            });
        }

        let mut cfg = load_config(&self.config_path).unwrap_or_default();
        if !force_immediate && !cfg.watch_folder_enabled.unwrap_or(false) {
            return Ok(WatchFolderScanResult {
                scanned_files: 0,
                imported_count: 0,
                skipped_unstable: 0,
                skipped_ignored: 0,
                errors: Vec::new(),
                imported_names: Vec::new(),
                scanned_at: now,
            });
        }

        let folder_str = match cfg
            .watch_folder_path
            .as_ref()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
        {
            Some(s) => s,
            None => {
                if force_immediate {
                    return Err("尚未配置安全投递箱监控文件夹".into());
                }
                return Ok(WatchFolderScanResult {
                    scanned_files: 0,
                    imported_count: 0,
                    skipped_unstable: 0,
                    skipped_ignored: 0,
                    errors: Vec::new(),
                    imported_names: Vec::new(),
                    scanned_at: now,
                });
            }
        };

        let watch_dir = PathBuf::from(&folder_str);
        if !watch_dir.is_dir() {
            if force_immediate {
                return Err("所配置的安全投递箱文件夹已不存在或无法访问".into());
            }
            return Ok(WatchFolderScanResult {
                scanned_files: 0,
                imported_count: 0,
                skipped_unstable: 0,
                skipped_ignored: 0,
                errors: Vec::new(),
                imported_names: Vec::new(),
                scanned_at: now,
            });
        }

        if paths_overlap(&watch_dir, &self.data_base) || paths_overlap(&watch_dir, &self.vault_dir) {
            return Err("安全投递箱路径与保险箱核心目录存在安全冲突".into());
        }

        let target_folder_id = cfg.watch_folder_target_folder_id.clone().filter(|tid| {
            self.entries
                .iter()
                .any(|e| e.id == *tid && e.kind == "vdir" && !e.is_deleted)
        });

        let rd = fs::read_dir(&watch_dir).map_err(|e| format!("读取安全投递箱失败: {e}"))?;
        let mut scanned_files = 0usize;
        let mut skipped_unstable = 0usize;
        let mut skipped_ignored = 0usize;
        let mut seen_paths: HashSet<PathBuf> = HashSet::new();
        let mut ready_paths: Vec<PathBuf> = Vec::new();
        let mut errors: Vec<String> = Vec::new();

        for ent in rd.flatten() {
            let ft = match ent.file_type() {
                Ok(t) => t,
                Err(_) => continue,
            };
            // 安全防护：忽略符号链接，避免跟随外部或系统敏感目录
            if ft.is_symlink() {
                skipped_ignored += 1;
                continue;
            }
            let p = ent.path();
            let fname = ent.file_name().to_string_lossy().to_string();
            if is_ignored_watch_entry_name(&fname) {
                skipped_ignored += 1;
                continue;
            }

            scanned_files += 1;
            seen_paths.insert(p.clone());

            match measure_watch_item(&p) {
                Ok((sig_size, sig_mtime, has_temp_child)) => {
                    if has_temp_child {
                        self.watch_pending_sizes
                            .insert(p, (sig_size, sig_mtime));
                        skipped_unstable += 1;
                        continue;
                    }
                    if force_immediate {
                        ready_paths.push(p);
                    } else {
                        let is_stable = self
                            .watch_pending_sizes
                            .get(&p)
                            .map(|&(prev_sz, prev_mt)| prev_sz == sig_size && prev_mt == sig_mtime)
                            .unwrap_or(false);
                        if is_stable {
                            ready_paths.push(p);
                        } else {
                            self.watch_pending_sizes.insert(p, (sig_size, sig_mtime));
                            skipped_unstable += 1;
                        }
                    }
                }
                Err(e) => {
                    skipped_unstable += 1;
                    errors.push(format!("读取「{fname}」属性失败: {e}"));
                }
            }
        }

        self.watch_pending_sizes
            .retain(|k, _| seen_paths.contains(k));

        let mut imported_names: Vec<String> = Vec::new();
        if !ready_paths.is_empty() {
            for p in &ready_paths {
                self.watch_pending_sizes.remove(p);
            }
            let str_paths: Vec<String> = ready_paths
                .iter()
                .map(|p| p.to_string_lossy().to_string())
                .collect();
            let added = self.add_files_in_folder_with_progress(
                str_paths,
                target_folder_id,
                true,
                |_| {},
            )?;
            for e in added {
                if e.kind != "vdir" {
                    imported_names.push(e.name);
                }
            }
            cfg.watch_folder_last_scan_at = Some(now);
            let _ = save_meta_json(&self.config_path, &cfg);
            if !imported_names.is_empty() {
                self.append_audit_log(
                    "watch_import",
                    "info",
                    format!(
                        "安全投递箱自动加密导入 {} 项文件（{}）",
                        imported_names.len(),
                        imported_names.join("、")
                    ),
                );
            }
        }

        Ok(WatchFolderScanResult {
            scanned_files,
            imported_count: imported_names.len(),
            skipped_unstable,
            skipped_ignored,
            errors,
            imported_names,
            scanned_at: now,
        })
    }

    fn snapshot_entry_revision_at(
        &mut self,
        pos: usize,
        note: Option<String>,
        min_interval_ms: i64,
    ) {
        if pos >= self.entries.len() || self.entries[pos].cipher_path.is_empty() {
            return;
        }
        let now = Utc::now().timestamp_millis();
        if min_interval_ms > 0 {
            if let Some(latest) = self.entries[pos].revisions.first() {
                if now.saturating_sub(latest.saved_at) < min_interval_ms {
                    return;
                }
            }
        }
        let src_blob = self.data_dir.join(&self.entries[pos].cipher_path);
        if !src_blob.is_file() {
            return;
        }
        let rev_id = Uuid::new_v4().to_string();
        let rev_blob = format!("rev_{rev_id}.bin");
        let dst_blob = self.data_dir.join(&rev_blob);
        if fs::copy(&src_blob, &dst_blob).is_err() {
            return;
        }
        let rev = EntryRevision {
            rev_id,
            cipher_path: rev_blob,
            size: self.entries[pos].size,
            saved_at: now,
            note,
        };
        let revs = &mut self.entries[pos].revisions;
        revs.insert(0, rev);
        while revs.len() > 5 {
            if let Some(old) = revs.pop() {
                if !old.cipher_path.is_empty() {
                    let _ = best_effort_erase_file(&self.data_dir.join(old.cipher_path));
                }
            }
        }
    }

    /// 列出指定条目的历史加密版本快照
    pub fn list_entry_revisions(&self, id: &str) -> Result<Vec<EntryRevision>, String> {
        self.require_unlocked()?;
        let entry = self
            .entries
            .iter()
            .find(|e| e.id == id)
            .ok_or_else(|| "条目不存在".to_string())?;
        Ok(entry.revisions.clone())
    }

    /// 从指定的加密历史版本恢复文件内容（先保存当前状态为可逆快照，再原子替换）
    pub fn restore_entry_revision(&mut self, id: &str, rev_id: &str) -> Result<VaultEntry, String> {
        let mk = self.require_unlocked()?;
        let pos = self
            .entries
            .iter()
            .position(|e| e.id == id && !e.is_deleted)
            .ok_or_else(|| "条目不存在".to_string())?;
        let rev = self.entries[pos]
            .revisions
            .iter()
            .find(|r| r.rev_id == rev_id)
            .cloned()
            .ok_or_else(|| "指定的历史快照不存在".to_string())?;
        let src_rev_path = self.data_dir.join(&rev.cipher_path);
        if !src_rev_path.is_file() {
            return Err("历史快照密文文件已丢失".into());
        }

        let restored_plain = crypto::decrypt_file_to_bytes(&src_rev_path, &mk)?;
        let temp_blob = self.temp_dir.join(format!("{}.rev_restore.tmp", Uuid::new_v4()));
        fs::copy(&src_rev_path, &temp_blob)
            .map_err(|e| format!("复制历史快照密文失败: {e}"))?;

        self.snapshot_entry_revision_at(pos, Some("恢复版本前自动备份".into()), 0);
        let blob_path = self.data_dir.join(&self.entries[pos].cipher_path);
        if let Err(e) = atomic_replace(&temp_blob, &blob_path) {
            let _ = fs::remove_file(&temp_blob);
            return Err(format!("替换版本密文失败: {e}"));
        }

        let is_note = self.entries[pos].kind == "note";
        let ext = Path::new(&self.entries[pos].name)
            .extension()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_string();
        self.entries[pos].size = restored_plain.len() as u64;
        self.entries[pos].content_hash = Some(crypto::sha256_bytes(&restored_plain));
        if is_note || is_searchable_doc_ext(&ext) {
            self.entries[pos].indexed_text =
                media::extract_searchable_text(&ext, &restored_plain, is_note);
        }
        let updated = self.entries[pos].clone();
        self.save_index()?;
        Ok(updated)
    }

    /// 删除单条历史版本快照并安全粉碎其密文文件
    pub fn delete_entry_revision(&mut self, id: &str, rev_id: &str) -> Result<VaultEntry, String> {
        self.require_unlocked()?;
        let pos = self
            .entries
            .iter()
            .position(|e| e.id == id)
            .ok_or_else(|| "条目不存在".to_string())?;
        if let Some(ridx) = self.entries[pos]
            .revisions
            .iter()
            .position(|r| r.rev_id == rev_id)
        {
            let old = self.entries[pos].revisions.remove(ridx);
            if !old.cipher_path.is_empty() {
                let _ = best_effort_erase_file(&self.data_dir.join(old.cipher_path));
            }
            self.save_index()?;
        }
        Ok(self.entries[pos].clone())
    }

    /// 批量设置星标置顶状态
    pub fn set_entries_starred(
        &mut self,
        ids: &[String],
        starred: bool,
    ) -> Result<Vec<VaultEntry>, String> {
        self.require_unlocked()?;
        let id_set: HashSet<&str> = ids.iter().map(|s| s.as_str()).collect();
        if id_set.is_empty() {
            return Ok(Vec::new());
        }
        let mut updated = Vec::new();
        for entry in &mut self.entries {
            if !entry.is_deleted && id_set.contains(entry.id.as_str()) {
                entry.is_starred = starred;
                updated.push(entry.clone());
            }
        }
        if !updated.is_empty() {
            self.save_index()?;
        }
        Ok(updated)
    }

    /// 记录条目最近访问时间（30 秒节流刷盘）
    pub fn record_entry_access(&mut self, id: &str) {
        if !self.is_unlocked {
            return;
        }
        if let Some(pos) = self.entries.iter().position(|e| e.id == id && !e.is_deleted) {
            let now = Utc::now().timestamp_millis();
            let prev = self.entries[pos].last_accessed_at;
            self.entries[pos].last_accessed_at = Some(now);
            let should_save = prev.map(|t| now.saturating_sub(t) >= 30_000).unwrap_or(true);
            if should_save {
                let _ = self.save_index();
            }
        }
    }

    /// 设置或清空条目自定义长备注
    pub fn set_entry_memo(&mut self, id: &str, memo: Option<String>) -> Result<VaultEntry, String> {
        self.require_unlocked()?;
        let pos = self
            .entries
            .iter()
            .position(|e| e.id == id && !e.is_deleted)
            .ok_or_else(|| "条目不存在".to_string())?;
        let cleaned = memo
            .map(|s| s.trim().chars().take(4000).collect::<String>())
            .filter(|s| !s.is_empty());
        self.entries[pos].memo = cleaned;
        let updated = self.entries[pos].clone();
        self.save_index()?;
        Ok(updated)
    }

    /// 规则批量重命名（查找替换 `replace`、前后缀 `affix`、序号模板 `template`，原子冲突校验）
    #[allow(clippy::too_many_arguments)]
    pub fn batch_rename_entries(
        &mut self,
        ids: &[String],
        mode: &str,
        prefix: &str,
        suffix: &str,
        find_text: &str,
        replace_text: &str,
        start_number: u32,
        pad_width: u32,
        ext_case: &str,
    ) -> Result<Vec<VaultEntry>, String> {
        self.require_unlocked()?;
        if ids.is_empty() {
            return Ok(Vec::new());
        }

        let mut planned: Vec<(usize, String)> = Vec::new();
        let mut renamed_positions: HashSet<usize> = HashSet::new();
        let mut seq_idx: u32 = 0;

        for id in ids {
            let pos = match self
                .entries
                .iter()
                .position(|e| e.id == *id && !e.is_deleted)
            {
                Some(p) => p,
                None => continue,
            };
            if !renamed_positions.insert(pos) {
                continue;
            }
            let entry = &self.entries[pos];
            let (stem, raw_ext) = if entry.kind == "vdir" {
                (entry.name.clone(), String::new())
            } else if entry.kind == "note" && entry.name.ends_with(".note") {
                (
                    entry.name.trim_end_matches(".note").to_string(),
                    ".note".to_string(),
                )
            } else if let Some(dot) = entry.name.rfind('.') {
                if dot > 0 {
                    (entry.name[..dot].to_string(), entry.name[dot..].to_string())
                } else {
                    (entry.name.clone(), String::new())
                }
            } else {
                (entry.name.clone(), String::new())
            };

            let final_ext = if entry.kind == "vdir" || (entry.kind == "note" && raw_ext == ".note") {
                raw_ext
            } else {
                match ext_case {
                    "lower" => raw_ext.to_ascii_lowercase(),
                    "upper" => raw_ext.to_ascii_uppercase(),
                    _ => raw_ext,
                }
            };

            let raw_new_stem = match mode {
                "replace" => {
                    if find_text.is_empty() {
                        stem
                    } else {
                        stem.replace(find_text, replace_text)
                    }
                }
                "affix" => format!("{prefix}{stem}{suffix}"),
                _ => {
                    let width = pad_width.clamp(1, 6) as usize;
                    let num = start_number.saturating_add(seq_idx);
                    format!("{prefix}{num:0width$}{suffix}")
                }
            };
            seq_idx = seq_idx.saturating_add(1);

            let sanitized_stem = raw_new_stem
                .replace(['/', '\\', '\0'], "_")
                .trim()
                .to_string();
            let candidate = format!("{sanitized_stem}{final_ext}");
            if sanitized_stem.is_empty() || candidate.is_empty() {
                return Err(format!("批量重命名后「{}」名称为空，请检查规则", entry.name));
            }
            planned.push((pos, candidate));
        }

        for (i, &(pos_i, ref name_i)) in planned.iter().enumerate() {
            let pid_i = &self.entries[pos_i].parent_id;
            for (j, &(pos_j, ref name_j)) in planned.iter().enumerate() {
                if i != j && &self.entries[pos_j].parent_id == pid_i && name_i == name_j {
                    return Err(format!("批量重命名产生重复名称「{name_i}」，请开启递增编号或修改前缀"));
                }
            }
            for (other_pos, other) in self.entries.iter().enumerate() {
                if !renamed_positions.contains(&other_pos)
                    && !other.is_deleted
                    && &other.parent_id == pid_i
                    && &other.name == name_i
                {
                    return Err(format!("同级目录中已存在条目「{name_i}」"));
                }
            }
        }

        let mut updated = Vec::with_capacity(planned.len());
        for (pos, new_name) in planned {
            self.entries[pos].name = new_name;
            updated.push(self.entries[pos].clone());
        }
        if !updated.is_empty() {
            self.save_index()?;
        }
        Ok(updated)
    }

    /// 为库内尚未提取文本摘要/图片OCR的历史条目补充建立全文检索索引（100% 离线，密文存盘）
    pub fn rebuild_search_index(&mut self) -> Result<OcrReindexResult, String> {
        let mk = self.require_unlocked()?;
        let mut processed = 0usize;
        let mut updated = 0usize;
        let mut skipped = 0usize;

        for pos in 0..self.entries.len() {
            if self.entries[pos].is_deleted
                || self.entries[pos].kind == "vdir"
                || self.entries[pos].kind == "folder"
                || self.entries[pos].cipher_path.is_empty()
            {
                continue;
            }
            if self.entries[pos].indexed_text.is_some() {
                skipped += 1;
                continue;
            }
            let is_note = self.entries[pos].kind == "note";
            let ext = Path::new(&self.entries[pos].name)
                .extension()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            let is_img_or_pdf = matches!(
                ext.as_str(),
                "png" | "jpg" | "jpeg" | "gif" | "webp" | "bmp" | "tif" | "tiff" | "heic" | "heif" | "pdf"
            );
            if !is_note && !is_searchable_doc_ext(&ext) && !is_img_or_pdf {
                skipped += 1;
                continue;
            }
            if self.entries[pos].size > 35 * 1024 * 1024 {
                skipped += 1;
                continue;
            }
            processed += 1;
            let blob_path = self.data_dir.join(&self.entries[pos].cipher_path);
            if let Ok(plain) = crypto::decrypt_file_to_bytes(&blob_path, &mk) {
                if let Some(txt) = media::extract_searchable_text(&ext, &plain, is_note) {
                    self.entries[pos].indexed_text = Some(txt);
                    updated += 1;
                }
            }
        }

        if updated > 0 {
            self.save_index()?;
        }
        Ok(OcrReindexResult {
            processed,
            updated,
            skipped,
        })
    }

    /// 导出单张图片并纯内存叠加防盗用文字水印（不修改保险箱内原件）
    pub fn export_image_with_watermark(
        &mut self,
        id: &str,
        dest_path: &str,
        text: &str,
        color_mode: &str,
        opacity: f64,
        tiled: bool,
    ) -> Result<(), String> {
        let mk = self.require_unlocked()?;
        let pos = self
            .entries
            .iter()
            .position(|e| e.id == id && !e.is_deleted)
            .ok_or_else(|| "条目不存在".to_string())?;
        if self.entries[pos].kind != "file" {
            return Err("仅支持对图片条目加水印导出".into());
        }
        let blob_path = self.data_dir.join(&self.entries[pos].cipher_path);
        let raw = crypto::decrypt_file_to_bytes(&blob_path, &mk)?;
        let out_bytes = media::watermark_image_bytes(&raw, text, color_mode, opacity, tiled)?;
        atomic_write(Path::new(dest_path), &out_bytes)?;
        self.entries[pos].last_accessed_at = Some(Utc::now().timestamp_millis());
        let name = self.entries[pos].name.clone();
        let _ = self.save_index();
        self.append_audit_log(
            "export",
            "info",
            format!("已加水印安全导出图片「{}」（水印: {}）", name, text.trim()),
        );
        Ok(())
    }

    /// 将多张选中图片（支持可选防盗用水印与两图合页 A4 拼版）直接合成为 PDF 文件导出
    #[allow(clippy::too_many_arguments)]
    pub fn export_images_as_pdf(
        &mut self,
        ids: &[String],
        dest_path: &str,
        watermark_text: Option<String>,
        color_mode: &str,
        opacity: f64,
        tiled_watermark: bool,
        merge_two_per_page: bool,
    ) -> Result<(), String> {
        let mk = self.require_unlocked()?;
        if ids.is_empty() {
            return Err("请至少选择一张图片".into());
        }
        let mut raw_images = Vec::with_capacity(ids.len());
        let mut touched_positions = Vec::new();
        for id in ids {
            let pos = self
                .entries
                .iter()
                .position(|e| e.id == *id && !e.is_deleted)
                .ok_or_else(|| format!("未找到条目: {id}"))?;
            let ext = Path::new(&self.entries[pos].name)
                .extension()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            if self.entries[pos].kind != "file"
                || !matches!(
                    ext.as_str(),
                    "png" | "jpg" | "jpeg" | "webp" | "gif" | "bmp" | "tif" | "tiff" | "heic" | "heif"
                )
            {
                return Err(format!("「{}」不是支持合成 PDF 的图片格式", self.entries[pos].name));
            }
            let blob_path = self.data_dir.join(&self.entries[pos].cipher_path);
            raw_images.push(crypto::decrypt_file_to_bytes(&blob_path, &mk)?);
            touched_positions.push(pos);
        }

        let pdf_bytes = media::images_to_pdf_bytes(
            &raw_images,
            watermark_text.as_deref(),
            color_mode,
            opacity,
            tiled_watermark,
            merge_two_per_page,
        )?;
        atomic_write(Path::new(dest_path), &pdf_bytes)?;
        let now = Utc::now().timestamp_millis();
        for pos in touched_positions {
            self.entries[pos].last_accessed_at = Some(now);
        }
        let _ = self.save_index();
        self.append_audit_log(
            "export",
            "info",
            format!("已将 {} 张图片合成 PDF 导出至「{}」", raw_images.len(), dest_path),
        );
        Ok(())
    }

    /// 将剪贴板传入的图片字节或纯文本直接加密存入保险箱（0 临时明文落盘）
    pub fn import_clipboard_payload(
        &mut self,
        image_bytes: Option<Vec<u8>>,
        text: Option<String>,
        parent_id: Option<String>,
    ) -> Result<ClipboardImportResult, String> {
        let mk = self.require_unlocked()?;
        if let Some(ref pid) = parent_id {
            if !self
                .entries
                .iter()
                .any(|e| e.id == *pid && e.kind == "vdir" && !e.is_deleted)
            {
                return Err("目标虚拟文件夹不存在".into());
            }
        }
        let stamp = Utc::now().format("%Y%m%d_%H%M%S").to_string();

        if let Some(raw_img) = image_bytes {
            if raw_img.is_empty() {
                return Err("剪贴板图片内容为空".into());
            }
            create_private_dir(&self.data_dir).map_err(|e| format!("创建 data 目录失败: {e}"))?;
            let ext = if raw_img.starts_with(&[0xFF, 0xD8]) { "jpg" } else { "png" };
            let final_bytes = if self.get_strip_exif_on_import() && media::is_exif_strippable_ext(ext) {
                media::strip_image_metadata_bytes(ext, &raw_img).unwrap_or(raw_img)
            } else {
                raw_img
            };
            let new_id = Uuid::new_v4().to_string();
            let blob_name = format!("{new_id}.bin");
            let blob_path = self.data_dir.join(&blob_name);
            crypto::encrypt_bytes_to_file_smart(&final_bytes, &blob_path, &mk, false)?;

            let mut thumb_path = None;
            if let Some(thumb_jpeg) = media::generate_image_thumbnail_jpeg(&final_bytes, 320) {
                let tn = format!("{new_id}.thumb.bin");
                if crypto::encrypt_bytes_to_file(&thumb_jpeg, &self.data_dir.join(&tn), &mk).is_ok() {
                    thumb_path = Some(tn);
                }
            }
            let indexed_text = media::extract_searchable_text(ext, &final_bytes, false);
            let entry = VaultEntry {
                id: new_id,
                name: format!("剪贴板图片_{stamp}.{ext}"),
                size: final_bytes.len() as u64,
                added_at: Utc::now().timestamp_millis(),
                kind: "file".into(),
                original_path: None,
                cipher_path: blob_name,
                is_deleted: false,
                deleted_at: None,
                tags: vec!["剪贴板".into()],
                expires_at: None,
                parent_id,
                thumb_path,
                content_hash: Some(crypto::sha256_bytes(&final_bytes)),
                is_starred: false,
                last_accessed_at: None,
                memo: None,
                indexed_text,
                revisions: Vec::new(),
                image_dhash: media::compute_image_dhash(&final_bytes),
                remind_at: None,
                remind_days_before: None,
                remind_note: None,
            };
            self.entries.push(entry.clone());
            self.save_index()?;
            return Ok(ClipboardImportResult {
                kind: "image".into(),
                entry,
            });
        }

        if let Some(raw_text) = text {
            let trimmed = raw_text.trim();
            if trimmed.is_empty() {
                return Err("剪贴板文本为空".into());
            }
            let first_line = trimmed
                .lines()
                .find(|l| !l.trim().is_empty())
                .unwrap_or("剪贴板速记")
                .trim()
                .chars()
                .take(18)
                .collect::<String>();
            let title = format!("{first_line}_{stamp}");
            let mut entry = self.save_note_in_folder(None, &title, &raw_text, parent_id)?;
            entry.tags.push("剪贴板".into());
            if let Some(pos) = self.entries.iter().position(|e| e.id == entry.id) {
                self.entries[pos].tags = entry.tags.clone();
                let _ = self.save_index();
            }
            return Ok(ClipboardImportResult {
                kind: "note".into(),
                entry,
            });
        }

        Err("当前系统剪贴板中没有可导入的图片或文字内容".into())
    }

    /// 导出局部分块马赛克或黑块遮盖后的图片（纯内存处理，不更改保险箱原图并自然移除 EXIF）
    pub fn export_redacted_image(
        &mut self,
        id: &str,
        dest_path: &str,
        rects: &[RedactRect],
        mode: &str,
    ) -> Result<(), String> {
        let mk = self.require_unlocked()?;
        let pos = self
            .entries
            .iter()
            .position(|e| e.id == id && !e.is_deleted)
            .ok_or_else(|| "条目不存在".to_string())?;
        if self.entries[pos].kind != "file" {
            return Err("仅支持对图片条目进行局部打码导出".into());
        }
        let blob_path = self.data_dir.join(&self.entries[pos].cipher_path);
        let raw = crypto::decrypt_file_to_bytes(&blob_path, &mk)?;
        let out_bytes = media::redact_image_bytes(&raw, rects, mode)?;
        atomic_write(Path::new(dest_path), &out_bytes)?;
        self.entries[pos].last_accessed_at = Some(Utc::now().timestamp_millis());
        let name = self.entries[pos].name.clone();
        let _ = self.save_index();
        self.append_audit_log(
            "export",
            "info",
            format!("已安全导出局部打码图片「{}」（{} 个遮盖区域）", name, rects.len()),
        );
        Ok(())
    }

    /// 提取指定条目的明文文本或原图/打码图字节，供系统剪贴板 30s 防窥复制使用（0 落盘）
    pub fn copy_entry_to_clipboard_payload(
        &mut self,
        id: &str,
        rects: Option<&[RedactRect]>,
        mode: Option<&str>,
    ) -> Result<ClipboardPayloadData, String> {
        let mk = self.require_unlocked()?;
        let pos = self
            .entries
            .iter()
            .position(|e| e.id == id && !e.is_deleted)
            .ok_or_else(|| "条目不存在".to_string())?;
        let entry = self.entries[pos].clone();
        if entry.kind == "vdir" || entry.kind == "folder" || entry.cipher_path.is_empty() {
            return Err("文件夹不支持直接复制到剪贴板".into());
        }
        let blob_path = self.data_dir.join(&entry.cipher_path);
        if entry.size > 40 * 1024 * 1024 {
            return Err("文件超过 40 MB，不建议直接复制进系统剪贴板，请使用导出功能".into());
        }
        let raw = crypto::decrypt_file_to_bytes(&blob_path, &mk)?;
        self.entries[pos].last_accessed_at = Some(Utc::now().timestamp_millis());
        let _ = self.save_index();

        if entry.kind == "note" {
            let txt = String::from_utf8_lossy(&raw).to_string();
            return Ok(ClipboardPayloadData {
                kind: "text".into(),
                text: Some(txt),
                image_bytes: None,
            });
        }

        let ext = Path::new(&entry.name)
            .extension()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();

        if matches!(
            ext.as_str(),
            "png" | "jpg" | "jpeg" | "gif" | "webp" | "bmp" | "tif" | "tiff" | "heic" | "heif"
        ) {
            let img_out = if let Some(r) = rects.filter(|x| !x.is_empty()) {
                media::redact_image_bytes(&raw, r, mode.unwrap_or("mosaic"))?
            } else if matches!(ext.as_str(), "png" | "jpg" | "jpeg") {
                raw
            } else {
                media::transcode_image_to_jpeg(&raw, 4096).unwrap_or(raw)
            };
            return Ok(ClipboardPayloadData {
                kind: "image".into(),
                text: None,
                image_bytes: Some(img_out),
            });
        }

        if matches!(ext.as_str(), "docx" | "xlsx" | "pptx") {
            let txt = media::extract_office_preview_text(&ext, &raw)
                .ok_or_else(|| "无法提取文档正文".to_string())?;
            return Ok(ClipboardPayloadData {
                kind: "text".into(),
                text: Some(txt),
                image_bytes: None,
            });
        }

        if is_searchable_doc_ext(&ext) && ext != "pdf" {
            let txt = String::from_utf8_lossy(&raw).to_string();
            return Ok(ClipboardPayloadData {
                kind: "text".into(),
                text: Some(txt),
                image_bytes: None,
            });
        }

        Err("当前文件类型不支持直接复制到剪贴板，请使用导出功能".into())
    }

    /// 从 Chrome / Safari / 1Password / Bitwarden 导出的标准 CSV 批量导入账号密码并转为加密结构化卡片
    pub fn import_passwords_csv(
        &mut self,
        csv_path: &str,
        parent_id: Option<String>,
        clean_source: bool,
    ) -> Result<CsvImportResult, String> {
        let mk = self.require_unlocked()?;
        if let Some(ref pid) = parent_id {
            if !self
                .entries
                .iter()
                .any(|e| e.id == *pid && e.kind == "vdir" && !e.is_deleted)
            {
                return Err("目标虚拟文件夹不存在".into());
            }
        }
        let p = PathBuf::from(csv_path.trim());
        if !p.is_file() {
            return Err("请选择有效的 CSV 文件路径".into());
        }
        let raw_bytes = fs::read(&p).map_err(|e| format!("读取 CSV 文件失败: {e}"))?;
        let raw_str = String::from_utf8(raw_bytes)
            .map_err(|_| "CSV 文件非 UTF-8 编码，请先转换为 UTF-8 格式".to_string())?;
        let content = raw_str.trim_start_matches('\u{FEFF}');
        let records = parse_csv_records(content);
        if records.len() < 2 {
            return Err("CSV 文件为空或缺少数据行".into());
        }

        let headers: Vec<String> = records[0]
            .iter()
            .map(|h| h.trim().to_ascii_lowercase())
            .collect();
        let find_col = |candidates: &[&str]| -> Option<usize> {
            headers.iter().position(|h| candidates.iter().any(|c| h == c))
        };

        let col_name = find_col(&["name", "title", "名称", "标题", "网站名称"]);
        let col_url = find_col(&["url", "login_uri", "website", "uri", "网址", "地址"]);
        let col_user = find_col(&["username", "login_username", "user", "account", "账号", "用户名", "邮箱"]);
        let col_pass = find_col(&["password", "login_password", "pwd", "pass", "密码"]);
        let col_note = find_col(&["note", "notes", "comment", "备注", "说明"]);
        let col_totp = find_col(&["login_totp", "totp", "otp", "otpauth", "二次验证"]);

        if col_pass.is_none() && col_user.is_none() {
            return Err("未在 CSV 表头中识别到账号/密码字段（支持 Chrome、Safari、Bitwarden、1Password 标准 CSV）".into());
        }

        let format_detected = if headers.iter().any(|h| h == "login_username") {
            "Bitwarden CSV"
        } else if headers.iter().any(|h| h == "title") && headers.iter().any(|h| h == "website" || h == "url") {
            "1Password / Safari CSV"
        } else {
            "Chrome / 通用密码 CSV"
        }
        .to_string();

        create_private_dir(&self.data_dir).map_err(|e| format!("创建 data 目录失败: {e}"))?;
        let mut imported_count = 0usize;
        let mut skipped_count = 0usize;
        let mut existing_names: HashSet<String> = self
            .entries
            .iter()
            .filter(|e| !e.is_deleted && e.parent_id == parent_id)
            .map(|e| e.name.clone())
            .collect();

        for row in records.iter().skip(1) {
            let get_cell = |col: Option<usize>| -> String {
                col.and_then(|i| row.get(i))
                    .map(|s| s.trim().to_string())
                    .unwrap_or_default()
            };
            let raw_name = get_cell(col_name);
            let url = get_cell(col_url);
            let user = get_cell(col_user);
            let pass = get_cell(col_pass);
            let note = get_cell(col_note);
            let totp = get_cell(col_totp);

            if raw_name.is_empty() && url.is_empty() && user.is_empty() && pass.is_empty() {
                skipped_count += 1;
                continue;
            }

            let base_title = if !raw_name.is_empty() {
                raw_name
            } else if !url.is_empty() {
                url.trim_start_matches("https://")
                    .trim_start_matches("http://")
                    .split('/')
                    .next()
                    .unwrap_or("导入账号")
                    .to_string()
            } else {
                user.clone()
            };
            let safe_title = base_title.replace(['/', '\\', '\0'], "_");
            let mut candidate_name = format!("{safe_title}.note");
            let mut suffix_num = 2usize;
            while existing_names.contains(&candidate_name) {
                candidate_name = format!("{safe_title} ({suffix_num}).note");
                suffix_num += 1;
            }
            existing_names.insert(candidate_name.clone());

            let mut fields = vec![
                serde_json::json!({ "label": "网站 / 平台", "value": if url.is_empty() { safe_title.clone() } else { url.clone() }, "secret": false }),
                serde_json::json!({ "label": "登录账号", "value": user, "secret": false }),
                serde_json::json!({ "label": "登录密码", "value": pass, "secret": true }),
            ];
            if !totp.is_empty() {
                fields.push(serde_json::json!({ "label": "TOTP 密钥", "value": totp, "secret": true }));
            }
            fields.push(serde_json::json!({ "label": "备注说明", "value": note, "secret": false }));

            let card_json = serde_json::json!({
                "__fl_card_v1": true,
                "template": "account",
                "fields": fields,
            });
            let json_bytes = serde_json::to_vec(&card_json)
                .map_err(|e| format!("序列化密码卡片失败: {e}"))?;

            let new_id = Uuid::new_v4().to_string();
            let blob_name = format!("{new_id}.bin");
            let blob_path = self.data_dir.join(&blob_name);
            crypto::encrypt_bytes_to_file_smart(&json_bytes, &blob_path, &mk, true)?;

            let indexed_text = media::extract_searchable_text("note", &json_bytes, true);
            self.entries.push(VaultEntry {
                id: new_id,
                name: candidate_name,
                size: json_bytes.len() as u64,
                added_at: Utc::now().timestamp_millis(),
                kind: "note".into(),
                original_path: Some(csv_path.to_string()),
                cipher_path: blob_name,
                is_deleted: false,
                deleted_at: None,
                tags: vec!["密码导入".into()],
                expires_at: None,
                parent_id: parent_id.clone(),
                thumb_path: None,
                content_hash: Some(crypto::sha256_bytes(&json_bytes)),
                is_starred: false,
                last_accessed_at: None,
                memo: if url.is_empty() { None } else { Some(url) },
                indexed_text,
                revisions: Vec::new(),
                image_dhash: None,
                remind_at: None,
                remind_days_before: None,
                remind_note: None,
            });
            imported_count += 1;
        }

        if imported_count > 0 {
            self.save_index()?;
            self.append_audit_log(
                "csv_import",
                "info",
                format!("通过「{format_detected}」批量导入 {imported_count} 张加密账号卡片"),
            );
        }

        if clean_source && imported_count > 0 {
            if self.shred_source {
                let _ = best_effort_erase_file(&p);
            } else {
                let _ = vfs::move_to_trash(&p);
            }
        }

        Ok(CsvImportResult {
            imported_count,
            skipped_count,
            format_detected,
        })
    }

    fn is_totp_card_field(label: &str, value: &str) -> bool {
        let lower_val = value.trim().to_ascii_lowercase();
        if lower_val.starts_with("otpauth://") {
            return true;
        }
        let lower_lbl = label.trim().to_ascii_lowercase();
        (lower_lbl.contains("totp")
            || lower_lbl.contains("otp")
            || lower_lbl.contains("动态")
            || lower_lbl.contains("令牌")
            || (lower_lbl.contains("二次验证") && !lower_lbl.contains("备用")))
            && !value.trim().is_empty()
    }

    fn is_password_audit_field(label: &str, secret: bool, value: &str) -> bool {
        if value.trim().is_empty() || Self::is_totp_card_field(label, value) {
            return false;
        }
        let lower_lbl = label.trim().to_ascii_lowercase();
        if lower_lbl.contains("恢复") || lower_lbl.contains("备注") || lower_lbl.contains("note") {
            return false;
        }
        secret
            || lower_lbl.contains("密码")
            || lower_lbl.contains("口令")
            || lower_lbl.contains("password")
            || lower_lbl.contains("pass")
            || lower_lbl == "pin"
    }

    fn is_weak_password_value(pw: &str) -> Option<&'static str> {
        let char_count = pw.chars().count();
        if char_count < 8 {
            return Some("口令长度不足 8 位，极易被暴力字典破解");
        }
        let lower = pw.to_ascii_lowercase();
        if [
            "123456",
            "12345678",
            "123456789",
            "password",
            "qwerty",
            "qwertyuiop",
            "11111111",
            "88888888",
            "admin123",
            "abc12345",
        ]
        .iter()
        .any(|&pat| lower == pat || lower.contains(pat))
        {
            return Some("包含常见弱口令模式或连续键盘/数字序列");
        }
        let has_upper = pw.chars().any(|c| c.is_ascii_uppercase());
        let has_lower = pw.chars().any(|c| c.is_ascii_lowercase());
        let has_digit = pw.chars().any(|c| c.is_ascii_digit());
        let has_sym = pw.chars().any(|c| !c.is_alphanumeric());
        let classes = [has_upper, has_lower, has_digit, has_sym]
            .iter()
            .filter(|&&b| b)
            .count();
        if char_count < 12 && classes < 2 {
            return Some("字符种类单一且长度较短，建议升级为 12 位以上混合口令");
        }
        None
    }

    /// 离线扫描库内所有账号密码卡片，识别密码复用、弱口令与超 1 年未改密风险
    pub fn audit_password_health(&self) -> Result<PasswordHealthReport, String> {
        let mk = self.require_unlocked()?;
        let now_ms = Utc::now().timestamp_millis();
        const ONE_YEAR_MS: i64 = 365 * 86_400 * 1000;

        let mut scanned_cards = 0usize;
        let mut issues = Vec::new();
        let mut weak_card_ids = HashSet::new();
        let mut old_card_ids = HashSet::new();
        let mut unhealthy_card_ids = HashSet::new();
        let mut reuse_map: HashMap<String, Vec<(String, String)>> = HashMap::new();

        for entry in &self.entries {
            if entry.is_deleted || entry.kind != "note" {
                continue;
            }
            let blob_path = self.data_dir.join(&entry.cipher_path);
            let mut plain = match crypto::decrypt_file_to_bytes(&blob_path, &mk) {
                Ok(b) => b,
                Err(_) => continue,
            };
            let parsed = serde_json::from_slice::<serde_json::Value>(&plain).ok();
            plain.zeroize();
            let Some(json_val) = parsed else {
                continue;
            };
            if !json_val
                .get("__fl_card_v1")
                .and_then(|v| v.as_bool())
                .unwrap_or(false)
            {
                continue;
            }
            scanned_cards += 1;
            let title = entry.name.trim_end_matches(".note").to_string();
            let last_changed = entry
                .revisions
                .iter()
                .map(|r| r.saved_at)
                .max()
                .unwrap_or(entry.added_at)
                .max(entry.added_at);
            let mut card_has_password = false;

            if let Some(fields) = json_val.get("fields").and_then(|f| f.as_array()) {
                for f in fields {
                    let lbl = f.get("label").and_then(|v| v.as_str()).unwrap_or("");
                    let val = f.get("value").and_then(|v| v.as_str()).unwrap_or("");
                    let secret = f.get("secret").and_then(|v| v.as_bool()).unwrap_or(false);
                    if !Self::is_password_audit_field(lbl, secret, val) {
                        continue;
                    }
                    card_has_password = true;
                    let pw_hash = crypto::sha256_bytes(val.as_bytes());
                    reuse_map
                        .entry(pw_hash)
                        .or_default()
                        .push((entry.id.clone(), title.clone()));

                    if let Some(reason) = Self::is_weak_password_value(val) {
                        if weak_card_ids.insert(entry.id.clone()) {
                            unhealthy_card_ids.insert(entry.id.clone());
                            issues.push(PasswordHealthIssue {
                                entry_id: entry.id.clone(),
                                entry_name: title.clone(),
                                issue_type: "weak".into(),
                                severity: "high".into(),
                                detail: format!("字段「{lbl}」{reason}"),
                            });
                        }
                    }
                }
            }

            if card_has_password && (now_ms - last_changed) > ONE_YEAR_MS {
                old_card_ids.insert(entry.id.clone());
                unhealthy_card_ids.insert(entry.id.clone());
                issues.push(PasswordHealthIssue {
                    entry_id: entry.id.clone(),
                    entry_name: title,
                    issue_type: "old".into(),
                    severity: "medium".into(),
                    detail: "密码已超过 365 天未更新，建议定期轮换".into(),
                });
            }
        }

        let mut reused_groups = 0usize;
        for (_hash, holders) in reuse_map {
            let unique_cards: Vec<(String, String)> = {
                let mut seen = HashSet::new();
                holders
                    .into_iter()
                    .filter(|(id, _)| seen.insert(id.clone()))
                    .collect()
            };
            if unique_cards.len() >= 2 {
                reused_groups += 1;
                let names_joined: Vec<&str> =
                    unique_cards.iter().take(3).map(|(_, n)| n.as_str()).collect();
                for (id, name) in &unique_cards {
                    unhealthy_card_ids.insert(id.clone());
                    issues.push(PasswordHealthIssue {
                        entry_id: id.clone(),
                        entry_name: name.clone(),
                        issue_type: "reused".into(),
                        severity: "high".into(),
                        detail: format!(
                            "与 {} 处卡片共用相同口令（{}），存在撞库扩散风险",
                            unique_cards.len(),
                            names_joined.join(" / ")
                        ),
                    });
                }
            }
        }

        let healthy_cards = scanned_cards.saturating_sub(unhealthy_card_ids.len());
        Ok(PasswordHealthReport {
            scanned_cards,
            healthy_cards,
            weak_count: weak_card_ids.len(),
            reused_groups,
            old_count: old_card_ids.len(),
            issues,
        })
    }

    /// 列出适合快速取用浮窗的机密便签与隐私卡片（敏感值保持脱敏掩码，不向列表接口返回明文密码）
    pub fn quick_access_cards(&self) -> Result<Vec<QuickAccessCard>, String> {
        let mk = self.require_unlocked()?;
        let mut cards = Vec::new();
        let mut active_notes: Vec<&VaultEntry> = self
            .entries
            .iter()
            .filter(|e| !e.is_deleted && e.kind == "note")
            .collect();
        active_notes.sort_by(|a, b| {
            b.is_starred
                .cmp(&a.is_starred)
                .then_with(|| b.added_at.cmp(&a.added_at))
        });

        for entry in active_notes {
            let blob_path = self.data_dir.join(&entry.cipher_path);
            let mut plain = match crypto::decrypt_file_to_bytes(&blob_path, &mk) {
                Ok(b) => b,
                Err(_) => continue,
            };
            let title = entry.name.trim_end_matches(".note").to_string();
            let parsed = serde_json::from_slice::<serde_json::Value>(&plain).ok();
            let mut template = None;
            let mut fields = Vec::new();

            if let Some(ref json_val) = parsed {
                if json_val
                    .get("__fl_card_v1")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false)
                {
                    template = json_val
                        .get("template")
                        .and_then(|v| v.as_str())
                        .map(|s| s.to_string());
                    if let Some(arr) = json_val.get("fields").and_then(|f| f.as_array()) {
                        for (idx, f) in arr.iter().enumerate() {
                            let lbl = f
                                .get("label")
                                .and_then(|v| v.as_str())
                                .unwrap_or("字段")
                                .to_string();
                            let val = f.get("value").and_then(|v| v.as_str()).unwrap_or("");
                            if val.trim().is_empty() {
                                continue;
                            }
                            let secret =
                                f.get("secret").and_then(|v| v.as_bool()).unwrap_or(false);
                            let is_totp = Self::is_totp_card_field(&lbl, val);
                            let preview = if secret || is_totp {
                                "••••••••".to_string()
                            } else {
                                let t: String = val.trim().chars().take(28).collect();
                                if val.trim().chars().count() > 28 {
                                    format!("{t}…")
                                } else {
                                    t
                                }
                            };
                            fields.push(QuickAccessField {
                                index: idx,
                                label: lbl,
                                secret,
                                preview,
                                is_totp,
                            });
                        }
                    }
                }
            }

            if fields.is_empty() && template.is_none() {
                let text = String::from_utf8_lossy(&plain).trim().to_string();
                if !text.is_empty() {
                    fields.push(QuickAccessField {
                        index: 0,
                        label: "便签正文".into(),
                        secret: true,
                        preview: "••••••••".into(),
                        is_totp: false,
                    });
                }
            }
            plain.zeroize();

            cards.push(QuickAccessCard {
                id: entry.id.clone(),
                name: title,
                is_starred: entry.is_starred,
                updated_at: entry.last_accessed_at.unwrap_or(entry.added_at),
                template,
                fields,
            });
        }
        Ok(cards)
    }

    fn read_card_field_value(&self, id: &str, field_index: usize) -> Result<(String, String, bool), String> {
        let mk = self.require_unlocked()?;
        let entry = self
            .entries
            .iter()
            .find(|e| e.id == id && !e.is_deleted && e.kind == "note")
            .ok_or_else(|| "便签或隐私卡片不存在".to_string())?;
        let blob_path = self.data_dir.join(&entry.cipher_path);
        let mut plain = crypto::decrypt_file_to_bytes(&blob_path, &mk)?;
        let parsed = serde_json::from_slice::<serde_json::Value>(&plain).ok();
        if let Some(json_val) = parsed {
            if json_val
                .get("__fl_card_v1")
                .and_then(|v| v.as_bool())
                .unwrap_or(false)
            {
                let f = json_val
                    .get("fields")
                    .and_then(|a| a.as_array())
                    .and_then(|a| a.get(field_index))
                    .ok_or_else(|| "目标字段索引不存在".to_string())?;
                let lbl = f
                    .get("label")
                    .and_then(|v| v.as_str())
                    .unwrap_or("字段")
                    .to_string();
                let val = f
                    .get("value")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                plain.zeroize();
                let is_totp = Self::is_totp_card_field(&lbl, &val);
                return Ok((lbl, val, is_totp));
            }
        }
        let raw_text = String::from_utf8_lossy(&plain).to_string();
        plain.zeroize();
        if field_index != 0 {
            return Err("自由文本便签仅包含正文内容".into());
        }
        Ok(("便签正文".into(), raw_text, false))
    }

    /// 根据库内卡片字段计算实时 RFC 6238 动态口令（秘钥本身仅停留于后端内存）
    pub fn compute_entry_totp(
        &self,
        id: &str,
        field_index: usize,
        timestamp_secs: Option<u64>,
    ) -> Result<TotpCodeResult, String> {
        let (_lbl, mut val, is_totp) = self.read_card_field_value(id, field_index)?;
        if !is_totp {
            val.zeroize();
            return Err("该字段未配置有效的 TOTP 密钥".into());
        }
        let ts = timestamp_secs.unwrap_or_else(|| Utc::now().timestamp().max(0) as u64);
        let res = crypto::compute_totp(&val, ts);
        val.zeroize();
        res
    }

    /// 复制快速取用卡片中的指定字段（若为 TOTP 字段则自动实时计算 6 位动态验证码后复制）
    pub fn copy_quick_access_field_payload(
        &mut self,
        id: &str,
        field_index: usize,
    ) -> Result<(String, ClipboardPayloadData), String> {
        let (lbl, mut val, is_totp) = self.read_card_field_value(id, field_index)?;
        let text_out = if is_totp {
            let ts = Utc::now().timestamp().max(0) as u64;
            let otp = crypto::compute_totp(&val, ts)?;
            val.zeroize();
            otp.code
        } else {
            val
        };
        if text_out.trim().is_empty() {
            return Err(format!("字段「{lbl}」内容为空"));
        }
        self.record_entry_access(id);
        Ok((
            if is_totp {
                format!("{lbl} 动态验证码")
            } else {
                lbl
            },
            ClipboardPayloadData {
                kind: "text".into(),
                text: Some(text_out),
                image_bytes: None,
            },
        ))
    }

    /// 基于文件名与离线 OCR/索引摘要，按规则自动建议资产分类标签
    pub(crate) fn suggest_auto_tags(name: &str, indexed_text: Option<&str>) -> Vec<String> {
        let mut combined = name.to_ascii_lowercase();
        if let Some(txt) = indexed_text {
            combined.push(' ');
            for (idx, ch) in txt.chars().enumerate() {
                if idx >= 2000 {
                    break;
                }
                for lc in ch.to_lowercase() {
                    combined.push(lc);
                }
            }
        }
        let has_any = |needles: &[&str]| needles.iter().any(|n| combined.contains(n));
        let mut tags = Vec::new();
        if has_any(&[
            "身份证",
            "户口本",
            "护照",
            "驾驶证",
            "行驶证",
            "通行证",
            "毕业证",
            "学位证",
            "学历",
            "学信网",
            "毕业",
            "学士",
            "硕士",
            "博士",
            "社保",
            "医保",
            "结婚证",
            "出生证明",
            "营业执照",
            "证件",
            "id_card",
            "idcard",
            "passport",
            "diploma",
        ]) {
            tags.push("证件".to_string());
        }
        if has_any(&[
            "银行卡",
            "储蓄卡",
            "信用卡",
            "发票",
            "报销",
            "账单",
            "税单",
            "完税",
            "转账",
            "回单",
            "工资",
            "公积金",
            "流水",
            "保单",
            "收据",
            "invoice",
            "receipt",
            "bank",
        ]) {
            tags.push("财务".to_string());
        }
        if has_any(&[
            "合同",
            "协议",
            "保密协议",
            "授权书",
            "委托书",
            "租房",
            "聘书",
            "contract",
            "agreement",
            "nda",
        ]) {
            tags.push("合同".to_string());
        }
        if has_any(&[
            "简历",
            "offer",
            "入职",
            "离职证明",
            "在职证明",
            "述职",
            "面试",
            "工程师",
            "resume",
        ]) {
            tags.push("工作".to_string());
        }
        if has_any(&[
            "恢复码",
            "私钥",
            "助记词",
            "公钥",
            "otpauth://",
            "ssh-rsa",
            "ssh-ed25519",
            "api_key",
            "apikey",
            "secret_key",
            ".pem",
            ".p12",
            ".pfx",
        ]) {
            tags.push("密钥".to_string());
        }
        tags
    }

    /// 按智能规则批量为保险箱内现有文件与便签补全分类标签（仅增量追加，绝不覆盖已有人工标签）
    pub fn auto_tag_vault_entries(
        &mut self,
        ids: Option<Vec<String>>,
    ) -> Result<AutoTagResult, String> {
        let mk = self.require_unlocked()?;
        let filter_set: Option<HashSet<String>> = ids.map(|v| v.into_iter().collect());
        let mut updated_count = 0usize;
        let mut assigned_tags = 0usize;

        for pos in 0..self.entries.len() {
            if self.entries[pos].is_deleted || self.entries[pos].kind == "vdir" {
                continue;
            }
            if let Some(ref set) = filter_set {
                if !set.contains(&self.entries[pos].id) {
                    continue;
                }
            }
            let mut text_hint = self.entries[pos].indexed_text.clone();
            if text_hint.is_none() && self.entries[pos].kind == "note" {
                let blob_path = self.data_dir.join(&self.entries[pos].cipher_path);
                if let Ok(mut plain) = crypto::decrypt_file_to_bytes(&blob_path, &mk) {
                    text_hint = media::extract_searchable_text("", &plain, true);
                    plain.zeroize();
                }
            }
            let suggested =
                Self::suggest_auto_tags(&self.entries[pos].name, text_hint.as_deref());
            if suggested.is_empty() {
                continue;
            }
            let before_len = self.entries[pos].tags.len();
            let mut merged = self.entries[pos].tags.clone();
            merged.extend(suggested);
            let normalized = Self::normalize_tags(merged);
            if normalized.len() > before_len {
                assigned_tags += normalized.len() - before_len;
                updated_count += 1;
                self.entries[pos].tags = normalized;
            }
        }

        if updated_count > 0 {
            self.save_index()?;
            self.append_audit_log(
                "auto_tag",
                "info",
                format!("已按智能规则为 {updated_count} 项资产补全 {assigned_tags} 个分类标签"),
            );
        }
        Ok(AutoTagResult {
            updated_count,
            assigned_tags,
        })
    }

    /// 对 PDF 文件逐页栅格化并叠防篡改斜纹水印后导出为扁平只读 PDF（彻底剥离原文本层防删改水印，支持打开密码加密）
    #[allow(clippy::too_many_arguments)]
    pub fn export_pdf_with_watermark(
        &mut self,
        id: &str,
        dest_path: &str,
        text: &str,
        color_mode: &str,
        opacity: f64,
        tiled: bool,
        open_password: Option<String>,
    ) -> Result<(), String> {
        let mk = self.require_unlocked()?;
        let entry = self
            .entries
            .iter()
            .find(|e| e.id == id && !e.is_deleted && e.kind == "file")
            .ok_or_else(|| "PDF 文件不存在".to_string())?
            .clone();
        if !entry.name.to_ascii_lowercase().ends_with(".pdf") {
            return Err("仅支持对 PDF 文件执行防篡改栅格化水印导出".into());
        }
        let blob_path = self.data_dir.join(&entry.cipher_path);
        let mut raw = crypto::decrypt_file_to_bytes(&blob_path, &mk)?;
        let out_pdf = media::pdf_with_watermark_bytes(&raw, text, color_mode, opacity, tiled)?;
        raw.zeroize();
        let final_pdf = if let Some(pw) = open_password
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            media::encrypt_pdf_bytes_with_password(&out_pdf, pw)?
        } else {
            out_pdf
        };
        atomic_write(Path::new(dest_path), &final_pdf)?;
        self.record_entry_access(id);
        self.append_audit_log(
            "export",
            "info",
            format!("已为 PDF「{}」生成防篡改栅格化水印副本", entry.name),
        );
        Ok(())
    }

    /// 将 1~2 张证件照片（如身份证正反面）按标准 A4 复印件比例拼版并可选叠加防盗用斜纹水印/扫描增强/PDF 打开密码导出
    #[allow(clippy::too_many_arguments)]
    pub fn export_id_card_a4_collage(
        &mut self,
        ids: &[String],
        dest_path: &str,
        watermark_text: Option<String>,
        color_mode: &str,
        opacity: f64,
        tiled: bool,
        output_format: &str,
        scan_enhance_mode: Option<String>,
        open_password: Option<String>,
    ) -> Result<(), String> {
        let mk = self.require_unlocked()?;
        if ids.is_empty() || ids.len() > 2 {
            return Err("证件正反面 A4 拼图请选中 1 至 2 张照片".into());
        }
        let enhance_mode = scan_enhance_mode
            .as_deref()
            .map(str::trim)
            .filter(|m| matches!(*m, "bw" | "gray"));
        let mut raw_images = Vec::with_capacity(ids.len());
        for id in ids {
            let entry = self
                .entries
                .iter()
                .find(|e| e.id == *id && !e.is_deleted && e.kind == "file")
                .ok_or_else(|| format!("图片条目不存在: {id}"))?;
            let blob_path = self.data_dir.join(&entry.cipher_path);
            let mut raw = crypto::decrypt_file_to_bytes(&blob_path, &mk)?;
            if let Some(m) = enhance_mode {
                let enhanced = media::enhance_document_scan_bytes(&raw, m)?;
                raw.zeroize();
                raw_images.push(enhanced);
            } else {
                raw_images.push(raw);
            }
        }
        let res_bytes = media::id_card_a4_collage_bytes(
            &raw_images,
            watermark_text.as_deref(),
            color_mode,
            opacity,
            tiled,
            output_format,
        );
        for mut buf in raw_images {
            buf.zeroize();
        }
        let out_bytes = res_bytes?;
        let final_bytes = if output_format.eq_ignore_ascii_case("pdf") {
            if let Some(pw) = open_password
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                media::encrypt_pdf_bytes_with_password(&out_bytes, pw)?
            } else {
                out_bytes
            }
        } else {
            out_bytes
        };
        atomic_write(Path::new(dest_path), &final_bytes)?;
        for id in ids {
            self.record_entry_access(id);
        }
        self.append_audit_log(
            "export",
            "info",
            format!("已生成 {} 张证件的 A4 合版复印件（{output_format}）", ids.len()),
        );
        Ok(())
    }

    /// 读取保险箱内 PDF 文档的总页数
    pub fn get_pdf_page_count(&self, id: &str) -> Result<usize, String> {
        let mk = self.require_unlocked()?;
        let entry = self
            .entries
            .iter()
            .find(|e| e.id == id && !e.is_deleted && e.kind == "file")
            .ok_or_else(|| "PDF 文件不存在".to_string())?;
        if !entry.name.to_ascii_lowercase().ends_with(".pdf") {
            return Err("目标文件不是 PDF 文档".into());
        }
        let blob_path = self.data_dir.join(&entry.cipher_path);
        let mut raw = crypto::decrypt_file_to_bytes(&blob_path, &mk)?;
        let res = media::get_pdf_page_count(&raw);
        raw.zeroize();
        res
    }

    /// 按页码范围（例如 "1, 3-5"）拆分提取 PDF 页面并支持叠加水印与原生 PDF 打开密码导出
    #[allow(clippy::too_many_arguments)]
    pub fn export_pdf_page_range(
        &mut self,
        id: &str,
        dest_path: &str,
        page_spec: &str,
        watermark_text: Option<String>,
        color_mode: &str,
        opacity: f64,
        tiled: bool,
        open_password: Option<String>,
    ) -> Result<(), String> {
        let mk = self.require_unlocked()?;
        let entry = self
            .entries
            .iter()
            .find(|e| e.id == id && !e.is_deleted && e.kind == "file")
            .ok_or_else(|| "PDF 文件不存在".to_string())?
            .clone();
        if !entry.name.to_ascii_lowercase().ends_with(".pdf") {
            return Err("仅支持对 PDF 文档执行按页拆分提取".into());
        }
        let blob_path = self.data_dir.join(&entry.cipher_path);
        let mut raw = crypto::decrypt_file_to_bytes(&blob_path, &mk)?;
        let res = media::extract_pdf_page_range_bytes(
            &raw,
            page_spec,
            watermark_text.as_deref(),
            color_mode,
            opacity,
            tiled,
            open_password.as_deref(),
        );
        raw.zeroize();
        let out_pdf = res?;
        atomic_write(Path::new(dest_path), &out_pdf)?;
        self.record_entry_access(id);
        self.append_audit_log(
            "export",
            "info",
            format!("已拆分导出「{}」页码 [{page_spec}] 至新 PDF", entry.name),
        );
        Ok(())
    }

    /// 将选中的 PDF 与图片按用户排序混排合订为单一 PDF（支持防盗用斜纹水印及原生 PDF 打开密码）
    #[allow(clippy::too_many_arguments)]
    pub fn export_mixed_binder_pdf(
        &mut self,
        ids: &[String],
        dest_path: &str,
        watermark_text: Option<String>,
        color_mode: &str,
        opacity: f64,
        tiled: bool,
        open_password: Option<String>,
    ) -> Result<(), String> {
        let mk = self.require_unlocked()?;
        if ids.is_empty() {
            return Err("请至少选择一个 PDF 或图片进行合订".into());
        }
        let mut binder_items: Vec<(String, Vec<u8>)> = Vec::with_capacity(ids.len());
        let mut touched_ids: Vec<String> = Vec::with_capacity(ids.len());
        for id in ids {
            let entry = self
                .entries
                .iter()
                .find(|e| e.id == *id && !e.is_deleted && e.kind == "file")
                .ok_or_else(|| format!("条目不存在: {id}"))?
                .clone();
            let ext = Path::new(&entry.name)
                .extension()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            if ext != "pdf"
                && !matches!(
                    ext.as_str(),
                    "png" | "jpg" | "jpeg" | "webp" | "gif" | "bmp" | "tif" | "tiff" | "heic" | "heif"
                )
            {
                return Err(format!("「{}」不是可合订的 PDF 或图片格式", entry.name));
            }
            let blob_path = self.data_dir.join(&entry.cipher_path);
            let raw = crypto::decrypt_file_to_bytes(&blob_path, &mk)?;
            binder_items.push((ext, raw));
            touched_ids.push(entry.id);
        }
        let out_pdf = media::merge_mixed_binder_to_pdf_bytes(
            binder_items,
            watermark_text.as_deref(),
            color_mode,
            opacity,
            tiled,
            open_password.as_deref(),
        )?;
        atomic_write(Path::new(dest_path), &out_pdf)?;
        for tid in touched_ids {
            self.record_entry_access(&tid);
        }
        self.append_audit_log(
            "export",
            "info",
            format!("已将 {} 项混合 PDF/图片资产合订导出为加密 PDF", ids.len()),
        );
        Ok(())
    }

    /// 纯内存生成扫描件清晰增强预览 DataURL（`bw` / `gray`），不写盘
    pub fn preview_enhanced_scan_image(&self, id: &str, mode: &str) -> Result<String, String> {
        let mk = self.require_unlocked()?;
        let entry = self
            .entries
            .iter()
            .find(|e| e.id == id && !e.is_deleted && e.kind == "file")
            .ok_or_else(|| "图片条目不存在".to_string())?;
        let ext = Path::new(&entry.name)
            .extension()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if !matches!(
            ext.as_str(),
            "png" | "jpg" | "jpeg" | "webp" | "gif" | "bmp" | "tif" | "tiff" | "heic" | "heif"
        ) {
            return Err("仅支持对图片文件执行扫描件增强".into());
        }
        let blob_path = self.data_dir.join(&entry.cipher_path);
        let mut raw = crypto::decrypt_file_to_bytes(&blob_path, &mk)?;
        let res = media::enhance_document_scan_bytes(&raw, mode);
        raw.zeroize();
        let jpeg = res?;
        Ok(format!("data:image/jpeg;base64,{}", STANDARD.encode(&jpeg)))
    }

    /// 将单张拍照文档应用扫描件增强滤镜（可选加水印）后导出
    #[allow(clippy::too_many_arguments)]
    pub fn export_enhanced_scan_image(
        &mut self,
        id: &str,
        dest_path: &str,
        mode: &str,
        watermark_text: Option<String>,
        color_mode: &str,
        opacity: f64,
        tiled: bool,
    ) -> Result<(), String> {
        let mk = self.require_unlocked()?;
        let entry = self
            .entries
            .iter()
            .find(|e| e.id == id && !e.is_deleted && e.kind == "file")
            .ok_or_else(|| "图片条目不存在".to_string())?
            .clone();
        let blob_path = self.data_dir.join(&entry.cipher_path);
        let mut raw = crypto::decrypt_file_to_bytes(&blob_path, &mk)?;
        let enhanced = media::enhance_document_scan_bytes(&raw, mode);
        raw.zeroize();
        let mut out = enhanced?;
        if let Some(wm) = watermark_text
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            out = media::watermark_image_bytes(&out, wm, color_mode, opacity, tiled)?;
        }
        atomic_write(Path::new(dest_path), &out)?;
        self.record_entry_access(id);
        self.append_audit_log(
            "export",
            "info",
            format!("已导出「{}」的扫描件增强副本（{mode}）", entry.name),
        );
        Ok(())
    }

    /// 纯离线识别保险箱图片中嵌入的二维码文本（内存解码，零网络请求）
    pub fn detect_entry_qr_codes(&mut self, id: &str) -> Result<Vec<String>, String> {
        let mk = self.require_unlocked()?;
        let entry = self
            .entries
            .iter()
            .find(|e| e.id == id && !e.is_deleted && e.kind == "file")
            .ok_or_else(|| "图片条目不存在".to_string())?
            .clone();
        let ext = Path::new(&entry.name)
            .extension()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if !matches!(
            ext.as_str(),
            "png" | "jpg" | "jpeg" | "webp" | "gif" | "bmp" | "tif" | "tiff" | "heic" | "heif"
        ) {
            return Err("仅支持扫描图片文件中的二维码".into());
        }
        let blob_path = self.data_dir.join(&entry.cipher_path);
        let mut raw = crypto::decrypt_file_to_bytes(&blob_path, &mk)?;
        let codes = media::detect_qr_codes_in_image(&raw);
        raw.zeroize();
        self.record_entry_access(id);
        if !codes.is_empty() {
            self.append_audit_log(
                "qr_scan",
                "info",
                format!("离线识别图片「{}」中的 {} 个二维码", entry.name, codes.len()),
            );
        }
        Ok(codes)
    }

    /// 纯离线为机密便签/卡片/文本字段生成 PNG 二维码 DataURL（仅在本地内存渲染）
    pub fn generate_entry_qr_code(
        &self,
        id: Option<String>,
        text: Option<String>,
    ) -> Result<String, String> {
        let mut payload = if let Some(raw_text) = text {
            raw_text.trim().to_string()
        } else if let Some(ref entry_id) = id {
            let mk = self.require_unlocked()?;
            let entry = self
                .entries
                .iter()
                .find(|e| e.id == *entry_id && !e.is_deleted)
                .ok_or_else(|| "条目不存在".to_string())?;
            let blob_path = self.data_dir.join(&entry.cipher_path);
            let mut plain = crypto::decrypt_file_to_bytes(&blob_path, &mk)?;
            let text_out = if entry.kind == "note" {
                if let Ok(json_val) = serde_json::from_slice::<serde_json::Value>(&plain) {
                    if json_val
                        .get("__fl_card_v1")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false)
                    {
                        let mut lines = Vec::new();
                        if let Some(fields) = json_val.get("fields").and_then(|f| f.as_array()) {
                            for f in fields {
                                let lbl = f.get("label").and_then(|v| v.as_str()).unwrap_or("").trim();
                                let val = f.get("value").and_then(|v| v.as_str()).unwrap_or("").trim();
                                if !val.is_empty() {
                                    if lbl.is_empty() {
                                        lines.push(val.to_string());
                                    } else {
                                        lines.push(format!("{lbl}: {val}"));
                                    }
                                }
                            }
                        }
                        if lines.is_empty() {
                            String::from_utf8_lossy(&plain).to_string()
                        } else {
                            lines.join("\n")
                        }
                    } else {
                        String::from_utf8_lossy(&plain).to_string()
                    }
                } else {
                    String::from_utf8_lossy(&plain).to_string()
                }
            } else {
                let s = std::str::from_utf8(&plain)
                    .map_err(|_| "当前文件不是 UTF-8 文本格式，无法直接转生成二维码".to_string())?;
                s.to_string()
            };
            plain.zeroize();
            text_out.trim().to_string()
        } else {
            return Err("请提供文本内容或选择便签条目".into());
        };

        if payload.is_empty() {
            return Err("二维码内容不能为空".into());
        }
        if payload.len() > 1800 {
            return Err("内容超过二维码 1800 字节容量上限，请复制关键字段文本后单独生成".into());
        }
        let png = media::generate_qr_code_png_bytes(&payload)?;
        payload.zeroize();
        Ok(format!("data:image/png;base64,{}", STANDARD.encode(&png)))
    }

    /// 定时与设备重连后台自动增量备份检查：启用了自动备份且距上次备份不少于 `min_interval_secs` 时自动同步
    pub fn maybe_run_auto_backup(&mut self, min_interval_secs: i64) -> Result<Option<BackupSyncResult>, String> {
        if !self.is_unlocked || self.is_duress_mode {
            return Ok(None);
        }
        let (target_opt, auto_enabled, last_at_opt) = self.get_backup_config();
        let Some(target_dir) = target_opt else {
            return Ok(None);
        };
        if !auto_enabled {
            return Ok(None);
        }
        let target_path = Path::new(&target_dir);
        if !target_path.exists() || !target_path.is_dir() {
            return Ok(None);
        }
        let now_ms = Utc::now().timestamp_millis();
        if let Some(last_ms) = last_at_opt {
            if min_interval_secs > 0 && (now_ms - last_ms) < min_interval_secs.saturating_mul(1000) {
                return Ok(None);
            }
        }
        let res = self.sync_zero_knowledge_backup(Some(target_dir))?;
        Ok(Some(res))
    }

    /// 从零知识增量备份镜像目录（`FileLocker_Backup_<id>` 或包含单个备份目录的父目录）恢复为一个独立的新保险箱
    pub fn restore_zero_knowledge_backup(&mut self, source_dir: &str) -> Result<VaultInfo, String> {
        let raw_dir = PathBuf::from(source_dir.trim());
        if !raw_dir.is_dir() {
            return Err("请选择有效的加密备份文件夹路径".into());
        }

        // 支持直接选择 FileLocker_Backup_<id>，或选择其上层目录（当上层仅含一个备份子目录时自动定位）
        let backup_root = if raw_dir.join("salt.bin").exists() && raw_dir.join("index.enc").exists() {
            raw_dir
        } else {
            let mut candidates = Vec::new();
            if let Ok(rd) = fs::read_dir(&raw_dir) {
                for ent in rd.flatten() {
                    let p = ent.path();
                    if p.is_dir() && p.join("salt.bin").exists() && p.join("index.enc").exists() {
                        candidates.push(p);
                    }
                }
            }
            if candidates.len() == 1 {
                candidates.remove(0)
            } else if candidates.len() > 1 {
                return Err("该目录下包含多个保险箱备份镜像，请直接选中具体的 FileLocker_Backup_* 文件夹".into());
            } else {
                return Err("所选目录不是有效的加密备份镜像（缺少 salt.bin 或 index.enc）".into());
            }
        };

        let new_id = Uuid::new_v4().to_string();
        let target_dir = vault_dir_for(&self.data_base, &new_id);
        let target_data = target_dir.join("data");
        let target_tmp = target_dir.join("tmp");
        create_private_dir(&target_data).map_err(|e| format!("创建目标数据目录失败: {e}"))?;
        let _ = ensure_temp_dir_hidden(&target_tmp);

        let copy_res = (|| -> Result<(), String> {
            for meta in ["salt.bin", "keyring.json", "index.enc", "index.enc.bak", "audit.enc"] {
                let s = backup_root.join(meta);
                if s.exists() {
                    fs::copy(&s, target_dir.join(meta))
                        .map_err(|e| format!("恢复核心密文 {meta} 失败: {e}"))?;
                }
            }
            let src_data = backup_root.join("data");
            if src_data.is_dir() {
                let rd = fs::read_dir(&src_data).map_err(|e| format!("读取备份密文目录失败: {e}"))?;
                for ent in rd.flatten() {
                    let p = ent.path();
                    if p.is_file() {
                        let fname = ent.file_name();
                        fs::copy(&p, target_data.join(fname))
                            .map_err(|e| format!("拷贝备份数据块失败: {e}"))?;
                    }
                }
            }
            Ok(())
        })();

        if let Err(err) = copy_res {
            let _ = fs::remove_dir_all(&target_dir);
            return Err(err);
        }
        strip_orphaned_duress_in_keyring(&target_dir);

        let mut profiles = load_vault_profiles(&self.data_base);
        let folder_label = backup_root
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("镜像恢复保险箱")
            .trim_start_matches("FileLocker_Backup_");
        let mut final_name = if folder_label.is_empty() || folder_label.len() > 20 {
            "镜像恢复保险箱".to_string()
        } else {
            format!("恢复_{folder_label}")
        };
        while profiles.iter().any(|p| p.name == final_name) {
            final_name.push_str(" (恢复)");
        }
        profiles.push(VaultProfile {
            id: new_id.clone(),
            name: final_name,
            created_at: Utc::now().timestamp_millis(),
        });
        save_vault_profiles(&self.data_base, &profiles)?;
        self.switch_vault(&new_id)?;
        Ok(self.get_current_vault_info())
    }
}

fn load_config(path: &Path) -> Option<AppConfig> {
    load_meta_json(path)
}

fn default_documents_dir() -> Result<PathBuf, String> {
    if let Some(dirs) = directories::UserDirs::new() {
        if let Some(d) = dirs.document_dir() {
            let _ = fs::create_dir_all(d);
            return Ok(d.to_path_buf());
        }
    }
    if let Some(home) = directories::UserDirs::new().map(|d| d.home_dir().to_path_buf()) {
        let p = home.join("Documents");
        let _ = fs::create_dir_all(&p);
        return Ok(p);
    }
    Err("无法定位文档目录".into())
}

/// 把目录打包为 zip 并流式写入 `dest`，内存占用与文件夹总大小无关。
///
/// 安全处理：
/// - 用 `DirEntry::file_type()`（lstat 语义）判断类型，**不跟随符号链接**：
///   既避免链接环导致无限递归，也避免把目录树之外的敏感文件打进包里。
/// - 用 `canonicalize` 记录已访问目录，遇到重复访问（硬链接目录 / 绑定挂载）直接跳过。
fn zip_directory_to_file(dir: &Path, dest: &Path) -> Result<(), String> {
    create_private_file(dest).map_err(|e| format!("创建临时 zip 失败: {e}"))?;
    let file = fs::File::create(dest).map_err(|e| format!("打开临时 zip 失败: {e}"))?;
    let mut zip = ZipWriter::new(std::io::BufWriter::new(file));
    let options = FileOptions::default().compression_method(CompressionMethod::Deflated);

    fn add_dir<W: std::io::Write + std::io::Seek>(
        zip: &mut ZipWriter<W>,
        root: &Path,
        current: &Path,
        options: &FileOptions<()>,
        visited: &mut std::collections::HashSet<PathBuf>,
    ) -> Result<(), String> {
        let canon = fs::canonicalize(current)
            .map_err(|e| format!("规范化目录路径失败 {}: {e}", redact_path(current)))?;
        if !visited.insert(canon) {
            return Ok(());
        }

        for entry in fs::read_dir(current).map_err(|e| format!("读取目录失败: {e}"))? {
            let entry = entry.map_err(|e| format!("读取条目失败: {e}"))?;
            let path = entry.path();
            let ft = entry
                .file_type()
                .map_err(|e| format!("读取条目类型失败: {e}"))?;
            if ft.is_symlink() {
                // 跳过符号链接：不跟随可避免链接环，也避免把外部目录内容打包进来。
                continue;
            }
            let relative = path
                .strip_prefix(root)
                .map_err(|e| format!("路径前缀无效: {e}"))?;
            let rel_str = relative
                .to_str()
                .ok_or_else(|| "非 UTF-8 路径名".to_string())?;

            if ft.is_dir() {
                zip.add_directory(rel_str, *options)
                    .map_err(|e| format!("写入 zip 目录失败: {e}"))?;
                add_dir(zip, root, &path, options, visited)?;
            } else if ft.is_file() {
                zip.start_file(rel_str, *options)
                    .map_err(|e| format!("写入 zip 文件头失败: {e}"))?;
                let mut f = fs::File::open(&path).map_err(|e| format!("打开文件失败: {e}"))?;
                std::io::copy(&mut f, zip).map_err(|e| format!("复制文件内容到 zip 失败: {e}"))?;
            }
            // 其余类型（FIFO / socket / 设备文件）跳过：读取它们可能阻塞或产生副作用。
        }
        Ok(())
    }

    let mut visited = std::collections::HashSet::new();
    add_dir(&mut zip, dir, dir, &options, &mut visited)?;

    let mut writer = zip.finish().map_err(|e| format!("完成 zip 失败: {e}"))?;
    use std::io::Write;
    writer.flush().map_err(|e| format!("刷新 zip 失败: {e}"))?;
    Ok(())
}

fn is_video_thumb_ext(ext: &str) -> bool {
    matches!(ext, "mp4" | "m4v" | "mov" | "webm" | "mkv" | "avi")
}

fn is_searchable_doc_ext(ext: &str) -> bool {
    matches!(
        ext,
        "txt"
            | "md"
            | "markdown"
            | "json"
            | "js"
            | "jsx"
            | "ts"
            | "tsx"
            | "rs"
            | "py"
            | "c"
            | "cpp"
            | "h"
            | "hpp"
            | "html"
            | "htm"
            | "css"
            | "scss"
            | "log"
            | "csv"
            | "tsv"
            | "xml"
            | "toml"
            | "yaml"
            | "yml"
            | "ini"
            | "sh"
            | "bash"
            | "zsh"
            | "sql"
            | "docx"
            | "xlsx"
            | "pptx"
            | "pdf"
    )
}

fn parse_csv_records(input: &str) -> Vec<Vec<String>> {
    let mut rows: Vec<Vec<String>> = Vec::new();
    let mut row: Vec<String> = Vec::new();
    let mut field = String::new();
    let mut chars = input.chars().peekable();
    let mut in_quotes = false;

    while let Some(c) = chars.next() {
        if in_quotes {
            if c == '"' {
                if chars.peek() == Some(&'"') {
                    field.push('"');
                    chars.next();
                } else {
                    in_quotes = false;
                }
            } else {
                field.push(c);
            }
        } else {
            match c {
                '"' if field.is_empty() => in_quotes = true,
                ',' => {
                    row.push(std::mem::take(&mut field));
                }
                '\r' => {
                    if chars.peek() == Some(&'\n') {
                        chars.next();
                    }
                    row.push(std::mem::take(&mut field));
                    rows.push(std::mem::take(&mut row));
                }
                '\n' => {
                    row.push(std::mem::take(&mut field));
                    rows.push(std::mem::take(&mut row));
                }
                _ => field.push(c),
            }
        }
    }
    if !field.is_empty() || !row.is_empty() {
        row.push(field);
        rows.push(row);
    }
    rows
}

fn paths_overlap(a: &Path, b: &Path) -> bool {
    let ca = a.canonicalize().unwrap_or_else(|_| a.to_path_buf());
    let cb = b.canonicalize().unwrap_or_else(|_| b.to_path_buf());
    ca == cb || ca.starts_with(&cb) || cb.starts_with(&ca)
}

fn is_ignored_temp_file_name(name: &str) -> bool {
    if name.is_empty()
        || name.starts_with("~$")
        || name.starts_with(".~")
        || name == ".DS_Store"
        || name.eq_ignore_ascii_case("desktop.ini")
        || name.eq_ignore_ascii_case("thumbs.db")
        || name.eq_ignore_ascii_case("icon\r")
    {
        return true;
    }
    let lower = name.to_ascii_lowercase();
    lower.ends_with(".tmp") || lower.ends_with(".swp")
}

fn is_ignored_watch_entry_name(name: &str) -> bool {
    if name.starts_with('.') || is_ignored_temp_file_name(name) {
        return true;
    }
    let lower = name.to_ascii_lowercase();
    [
        ".crdownload",
        ".part",
        ".download",
        ".tmp",
        ".opdownload",
        ".filepart",
        ".!qb",
        ".partial",
        ".swp",
        ".flock",
        ".flockvault",
    ]
    .iter()
    .any(|ext| lower.ends_with(ext))
}

fn is_temp_download_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    [
        ".crdownload",
        ".part",
        ".download",
        ".tmp",
        ".opdownload",
        ".filepart",
        ".!qb",
        ".partial",
        ".swp",
    ]
    .iter()
    .any(|ext| lower.ends_with(ext))
}

fn measure_watch_item(path: &Path) -> Result<(u64, u128, bool), String> {
    fn walk(
        cur: &Path,
        visited: &mut HashSet<PathBuf>,
        total_bytes: &mut u64,
        max_mtime: &mut u128,
        has_temp: &mut bool,
    ) -> Result<(), String> {
        let meta = fs::symlink_metadata(cur).map_err(|e| format!("读取元数据失败: {e}"))?;
        if meta.file_type().is_symlink() {
            return Ok(());
        }
        let mtime = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_millis())
            .unwrap_or(0);
        if mtime > *max_mtime {
            *max_mtime = mtime;
        }
        if meta.is_file() {
            *total_bytes = total_bytes.saturating_add(meta.len());
            if let Some(fname) = cur.file_name().and_then(|n| n.to_str()) {
                if is_temp_download_name(fname) {
                    *has_temp = true;
                }
            }
            return Ok(());
        }
        if meta.is_dir() {
            let canon = cur.canonicalize().unwrap_or_else(|_| cur.to_path_buf());
            if !visited.insert(canon) {
                return Ok(());
            }
            let rd = fs::read_dir(cur).map_err(|e| format!("遍历目录失败: {e}"))?;
            for ent in rd.flatten() {
                walk(&ent.path(), visited, total_bytes, max_mtime, has_temp)?;
            }
        }
        Ok(())
    }

    let mut visited = HashSet::new();
    let mut total_bytes = 0u64;
    let mut max_mtime = 0u128;
    let mut has_temp = false;
    walk(
        path,
        &mut visited,
        &mut total_bytes,
        &mut max_mtime,
        &mut has_temp,
    )?;
    Ok((total_bytes, max_mtime, has_temp))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 构造测试用 VaultManager：security.json 位于 base 根目录，各保险箱数据在 base/<id> 下。
    pub(super) fn make_test_vm(base: &std::path::Path, vault_id: &str) -> VaultManager {
        let vault_dir = base.join(vault_id);
        let data_dir = vault_dir.join("data");
        let temp_sub = vault_dir.join("tmp");
        fs::create_dir_all(&data_dir).unwrap();
        fs::create_dir_all(&temp_sub).unwrap();
        VaultManager {
            entries: Vec::new(),
            master_key: None,
            is_unlocked: false,
            data_base: base.to_path_buf(),
            current_vault_id: vault_id.into(),
            current_vault_name: "测试保险箱".into(),
            vault_dir,
            data_dir,
            temp_dir: temp_sub,
            config_path: base.join("config.json"),
            auto_lock_minutes: 5,
            failed_attempts: 0,
            lockout_until: None,
            recovery_failed_attempts: 0,
            recovery_lockout_until: None,
            last_activity: Cell::new(Utc::now().timestamp()),
            shred_source: true,
            privacy_screen_protection: false,
            biometrics_enabled: false,
            trash_retention_days: 30,
            is_duress_mode: false,
            real_paths: None,
            active_edits: std::collections::HashMap::new(),
            watch_pending_sizes: std::collections::HashMap::new(),
            session_pin: SessionPinState::default(),
        }
    }

    fn tmp_base(tag: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!("filelocker_{tag}_{}", Uuid::new_v4()))
    }

    #[test]
    fn test_atomic_write() {
        let temp_dir = std::env::temp_dir().join(format!("filelocker_test_{}", Uuid::new_v4()));
        fs::create_dir_all(&temp_dir).unwrap();
        let file_path = temp_dir.join("test_file.txt");

        atomic_write(&file_path, b"initial data").unwrap();
        assert_eq!(fs::read(&file_path).unwrap(), b"initial data");

        atomic_write(&file_path, b"updated data").unwrap();
        assert_eq!(fs::read(&file_path).unwrap(), b"updated data");

        let _ = fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn test_stream_encryption_roundtrip() {
        let temp_dir =
            std::env::temp_dir().join(format!("filelocker_stream_test_{}", Uuid::new_v4()));
        fs::create_dir_all(&temp_dir).unwrap();
        let src_path = temp_dir.join("large_sample.dat");
        let enc_path = temp_dir.join("large_sample.dat.enc");
        let dst_path = temp_dir.join("large_sample.dat.dec");

        // 构造大于单个分块（2.5MB）的数据测试跨分块
        let test_data = vec![0xABu8; (2.5 * 1024.0 * 1024.0) as usize];
        fs::write(&src_path, &test_data).unwrap();

        let key = [42u8; 32];
        let plain_size = crypto::encrypt_file_stream(&src_path, &enc_path, &key).unwrap();
        assert_eq!(plain_size, test_data.len() as u64);

        // 验证文件头是分块魔数
        let enc_bytes = fs::read(&enc_path).unwrap();
        assert_eq!(&enc_bytes[..12], crypto::CHUNK_MAGIC);

        // 解密
        let dec_size = crypto::decrypt_file_stream(&enc_path, &dst_path, &key).unwrap();
        assert_eq!(dec_size, test_data.len() as u64);
        assert_eq!(fs::read(&dst_path).unwrap(), test_data);

        let _ = fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn test_rename_entry() {
        let temp_dir =
            std::env::temp_dir().join(format!("filelocker_rename_test_{}", Uuid::new_v4()));
        let vault_dir = temp_dir.join("vault");
        let data_dir = vault_dir.join("data");
        let temp_sub = vault_dir.join("tmp");
        fs::create_dir_all(&data_dir).unwrap();
        fs::create_dir_all(&temp_sub).unwrap();

        let mut vm = VaultManager {
            entries: Vec::new(),
            master_key: Some(crypto::ProtectedMasterKey::new([7u8; 32])),
            is_unlocked: true,
            data_base: temp_dir.clone(),
            current_vault_id: "default".into(),
            current_vault_name: "默认保险箱".into(),
            vault_dir: vault_dir.clone(),
            data_dir,
            temp_dir: temp_sub,
            config_path: temp_dir.join("config.json"),
            auto_lock_minutes: 5,
            failed_attempts: 0,
            lockout_until: None,
            recovery_failed_attempts: 0,
            recovery_lockout_until: None,
            last_activity: Cell::new(Utc::now().timestamp()),
            shred_source: true,
            privacy_screen_protection: false,
            biometrics_enabled: false,
            trash_retention_days: 30,
            is_duress_mode: false,
            real_paths: None,
            active_edits: std::collections::HashMap::new(),
            watch_pending_sizes: std::collections::HashMap::new(),
            session_pin: SessionPinState::default(),
        };

        vm.entries.push(VaultEntry {
            id: "entry-1".into(),
            name: "old_name.pdf".into(),
            size: 1024,
            added_at: 1000,
            kind: "file".into(),
            original_path: None,
            cipher_path: "blob1.bin".into(),
            is_deleted: false,
            deleted_at: None,
            tags: Vec::new(),
            expires_at: None,
            parent_id: None,
            thumb_path: None,
            content_hash: None,
            is_starred: false,
            last_accessed_at: None,
            memo: None,
            indexed_text: None,
            revisions: Vec::new(),
            image_dhash: None,
            remind_at: None,
            remind_days_before: None,
            remind_note: None,
        });
        vm.save_index().unwrap();

        // 成功重命名
        let res = vm.rename_entry("entry-1", "new_name.pdf").unwrap();
        assert_eq!(res.name, "new_name.pdf");
        assert_eq!(vm.entries[0].name, "new_name.pdf");

        // 空名失败
        assert!(vm.rename_entry("entry-1", "   ").is_err());
        // 非法路径字符失败
        assert!(vm.rename_entry("entry-1", "folder/file.pdf").is_err());

        let _ = fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn test_index_backup_recovery() {
        let temp_dir = std::env::temp_dir().join(format!("filelocker_test_{}", Uuid::new_v4()));
        let vault_dir = temp_dir.join("vault");
        let data_dir = vault_dir.join("data");
        let temp_sub = vault_dir.join("tmp");
        fs::create_dir_all(&data_dir).unwrap();
        fs::create_dir_all(&temp_sub).unwrap();

        let mut vm = VaultManager {
            entries: Vec::new(),
            master_key: Some(crypto::ProtectedMasterKey::new([7u8; 32])),
            is_unlocked: true,
            data_base: temp_dir.clone(),
            current_vault_id: "default".into(),
            current_vault_name: "默认保险箱".into(),
            vault_dir: vault_dir.clone(),
            data_dir,
            temp_dir: temp_sub,
            config_path: temp_dir.join("config.json"),
            auto_lock_minutes: 5,
            failed_attempts: 0,
            lockout_until: None,
            recovery_failed_attempts: 0,
            recovery_lockout_until: None,
            last_activity: Cell::new(Utc::now().timestamp()),
            shred_source: true,
            privacy_screen_protection: false,
            biometrics_enabled: false,
            trash_retention_days: 30,
            is_duress_mode: false,
            real_paths: None,
            active_edits: std::collections::HashMap::new(),
            watch_pending_sizes: std::collections::HashMap::new(),
            session_pin: SessionPinState::default(),
        };

        vm.entries.push(VaultEntry {
            id: "test-id-1".into(),
            name: "secret.txt".into(),
            size: 100,
            added_at: 1000,
            kind: "file".into(),
            original_path: None,
            cipher_path: "blob.bin".into(),
            is_deleted: false,
            deleted_at: None,
            tags: Vec::new(),
            expires_at: None,
            parent_id: None,
            thumb_path: None,
            content_hash: None,
            is_starred: false,
            last_accessed_at: None,
            memo: None,
            indexed_text: None,
            revisions: Vec::new(),
            image_dhash: None,
            remind_at: None,
            remind_days_before: None,
            remind_note: None,
        });
        vm.save_index().unwrap();

        assert!(vm.index_path().exists());

        vm.entries.push(VaultEntry {
            id: "test-id-2".into(),
            name: "notes.txt".into(),
            size: 200,
            added_at: 2000,
            kind: "file".into(),
            original_path: None,
            cipher_path: "blob2.bin".into(),
            is_deleted: false,
            deleted_at: None,
            tags: Vec::new(),
            expires_at: None,
            parent_id: None,
            thumb_path: None,
            content_hash: None,
            is_starred: false,
            last_accessed_at: None,
            memo: None,
            indexed_text: None,
            revisions: Vec::new(),
            image_dhash: None,
            remind_at: None,
            remind_days_before: None,
            remind_note: None,
        });
        vm.save_index().unwrap();

        let bak_path = vm.vault_dir.join("index.enc.bak");
        assert!(bak_path.exists());

        fs::write(vm.index_path(), b"corrupted bytes").unwrap();

        // 备份与主索引现在写入同一代次的最新密文，因此恢复出来的是最新状态（2 条），
        // 而不是上一代（1 条）——否则旧代次备份会被回滚检测拒绝，备份形同虚设。
        let recovered = vm.load_index_with_key(&[7u8; 32]).unwrap();
        assert_eq!(recovered.len(), 2);
        assert_eq!(recovered[1].name, "notes.txt");

        let loaded_again = vm.load_index_with_key(&[7u8; 32]).unwrap();
        assert_eq!(loaded_again.len(), 2);

        let wrong_key_err = vm.load_index_with_key(&[9u8; 32]).unwrap_err();
        assert!(
            wrong_key_err.contains("主密码已验证，但索引文件解密失败"),
            "索引解密失败应明确区分密码校验与索引解密阶段: {wrong_key_err}"
        );

        let _ = fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn test_multi_vault_switching() {
        let temp_dir =
            std::env::temp_dir().join(format!("filelocker_multivault_test_{}", Uuid::new_v4()));
        let vault_dir = temp_dir.join("vault");
        let data_dir = vault_dir.join("data");
        let temp_sub = vault_dir.join("tmp");
        fs::create_dir_all(&data_dir).unwrap();
        fs::create_dir_all(&temp_sub).unwrap();

        let mut vm = VaultManager {
            entries: Vec::new(),
            master_key: None,
            is_unlocked: false,
            data_base: temp_dir.clone(),
            current_vault_id: "default".into(),
            current_vault_name: "默认保险箱".into(),
            vault_dir: vault_dir.clone(),
            data_dir,
            temp_dir: temp_sub,
            config_path: temp_dir.join("config.json"),
            auto_lock_minutes: 5,
            failed_attempts: 0,
            lockout_until: None,
            recovery_failed_attempts: 0,
            recovery_lockout_until: None,
            last_activity: Cell::new(Utc::now().timestamp()),
            shred_source: true,
            privacy_screen_protection: false,
            biometrics_enabled: false,
            trash_retention_days: 30,
            is_duress_mode: false,
            real_paths: None,
            active_edits: std::collections::HashMap::new(),
            watch_pending_sizes: std::collections::HashMap::new(),
            session_pin: SessionPinState::default(),
        };

        // 默认保险箱先初始化密码（后续删除保护需在解锁态验证）
        vm.set_password("DefaultPass123!", false).unwrap();
        vm.lock();

        // 初始保险箱列表包含默认保险箱
        let list = vm.list_vaults().unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].id, "default");
        assert_eq!(list[0].name, "默认保险箱");

        // 创建新保险箱 "工作保险箱"
        let create_res = vm
            .create_vault("工作保险箱", "WorkPass123!", false)
            .unwrap();
        assert_eq!(create_res.vault.name, "工作保险箱");
        assert_eq!(vm.current_vault_name, "工作保险箱");
        assert!(vm.is_unlocked);

        // 列出所有保险箱应有 2 个
        let list2 = vm.list_vaults().unwrap();
        assert_eq!(list2.len(), 2);

        // 重命名当前保险箱
        let current_id = vm.current_vault_id.clone();
        vm.rename_vault(&current_id, "绝密工作档案").unwrap();
        assert_eq!(vm.current_vault_name, "绝密工作档案");

        // 切回默认保险箱
        let switched = vm.switch_vault("default").unwrap();
        assert_eq!(switched.id, "default");
        assert_eq!(vm.current_vault_id, "default");
        // 切换后保险箱处于锁定状态
        assert!(!vm.is_unlocked);

        // 删除前需处于解锁态：切回待删除的保险箱并解锁
        vm.switch_vault(&current_id).unwrap();
        vm.unlock("WorkPass123!", false).unwrap();

        // 删除刚创建的工作保险箱
        let after_delete = vm.delete_vault(&current_id).unwrap();
        assert_eq!(after_delete.id, "default");
        let list3 = vm.list_vaults().unwrap();
        assert_eq!(list3.len(), 1);

        // 仅剩一个保险箱时，尝试删除应该报错保护
        vm.unlock("DefaultPass123!", false).unwrap();
        assert!(vm.delete_vault("default").is_err());

        let _ = fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn test_best_effort_erase_file() {
        let temp_dir =
            std::env::temp_dir().join(format!("filelocker_shred_test_{}", Uuid::new_v4()));
        fs::create_dir_all(&temp_dir).unwrap();
        let target = temp_dir.join("sensitive_secret.txt");
        fs::write(&target, b"Confidential plain text!").unwrap();
        assert!(target.exists());

        best_effort_erase_file(&target).unwrap();
        assert!(!target.exists());

        let _ = fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn test_unlock_rate_limiting() {
        let temp_dir =
            std::env::temp_dir().join(format!("filelocker_ratelimit_test_{}", Uuid::new_v4()));
        let vault_dir = temp_dir.join("vault");
        let data_dir = vault_dir.join("data");
        let temp_sub = vault_dir.join("tmp");
        fs::create_dir_all(&data_dir).unwrap();
        fs::create_dir_all(&temp_sub).unwrap();

        let mut vm = VaultManager {
            entries: Vec::new(),
            master_key: None,
            is_unlocked: false,
            data_base: temp_dir.clone(),
            current_vault_id: "default".into(),
            current_vault_name: "默认保险箱".into(),
            vault_dir: vault_dir.clone(),
            data_dir,
            temp_dir: temp_sub,
            config_path: temp_dir.join("config.json"),
            auto_lock_minutes: 5,
            failed_attempts: 0,
            lockout_until: None,
            recovery_failed_attempts: 0,
            recovery_lockout_until: None,
            last_activity: Cell::new(Utc::now().timestamp()),
            shred_source: true,
            privacy_screen_protection: false,
            biometrics_enabled: false,
            trash_retention_days: 30,
            is_duress_mode: false,
            real_paths: None,
            active_edits: std::collections::HashMap::new(),
            watch_pending_sizes: std::collections::HashMap::new(),
            session_pin: SessionPinState::default(),
        };

        vm.set_password("CorrectPassword123!", false).unwrap();
        vm.lock();

        // 连续输错 3 次
        assert!(vm.unlock("wrong1", false).is_err());
        assert_eq!(vm.failed_attempts, 1);
        assert!(vm.unlock("wrong2", false).is_err());
        assert_eq!(vm.failed_attempts, 2);
        let err3 = vm.unlock("wrong3", false).unwrap_err();
        assert_eq!(vm.failed_attempts, 3);
        assert!(err3.contains("安全保护触发"));
        assert!(vm.lockout_until.is_some());

        // 此时即使输入正确密码，也处于安全冷却中，被安全阻断
        let blocked = vm.unlock("CorrectPassword123!", false).unwrap_err();
        assert!(blocked.contains("安全保护中"));

        let _ = fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn test_kdf_upgrade_from_weak_iterations() {
        let temp_dir = std::env::temp_dir().join(format!("filelocker_kdf_test_{}", Uuid::new_v4()));
        let vault_dir = temp_dir.join("vault");
        let data_dir = vault_dir.join("data");
        let temp_sub = vault_dir.join("tmp");
        fs::create_dir_all(&data_dir).unwrap();
        fs::create_dir_all(&temp_sub).unwrap();

        let mut vm = VaultManager {
            entries: Vec::new(),
            master_key: None,
            is_unlocked: false,
            data_base: temp_dir.clone(),
            current_vault_id: "default".into(),
            current_vault_name: "默认保险箱".into(),
            vault_dir: vault_dir.clone(),
            data_dir,
            temp_dir: temp_sub,
            config_path: temp_dir.join("config.json"),
            auto_lock_minutes: 5,
            failed_attempts: 0,
            lockout_until: None,
            recovery_failed_attempts: 0,
            recovery_lockout_until: None,
            last_activity: Cell::new(Utc::now().timestamp()),
            shred_source: true,
            privacy_screen_protection: false,
            biometrics_enabled: false,
            trash_retention_days: 30,
            is_duress_mode: false,
            real_paths: None,
            active_edits: std::collections::HashMap::new(),
            watch_pending_sizes: std::collections::HashMap::new(),
            session_pin: SessionPinState::default(),
        };

        let recovery_code = vm.set_password("OldPassword123!", false).unwrap();
        let mk = **vm.master_key.as_ref().unwrap();

        // 伪造一个使用 100,000 次迭代的旧版 keyring（不记录 recovery_iterations）
        let salt = fs::read(vm.salt_path()).unwrap();
        let mut password_kek =
            crypto::derive_key_password_with_iter("OldPassword123!", &salt, 100_000);
        let password_wrap = crypto::encrypt(&mk, &password_kek).unwrap();
        crypto::zeroize_slice(&mut password_kek);
        let recovery_salt = crypto::random_bytes(crypto::SALT_LEN);
        let mut recovery_kek =
            crypto::derive_key_recovery_with_iter(&recovery_code, &recovery_salt, 100_000);
        let recovery_wrap = crypto::encrypt(&mk, &recovery_kek).unwrap();
        crypto::zeroize_slice(&mut recovery_kek);
        let legacy = Keyring {
            version: 2,
            password_wrap,
            recovery_salt,
            recovery_wrap,
            iterations: Some(100_000),
            recovery_iterations: None,
            kdf_type: Some("pbkdf2".to_string()),
            memory_kib: None,
            parallelism: None,
            recovery_kdf_type: Some("pbkdf2".to_string()),
            recovery_memory_kib: None,
            recovery_parallelism: None,
            device_wrap: None,
            duress_wrap: None,
            duress_salt: None,
            duress_memory_kib: None,
            duress_iterations: None,
            duress_parallelism: None,
        };
        atomic_write(&vm.keyring_path(), &serde_json::to_vec(&legacy).unwrap()).unwrap();

        // 解锁成功后应单向升级到 Argon2id，且绝不降到 100,000
        vm.lock();
        vm.unlock("OldPassword123!", false).unwrap();
        let upgraded: Keyring =
            serde_json::from_slice(&fs::read(vm.keyring_path()).unwrap()).unwrap();
        assert_eq!(upgraded.version, KEYRING_VERSION);
        assert_eq!(
            upgraded.kdf_type.as_deref(),
            Some(crypto::KDF_TYPE_ARGON2ID)
        );
        assert_eq!(upgraded.iterations, Some(crypto::ARGON2_DEFAULT_ITERATIONS));
        assert_eq!(upgraded.recovery_iterations, Some(100_000));
        assert_eq!(upgraded.recovery_kdf_type.as_deref(), Some("pbkdf2"));

        // 升级后旧恢复码仍然有效
        vm.lock();
        assert!(
            vm.recover_password(&recovery_code, "NewPassword123!")
                .unwrap()
                .len()
                > 0
        );

        // 测试缺失 recovery_kdf_type 且主密钥已升级为 Argon2id 的旧版恢复码兜底识别（含全角横杠）
        let legacy_code = crypto::generate_recovery_code();
        let legacy_salt = crypto::random_bytes(crypto::SALT_LEN);
        let mut legacy_rec_kek =
            crypto::derive_key_recovery_with_iter(&legacy_code, &legacy_salt, 120_000);
        let legacy_rec_wrap = crypto::encrypt(&mk, &legacy_rec_kek).unwrap();
        crypto::zeroize_slice(&mut legacy_rec_kek);
        let mut broken_meta: Keyring =
            serde_json::from_slice(&fs::read(vm.keyring_path()).unwrap()).unwrap();
        broken_meta.recovery_kdf_type = None;
        broken_meta.recovery_iterations = None;
        broken_meta.recovery_salt = legacy_salt;
        broken_meta.recovery_wrap = legacy_rec_wrap;
        atomic_write(
            &vm.keyring_path(),
            &serde_json::to_vec(&broken_meta).unwrap(),
        )
        .unwrap();
        vm.lock();
        let fullwidth_code = legacy_code.replace('-', "－");
        assert!(vm
            .recover_password(&fullwidth_code, "AfterLegacyRec!2026")
            .is_ok());

        let _ = fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn test_guard_state_persists_across_restart() {
        let base = tmp_base("guard");
        let mut vm = make_test_vm(&base, "vault-a");
        vm.set_password("CorrectPassword123!", false).unwrap();
        vm.lock();

        for _ in 0..3 {
            assert!(vm.unlock("wrong", false).is_err());
        }
        assert!(vm.lockout_until.is_some());

        // 模拟重启：新实例从 security.json 恢复冷却，无法通过重启绕过
        let mut restarted = make_test_vm(&base, "vault-a");
        let err = restarted.unlock("CorrectPassword123!", false).unwrap_err();
        assert!(err.contains("安全保护中"), "实际错误: {err}");

        // 冷却按保险箱隔离：另一个保险箱不应受牵连
        let mut other = make_test_vm(&base, "vault-b");
        let other_err = other.unlock("CorrectPassword123!", false).unwrap_err();
        assert!(!other_err.contains("安全保护中"), "实际错误: {other_err}");

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_recovery_rate_limiting() {
        let base = tmp_base("recovery_guard");
        let mut vm = make_test_vm(&base, "vault-a");
        let recovery_code = vm.set_password("CorrectPassword123!", false).unwrap();
        vm.lock();

        for _ in 0..2 {
            assert!(vm
                .recover_password("WRONG-CODE", "NewPassword123!")
                .is_err());
        }
        let err = vm
            .recover_password("WRONG-CODE", "NewPassword123!")
            .unwrap_err();
        assert!(err.contains("安全保护触发"), "实际错误: {err}");
        assert_eq!(vm.recovery_failed_attempts, 3);
        assert!(vm.recovery_lockout_until.is_some());

        // 冷却期内即使恢复码正确也被拒绝
        let blocked = vm
            .recover_password(&recovery_code, "NewPassword123!")
            .unwrap_err();
        assert!(blocked.contains("安全保护中"), "实际错误: {blocked}");

        // 冷却期过后重置密码，应可直接锁定并用新密码解锁
        vm.recovery_lockout_until = None;
        vm.recovery_failed_attempts = 0;
        vm.persist_guard();
        let new_code = vm
            .recover_password(&recovery_code, "ResetMaster!2026")
            .unwrap();
        assert!(!new_code.is_empty());
        vm.lock();
        assert!(vm.unlock("OldPassword123!", false).is_err());
        assert!(vm.unlock("ResetMaster!2026", false).is_ok());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_destructive_ops_require_unlock() {
        let base = tmp_base("destructive_guard");
        let mut vm = make_test_vm(&base, "vault-a");
        vm.set_password("CorrectPassword123!", false).unwrap();
        vm.lock();

        assert!(vm.reset_vault().unwrap_err().contains("尚未解锁"));
        assert!(vm
            .delete_entry("whatever")
            .unwrap_err()
            .contains("尚未解锁"));
        assert!(vm
            .delete_entries(&["a".to_string()])
            .unwrap_err()
            .contains("尚未解锁"));
        assert!(vm.delete_vault("vault-a").unwrap_err().contains("尚未解锁"));

        // 数据未被破坏
        assert!(vm.vault_exists());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_password_strength_policy() {
        let base = tmp_base("pwd_policy");
        let mut vm = make_test_vm(&base, "vault-a");

        assert!(vm
            .set_password("short", false)
            .unwrap_err()
            .contains("至少"));
        assert!(vm
            .set_password("12345678", false)
            .unwrap_err()
            .contains("过于简单"));
        assert!(vm
            .set_password("83920174", false)
            .unwrap_err()
            .contains("纯数字"));
        assert!(vm
            .set_password("aaaaaaaa", false)
            .unwrap_err()
            .contains("相同字符"));
        assert!(vm.set_password("StrongPass123!", false).is_ok());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_parallel_multi_file_add_and_export() {
        let base = tmp_base("parallel_perf");
        let mut vm = make_test_vm(&base, "vault-parallel");
        vm.set_password("MyPerfPass123!", false).unwrap();

        let source_dir = base.join("src_files");
        fs::create_dir_all(&source_dir).unwrap();

        let mut paths = Vec::new();
        for i in 0..6 {
            let file_path = source_dir.join(format!("test_doc_{i}.txt"));
            fs::write(
                &file_path,
                format!("File payload data for index {i}").repeat(500),
            )
            .unwrap();
            paths.push(file_path.to_string_lossy().to_string());
        }

        let mut progress_count = 0;
        let added = vm
            .add_files_with_progress(paths, |_prog| {
                progress_count += 1;
            })
            .unwrap();

        assert_eq!(added.len(), 6);
        assert_eq!(vm.entries.len(), 6);
        assert!(progress_count >= 6);

        // 验证导出
        let export_dir = base.join("exported");
        let ids: Vec<String> = vm.entries.iter().map(|e| e.id.clone()).collect();
        vm.export_entries_to_dir(&ids, &export_dir.to_string_lossy())
            .unwrap();

        for i in 0..6 {
            let exported_file = export_dir.join(format!("test_doc_{i}.txt"));
            assert!(exported_file.exists());
            assert_eq!(
                fs::read_to_string(&exported_file).unwrap(),
                format!("File payload data for index {i}").repeat(500)
            );
        }

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_security_json_tamper_detection_and_penalty() {
        let base = tmp_base("tamper_test");
        let mut vm = make_test_vm(&base, "vault-tamper");
        vm.set_password("MyStrongPass123!", false).unwrap();
        vm.lock();

        // 输错 3 次触发冷却
        for _ in 0..3 {
            let _ = vm.unlock("WrongPass123!", false);
        }
        assert!(vm.lockout_until.is_some());

        // 模拟黑客本地手工篡改 security.json 试图清除冷却时间
        let guard_file = vm.guard_path();
        assert!(guard_file.exists());
        let raw_json = fs::read_to_string(&guard_file).unwrap();
        // 篡改计数为 0
        let tampered_json = raw_json.replace("\"failed_attempts\":3", "\"failed_attempts\":0");
        fs::write(&guard_file, tampered_json).unwrap();

        // 重启实例：HMAC 校验应失败，并触发惩罚性防暴力破解冷却
        let mut restarted = make_test_vm(&base, "vault-tamper");
        let err = restarted.unlock("MyStrongPass123!", false).unwrap_err();
        assert!(
            err.contains("安全保护中"),
            "篡改后应检测到异常并强制冷却，实际错误: {err}"
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_in_memory_preview_zero_disk() {
        let base = tmp_base("in_memory_preview");
        let mut vm = make_test_vm(&base, "vault-preview");
        vm.set_password("MyStrongPass123!", false).unwrap();

        let test_file = base.join("confidential_contract.txt");
        let secret_text = "Highly confidential data: NDA-2026-X999";
        fs::write(&test_file, secret_text).unwrap();

        let added = vm
            .add_files(vec![test_file.to_string_lossy().to_string()])
            .unwrap();
        assert_eq!(added.len(), 1);
        let entry_id = &added[0].id;

        // 内存无痕预览
        let preview = vm.read_entry_preview(entry_id).unwrap();
        assert_eq!(preview.kind, "text");
        assert_eq!(preview.text_content.unwrap(), secret_text);

        // 验证 temp_dir 中没有任何临时明文文件产生（0 磁盘写入）
        let temp_files: Vec<_> = fs::read_dir(&vm.temp_dir)
            .unwrap()
            .flatten()
            .filter(|e| e.file_name() != ".metadata_never_index")
            .collect();
        assert!(
            temp_files.is_empty(),
            "内存无痕预览绝不应在磁盘留下任何临时明文！"
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_encrypted_metadata_json_compatibility_roundtrip() {
        let base = tmp_base("meta_crypto");
        fs::create_dir_all(&base).unwrap();
        let meta_file = base.join("meta_test.json");

        let sample_profiles = vec![
            VaultProfile {
                id: "v-secret-1".to_string(),
                name: "绝密财务保险箱".to_string(),
                created_at: 1700000000,
            },
            VaultProfile {
                id: "v-secret-2".to_string(),
                name: "个人隐私证件".to_string(),
                created_at: 1700000100,
            },
        ];

        // 1. 模拟旧版直接写入明文 JSON：load_meta_json 必须兼容成功读取
        let plain_json = serde_json::to_vec(&sample_profiles).unwrap();
        atomic_write(&meta_file, &plain_json).unwrap();
        let loaded_plain: Vec<VaultProfile> = load_meta_json(&meta_file).unwrap();
        assert_eq!(loaded_plain.len(), 2);
        assert_eq!(loaded_plain[0].name, "绝密财务保险箱");

        // 2. 模拟使用 AES-256-GCM 加密并附带 META_MAGIC
        let test_key = [42u8; 32];
        let enc = crypto::encrypt(&plain_json, &test_key).unwrap();
        let mut out = Vec::new();
        out.extend_from_slice(META_MAGIC);
        out.extend_from_slice(&enc);
        atomic_write(&meta_file, &out).unwrap();

        // 验证物理磁盘上的内容不是明文 JSON（开头是魔数，且包含密文）
        let disk_bytes = fs::read(&meta_file).unwrap();
        assert!(disk_bytes.starts_with(META_MAGIC));
        assert!(
            serde_json::from_slice::<Vec<VaultProfile>>(&disk_bytes).is_err(),
            "落盘数据已被加密，绝不能以明文 JSON 直接反序列化！"
        );

        // 验证通过解密能完整还原数据
        let cipher_payload = disk_bytes.strip_prefix(META_MAGIC).unwrap();
        let decrypted = crypto::decrypt(cipher_payload, &test_key).unwrap();
        let parsed: Vec<VaultProfile> = serde_json::from_slice(&decrypted).unwrap();
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[1].name, "个人隐私证件");

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_privacy_shield_and_shred_source_config() {
        let base = tmp_base("config_features");
        let mut vm = make_test_vm(&base, "vault-cfg");

        // 默认状态
        assert!(vm.get_shred_source());
        assert!(!vm.get_privacy_screen_protection());

        // 变更配置
        vm.set_privacy_screen_protection(true).unwrap();
        vm.set_shred_source(false).unwrap();
        assert!(vm.get_privacy_screen_protection());
        assert!(!vm.get_shred_source());

        // 重新加载配置验证落盘持久化
        let reloaded_cfg = load_config(&vm.config_path).unwrap();
        assert_eq!(reloaded_cfg.privacy_screen_protection, Some(true));
        assert_eq!(reloaded_cfg.shred_source_after_import, Some(false));

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_in_place_edit_lifecycle_and_auto_sync() {
        let base = tmp_base("in_place_edit");
        let mut vm = make_test_vm(&base, "vault-edit");
        vm.set_password("MyStrongPass123!", false).unwrap();

        // 1. 创建源文件并添加进保险箱
        let test_file = base.join("todo.md");
        let initial_content = "# Todo List\n- Task 1: Security Audit";
        fs::write(&test_file, initial_content).unwrap();

        let added = vm
            .add_files(vec![test_file.to_string_lossy().to_string()])
            .unwrap();
        let entry_id = added[0].id.clone();

        // 2. 开启原地编辑
        let edit_temp_path = vm.open_entry_for_edit(&entry_id).unwrap();
        let edit_path = PathBuf::from(&edit_temp_path);
        assert!(edit_path.exists());
        assert_eq!(fs::read_to_string(&edit_path).unwrap(), initial_content);
        assert_eq!(vm.list_active_edits().len(), 1);

        // 3. 模拟用户在外部软件中修改并保存文件
        std::thread::sleep(std::time::Duration::from_millis(50));
        let updated_content =
            "# Todo List\n- Task 1: Security Audit [Done]\n- Task 2: In-place edit";
        fs::write(&edit_path, updated_content).unwrap();

        // 4. 后台检测并自动重新分块加密写回保险箱
        let synced = vm.check_and_sync_edits().unwrap();
        assert_eq!(synced, vec![entry_id.clone()]);
        assert_eq!(vm.entries[0].size, updated_content.len() as u64);

        // 5. 完成编辑：安全粉碎临时文件
        vm.finish_entry_edit(&entry_id).unwrap();
        assert!(
            !edit_path.exists(),
            "完成编辑后临时明文必须被安全粉碎彻底删除！"
        );
        assert!(vm.active_edits.is_empty());

        // 6. 验证保险箱密文已成功更新为最新内容
        let preview = vm.read_entry_preview(&entry_id).unwrap();
        assert_eq!(preview.text_content.unwrap(), updated_content);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_biometrics_config_and_status() {
        let base = tmp_base("biometrics_cfg");
        let mut vm = make_test_vm(&base, "vault-bio");

        assert!(!vm.get_biometrics_enabled());

        vm.set_biometrics_enabled(true).unwrap();
        assert!(vm.get_biometrics_enabled());

        let reloaded_cfg = load_config(&vm.config_path).unwrap();
        assert_eq!(reloaded_cfg.biometrics_enabled, Some(true));

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_vault_trash_lifecycle() {
        let base = tmp_base("trash_test");
        let mut vm = make_test_vm(&base, "vault-trash");
        vm.master_key = Some(crypto::ProtectedMasterKey::new([8u8; 32]));
        vm.is_unlocked = true;

        let f1 = base.join("f1.txt");
        let f2 = base.join("f2.txt");
        fs::write(&f1, "Document 1 content").unwrap();
        fs::write(&f2, "Document 2 content").unwrap();

        let added = vm
            .add_files(vec![
                f1.to_string_lossy().to_string(),
                f2.to_string_lossy().to_string(),
            ])
            .unwrap();
        assert_eq!(added.len(), 2);
        let id1 = added[0].id.clone();
        let id2 = added[1].id.clone();

        // 初始状态：未删除
        assert!(!vm.entries.iter().find(|e| e.id == id1).unwrap().is_deleted);
        assert!(!vm.entries.iter().find(|e| e.id == id2).unwrap().is_deleted);

        // 移入回收站
        vm.move_to_trash(&[id1.clone()]).unwrap();
        assert!(vm.entries.iter().find(|e| e.id == id1).unwrap().is_deleted);
        assert!(vm
            .entries
            .iter()
            .find(|e| e.id == id1)
            .unwrap()
            .deleted_at
            .is_some());
        assert!(!vm.entries.iter().find(|e| e.id == id2).unwrap().is_deleted);

        // 密文仍然完整存在
        let blob1 = vm
            .data_dir
            .join(&vm.entries.iter().find(|e| e.id == id1).unwrap().cipher_path);
        assert!(blob1.exists());

        // 从回收站还原
        vm.restore_from_trash(&[id1.clone()]).unwrap();
        assert!(!vm.entries.iter().find(|e| e.id == id1).unwrap().is_deleted);
        assert!(vm
            .entries
            .iter()
            .find(|e| e.id == id1)
            .unwrap()
            .deleted_at
            .is_none());

        // 再次移入回收站后一键清空回收站
        vm.move_to_trash(&[id1.clone()]).unwrap();
        let purged = vm.empty_trash().unwrap();
        assert_eq!(purged, 1);
        assert!(!blob1.exists(), "清空回收站后密文文件必须被安全物理擦除！");
        assert_eq!(vm.entries.len(), 1);
        assert_eq!(vm.entries[0].id, id2);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_secure_notes_lifecycle() {
        let base = tmp_base("notes_test");
        let mut vm = make_test_vm(&base, "vault-notes");
        vm.master_key = Some(crypto::ProtectedMasterKey::new([9u8; 32]));
        vm.is_unlocked = true;

        let note_title = "Secret Server Credential";
        let note_body = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI... root@bastion";

        // 1. 新建便签
        let note_entry = vm.save_note(None, note_title, note_body).unwrap();
        assert_eq!(note_entry.kind, "note");
        assert_eq!(note_entry.name, format!("{note_title}.note"));
        assert_eq!(note_entry.size, note_body.len() as u64);

        // 2. 验证落盘文件是加密的而非明文
        let blob_path = vm.data_dir.join(&note_entry.cipher_path);
        assert!(blob_path.exists());
        let disk_bytes = fs::read(&blob_path).unwrap();
        assert!(!String::from_utf8_lossy(&disk_bytes).contains("ssh-ed25519"));

        // 3. 读取解密便签
        let read_content = vm.read_note(&note_entry.id).unwrap();
        assert_eq!(read_content, note_body);

        // 4. 更新便签内容
        let updated_body = "ssh-ed25519 UPDATED_KEY root@bastion";
        let updated_entry = vm
            .save_note(Some(note_entry.id.clone()), "Updated Title", updated_body)
            .unwrap();
        assert_eq!(updated_entry.name, "Updated Title.note");
        let read_updated = vm.read_note(&note_entry.id).unwrap();
        assert_eq!(read_updated, updated_body);

        // 5. 预览便签
        let preview = vm.read_entry_preview(&note_entry.id).unwrap();
        assert_eq!(preview.kind, "text");
        assert_eq!(preview.text_content.unwrap(), updated_body);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_entry_tags_and_trash_auto_purge() {
        let base = tmp_base("tags_purge_test");
        let mut vm = make_test_vm(&base, "vault-tags");
        vm.master_key = Some(crypto::ProtectedMasterKey::new([10u8; 32]));
        vm.is_unlocked = true;

        let f1 = base.join("passport.jpg");
        let f2 = base.join("old_tmp.txt");
        fs::write(&f1, "passport binary").unwrap();
        fs::write(&f2, "expired trash data").unwrap();

        let added = vm
            .add_files(vec![
                f1.to_string_lossy().to_string(),
                f2.to_string_lossy().to_string(),
            ])
            .unwrap();
        let id1 = added[0].id.clone();
        let id2 = added[1].id.clone();

        // 1. 验证自定义标签设置（去重、裁剪空白）
        let tagged = vm
            .set_entry_tags(
                &id1,
                vec![" 证件 ".into(), "重要".into(), "证件".into(), "   ".into()],
            )
            .unwrap();
        assert_eq!(tagged.tags, vec!["证件", "重要"]);

        // 2. 模拟 id2 在 35 天前被移入回收站
        vm.move_to_trash(&[id2.clone()]).unwrap();
        let old_ts = Utc::now().timestamp_millis() - 35 * 24 * 3600 * 1000;
        if let Some(e) = vm.entries.iter_mut().find(|e| e.id == id2) {
            e.deleted_at = Some(old_ts);
        }
        let blob2 = vm
            .data_dir
            .join(&vm.entries.iter().find(|e| e.id == id2).unwrap().cipher_path);
        assert!(blob2.exists());

        // 3. 当保留天数设为 0（关闭自动清理）时不应误删
        assert_eq!(vm.set_trash_retention_days(0).unwrap(), 0);
        assert!(blob2.exists());

        // 4. 设为 30 天后，应自动物理粉碎过期的 id2，同时保留 id1
        let purged = vm.set_trash_retention_days(30).unwrap();
        assert_eq!(purged, 1);
        assert!(!blob2.exists());
        assert_eq!(vm.entries.len(), 1);
        assert_eq!(vm.entries[0].id, id1);
        assert_eq!(vm.entries[0].tags, vec!["证件", "重要"]);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_flock_pack_export_and_import_roundtrip() {
        let base = tmp_base("flock_pack_test");
        let mut src_vm = make_test_vm(&base, "vault-src");
        src_vm.master_key = Some(crypto::ProtectedMasterKey::new([11u8; 32]));
        src_vm.is_unlocked = true;

        let f1 = base.join("contract.txt");
        fs::write(&f1, "Confidential Contract Payload 2026").unwrap();
        let added = src_vm
            .add_files(vec![f1.to_string_lossy().to_string()])
            .unwrap();
        let note = src_vm
            .save_note(None, "KeyNote", "API_KEY=secret_xyz")
            .unwrap();

        let pack_file = base.join("share_bundle.flock");
        src_vm
            .export_flock_pack(
                &[added[0].id.clone(), note.id.clone()],
                "SharePass#2026",
                &pack_file.to_string_lossy(),
            )
            .unwrap();
        assert!(pack_file.exists());

        // 错误口令必须被拒绝
        assert!(crate::pack::inspect_flock_pack(&pack_file, "WrongPass").is_err());

        // 正确口令应可读出清单
        let mf = crate::pack::inspect_flock_pack(&pack_file, "SharePass#2026").unwrap();
        assert_eq!(mf.items.len(), 2);

        // 解压到本地目录验证
        let extract_dir = base.join("extracted");
        crate::pack::extract_flock_pack_to_dir(&pack_file, "SharePass#2026", &extract_dir).unwrap();
        assert_eq!(
            fs::read_to_string(extract_dir.join("contract.txt")).unwrap(),
            "Confidential Contract Payload 2026"
        );
        assert_eq!(
            fs::read_to_string(extract_dir.join("KeyNote.md")).unwrap(),
            "API_KEY=secret_xyz"
        );

        // 直接导入另一个保险箱
        let mut dst_vm = make_test_vm(&base, "vault-dst");
        dst_vm.master_key = Some(crypto::ProtectedMasterKey::new([12u8; 32]));
        dst_vm.is_unlocked = true;
        let imported = dst_vm
            .import_flock_pack(&pack_file.to_string_lossy(), "SharePass#2026")
            .unwrap();
        assert_eq!(imported.len(), 2);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_vault_backup_export_and_restore() {
        let base = tmp_base("vault_backup_test");
        let mut vm = make_test_vm(&base, "default");
        vm.set_password("MasterBackup!999", false).unwrap();

        let f1 = base.join("ledger.txt");
        fs::write(&f1, "Ledger Balance: 10000").unwrap();
        let added = vm
            .add_files(vec![f1.to_string_lossy().to_string()])
            .unwrap();
        let entry_id = added[0].id.clone();

        let backup_file = base.join("backup.flockvault");
        vm.export_vault_backup(&backup_file.to_string_lossy())
            .unwrap();
        assert!(backup_file.exists());

        // 篡改备份文件尾部字节，SHA-256 校验必须失败
        let tampered_file = base.join("tampered.flockvault");
        let mut raw = fs::read(&backup_file).unwrap();
        let last = raw.len() - 1;
        raw[last] ^= 0xff;
        fs::write(&tampered_file, &raw).unwrap();
        let restore_dir_bad = base.join("bad_restore");
        assert!(crate::pack::import_vault_backup(&tampered_file, &restore_dir_bad).is_err());

        // 在干净的目标保险箱管理器上完整恢复
        let base2 = tmp_base("vault_backup_target");
        let mut vm2 = make_test_vm(&base2, "default");
        let restored_info = vm2
            .import_vault_backup(&backup_file.to_string_lossy())
            .unwrap();
        assert!(!restored_info.is_unlocked);

        // 使用原保险箱密码成功解锁并读出原数据
        let entries = vm2.unlock("MasterBackup!999", false).unwrap();
        assert_eq!(entries.len(), 1);
        let preview = vm2.read_entry_preview(&entry_id).unwrap();
        assert_eq!(preview.text_content.unwrap(), "Ledger Balance: 10000");

        let _ = fs::remove_dir_all(&base);
        let _ = fs::remove_dir_all(&base2);
    }

    #[test]
    fn test_webdav_drive_startup_and_rw_lifecycle() {
        use std::sync::{Arc, Mutex};
        let base = tmp_base("webdav_test");
        let mut vm = make_test_vm(&base, "vault-dav");
        vm.master_key = Some(crypto::ProtectedMasterKey::new([13u8; 32]));
        vm.is_unlocked = true;

        let shared_vm = Arc::new(Mutex::new(vm));
        let mut dav = crate::webdav::WebDavManager::default();
        let st = dav.start(shared_vm.clone()).unwrap();
        assert!(st.running);
        assert!(st.port > 0);
        assert!(st.url.starts_with("http://filelocker:"));

        // 验证通过 WebDAV 内存接口写入、读取和更新
        {
            let mut v = shared_vm.lock().unwrap();
            v.upsert_webdav_bytes("hello.txt", b"first version")
                .unwrap();
            let (_, bytes) = v.read_webdav_bytes("hello.txt").unwrap();
            assert_eq!(bytes, b"first version");

            v.upsert_webdav_bytes("hello.txt", b"updated via dav")
                .unwrap();
            let (_, bytes2) = v.read_webdav_bytes("hello.txt").unwrap();
            assert_eq!(bytes2, b"updated via dav");
        }

        dav.stop();
        assert!(!dav.status().running);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_entry_auto_expiration_crypto_erasure() {
        let base = tmp_base("expire_test");
        let mut vm = make_test_vm(&base, "vault-exp");
        vm.master_key = Some(crypto::ProtectedMasterKey::new([14u8; 32]));
        vm.is_unlocked = true;

        let f_keep = base.join("forever.txt");
        let f_temp = base.join("ephemeral.txt");
        fs::write(&f_keep, "Keep permanently").unwrap();
        fs::write(&f_temp, "Self destruct payload").unwrap();

        let added = vm
            .add_files(vec![
                f_keep.to_string_lossy().to_string(),
                f_temp.to_string_lossy().to_string(),
            ])
            .unwrap();
        let id_keep = added
            .iter()
            .find(|e| e.name == "forever.txt")
            .unwrap()
            .id
            .clone();
        let id_temp = added
            .iter()
            .find(|e| e.name == "ephemeral.txt")
            .unwrap()
            .id
            .clone();
        let blob_temp = vm.data_dir.join(
            &vm.entries
                .iter()
                .find(|e| e.id == id_temp)
                .unwrap()
                .cipher_path,
        );
        assert!(blob_temp.exists());

        // 为 forever.txt 设未来时间，不会被清除
        let future_ts = Utc::now().timestamp_millis() + 3600_000;
        vm.set_entry_expiration(&id_keep, Some(future_ts)).unwrap();

        // 为 ephemeral.txt 设已过期时间
        let past_ts = Utc::now().timestamp_millis() - 5000;
        vm.set_entry_expiration(&id_temp, Some(past_ts)).unwrap();

        let purged = vm.purge_expired_entries().unwrap();
        assert_eq!(purged, vec!["ephemeral.txt".to_string()]);
        assert!(!blob_temp.exists(), "过期条目密文必须被物理彻底擦除");
        assert_eq!(vm.entries.len(), 1);
        assert_eq!(vm.entries[0].id, id_keep);

        // 取消自毁时间
        let cleared = vm.set_entry_expiration(&id_keep, None).unwrap();
        assert!(cleared.expires_at.is_none());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_duress_password_and_decoy_vault_isolation() {
        let base = tmp_base("duress_test");
        let mut vm = make_test_vm(&base, "vault-duress");
        vm.set_password("RealMaster!2026", false).unwrap();

        let secret_file = base.join("top_secret.txt");
        fs::write(&secret_file, "REAL PRIVATE KEY DATA").unwrap();
        vm.add_files(vec![secret_file.to_string_lossy().to_string()])
            .unwrap();
        assert_eq!(vm.entries.len(), 1);

        // 胁迫密码不能与真实主密码相同
        assert!(vm.set_duress_password("RealMaster!2026").is_err());

        // 启用胁迫密码
        vm.set_duress_password("DuressDecoy!2026").unwrap();
        assert!(vm.has_duress_password());

        // 锁定后，使用胁迫密码解锁进入伪装空间
        vm.lock();
        let decoy_entries = vm.unlock("DuressDecoy!2026", false).unwrap();
        assert!(vm.is_duress_mode);
        assert!(!vm.has_duress_password(), "伪装态绝不能暴露已配置胁迫密码");

        // 模拟伪装目录损坏时触发胁迫密码解锁失败：必须完整回滚 vault_dir，绝不影响后续真实密码解锁
        vm.lock();
        let decoy_idx = vm.vault_dir.join("decoy").join("index.enc");
        let decoy_bak = vm.vault_dir.join("decoy").join("index.enc.bak");
        let saved_decoy = fs::read(&decoy_idx).unwrap();
        fs::write(&decoy_idx, b"corrupted-decoy-index-bytes-for-test").unwrap();
        fs::write(&decoy_bak, b"corrupted-decoy-index-bytes-for-test").unwrap();
        let duress_err = vm.unlock("DuressDecoy!2026", false).unwrap_err();
        assert!(
            duress_err.contains("胁迫/伪装密码"),
            "应明确提示是伪装空间解密失败而非主密码: {duress_err}"
        );
        assert!(!vm.is_duress_mode, "失败后绝不能残留 is_duress_mode");
        assert!(vm.real_paths.is_none(), "失败后必须清理 real_paths");
        assert!(
            vm.unlock("RealMaster!2026", false).is_ok(),
            "胁迫解锁失败回滚后，紧接着使用真实主密码必须能一次解锁成功"
        );
        vm.lock();
        fs::write(&decoy_idx, &saved_decoy).unwrap();
        fs::write(&decoy_bak, &saved_decoy).unwrap();
        let _ = vm.unlock("DuressDecoy!2026", false).unwrap();
        assert!(
            !decoy_entries.iter().any(|e| e.name == "top_secret.txt"),
            "伪装空间绝不能看到真实机密文件"
        );
        assert!(decoy_entries.iter().any(|e| e.name == "日常备忘录.note"));

        // 在伪装空间存入日常文件，绝不污染真实库
        let decoy_file = base.join("grocery.txt");
        fs::write(&decoy_file, "Apples and Bread").unwrap();
        vm.add_files(vec![decoy_file.to_string_lossy().to_string()])
            .unwrap();

        // 锁定并用真实主密码重新解锁，验证真实库毫发无损
        vm.lock();
        assert!(!vm.is_duress_mode);
        let real_entries = vm.unlock("RealMaster!2026", false).unwrap();
        assert!(!vm.is_duress_mode);
        assert_eq!(real_entries.len(), 1);
        assert_eq!(real_entries[0].name, "top_secret.txt");

        // 清除胁迫密码后，该胁迫密码无法再解锁
        vm.clear_duress_password().unwrap();
        assert!(!vm.has_duress_password());
        vm.lock();
        assert!(vm.unlock("DuressDecoy!2026", false).is_err());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_virtual_folders_tree_move_trash_and_export() {
        let base = tmp_base("vdir_tree_test");
        let mut vm = make_test_vm(&base, "vault-vdir");
        vm.set_password("StrongPass!2026", false).unwrap();

        // 0. 验证旧版不含 parent_id 字段的 VaultEntry JSON 反序列化兼容性
        let legacy_json = r#"{"id":"legacy-1","name":"old.txt","kind":"file","size":12,"cipher_path":"legacy.enc","added_at":1700000000000}"#;
        let legacy_entry: VaultEntry = serde_json::from_str(legacy_json).unwrap();
        assert!(legacy_entry.parent_id.is_none());

        // 1. 创建根级与嵌套虚拟文件夹 + 同目录重名拦截 + 跨目录同名放行
        let photos = vm.create_virtual_folder("照片", None).unwrap();
        assert_eq!(photos.kind, "vdir");
        assert!(photos.parent_id.is_none());
        assert!(photos.cipher_path.is_empty());
        assert!(vm.create_virtual_folder("照片", None).is_err());

        let child_trip = vm
            .create_virtual_folder("旅行", Some(photos.id.clone()))
            .unwrap();
        assert_eq!(child_trip.parent_id.as_deref(), Some(photos.id.as_str()));

        let root_trip = vm.create_virtual_folder("旅行", None).unwrap();
        assert!(root_trip.parent_id.is_none());

        // 2. 验证同父目录下 rename_entry 冲突检测与跨目录允许同名
        assert!(vm.rename_entry(&root_trip.id, "照片").is_err());
        let renamed_child = vm.rename_entry(&child_trip.id, "照片").unwrap();
        assert_eq!(renamed_child.name, "照片");

        // 3. 真实目录树展开导入 (expand_dirs = true) -> 多级 vdir + 文件
        let import_src = base.join("album_src");
        let sub_src = import_src.join("nested");
        fs::create_dir_all(&sub_src).unwrap();
        fs::write(import_src.join("cover.txt"), b"cover text").unwrap();
        fs::write(sub_src.join("pic.txt"), b"nested photo text").unwrap();

        let added = vm
            .add_files_in_folder_with_progress(
                vec![import_src.to_string_lossy().to_string()],
                None,
                true,
                |_| {},
            )
            .unwrap();
        assert!(added
            .iter()
            .any(|e| e.kind == "vdir" && e.name == "album_src"));
        let album_vdir = vm
            .entries
            .iter()
            .find(|e| e.kind == "vdir" && e.name == "album_src")
            .cloned()
            .unwrap();
        let nested_vdir = vm
            .entries
            .iter()
            .find(|e| {
                e.kind == "vdir"
                    && e.parent_id.as_deref() == Some(album_vdir.id.as_str())
                    && e.name == "nested"
            })
            .cloned()
            .unwrap();
        let cover_entry = vm
            .entries
            .iter()
            .find(|e| {
                e.parent_id.as_deref() == Some(album_vdir.id.as_str()) && e.name == "cover.txt"
            })
            .cloned()
            .unwrap();
        let pic_entry = vm
            .entries
            .iter()
            .find(|e| {
                e.parent_id.as_deref() == Some(nested_vdir.id.as_str()) && e.name == "pic.txt"
            })
            .cloned()
            .unwrap();
        let pic_blob = vm.data_dir.join(&pic_entry.cipher_path);
        assert!(pic_blob.exists());

        // 4. 在子文件夹中创建机密便签
        let sub_note = vm
            .save_note_in_folder(None, "行程备忘", "Day 1", Some(nested_vdir.id.clone()))
            .unwrap();
        assert_eq!(sub_note.parent_id.as_deref(), Some(nested_vdir.id.as_str()));

        // 5. 移动校验：禁止将文件夹移动到自身或后代（循环检测），支持跨目录移动
        assert!(vm
            .move_entries_to_folder(&[album_vdir.id.clone()], Some(album_vdir.id.clone()))
            .is_err());
        assert!(vm
            .move_entries_to_folder(&[album_vdir.id.clone()], Some(nested_vdir.id.clone()))
            .is_err());

        vm.move_entries_to_folder(&[cover_entry.id.clone()], Some(renamed_child.id.clone()))
            .unwrap();
        let cover_after_move = vm.entries.iter().find(|e| e.id == cover_entry.id).unwrap();
        assert_eq!(
            cover_after_move.parent_id.as_deref(),
            Some(renamed_child.id.as_str())
        );

        // 6. 级联回收站、还原与彻底删除（含 vdir 不误删 data_dir 且子文件密文擦除）
        vm.move_to_trash(&[photos.id.clone()]).unwrap();
        assert!(
            vm.entries
                .iter()
                .find(|e| e.id == photos.id)
                .unwrap()
                .is_deleted
        );
        assert!(
            vm.entries
                .iter()
                .find(|e| e.id == renamed_child.id)
                .unwrap()
                .is_deleted
        );
        assert!(
            vm.entries
                .iter()
                .find(|e| e.id == cover_entry.id)
                .unwrap()
                .is_deleted
        );

        vm.restore_from_trash(&[photos.id.clone()]).unwrap();
        assert!(
            !vm.entries
                .iter()
                .find(|e| e.id == photos.id)
                .unwrap()
                .is_deleted
        );
        assert!(
            !vm.entries
                .iter()
                .find(|e| e.id == cover_entry.id)
                .unwrap()
                .is_deleted
        );

        vm.move_to_trash(&[album_vdir.id.clone()]).unwrap();
        vm.permanently_delete_entries(&[album_vdir.id.clone()])
            .unwrap();
        assert!(
            vm.data_dir.exists(),
            "删除空 cipher_path 的虚拟目录不能误删 data_dir"
        );
        assert!(!pic_blob.exists(), "永久删除目录必须同时擦除后代文件密文");
        assert!(!vm
            .entries
            .iter()
            .any(|e| e.id == album_vdir.id || e.id == nested_vdir.id || e.id == pic_entry.id));

        // 7. 导出整个虚拟文件夹树 + 打包 .flock 并验证可导入
        let out_dir = base.join("exported_photos");
        vm.export_entry(&photos.id, &out_dir.to_string_lossy())
            .unwrap();
        let exported_cover = out_dir.join("照片").join("cover.txt");
        assert_eq!(fs::read(&exported_cover).unwrap(), b"cover text");

        let flock_path = base.join("photos_share.flock");
        vm.export_flock_pack(
            &[photos.id.clone()],
            "SharePass!2026",
            &flock_path.to_string_lossy(),
        )
        .unwrap();
        assert!(flock_path.exists());

        let mut vm2 = make_test_vm(&base, "vault-vdir-import");
        vm2.set_password("ReceiverPass!2026", false).unwrap();
        let imported = vm2
            .import_flock_pack(&flock_path.to_string_lossy(), "SharePass!2026")
            .unwrap();
        assert!(!imported.is_empty());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_health_audit_storage_dedup_and_orphan_cleanup() {
        let base = tmp_base("health_dedup");
        let mut vm = make_test_vm(&base, "default");
        vm.set_password("AuditPass!2026", false).unwrap();

        let f1 = base.join("doc_one.txt");
        let f2 = base.join("doc_copy.txt");
        let f3 = base.join("doc_missing.txt");
        let f4 = base.join("doc_corrupt.txt");
        fs::write(&f1, b"IDENTICAL SECRET PAYLOAD 2026").unwrap();
        fs::write(&f2, b"IDENTICAL SECRET PAYLOAD 2026").unwrap();
        fs::write(&f3, b"will be deleted externally").unwrap();
        fs::write(&f4, b"will be tampered externally").unwrap();

        vm.set_shred_source(false).unwrap();
        vm.add_files(vec![
            f1.to_string_lossy().to_string(),
            f2.to_string_lossy().to_string(),
            f3.to_string_lossy().to_string(),
            f4.to_string_lossy().to_string(),
        ])
        .unwrap();

        let analysis = vm.analyze_vault_storage().unwrap();
        assert_eq!(analysis.total_entries, 4);
        assert_eq!(analysis.duplicate_groups.len(), 1);
        assert_eq!(analysis.duplicate_groups[0].entries.len(), 2);
        assert!(analysis.total_duplicate_wasted_bytes > 0);

        let e_missing = vm.entries.iter().find(|e| e.name == "doc_missing.txt").unwrap().clone();
        let e_corrupt = vm.entries.iter().find(|e| e.name == "doc_corrupt.txt").unwrap().clone();
        fs::remove_file(vm.data_dir.join(&e_missing.cipher_path)).unwrap();
        let corrupt_path = vm.data_dir.join(&e_corrupt.cipher_path);
        let mut raw = fs::read(&corrupt_path).unwrap();
        let last = raw.len() - 4;
        raw[last] ^= 0xAA;
        fs::write(&corrupt_path, &raw).unwrap();
        fs::write(vm.data_dir.join("orphan_junk.bin"), vec![1u8; 256]).unwrap();

        let report = vm.audit_vault_integrity().unwrap();
        assert_eq!(report.healthy_entries, 2);
        assert_eq!(report.issues.len(), 2);
        assert_eq!(report.orphan_files, vec!["orphan_junk.bin".to_string()]);
        assert_eq!(report.orphan_bytes, 256);

        let cleaned = vm
            .cleanup_vault_orphans(
                vec![e_missing.id.clone(), e_corrupt.id.clone()],
                report.orphan_files.clone(),
                false,
            )
            .unwrap();
        assert_eq!(cleaned.removed_orphans, 1);
        assert_eq!(cleaned.reclaimed_bytes, 256);
        assert_eq!(cleaned.removed_broken_entries, 2);

        let report2 = vm.audit_vault_integrity().unwrap();
        assert!(report2.issues.is_empty());
        assert!(report2.orphan_files.is_empty());
        assert_eq!(report2.healthy_entries, 2);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_cross_vault_zero_plaintext_move() {
        let base = tmp_base("cross_vault_move");
        let profiles = vec![
            VaultProfile {
                id: "default".into(),
                name: "源保险箱".into(),
                created_at: 1000,
            },
            VaultProfile {
                id: "vault_target".into(),
                name: "目标保险箱".into(),
                created_at: 1001,
            },
        ];
        fs::create_dir_all(&base).unwrap();
        save_vault_profiles(&base, &profiles).unwrap();

        let mut vm_a = make_test_vm(&base, "default");
        vm_a.set_password("SourcePass!2026", false).unwrap();

        let mut vm_b = make_test_vm(&base, "vault_target");
        vm_b.vault_dir = vault_dir_for(&base, "vault_target");
        vm_b.data_dir = vm_b.vault_dir.join("data");
        vm_b.temp_dir = vm_b.vault_dir.join("tmp");
        fs::create_dir_all(&vm_b.data_dir).unwrap();
        fs::create_dir_all(&vm_b.temp_dir).unwrap();
        vm_b.set_password("TargetPass!2026", false).unwrap();
        vm_b.lock();

        let dir = vm_a.create_virtual_folder("敏感归档", None).unwrap();
        let src_file = base.join("bank_card.txt");
        fs::write(&src_file, b"CARD-6222-SECRET-NO-DISK").unwrap();
        vm_a.add_files_in_folder_with_progress(
            vec![src_file.to_string_lossy().to_string()],
            Some(dir.id.clone()),
            true,
            |_| {},
        )
        .unwrap();

        assert!(vm_a
            .move_entries_between_vaults(&[dir.id.clone()], "vault_target", "WrongTarget!1", true)
            .is_err());

        let moved = vm_a
            .move_entries_between_vaults(&[dir.id.clone()], "vault_target", "TargetPass!2026", true)
            .unwrap();
        assert_eq!(moved, 2);
        assert!(vm_a.entries.is_empty(), "启用删除源条目后源库应清空");

        let b_entries = vm_b.unlock("TargetPass!2026", false).unwrap();
        assert_eq!(b_entries.len(), 2);
        let b_dir = b_entries.iter().find(|e| e.kind == "vdir").unwrap();
        let b_file = b_entries.iter().find(|e| e.name == "bank_card.txt").unwrap();
        assert_eq!(b_file.parent_id.as_deref(), Some(b_dir.id.as_str()));
        let preview = vm_b.read_entry_preview(&b_file.id).unwrap();
        assert_eq!(preview.text_content.as_deref(), Some("CARD-6222-SECRET-NO-DISK"));

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_zero_knowledge_backup_audit_logs_and_exif_strip() {
        let base = tmp_base("zk_backup_audit_exif");
        let mut vm = make_test_vm(&base, "default");
        vm.set_password("OwnerStrong!2026", false).unwrap();
        vm.set_duress_password("DecoyWeak!2026").unwrap();

        vm.set_strip_exif_on_import(true).unwrap();
        assert!(vm.get_strip_exif_on_import());
        let mut jpeg = vec![0xFF, 0xD8];
        jpeg.extend_from_slice(&[0xFF, 0xE0, 0x00, 0x05, 1, 2, 3]);
        jpeg.extend_from_slice(&[0xFF, 0xE1, 0x00, 0x08, b'E', b'x', b'i', b'f', 0, 0]);
        jpeg.extend_from_slice(&[0xFF, 0xDA, 0x00, 0x04, 0x11, 0x22, 0xAA, 0xBB, 0xFF, 0xD9]);
        let photo_path = base.join("gps_photo.jpg");
        fs::write(&photo_path, &jpeg).unwrap();
        vm.set_shred_source(false).unwrap();
        vm.add_files(vec![photo_path.to_string_lossy().to_string()])
            .unwrap();
        let photo_id = vm.entries[0].id.clone();
        let stripped_bytes = crypto::decrypt_file_to_bytes(
            &vm.data_dir.join(&vm.entries[0].cipher_path),
            &**vm.master_key.as_ref().unwrap(),
        )
        .unwrap();
        assert!(!stripped_bytes.windows(4).any(|w| w == b"Exif"));

        let backup_root = base.join("cloud_sync_drive");
        vm.set_backup_config(Some(backup_root.to_string_lossy().to_string()), true)
            .unwrap();
        let res1 = vm.sync_zero_knowledge_backup(None).unwrap();
        assert!(res1.copied_files >= 4);
        let res2 = vm.sync_zero_knowledge_backup(None).unwrap();
        assert_eq!(res2.copied_files, 0, "第二次增量无变动应跳过全部文件");

        vm.permanently_delete_entries(&[photo_id]).unwrap();
        let res3 = vm.sync_zero_knowledge_backup(None).unwrap();
        assert!(res3.pruned_files >= 1);

        vm.lock();
        assert!(vm.unlock("WrongPass123", false).is_err());
        let _ = vm.unlock("DecoyWeak!2026", false).unwrap();
        assert!(vm.is_duress_mode);
        assert!(vm.list_audit_logs().unwrap().is_empty(), "伪装态绝不返回真实审计日志");

        vm.lock();
        let _ = vm.unlock("OwnerStrong!2026", false).unwrap();
        let logs = vm.list_audit_logs().unwrap();
        assert!(logs.iter().any(|l| l.event == "unlock_failed"));
        assert!(logs.iter().any(|l| l.event == "duress"));
        assert!(logs.iter().any(|l| l.event == "unlock"));
        assert!(
            !logs.iter().any(|l| l.detail.contains("恢复码重置失败")),
            "正常解锁与密码试错不应误记为恢复码重置失败: {:?}",
            logs
        );

        // 测试从零知识备份镜像目录恢复成独立新保险箱并验证原文可解密
        let keep_note = vm.save_note(None, "备份前便签", "ZK_RESTORE_OK").unwrap();
        let _ = vm.sync_zero_knowledge_backup(None).unwrap();
        let info = vm
            .restore_zero_knowledge_backup(&backup_root.to_string_lossy())
            .unwrap();
        assert!(!info.is_unlocked);
        let restored_entries = vm.unlock("OwnerStrong!2026", false).unwrap();
        let restored_note = restored_entries
            .iter()
            .find(|e| e.id == keep_note.id)
            .expect("恢复的镜像中应包含原有便签");
        assert_eq!(vm.read_note(&restored_note.id).unwrap(), "ZK_RESTORE_OK");

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_v3_smart_compression_and_storage_disk_bytes() {
        let base = std::env::temp_dir().join(format!("fl_v3_comp_{}", Uuid::new_v4()));
        let mut vm = make_test_vm(&base, "default");
        vm.set_password("StrongPass!2026", false).unwrap();
        vm.set_shred_source(true).unwrap();

        let src_dir = base.join("src");
        fs::create_dir_all(&src_dir).unwrap();
        let log_path = src_dir.join("server_audit.log");
        let big_text = "2026-12-31 INFO Request completed in 12ms with status=200 ok.\n".repeat(2500);
        fs::write(&log_path, big_text.as_bytes()).unwrap();

        let jpg_path = src_dir.join("random.jpg");
        let random_bytes = crypto::random_bytes(32 * 1024);
        fs::write(&jpg_path, &random_bytes).unwrap();

        let added = vm
            .add_files(vec![
                log_path.to_string_lossy().to_string(),
                jpg_path.to_string_lossy().to_string(),
            ])
            .unwrap();
        assert_eq!(added.len(), 2);

        let log_entry = added.iter().find(|e| e.name == "server_audit.log").unwrap();
        let jpg_entry = added.iter().find(|e| e.name == "random.jpg").unwrap();

        let log_disk_len = fs::metadata(vm.data_dir.join(&log_entry.cipher_path))
            .unwrap()
            .len();
        assert!(
            log_disk_len < log_entry.size / 4,
            "可压缩日志应触发 v3 压缩：明文 {} 字节 vs 密文 {} 字节",
            log_entry.size,
            log_disk_len
        );

        let mk = **vm.master_key.as_ref().unwrap();
        let decoded_log =
            crypto::decrypt_file_to_bytes(&vm.data_dir.join(&log_entry.cipher_path), &mk).unwrap();
        assert_eq!(decoded_log, big_text.as_bytes());
        let decoded_jpg =
            crypto::decrypt_file_to_bytes(&vm.data_dir.join(&jpg_entry.cipher_path), &mk).unwrap();
        assert_eq!(decoded_jpg, random_bytes);

        let analysis = vm.analyze_vault_storage().unwrap();
        assert_eq!(analysis.total_entries, 2);
        assert!(analysis.total_disk_bytes > 0);
        assert!(analysis.total_disk_bytes < analysis.total_bytes);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_bulk_tags_and_bulk_expiration() {
        let base = std::env::temp_dir().join(format!("fl_bulk_ops_{}", Uuid::new_v4()));
        let mut vm = make_test_vm(&base, "default");
        vm.set_password("StrongPass!2026", false).unwrap();

        let n1 = vm.save_note(None, "证件A", "content1").unwrap();
        let n2 = vm.save_note(None, "证件B", "content2").unwrap();
        let n3 = vm.save_note(None, "合同C", "content3").unwrap();

        let updated1 = vm
            .set_entries_tags(
                &[n1.id.clone(), n2.id.clone()],
                vec!["重要".into(), "报销".into(), "重要".into()],
                false,
            )
            .unwrap();
        assert_eq!(updated1.len(), 2);
        assert_eq!(updated1[0].tags, vec!["重要", "报销"]);

        let updated2 = vm
            .set_entries_tags(
                &[n1.id.clone(), n3.id.clone()],
                vec!["归档".into(), "重要".into()],
                true,
            )
            .unwrap();
        assert_eq!(updated2.len(), 2);
        let n1_now = vm.entries.iter().find(|e| e.id == n1.id).unwrap();
        let n3_now = vm.entries.iter().find(|e| e.id == n3.id).unwrap();
        assert_eq!(n1_now.tags, vec!["重要", "报销", "归档"]);
        assert_eq!(n3_now.tags, vec!["归档", "重要"]);

        let now = Utc::now().timestamp_millis();
        vm.set_entries_expiration(&[n1.id.clone(), n2.id.clone()], Some(now - 5_000))
            .unwrap();
        vm.set_entries_expiration(&[n3.id.clone()], Some(now + 300_000))
            .unwrap();

        let purged = vm.purge_expired_entries().unwrap();
        assert_eq!(purged.len(), 2);
        assert_eq!(vm.entries.len(), 1);
        assert_eq!(vm.entries[0].id, n3.id);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_verify_zero_knowledge_backup_integrity() {
        let base = std::env::temp_dir().join(format!("fl_bk_verify_{}", Uuid::new_v4()));
        let mut vm = make_test_vm(&base, "default");
        vm.set_password("StrongPass!2026", false).unwrap();

        let note = vm.save_note(None, "备份校验测试", "VERIFY_BODY_123").unwrap();
        let backup_root = base.join("external_drive");
        vm.set_backup_config(Some(backup_root.to_string_lossy().to_string()), false)
            .unwrap();
        vm.sync_zero_knowledge_backup(None).unwrap();

        let ok_rep = vm.verify_zero_knowledge_backup(None).unwrap();
        assert!(ok_rep.valid, "刚同步的备份应完全通过校验: {:?}", ok_rep.errors);
        assert_eq!(ok_rep.checked_blobs, 1);
        assert_eq!(ok_rep.ok_blobs, 1);
        assert_eq!(ok_rep.corrupted_blobs, 0);
        assert_eq!(ok_rep.missing_blobs, 0);
        assert_eq!(ok_rep.pending_sync_count, 0);

        // 本地新增文件但尚未重新同步 -> pending_sync_count 应反映未同步变动
        let _note2 = vm.save_note(None, "增量新便签", "NEW_UNSYNCED").unwrap();
        let stale_rep = vm.verify_zero_knowledge_backup(None).unwrap();
        assert!(stale_rep.valid);
        assert!(stale_rep.pending_sync_count >= 1);

        // 篡改备份数据块最后一个字节 -> 认证校验应捕获损坏
        let backed_blob = backup_root
            .join("FileLocker_Backup_default")
            .join("data")
            .join(&note.cipher_path);
        let mut tampered = fs::read(&backed_blob).unwrap();
        let last_idx = tampered.len() - 1;
        tampered[last_idx] ^= 0xFF;
        fs::write(&backed_blob, tampered).unwrap();

        let bad_rep = vm.verify_zero_knowledge_backup(None).unwrap();
        assert!(!bad_rep.valid);
        assert_eq!(bad_rep.corrupted_blobs, 1);

        // 删除备份数据块 -> missing_blobs 应捕获缺失
        fs::remove_file(&backed_blob).unwrap();
        let missing_rep = vm.verify_zero_knowledge_backup(None).unwrap();
        assert!(!missing_rep.valid);
        assert_eq!(missing_rep.missing_blobs, 1);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_watch_folder_stability_and_ingestion() {
        let base = std::env::temp_dir().join(format!("fl_watch_{}", Uuid::new_v4()));
        let mut vm = make_test_vm(&base, "default");
        vm.set_password("StrongPass!2026", false).unwrap();
        vm.set_shred_source(true).unwrap();

        let target_vdir = vm.create_virtual_folder("自动归档", None).unwrap();
        let watch_dir = std::env::temp_dir().join(format!("fl_watch_inbox_{}", Uuid::new_v4()));
        fs::create_dir_all(&watch_dir).unwrap();

        // 防循环安全护栏：禁止设为保险箱内部目录
        assert!(vm
            .set_watch_folder_config(true, Some(vm.vault_dir.to_string_lossy().to_string()), None)
            .is_err());

        let cfg = vm
            .set_watch_folder_config(
                true,
                Some(watch_dir.to_string_lossy().to_string()),
                Some(target_vdir.id.clone()),
            )
            .unwrap();
        assert!(cfg.enabled);
        assert!(cfg.folder_exists);

        fs::write(watch_dir.join(".DS_Store"), b"junk").unwrap();
        fs::write(watch_dir.join("downloading.crdownload"), b"partial").unwrap();
        let report_file = watch_dir.join("confidential_report.txt");
        fs::write(&report_file, b"WATCH_FOLDER_SECRET_TEXT").unwrap();

        // 第一次后台扫描：暂缓（等待稳定确认），并跳过临时下载后缀与隐藏文件
        let s1 = vm.scan_watch_folder(false).unwrap();
        assert_eq!(s1.imported_count, 0);
        assert_eq!(s1.skipped_unstable, 1);
        assert_eq!(s1.skipped_ignored, 2);
        assert!(report_file.exists());

        // 若文件在两次扫描之间仍在持续写入（大小改变），继续延后
        fs::write(&report_file, b"WATCH_FOLDER_SECRET_TEXT_GROWN").unwrap();
        let s2 = vm.scan_watch_folder(false).unwrap();
        assert_eq!(s2.imported_count, 0);
        assert_eq!(s2.skipped_unstable, 1);

        // 下一次扫描（大小与 mtime 未变化）：正式加密导入目标文件夹并清理投递箱原文件
        let s3 = vm.scan_watch_folder(false).unwrap();
        assert_eq!(s3.imported_count, 1);
        assert_eq!(s3.imported_names, vec!["confidential_report.txt"]);
        assert!(!report_file.exists());
        assert!(watch_dir.join("downloading.crdownload").exists());

        let imported = vm
            .entries
            .iter()
            .find(|e| e.name == "confidential_report.txt")
            .unwrap();
        assert_eq!(
            imported.parent_id.as_deref(),
            Some(target_vdir.id.as_str())
        );
        let mk = **vm.master_key.as_ref().unwrap();
        let plain =
            crypto::decrypt_file_to_bytes(&vm.data_dir.join(&imported.cipher_path), &mk).unwrap();
        assert_eq!(plain, b"WATCH_FOLDER_SECRET_TEXT_GROWN");

        let _ = fs::remove_dir_all(&watch_dir);
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_starred_recents_memo_and_batch_rename() {
        let base = std::env::temp_dir().join(format!("fl_meta_ops_{}", Uuid::new_v4()));
        let mut vm = make_test_vm(&base, "default");
        vm.set_password("StrongPass!2026", false).unwrap();

        let f1 = vm.save_note(None, "A_old", "content one").unwrap();
        let f2 = vm.save_note(None, "B_old", "content two").unwrap();

        let starred = vm.set_entries_starred(&[f1.id.clone()], true).unwrap();
        assert_eq!(starred.len(), 1);
        assert!(starred[0].is_starred);

        vm.record_entry_access(&f2.id);
        let f2_refreshed = vm.entries.iter().find(|e| e.id == f2.id).unwrap();
        assert!(f2_refreshed.last_accessed_at.is_some());

        let memo_updated = vm
            .set_entry_memo(&f1.id, Some("报销原件，已通过审批".into()))
            .unwrap();
        assert_eq!(memo_updated.memo.as_deref(), Some("报销原件，已通过审批"));

        let renamed = vm
            .batch_rename_entries(
                &[f1.id.clone(), f2.id.clone()],
                "template",
                "发票_",
                "_归档",
                "",
                "",
                1,
                3,
                "keep",
            )
            .unwrap();
        assert_eq!(renamed[0].name, "发票_001_归档.note");
        assert_eq!(renamed[1].name, "发票_002_归档.note");

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_archive_preview_and_member_extract() {
        let base = std::env::temp_dir().join(format!("fl_zip_prev_{}", Uuid::new_v4()));
        let mut vm = make_test_vm(&base, "default");
        vm.set_password("StrongPass!2026", false).unwrap();
        vm.set_shred_source(true).unwrap();

        let zip_path = base.join("bundle.zip");
        {
            let f = fs::File::create(&zip_path).unwrap();
            let mut zw = zip::ZipWriter::new(f);
            let opts: zip::write::SimpleFileOptions = zip::write::SimpleFileOptions::default();
            zw.start_file("sub/contract.txt", opts).unwrap();
            zw.write_all(b"INNER_CONTRACT_VALUE").unwrap();
            zw.finish().unwrap();
        }

        let added = vm
            .add_files(vec![zip_path.to_string_lossy().to_string()])
            .unwrap();
        let prev = vm.read_entry_preview(&added[0].id).unwrap();
        assert_eq!(prev.kind, "archive");
        let list = prev.archive_entries.unwrap();
        assert!(list.iter().any(|e| e.path == "sub/contract.txt"));

        let out_member = base.join("extracted_contract.txt");
        vm.extract_archive_member_to_path(
            &added[0].id,
            "sub/contract.txt",
            &out_member.to_string_lossy(),
        )
        .unwrap();
        assert_eq!(fs::read(&out_member).unwrap(), b"INNER_CONTRACT_VALUE");

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_entry_revisions_snapshot_restore_and_audit() {
        let base = std::env::temp_dir().join(format!("fl_revs_{}", Uuid::new_v4()));
        let mut vm = make_test_vm(&base, "default");
        vm.set_password("StrongPass!2026", false).unwrap();

        let note = vm.save_note(None, "周报", "Version 1 Body").unwrap();
        let _ = vm
            .save_note(Some(note.id.clone()), "周报", "Version 2 Mistake")
            .unwrap();

        let revs = vm.list_entry_revisions(&note.id).unwrap();
        assert_eq!(revs.len(), 1);

        let health = vm.audit_vault_integrity().unwrap();
        assert!(health.orphan_files.is_empty());

        let restored = vm
            .restore_entry_revision(&note.id, &revs[0].rev_id)
            .unwrap();
        assert_eq!(vm.read_note(&restored.id).unwrap(), "Version 1 Body");
        assert_eq!(restored.revisions.len(), 2);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_fulltext_search_index_and_clipboard_import() {
        let base = std::env::temp_dir().join(format!("fl_search_clip_{}", Uuid::new_v4()));
        let mut vm = make_test_vm(&base, "default");
        vm.set_password("StrongPass!2026", false).unwrap();

        let imported = vm
            .import_clipboard_payload(None, Some("招商银行尾号 8899 账户凭证".into()), None)
            .unwrap();
        assert_eq!(imported.kind, "note");
        assert!(imported
            .entry
            .indexed_text
            .as_deref()
            .unwrap_or("")
            .contains("招商银行"));

        let mut legacy = vm.save_note(None, "历史合同", "2027 采购协议甲方签名").unwrap();
        vm.entries
            .iter_mut()
            .find(|e| e.id == legacy.id)
            .unwrap()
            .indexed_text = None;
        let idx_res = vm.rebuild_search_index().unwrap();
        assert_eq!(idx_res.updated, 1);
        legacy = vm.entries.iter().find(|e| e.id == legacy.id).unwrap().clone();
        assert!(legacy.indexed_text.unwrap().contains("采购协议"));

        let _ = fs::remove_dir_all(&base);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn test_watermark_and_pdf_export_pipeline() {
        let base = std::env::temp_dir().join(format!("fl_wm_pdf_{}", Uuid::new_v4()));
        let mut vm = make_test_vm(&base, "default");
        vm.set_password("StrongPass!2026", false).unwrap();
        vm.set_shred_source(true).unwrap();

        let mut bmp = Vec::new();
        bmp.extend_from_slice(b"BM");
        let row_stride = 160 * 3;
        let file_size: u32 = 54 + (row_stride * 100) as u32;
        bmp.extend_from_slice(&file_size.to_le_bytes());
        bmp.extend_from_slice(&0u32.to_le_bytes());
        bmp.extend_from_slice(&54u32.to_le_bytes());
        bmp.extend_from_slice(&40u32.to_le_bytes());
        bmp.extend_from_slice(&160i32.to_le_bytes());
        bmp.extend_from_slice(&100i32.to_le_bytes());
        bmp.extend_from_slice(&1u16.to_le_bytes());
        bmp.extend_from_slice(&24u16.to_le_bytes());
        bmp.extend_from_slice(&0u32.to_le_bytes());
        bmp.extend_from_slice(&((row_stride * 100) as u32).to_le_bytes());
        bmp.extend_from_slice(&[0u8; 16]);
        bmp.extend(std::iter::repeat(250u8).take(row_stride * 100));

        let img1 = base.join("id_front.bmp");
        let img2 = base.join("id_back.bmp");
        fs::write(&img1, &bmp).unwrap();
        fs::write(&img2, &bmp).unwrap();
        let added = vm
            .add_files(vec![
                img1.to_string_lossy().to_string(),
                img2.to_string_lossy().to_string(),
            ])
            .unwrap();

        let wm_out = base.join("watermarked.jpg");
        vm.export_image_with_watermark(
            &added[0].id,
            &wm_out.to_string_lossy(),
            "仅供办理入职使用",
            "crimson",
            0.35,
            true,
        )
        .unwrap();
        assert!(fs::read(&wm_out).unwrap().starts_with(&[0xFF, 0xD8]));

        let pdf_out = base.join("id_merged.pdf");
        vm.export_images_as_pdf(
            &[added[0].id.clone(), added[1].id.clone()],
            &pdf_out.to_string_lossy(),
            Some("仅限办理租房".into()),
            "slate",
            0.3,
            true,
            true,
        )
        .unwrap();
        assert!(fs::read(&pdf_out).unwrap().starts_with(b"%PDF-1.4"));

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_csv_password_import_and_clipboard_export() {
        let base = std::env::temp_dir().join(format!("fl_csv_clip_{}", Uuid::new_v4()));
        let mut vm = make_test_vm(&base, "default");
        vm.set_password("StrongPass!2026", false).unwrap();
        vm.set_shred_source(true).unwrap();

        let csv_path = base.join("chrome_passwords.csv");
        fs::write(
            &csv_path,
            "\u{FEFF}name,url,username,password,note\nGitHub,https://github.com,alice@dev.io,Gh#2027!,\"line1\n\"\"quoted\"\"\"\nBank,https://bank.local,bob,Bank#9988,主卡\n",
        )
        .unwrap();

        let res = vm
            .import_passwords_csv(&csv_path.to_string_lossy(), None, true)
            .unwrap();
        assert_eq!(res.imported_count, 2);
        assert!(!csv_path.exists(), "导入并启用 shred_source 后应物理粉碎明文 CSV");

        let gh = vm.entries.iter().find(|e| e.name == "GitHub.note").unwrap().clone();
        assert!(gh.tags.contains(&"密码导入".to_string()));
        assert!(gh.indexed_text.as_deref().unwrap_or("").contains("alice@dev.io"));

        let payload = vm
            .copy_entry_to_clipboard_payload(&gh.id, None, None)
            .unwrap();
        assert_eq!(payload.kind, "text");
        assert!(payload.text.unwrap().contains("Gh#2027!"));

        let _ = fs::remove_dir_all(&base);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn test_similar_image_dhash_and_redaction_export() {
        let base = std::env::temp_dir().join(format!("fl_dhash_red_{}", Uuid::new_v4()));
        let mut vm = make_test_vm(&base, "default");
        vm.set_password("StrongPass!2026", false).unwrap();
        vm.set_shred_source(true).unwrap();

        let w = 64usize;
        let h = 40usize;
        let mut bmp = Vec::new();
        bmp.extend_from_slice(b"BM");
        let file_size: u32 = 54 + (w * 3 * h) as u32;
        bmp.extend_from_slice(&file_size.to_le_bytes());
        bmp.extend_from_slice(&0u32.to_le_bytes());
        bmp.extend_from_slice(&54u32.to_le_bytes());
        bmp.extend_from_slice(&40u32.to_le_bytes());
        bmp.extend_from_slice(&(w as i32).to_le_bytes());
        bmp.extend_from_slice(&(h as i32).to_le_bytes());
        bmp.extend_from_slice(&1u16.to_le_bytes());
        bmp.extend_from_slice(&24u16.to_le_bytes());
        bmp.extend_from_slice(&0u32.to_le_bytes());
        bmp.extend_from_slice(&((w * 3 * h) as u32).to_le_bytes());
        bmp.extend_from_slice(&[0u8; 16]);
        for row in 0..h {
            for col in 0..w {
                bmp.extend_from_slice(&[((row * 4 + col) % 255) as u8, 80, (col * 3) as u8]);
            }
        }
        let jpeg = media::transcode_image_to_jpeg(&bmp, 200).unwrap();
        let p_bmp = base.join("shot_orig.bmp");
        let p_jpg = base.join("shot_compressed.jpg");
        fs::write(&p_bmp, &bmp).unwrap();
        fs::write(&p_jpg, &jpeg).unwrap();

        let added = vm
            .add_files(vec![
                p_bmp.to_string_lossy().to_string(),
                p_jpg.to_string_lossy().to_string(),
            ])
            .unwrap();
        let analysis = vm.analyze_vault_storage().unwrap();
        assert!(
            !analysis.similar_image_groups.is_empty(),
            "BMP 与重压缩 JPEG 视觉相似应被感知哈希 dHash 聚类"
        );

        let red_out = base.join("redacted.jpg");
        vm.export_redacted_image(
            &added[0].id,
            &red_out.to_string_lossy(),
            &[RedactRect { x: 0.1, y: 0.1, w: 0.4, h: 0.4 }],
            "mosaic",
        )
        .unwrap();
        assert!(fs::read(&red_out).unwrap().starts_with(&[0xFF, 0xD8]));

        let clip_img = vm
            .copy_entry_to_clipboard_payload(
                &added[0].id,
                Some(&[RedactRect { x: 0.0, y: 0.0, w: 0.5, h: 0.5 }]),
                Some("solid"),
            )
            .unwrap();
        assert_eq!(clip_img.kind, "image");
        assert!(clip_img.image_bytes.unwrap().starts_with(&[0xFF, 0xD8]));

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_totp_password_audit_reminders_shamir_html_and_autobackup() {
        let base = std::env::temp_dir().join(format!("fl_suite_v4_{}", Uuid::new_v4()));
        let mut vm = make_test_vm(&base, "default");
        vm.set_password("StrongMaster#2027", false).unwrap();

        // 1. 账号卡片（含 TOTP 与相同弱口令复用）
        let card1 = serde_json::json!({
            "__fl_card_v1": true,
            "template": "account",
            "fields": [
                { "label": "网站/应用", "value": "GitHub", "secret": false },
                { "label": "账号", "value": "alice@example.com", "secret": false },
                { "label": "登录密码", "value": "123456", "secret": true },
                { "label": "TOTP 密钥", "value": "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", "secret": true }
            ]
        });
        let card2 = serde_json::json!({
            "__fl_card_v1": true,
            "template": "account",
            "fields": [
                { "label": "网站/应用", "value": "GitLab", "secret": false },
                { "label": "登录密码", "value": "123456", "secret": true }
            ]
        });
        let n1 = vm
            .save_note(None, "GitHub账号", &serde_json::to_string(&card1).unwrap())
            .unwrap();
        let _n2 = vm
            .save_note(None, "GitLab账号", &serde_json::to_string(&card2).unwrap())
            .unwrap();

        // Quick Access 列表不泄漏敏感密码明文，且支持直接计算与复制 TOTP 动态码
        let qa_list = vm.quick_access_cards().unwrap();
        assert_eq!(qa_list.len(), 2);
        let gh_qa = qa_list.iter().find(|c| c.id == n1.id).unwrap();
        assert!(gh_qa.fields.iter().any(|f| f.secret && f.preview == "••••••••"));
        let totp_field = gh_qa.fields.iter().find(|f| f.is_totp).unwrap();
        let totp_res = vm.compute_entry_totp(&n1.id, totp_field.index, Some(59)).unwrap();
        assert_eq!(totp_res.code, "287082");

        let (clip_lbl, clip_payload) = vm
            .copy_quick_access_field_payload(&n1.id, totp_field.index)
            .unwrap();
        assert!(clip_lbl.contains("动态验证码"));
        assert_eq!(clip_payload.text.unwrap().len(), 6);

        // 离线密码健康审计应检出弱口令与复用
        let health = vm.audit_password_health().unwrap();
        assert_eq!(health.scanned_cards, 2);
        assert_eq!(health.weak_count, 2);
        assert_eq!(health.reused_groups, 1);

        // 2. 非破坏性到期续期提醒
        let remind_ts = Utc::now().timestamp_millis() + 7 * 86_400 * 1000;
        let updated = vm
            .set_entry_reminder(&n1.id, Some(remind_ts), Some(15), Some("续签令牌".into()))
            .unwrap();
        assert_eq!(updated.remind_at, Some(remind_ts));
        assert_eq!(updated.remind_days_before, Some(15));
        assert_eq!(vm.purge_expired_entries().unwrap().len(), 0);

        // 3. 自解密单文件 HTML 分享包导出
        let out_html = base.join("portable_share.html");
        vm.export_self_decrypting_html(
            std::slice::from_ref(&n1.id),
            "GitHub交接包",
            "SharePass999",
            &out_html.to_string_lossy(),
        )
        .unwrap();
        let html_str = fs::read_to_string(&out_html).unwrap();
        assert!(html_str.contains("fl-payload"));

        // 4. 自动增量备份调度
        let bk_dir = base.join("auto_bk");
        fs::create_dir_all(&bk_dir).unwrap();
        vm.set_backup_config(Some(bk_dir.to_string_lossy().to_string()), true).unwrap();
        let bk_res = vm.maybe_run_auto_backup(0).unwrap();
        assert!(bk_res.is_some());

        // 5. Shamir 2-of-3 恢复分片生成 + 使用分片重置主密码
        let shards_res = vm.generate_recovery_shards(2, 3).unwrap();
        assert_eq!(shards_res.threshold, 2);
        assert_eq!(shards_res.shards.len(), 3);

        vm.lock();
        let new_rec = vm
            .recover_password_with_shards(
                vec![shards_res.shards[0].clone(), shards_res.shards[2].clone()],
                "NewShamirPass!2027",
            )
            .unwrap();
        assert!(!new_rec.is_empty());
        assert!(vm.is_unlocked);
        vm.lock();
        assert!(vm.unlock("NewShamirPass!2027", false).is_ok());

        let _ = fs::remove_dir_all(&base);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn test_pdf_watermark_and_id_card_a4_collage_vault() {
        let base = std::env::temp_dir().join(format!("fl_pdf_a4_{}", Uuid::new_v4()));
        let mut vm = make_test_vm(&base, "default");
        vm.set_password("StrongPass!2027", false).unwrap();

        let w = 80usize;
        let h = 50usize;
        let mut bmp = Vec::new();
        bmp.extend_from_slice(b"BM");
        let file_size: u32 = 54 + (w * 3 * h) as u32;
        bmp.extend_from_slice(&file_size.to_le_bytes());
        bmp.extend_from_slice(&0u32.to_le_bytes());
        bmp.extend_from_slice(&54u32.to_le_bytes());
        bmp.extend_from_slice(&40u32.to_le_bytes());
        bmp.extend_from_slice(&(w as i32).to_le_bytes());
        bmp.extend_from_slice(&(h as i32).to_le_bytes());
        bmp.extend_from_slice(&1u16.to_le_bytes());
        bmp.extend_from_slice(&24u16.to_le_bytes());
        bmp.extend_from_slice(&0u32.to_le_bytes());
        bmp.extend_from_slice(&((w * 3 * h) as u32).to_le_bytes());
        bmp.extend_from_slice(&[0u8; 16]);
        bmp.resize(file_size as usize, 210u8);

        let p1 = base.join("id_front.bmp");
        let p2 = base.join("id_back.bmp");
        fs::write(&p1, &bmp).unwrap();
        fs::write(&p2, &bmp).unwrap();
        let added = vm
            .add_files(vec![
                p1.to_string_lossy().to_string(),
                p2.to_string_lossy().to_string(),
            ])
            .unwrap();

        let out_a4_pdf = base.join("id_a4.pdf");
        vm.export_id_card_a4_collage(
            &[added[0].id.clone(), added[1].id.clone()],
            &out_a4_pdf.to_string_lossy(),
            Some("仅供入职办理".into()),
            "crimson",
            0.35,
            true,
            "pdf",
            Some("gray".into()),
            Some("PdfSecret#9".into()),
        )
        .unwrap();
        let a4_bytes = fs::read(&out_a4_pdf).unwrap();
        assert!(a4_bytes.starts_with(b"%PDF-1."));
        assert_eq!(media::get_pdf_page_count(&a4_bytes).unwrap(), 1);

        // 将无密码的证件 PDF 入库后再测 PDF 栅格化防篡改水印与拆分导出
        let out_a4_plain = base.join("id_a4_plain.pdf");
        vm.export_id_card_a4_collage(
            &[added[0].id.clone(), added[1].id.clone()],
            &out_a4_plain.to_string_lossy(),
            None,
            "crimson",
            0.35,
            false,
            "pdf",
            None,
            None,
        )
        .unwrap();
        let added_pdf = vm
            .add_files(vec![out_a4_plain.to_string_lossy().to_string()])
            .unwrap();
        let out_wm_pdf = base.join("contract_wm.pdf");
        vm.export_pdf_with_watermark(
            &added_pdf[0].id,
            &out_wm_pdf.to_string_lossy(),
            "严禁复制扩散",
            "slate",
            0.30,
            true,
            None,
        )
        .unwrap();
        assert!(fs::read(&out_wm_pdf).unwrap().starts_with(b"%PDF-1.4"));

        // 测试混合 PDF + 图片合订导出与页码提取
        let mixed_out = base.join("mixed_binder.pdf");
        vm.export_mixed_binder_pdf(
            &[added_pdf[0].id.clone(), added[0].id.clone()],
            &mixed_out.to_string_lossy(),
            None,
            "slate",
            0.25,
            false,
            None,
        )
        .unwrap();
        assert_eq!(
            media::get_pdf_page_count(&fs::read(&mixed_out).unwrap()).unwrap(),
            2
        );
        let added_mixed = vm
            .add_files(vec![mixed_out.to_string_lossy().to_string()])
            .unwrap();
        assert_eq!(vm.get_pdf_page_count(&added_mixed[0].id).unwrap(), 2);
        let split_out = base.join("split_page2.pdf");
        vm.export_pdf_page_range(
            &added_mixed[0].id,
            &split_out.to_string_lossy(),
            "2",
            Some("仅第2页".into()),
            "crimson",
            0.25,
            false,
            Some("Split#123".into()),
        )
        .unwrap();
        assert_eq!(
            media::get_pdf_page_count(&fs::read(&split_out).unwrap()).unwrap(),
            1
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_session_pin_temp_filter_auto_tag_and_qr() {
        let base = tmp_base("pin_tag_qr");
        let mut vm = make_test_vm(&base, "default");
        vm.set_password("StrongMaster#2026", false).unwrap();

        // 1) 会话快捷数字 PIN：纯内存、3 次错误自动销毁
        assert!(!vm.has_session_pin());
        assert!(vm.set_session_pin("12a").is_err());
        vm.set_session_pin("258963").unwrap();
        assert!(vm.has_session_pin());
        vm.lock();
        assert!(vm.has_session_pin());

        assert!(vm.unlock_with_pin("111111").is_err());
        assert!(vm.has_session_pin());
        assert!(vm.unlock_with_pin("222222").is_err());
        assert!(vm.has_session_pin());
        let err3 = vm.unlock_with_pin("333333").unwrap_err();
        assert!(err3.contains("清除"));
        assert!(!vm.has_session_pin());

        // 用主密码解锁后再设一次 PIN，测正确解锁与扫描增强/QR/临时锁文件过滤
        vm.unlock("StrongMaster#2026", false).unwrap();
        vm.set_session_pin("135790").unwrap();
        vm.lock();
        assert!(vm.unlock_with_pin("135790").is_ok());
        assert!(vm.is_unlocked);

        // 2) Office 临时锁文件过滤 + 智能自动标签
        let drop_dir = base.join("drop_inbox");
        fs::create_dir_all(&drop_dir).unwrap();
        fs::write(drop_dir.join("~$临时锁文件.docx"), b"lock").unwrap();
        fs::write(drop_dir.join(".~个人简历.docx"), b"wps-lock").unwrap();
        fs::write(drop_dir.join("cache.tmp"), b"tmp").unwrap();
        fs::write(drop_dir.join("租房合同.txt"), "合同甲方乙方面积".as_bytes()).unwrap();
        fs::write(drop_dir.join("招商银行卡账单.txt"), "本期账单汇总".as_bytes()).unwrap();
        let added = vm
            .add_files_in_folder_with_progress(
                vec![drop_dir.to_string_lossy().to_string()],
                None,
                true,
                |_| {},
            )
            .unwrap();
        // 仅导入了虚拟目录 + 2 个真实文件，3 个临时锁文件全被过滤
        assert!(added.iter().all(|e| !e.name.starts_with("~$") && !e.name.starts_with(".~") && !e.name.ends_with(".tmp")));
        let contract = vm.entries.iter().find(|e| e.name == "租房合同.txt").unwrap();
        assert!(contract.tags.contains(&"合同".to_string()));
        let bank = vm.entries.iter().find(|e| e.name == "招商银行卡账单.txt").unwrap();
        assert!(bank.tags.contains(&"财务".to_string()));

        // 手动新建未打标便签再调用 auto_tag_vault_entries 整理存量条目
        let note = vm.save_note(None, "我的护照信息", "电子护照号 E123456").unwrap();
        assert!(note.tags.is_empty());
        let tag_res = vm.auto_tag_vault_entries(None).unwrap();
        assert!(tag_res.updated_count >= 1);
        let note_after = vm.entries.iter().find(|e| e.id == note.id).unwrap();
        assert!(note_after.tags.contains(&"证件".to_string()));

        // 3) 离线二维码生成 -> 入库 -> 离线二维码识别闭环
        let qr_data_url = vm.generate_entry_qr_code(Some(note.id.clone()), None).unwrap();
        assert!(qr_data_url.starts_with("data:image/png;base64,"));
        let b64_part = qr_data_url.strip_prefix("data:image/png;base64,").unwrap();
        let qr_png = STANDARD.decode(b64_part).unwrap();
        let qr_path = base.join("note_qr.png");
        fs::write(&qr_path, &qr_png).unwrap();
        let imported_qr = vm
            .add_files(vec![qr_path.to_string_lossy().to_string()])
            .unwrap();
        let detected = vm.detect_entry_qr_codes(&imported_qr[0].id).unwrap();
        assert!(detected.iter().any(|s| s.contains("E123456")));

        // 4) 扫描件清晰增强预览与导出
        let preview_bw = vm.preview_enhanced_scan_image(&imported_qr[0].id, "bw").unwrap();
        assert!(preview_bw.starts_with("data:image/jpeg;base64,"));
        let enhanced_out = base.join("scan_bw.jpg");
        vm.export_enhanced_scan_image(
            &imported_qr[0].id,
            &enhanced_out.to_string_lossy(),
            "bw",
            None,
            "slate",
            0.3,
            false,
        )
        .unwrap();
        assert!(fs::metadata(&enhanced_out).unwrap().len() > 200);

        let _ = fs::remove_dir_all(&base);
    }
}

#[cfg(test)]
impl VaultManager {
    pub fn new_with_base_for_test(base: &Path, vault_id: &str) -> Self {
        tests::make_test_vm(base, vault_id)
    }
}
