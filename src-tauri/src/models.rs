use serde::{Deserialize, Serialize};

/// 保险箱中的一个条目（解密后给前端使用的明文元数据）。
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct VaultEntry {
    pub id: String,
    pub name: String,
    pub size: u64,
    /// unix timestamp (milliseconds)
    pub added_at: i64,
    /// "file" | "folder" | "note" | "vdir"
    pub kind: String,
    pub original_path: Option<String>,
    /// 密文文件相对路径（位于 data_dir 下）
    pub cipher_path: String,
    /// 所属库内虚拟目录 ID（None 表示位于根目录）
    #[serde(default)]
    pub parent_id: Option<String>,
    /// 是否处于回收站中（软删除）
    #[serde(default)]
    pub is_deleted: bool,
    /// 移入回收站的时间戳（unix ms）
    #[serde(default)]
    pub deleted_at: Option<i64>,
    /// 自定义标签列表
    #[serde(default)]
    pub tags: Vec<String>,
    /// 定时自毁过期时间戳（unix ms），None 表示永久有效
    #[serde(default)]
    pub expires_at: Option<i64>,
    /// 独立加密缩略图相对路径（位于 data_dir 下，仅图片条目可选生成）
    #[serde(default)]
    pub thumb_path: Option<String>,
    /// 明文内容 SHA-256 十六进制指纹（随加密索引一起保存，用于快速重复内容检测）
    #[serde(default)]
    pub content_hash: Option<String>,
    /// 是否星标收藏（置顶快速直达）
    #[serde(default)]
    pub is_starred: bool,
    /// 最近一次查看 / 预览 / 打开 / 导出时间戳（unix ms）
    #[serde(default)]
    pub last_accessed_at: Option<i64>,
    /// 条目自定义备注说明（支持文件、文件夹与便签）
    #[serde(default)]
    pub memo: Option<String>,
    /// 本地离线提取的可检索正文与 OCR 文本摘要（随 index.enc 一起 AES-GCM 加密存盘）
    #[serde(default)]
    pub indexed_text: Option<String>,
    /// 轻量版本历史快照（最近修改前的加密副本列表）
    #[serde(default)]
    pub revisions: Vec<EntryRevision>,
    /// 图片感知哈希（64位 dHash，用于识别重压缩或不同分辨率的视觉相似图片）
    #[serde(default)]
    pub image_dhash: Option<u64>,
    /// 非破坏性证件/合同到期续期提醒时间戳（unix ms，仅提醒绝不删除）
    #[serde(default)]
    pub remind_at: Option<i64>,
    /// 提前多少天开始提醒（默认 30 天）
    #[serde(default)]
    pub remind_days_before: Option<u32>,
    /// 提醒事项备注（例如“身份证到期换证”）
    #[serde(default)]
    pub remind_note: Option<String>,
}

/// 条目版本历史快照元数据
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct EntryRevision {
    pub rev_id: String,
    pub cipher_path: String,
    pub size: u64,
    pub saved_at: i64,
    #[serde(default)]
    pub note: Option<String>,
}

/// 落盘的 keyring：保存用「密码」和「恢复码」分别包装后的主密钥。
/// password 派生使用 vault 目录下 salt.bin 的盐值；
/// recovery 派生使用本结构中的 recovery_salt，使两种包装互不相关。
#[derive(Serialize, Deserialize, Clone)]
pub struct Keyring {
    pub version: u32,
    pub password_wrap: Vec<u8>,
    pub recovery_salt: Vec<u8>,
    pub recovery_wrap: Vec<u8>,
    /// password_wrap 的 PBKDF2 迭代次数。缺失表示旧版固定 600,000 次。
    #[serde(default)]
    pub iterations: Option<u32>,
    /// recovery_wrap 的 PBKDF2 迭代次数。缺失表示与 `iterations` 相同。
    /// 单独记录是因为恢复码包装无法在未知恢复码时随密码包装一起升级。
    #[serde(default)]
    pub recovery_iterations: Option<u32>,
    /// KDF 算法类型："pbkdf2"（默认旧版）或 "argon2id"
    #[serde(default)]
    pub kdf_type: Option<String>,
    /// Argon2id 内存占用（KiB），例如 65536（64MB）
    #[serde(default)]
    pub memory_kib: Option<u32>,
    /// Argon2id 并行度（lanes/threads）
    #[serde(default)]
    pub parallelism: Option<u32>,
    /// 恢复码包装使用的 KDF 算法类型
    #[serde(default)]
    pub recovery_kdf_type: Option<String>,
    /// 恢复码包装的 Argon2id 内存占用（KiB）
    #[serde(default)]
    pub recovery_memory_kib: Option<u32>,
    /// 恢复码包装的 Argon2id 并行度
    #[serde(default)]
    pub recovery_parallelism: Option<u32>,
    /// 设备密钥包装的主密钥（AES-256-GCM 密文）。当开启“记住密码”时写入，密钥保存在系统钥匙串中。
    /// 避免在系统钥匙串中直接存放用户明文主密码。
    #[serde(default)]
    pub device_wrap: Option<Vec<u8>>,
    /// 胁迫密码包装的伪装空间主密钥（AES-256-GCM 密文）
    #[serde(default)]
    pub duress_wrap: Option<Vec<u8>>,
    /// 胁迫密码派生密钥使用的独立随机盐值
    #[serde(default)]
    pub duress_salt: Option<Vec<u8>>,
    /// 胁迫密钥 Argon2id 参数
    #[serde(default)]
    pub duress_memory_kib: Option<u32>,
    #[serde(default)]
    pub duress_iterations: Option<u32>,
    #[serde(default)]
    pub duress_parallelism: Option<u32>,
}

/// 索引加密落盘格式：nonce + ciphertext。
/// 整个 entries JSON 使用 master_key 做 AES-GCM 加密。
#[derive(Serialize, Deserialize)]
pub struct EncryptedIndexBlob {
    pub nonce: Vec<u8>,
    pub ciphertext: Vec<u8>,
}

/// 本地应用配置（auto-lock 时长、当前激活保险箱等）。
#[derive(Serialize, Deserialize, Default)]
pub struct AppConfig {
    #[serde(default)]
    pub auto_lock_minutes: Option<u64>,
    #[serde(default)]
    pub current_vault_id: Option<String>,
    /// 导入文件后是否安全粉碎原文件（而非移入系统废纸篓保留明文）
    #[serde(default)]
    pub shred_source_after_import: Option<bool>,
    /// 窗口防截屏/防录屏遮罩保护（防止屏幕共享、录屏软件截获敏感窗口）
    #[serde(default)]
    pub privacy_screen_protection: Option<bool>,
    /// 是否启用 Touch ID / 生物识别快速解锁
    #[serde(default)]
    pub biometrics_enabled: Option<bool>,
    /// 回收站自动物理粉碎保留天数（0 表示关闭自动清理，默认 30 天）
    #[serde(default)]
    pub trash_retention_days: Option<u32>,
    /// 导入照片时是否自动剥离 EXIF 地理位置/设备隐私元数据
    #[serde(default)]
    pub strip_exif_on_import: Option<bool>,
    /// 零知识增量备份目标目录路径（支持外接磁盘 / 同步盘文件夹）
    #[serde(default)]
    pub backup_target_dir: Option<String>,
    /// 解锁态数据变更时是否静默自动增量备份（仅在已配置备份目录时生效）
    #[serde(default)]
    pub auto_backup_enabled: Option<bool>,
    /// 最近一次零知识备份完成时间（unix ms）
    #[serde(default)]
    pub last_backup_at: Option<i64>,
    /// 安全投递箱（热文件夹）监控路径
    #[serde(default)]
    pub watch_folder_path: Option<String>,
    /// 是否启用安全投递箱后台自动加密导入
    #[serde(default)]
    pub watch_folder_enabled: Option<bool>,
    /// 安全投递箱导入后的目标虚拟文件夹 ID（None 表示根目录）
    #[serde(default)]
    pub watch_folder_target_folder_id: Option<String>,
    /// 安全投递箱最近一次完成扫描导入的时间（unix ms）
    #[serde(default)]
    pub watch_folder_last_scan_at: Option<i64>,
}

/// 保险箱概况
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct VaultProfile {
    pub id: String,
    pub name: String,
    pub created_at: i64,
}

/// 保险箱状态与元信息
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct VaultInfo {
    pub id: String,
    pub name: String,
    pub exists: bool,
    pub is_unlocked: bool,
    pub has_saved_password: bool,
}

/// 创建新保险箱结果（包含恢复码）
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct CreateVaultResult {
    pub vault: VaultInfo,
    pub recovery_code: String,
}

/// 加密/解密/导出实时进度
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct OperationProgress {
    pub stage: String, // "encrypt" | "decrypt" | "export"
    pub current_file: usize,
    pub total_files: usize,
    pub file_name: String,
    pub processed_bytes: u64,
    pub total_bytes: u64,
    pub percent: f32,
    pub is_finished: bool,
}

/// 内存无痕预览数据（0 字节磁盘写入，避免外部 App 缓存与磁盘残留）
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct EntryPreviewData {
    pub id: String,
    pub name: String,
    /// "image" | "text" | "pdf" | "audio" | "video" | "unsupported"
    pub kind: String,
    pub mime_type: String,
    pub data_base64: Option<String>,
    pub text_content: Option<String>,
    pub size: u64,
    /// 本地回环一次性流式解密预览 URL（用于大视频/音频/PDF 拖拽播放，0 落盘）
    #[serde(default)]
    pub stream_url: Option<String>,
    /// 压缩包（.zip / 文件夹包）只读目录树预览项
    #[serde(default)]
    pub archive_entries: Option<Vec<ZipArchiveEntryInfo>>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct ZipArchiveEntryInfo {
    pub path: String,
    pub name: String,
    pub size: u64,
    pub compressed_size: u64,
    pub is_dir: bool,
    #[serde(default)]
    pub modified: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct OcrReindexResult {
    pub processed: usize,
    pub updated: usize,
    pub skipped: usize,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct ClipboardImportResult {
    pub kind: String,
    pub entry: VaultEntry,
}

/// 完整性体检中的单条异常记录
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct VaultHealthIssue {
    pub issue_type: String, // "missing_blob" | "corrupted_blob" | "missing_thumb"
    pub entry_id: String,
    pub entry_name: String,
    pub detail: String,
}

/// 保险箱数据健康体检报告
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct VaultHealthReport {
    pub checked_at: i64,
    pub total_entries: usize,
    pub healthy_entries: usize,
    pub missing_thumb_count: usize,
    pub issues: Vec<VaultHealthIssue>,
    pub orphan_files: Vec<String>,
    pub orphan_bytes: u64,
}

/// 体检清理结果
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct VaultCleanupResult {
    pub removed_orphans: usize,
    pub reclaimed_bytes: u64,
    pub removed_broken_entries: usize,
    pub rebuilt_thumbs: usize,
}

/// 空间占用分类统计项
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct StorageCategoryStat {
    pub category: String,
    pub count: usize,
    pub bytes: u64,
}

/// 重复内容分组
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct DuplicateGroup {
    pub hash: String,
    pub size: u64,
    pub wasted_bytes: u64,
    pub entries: Vec<VaultEntry>,
}

/// 保险箱空间占用与重复文件分析报告
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct VaultStorageAnalysis {
    pub total_entries: usize,
    pub total_bytes: u64,
    #[serde(default)]
    pub total_disk_bytes: u64,
    pub categories: Vec<StorageCategoryStat>,
    pub top_largest: Vec<VaultEntry>,
    pub duplicate_groups: Vec<DuplicateGroup>,
    pub total_duplicate_wasted_bytes: u64,
    #[serde(default)]
    pub similar_image_groups: Vec<DuplicateGroup>,
}

/// 图片局部打码归一化矩形区域 [0.0..=1.0]
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct RedactRect {
    pub x: f64,
    pub y: f64,
    pub w: f64,
    pub h: f64,
}

/// 浏览器/密码管理器 CSV 批量导入结果
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct CsvImportResult {
    pub imported_count: usize,
    pub skipped_count: usize,
    pub format_detected: String,
}

/// 复制库内文件到系统剪贴板的返回负载
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct ClipboardPayloadData {
    pub kind: String, // "image" | "text"
    pub text: Option<String>,
    pub image_bytes: Option<Vec<u8>>,
}

/// RFC 6238 TOTP 动态验证码结果
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct TotpCodeResult {
    pub code: String,
    pub remaining_secs: u64,
    pub period: u64,
    pub digits: u32,
    #[serde(default)]
    pub issuer: Option<String>,
    #[serde(default)]
    pub account: Option<String>,
}

/// 账号口令安全体检单条风险项
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct PasswordHealthIssue {
    pub entry_id: String,
    pub entry_name: String,
    pub issue_type: String, // "reused" | "weak" | "old"
    pub severity: String,   // "high" | "medium"
    pub detail: String,
}

/// 离线口令卫生安全体检汇总报告
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct PasswordHealthReport {
    pub scanned_cards: usize,
    pub healthy_cards: usize,
    pub weak_count: usize,
    pub reused_groups: usize,
    pub old_count: usize,
    pub issues: Vec<PasswordHealthIssue>,
}

/// 快速取用小窗单字段摘要（敏感字段在 preview 阶段脱敏）
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct QuickAccessField {
    pub index: usize,
    pub label: String,
    pub secret: bool,
    pub preview: String,
    pub is_totp: bool,
}

/// 快速取用卡片/便签条目
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct QuickAccessCard {
    pub id: String,
    pub name: String,
    pub is_starred: bool,
    pub updated_at: i64,
    #[serde(default)]
    pub template: Option<String>,
    pub fields: Vec<QuickAccessField>,
}

/// Shamir 门限恢复分片生成结果
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct ShamirShardsResult {
    pub threshold: u8,
    pub total: u8,
    pub shards: Vec<String>,
}

/// 智能自动分类标签执行结果
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct AutoTagResult {
    pub updated_count: usize,
    pub assigned_tags: usize,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct BackupVerifyResult {
    pub valid: bool,
    pub target_dir: String,
    pub checked_blobs: usize,
    pub ok_blobs: usize,
    pub missing_blobs: usize,
    pub corrupted_blobs: usize,
    pub missing_thumbs: usize,
    pub corrupted_thumbs: usize,
    pub orphan_blobs: usize,
    pub pending_sync_count: usize,
    pub errors: Vec<String>,
    pub verified_at: i64,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct WatchFolderConfigInfo {
    pub enabled: bool,
    pub folder_path: Option<String>,
    pub target_folder_id: Option<String>,
    pub last_scan_at: Option<i64>,
    pub is_duress_mode: bool,
    pub folder_exists: bool,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct WatchFolderScanResult {
    pub scanned_files: usize,
    pub imported_count: usize,
    pub skipped_unstable: usize,
    pub skipped_ignored: usize,
    pub errors: Vec<String>,
    pub imported_names: Vec<String>,
    pub scanned_at: i64,
}

/// 零知识增量备份结果
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct BackupSyncResult {
    pub target_dir: String,
    pub copied_files: usize,
    pub skipped_files: usize,
    pub pruned_files: usize,
    pub synced_bytes: u64,
    pub synced_at: i64,
}

/// 库内加密操作审计日志条目（受 master_key 加密存盘）
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct AuditLogEntry {
    pub id: String,
    pub timestamp: i64,
    /// "unlock" | "unlock_failed" | "recovery" | "duress" | "export" | "password_change" | "health_check" | "backup" | "cross_move"
    pub event: String,
    pub severity: String, // "info" | "warn" | "alert"
    pub detail: String,
}

/// 正在原地编辑的会话信息
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct ActiveEditSession {
    pub entry_id: String,
    pub file_name: String,
    pub opened_at: i64,
    pub last_synced_at: i64,
    pub is_dirty: bool,
}
