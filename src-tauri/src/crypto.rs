use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Nonce,
};
use flate2::{read::DeflateDecoder, write::DeflateEncoder, Compression};
use hmac::{Hmac, Mac};
use pbkdf2::pbkdf2_hmac;
use rand::RngCore;
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;

/// 旧版 keyring 未显式记录 `iterations` 时所使用的迭代次数（历史实现固定为 600,000）。
pub const LEGACY_PBKDF2_ITERATIONS: u32 = 600_000;
/// 当前新建保险箱与密钥升级目标使用的 PBKDF2-HMAC-SHA256 迭代次数。
/// 说明：曾有版本将其降至 100,000（低于 OWASP 建议的 600,000），此处恢复为 600,000；
/// 所有低于该值的旧库会在成功解锁后单向升级，绝不反向降级。
pub const PBKDF2_ITERATIONS: u32 = 600_000;
pub const SALT_LEN: usize = 16;
pub const NONCE_LEN: usize = 12;
pub const KEY_LEN: usize = 32;
pub const MASTER_KEY_LEN: usize = 32;

pub const KDF_TYPE_ARGON2ID: &str = "argon2id";
pub const KDF_TYPE_PBKDF2: &str = "pbkdf2";

/// Argon2id 默认推荐基线（OWASP 密码学基线）：
/// - 内存占用：64 MB (65,536 KiB)
/// - 迭代轮数：3 次
/// - 并行线程：4 个
pub const ARGON2_DEFAULT_MEMORY_KIB: u32 = 64 * 1024;
pub const ARGON2_DEFAULT_ITERATIONS: u32 = 3;
pub const ARGON2_DEFAULT_PARALLELISM: u32 = 4;

/// 用 Argon2id 从密码 + 盐派生 32 字节密钥。
pub fn derive_key_argon2id(
    password: &str,
    salt: &[u8],
    memory_kib: u32,
    iterations: u32,
    parallelism: u32,
) -> Result<[u8; KEY_LEN], String> {
    use argon2::{Algorithm, Argon2, Params, Version};
    let params = Params::new(memory_kib, iterations, parallelism, Some(KEY_LEN))
        .map_err(|e| format!("Argon2 参数配置无效: {e}"))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut out = [0u8; KEY_LEN];
    argon2
        .hash_password_into(password.as_bytes(), salt, &mut out)
        .map_err(|e| format!("Argon2 密钥派生失败: {e}"))?;
    Ok(out)
}

/// 用 Argon2id 从归一化恢复码 + 盐派生 32 字节密钥。
pub fn derive_key_recovery_argon2id(
    code: &str,
    salt: &[u8],
    memory_kib: u32,
    iterations: u32,
    parallelism: u32,
) -> Result<[u8; KEY_LEN], String> {
    let normalized = normalize_recovery_code(code);
    derive_key_argon2id(&normalized, salt, memory_kib, iterations, parallelism)
}

/// 锁定内存范围，防止操作系统将其换出（swap / pagefile）到磁盘。
pub fn lock_memory(ptr: *const u8, len: usize) {
    #[cfg(unix)]
    unsafe {
        let _ = libc::mlock(ptr as *const libc::c_void, len);
    }
    #[cfg(windows)]
    unsafe {
        #[link(name = "kernel32")]
        extern "system" {
            fn VirtualLock(lpAddress: *const std::ffi::c_void, dwSize: usize) -> i32;
        }
        let _ = VirtualLock(ptr as *const std::ffi::c_void, len);
    }
}

/// 解除内存锁定。
pub fn unlock_memory(ptr: *const u8, len: usize) {
    #[cfg(unix)]
    unsafe {
        let _ = libc::munlock(ptr as *const libc::c_void, len);
    }
    #[cfg(windows)]
    unsafe {
        #[link(name = "kernel32")]
        extern "system" {
            fn VirtualUnlock(lpAddress: *const std::ffi::c_void, dwSize: usize) -> i32;
        }
        let _ = VirtualUnlock(ptr as *const std::ffi::c_void, len);
    }
}

/// 受物理内存锁保护的主密钥封装。
/// 初始化时调用 `mlock`（Unix/macOS）或 `VirtualLock`（Windows）防止操作系统 swap 换出到磁盘；
/// Drop 时执行 volatile 安全清零并调用 `munlock` / `VirtualUnlock`。
pub struct ProtectedMasterKey {
    inner: [u8; MASTER_KEY_LEN],
}

impl ProtectedMasterKey {
    pub fn new(key: [u8; MASTER_KEY_LEN]) -> Self {
        lock_memory(key.as_ptr(), key.len());
        Self { inner: key }
    }

    pub fn as_bytes(&self) -> &[u8; MASTER_KEY_LEN] {
        &self.inner
    }
}

impl Clone for ProtectedMasterKey {
    fn clone(&self) -> Self {
        Self::new(self.inner)
    }
}

impl std::ops::Deref for ProtectedMasterKey {
    type Target = [u8; MASTER_KEY_LEN];
    fn deref(&self) -> &Self::Target {
        &self.inner
    }
}

impl std::fmt::Debug for ProtectedMasterKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "ProtectedMasterKey(***)")
    }
}

impl Drop for ProtectedMasterKey {
    fn drop(&mut self) {
        zeroize_slice(&mut self.inner);
        unlock_memory(self.inner.as_ptr(), self.inner.len());
    }
}

/// 用 PBKDF2-HMAC-SHA256 从密码 + 盐派生 32 字节密钥（自定义迭代次数）。
pub fn derive_key_password_with_iter(
    password: &str,
    salt: &[u8],
    iterations: u32,
) -> [u8; KEY_LEN] {
    let mut out = [0u8; KEY_LEN];
    pbkdf2_hmac::<Sha256>(password.as_bytes(), salt, iterations, &mut out);
    out
}

/// 用 PBKDF2-HMAC-SHA256 从密码 + 盐派生 32 字节密钥（默认迭代次数见 [`PBKDF2_ITERATIONS`]）。
pub fn derive_key_password(password: &str, salt: &[u8]) -> [u8; KEY_LEN] {
    derive_key_password_with_iter(password, salt, PBKDF2_ITERATIONS)
}

/// Crockford-Base32 字母表（排除易混字符），共 32 个字符。
/// 0-9, A-Z 中剔除 I, L, O, U，保留 32 个。
const RECOVERY_ALPHABET: &[u8] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// 生成 24 位恢复码（形如 ABCD-EFGH-JKLM-NPQR-STVW-XYZA），15 字节（120 位）熵。
/// 15 字节 = 120 bits，按 5 bits/字符 编码可得 24 个字符，每 4 个字符用 "-" 分隔。
pub fn generate_recovery_code() -> String {
    let mut bytes = [0u8; 15];
    rand::thread_rng().fill_bytes(&mut bytes);

    let mut chars: Vec<char> = Vec::with_capacity(24);
    let mut buffer: u32 = 0;
    let mut bits: u32 = 0;
    for &b in bytes.iter() {
        buffer = (buffer << 8) | (b as u32);
        bits += 8;
        while bits >= 5 {
            let idx = ((buffer >> (bits - 5)) & 0x1F) as usize;
            chars.push(RECOVERY_ALPHABET[idx] as char);
            bits -= 5;
        }
    }
    // 15*8=120 bits, 24*5=120 bits，恰好用完，无剩余。

    let mut out = String::with_capacity(24 + 5);
    for (i, c) in chars.iter().enumerate() {
        if i > 0 && i % 4 == 0 {
            out.push('-');
        }
        out.push(*c);
    }
    out
}

/// 归一化恢复码：去分隔符（含全角横杠与零宽字符）/空白，大写，替换易混字符（O→0, I/L→1, U→V）。
pub fn normalize_recovery_code(input: &str) -> String {
    let mut out = String::with_capacity(24);
    for c in input.chars() {
        match c {
            '-' | '－' | '–' | '—' | '―' | ' ' | '\t' | '\n' | '\r' | '\u{00A0}' | '\u{200B}'
            | '\u{FEFF}' => continue,
            'O' | 'o' => out.push('0'),
            'I' | 'i' | 'L' | 'l' => out.push('1'),
            'U' | 'u' => out.push('V'),
            other => {
                for u in other.to_uppercase() {
                    out.push(u);
                }
            }
        }
    }
    out
}

/// 用归一化后的恢复码派生密钥（使用默认 KDF 参数）。
pub fn derive_key_recovery(code: &str, salt: &[u8]) -> [u8; KEY_LEN] {
    derive_key_recovery_with_iter(code, salt, PBKDF2_ITERATIONS)
}

/// 用归一化后的恢复码派生密钥（显式指定迭代次数，用于兼容旧版本 keyring）。
pub fn derive_key_recovery_with_iter(code: &str, salt: &[u8], iterations: u32) -> [u8; KEY_LEN] {
    let normalized = normalize_recovery_code(code);
    derive_key_password_with_iter(&normalized, salt, iterations)
}

/// AES-256-GCM 加密。返回 nonce(12) || ciphertext || tag(16) 的组合字节。
pub fn encrypt(data: &[u8], key: &[u8; KEY_LEN]) -> Result<Vec<u8>, String> {
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|e| format!("密钥初始化失败: {e}"))?;
    let mut nonce_bytes = [0u8; NONCE_LEN];
    rand::thread_rng().fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from_slice(&nonce_bytes);
    let ciphertext = cipher
        .encrypt(nonce, data)
        .map_err(|e| format!("加密失败: {e}"))?;
    let mut out = Vec::with_capacity(NONCE_LEN + ciphertext.len());
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// AES-256-GCM 解密，输入为 nonce(12) || ciphertext || tag(16)。
pub fn decrypt(data: &[u8], key: &[u8; KEY_LEN]) -> Result<Vec<u8>, String> {
    if data.len() < NONCE_LEN + 16 {
        return Err("密文太短，格式无效".into());
    }
    let (nonce_bytes, ciphertext) = data.split_at(NONCE_LEN);
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|e| format!("密钥初始化失败: {e}"))?;
    let nonce = Nonce::from_slice(nonce_bytes);
    cipher
        .decrypt(nonce, ciphertext)
        .map_err(|_| "解密失败，密钥错误或数据损坏".to_string())
}

/// 生成指定长度的加密安全随机字节。
pub fn random_bytes(len: usize) -> Vec<u8> {
    let mut buf = vec![0u8; len];
    rand::thread_rng().fill_bytes(&mut buf);
    buf
}

type HmacSha256 = Hmac<Sha256>;

/// 计算数据块的 HMAC-SHA256 签名，用于防篡改校验。
pub fn compute_hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(key).expect("HMAC 支持任意长度密钥");
    mac.update(data);
    mac.finalize().into_bytes().into()
}

/// 恒定时间校验 HMAC-SHA256 签名，避免计时侧信道攻击。
pub fn verify_hmac_sha256(key: &[u8], data: &[u8], expected: &[u8; 32]) -> bool {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(key).expect("HMAC 支持任意长度密钥");
    mac.update(data);
    mac.verify_slice(expected).is_ok()
}

/// 安全擦除内存字节，使用 volatile write + 编译器屏障防止被编译器死代码消除优化掉。
pub fn zeroize_slice(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        unsafe {
            std::ptr::write_volatile(b, 0);
        }
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

/// 历史 v1 分块格式魔数：`is_last` 为明文且未参与认证，仅用于兼容读取旧文件。
pub const CHUNK_MAGIC_V1: &[u8; 12] = b"FLCK_CHUNK\x01\x00";
/// 当前 v2 分块格式魔数：每块通过 AAD 绑定块大小、分块序号与结束标记，防止重排与截断，支持 O(1) Range Seek。
pub const CHUNK_MAGIC: &[u8; 12] = b"FLCK_CHUNK\x02\x00";
/// v3 智能压缩分块格式魔数：按块尝试 Deflate 压缩后再加密，并通过 17 字节 AAD 绑定压缩标记与原始长度防篡改/防炸弹。
pub const CHUNK_MAGIC_V3: &[u8; 12] = b"FLCK_CHUNK\x03\x00";
const CHUNK_V3_FLAG_LAST: u8 = 0x01;
const CHUNK_V3_FLAG_COMPRESSED: u8 = 0x02;
const CHUNK_V3_FLAGS_ALLOWED: u8 = CHUNK_V3_FLAG_LAST | CHUNK_V3_FLAG_COMPRESSED;
pub const DEFAULT_CHUNK_SIZE: usize = 2 * 1024 * 1024; // 2MB chunk
/// 允许的最大分块明文长度，用于拒绝恶意头部诱导的超大内存分配。
pub const MAX_CHUNK_SIZE: usize = 8 * 1024 * 1024;

#[derive(Clone, Copy, PartialEq, Eq)]
enum ChunkFormat {
    V1,
    V2,
    V3,
}

/// 根据扩展名判断文件是否适合压缩（跳过图片、音视频与已压缩归档，保证视频 O(1) Range 定位与最高导入性能）。
pub fn should_compress_path(path: &Path) -> bool {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    !matches!(
        ext.as_str(),
        "jpg"
            | "jpeg"
            | "png"
            | "webp"
            | "gif"
            | "heic"
            | "heif"
            | "avif"
            | "mp4"
            | "mov"
            | "mkv"
            | "avi"
            | "webm"
            | "m4v"
            | "mp3"
            | "aac"
            | "m4a"
            | "ogg"
            | "opus"
            | "flac"
            | "zip"
            | "rar"
            | "7z"
            | "gz"
            | "bz2"
            | "xz"
            | "zst"
            | "br"
            | "dmg"
            | "pkg"
            | "apk"
            | "ipa"
            | "woff2"
            | "crx"
            | "vsix"
    )
}

/// 构造 v2 分块 AAD：块大小(4) || 分块序号(8) || 结束标记(1)。
/// 任一字段被篡改（包括重排分块、改写 is_last）都会导致 GCM 认证失败。
fn chunk_aad(chunk_size: u32, chunk_index: u64, is_last: bool) -> [u8; 13] {
    let mut aad = [0u8; 13];
    aad[..4].copy_from_slice(&chunk_size.to_be_bytes());
    aad[4..12].copy_from_slice(&chunk_index.to_be_bytes());
    aad[12] = u8::from(is_last);
    aad
}

/// 构造 v3 压缩分块 AAD：块大小(4) || 分块序号(8) || flags(1) || 原始明文长度(4)。
fn chunk_aad_v3(chunk_size: u32, chunk_index: u64, flags: u8, raw_plain_len: u32) -> [u8; 17] {
    let mut aad = [0u8; 17];
    aad[..4].copy_from_slice(&chunk_size.to_be_bytes());
    aad[4..12].copy_from_slice(&chunk_index.to_be_bytes());
    aad[12] = flags;
    aad[13..17].copy_from_slice(&raw_plain_len.to_be_bytes());
    aad
}

/// 从 16 字节头部解析并校验 v2/v3 分块明文大小。
fn parse_v2_chunk_size(header: &[u8; 16]) -> Result<u32, String> {
    let chunk_size = u32::from_be_bytes(header[12..16].try_into().expect("头部长度固定为 16"));
    if chunk_size == 0 || chunk_size as usize > MAX_CHUNK_SIZE {
        return Err("分块大小头部无效".into());
    }
    Ok(chunk_size)
}

/// 一个尚未解密的分块原始数据。
struct RawChunk {
    nonce_bytes: [u8; NONCE_LEN],
    cipher_buf: Vec<u8>,
    is_last: bool,
    flags: u8,
    raw_plain_len: u32,
}

/// 读取一个分块的原始字段（不解密，因为 AAD 需要用到元信息）。
fn read_chunk_frame<R: Read>(
    reader: &mut R,
    max_chunk_len: usize,
    format: ChunkFormat,
    max_plain_size: u32,
) -> Result<RawChunk, String> {
    let mut len_buf = [0u8; 4];
    reader.read_exact(&mut len_buf).map_err(|e| {
        if e.kind() == std::io::ErrorKind::UnexpectedEof {
            "密文流被截断：缺少结束分块".to_string()
        } else {
            format!("读取分块长度失败: {e}")
        }
    })?;
    let chunk_len = u32::from_be_bytes(len_buf) as usize;
    if chunk_len < NONCE_LEN + 16 {
        return Err("分块密文长度无效".into());
    }
    if chunk_len > max_chunk_len {
        return Err("分块密文长度超出上限".into());
    }

    let mut nonce_bytes = [0u8; NONCE_LEN];
    reader
        .read_exact(&mut nonce_bytes)
        .map_err(|e| format!("读取分块 nonce 失败: {e}"))?;

    let cipher_data_len = chunk_len - NONCE_LEN;
    let mut cipher_buf = vec![0u8; cipher_data_len];
    reader
        .read_exact(&mut cipher_buf)
        .map_err(|e| format!("读取分块密文失败: {e}"))?;

    if format == ChunkFormat::V3 {
        let mut meta = [0u8; 5];
        reader
            .read_exact(&mut meta)
            .map_err(|e| format!("读取 v3 分块标记失败: {e}"))?;
        let flags = meta[0];
        if (flags & !CHUNK_V3_FLAGS_ALLOWED) != 0 {
            return Err("v3 分块标记包含未知位".into());
        }
        let raw_plain_len = u32::from_be_bytes(meta[1..5].try_into().unwrap());
        if raw_plain_len > max_plain_size {
            return Err("v3 分块明文长度超出头部限制".into());
        }
        return Ok(RawChunk {
            nonce_bytes,
            cipher_buf,
            is_last: (flags & CHUNK_V3_FLAG_LAST) != 0,
            flags,
            raw_plain_len,
        });
    }

    let mut is_last_buf = [0u8; 1];
    reader
        .read_exact(&mut is_last_buf)
        .map_err(|e| format!("读取分块标记失败: {e}"))?;
    let is_last = match is_last_buf[0] {
        0 => false,
        1 => true,
        _ => return Err("分块结束标记无效".into()),
    };

    Ok(RawChunk {
        nonce_bytes,
        cipher_buf,
        is_last,
        flags: u8::from(is_last),
        raw_plain_len: 0,
    })
}

/// 认证并解密（必要时再安全解压）一个分块。
fn decrypt_chunk_payload(
    cipher: &Aes256Gcm,
    format: ChunkFormat,
    chunk_size: u32,
    chunk_index: u64,
    chunk: &RawChunk,
) -> Result<Vec<u8>, String> {
    let v2_aad = if format == ChunkFormat::V2 {
        Some(chunk_aad(chunk_size, chunk_index, chunk.is_last))
    } else {
        None
    };
    let v3_aad = if format == ChunkFormat::V3 {
        Some(chunk_aad_v3(
            chunk_size,
            chunk_index,
            chunk.flags,
            chunk.raw_plain_len,
        ))
    } else {
        None
    };
    let aad: &[u8] = if let Some(ref a) = v3_aad {
        a
    } else if let Some(ref a) = v2_aad {
        a
    } else {
        &[]
    };

    let nonce = Nonce::from_slice(&chunk.nonce_bytes);
    let decrypted = cipher
        .decrypt(
            nonce,
            Payload {
                msg: &chunk.cipher_buf,
                aad,
            },
        )
        .map_err(|_| "分块解密失败，密钥错误或数据损坏".to_string())?;

    if format != ChunkFormat::V3 {
        return Ok(decrypted);
    }

    let expected_len = chunk.raw_plain_len as usize;
    if (chunk.flags & CHUNK_V3_FLAG_COMPRESSED) != 0 {
        // 先完成 GCM 认证再执行有界解压，彻底免疫解压炸弹
        let mut out = Vec::with_capacity(expected_len);
        let mut decoder = DeflateDecoder::new(&decrypted[..]).take(expected_len as u64 + 1);
        decoder
            .read_to_end(&mut out)
            .map_err(|e| format!("分块解压失败: {e}"))?;
        if out.len() != expected_len {
            return Err("分块解压后长度与已认证头部不一致".into());
        }
        Ok(out)
    } else {
        if decrypted.len() != expected_len {
            return Err("分块明文长度与已认证头部不一致".into());
        }
        Ok(decrypted)
    }
}

/// 读取结束后确认没有多余尾部数据（防止在合法结束块后追加内容）。
fn ensure_stream_end<R: Read>(reader: &mut R) -> Result<(), String> {
    let mut extra = [0u8; 1];
    match reader.read(&mut extra) {
        Ok(0) => Ok(()),
        Ok(_) => Err("密文尾部存在多余数据".into()),
        Err(e) => Err(format!("读取密文尾部失败: {e}")),
    }
}

/// 根据条件自动选择 v2 或 v3（智能 Deflate 压缩）流式加密写入目标文件。
pub fn encrypt_file_stream_smart_with_progress<F>(
    src: &Path,
    dst: &Path,
    key: &[u8; KEY_LEN],
    compress: bool,
    on_progress: F,
) -> Result<u64, String>
where
    F: FnMut(u64, u64),
{
    if !compress {
        return encrypt_file_stream_with_progress(src, dst, key, on_progress);
    }
    let res = (|| {
        let reader = File::open(src).map_err(|e| format!("打开源文件失败: {e}"))?;
        let total_src_len = reader.metadata().map(|m| m.len()).unwrap_or(0);
        let writer = File::create(dst).map_err(|e| format!("创建目标密文文件失败: {e}"))?;
        encrypt_reader_to_writer_v3(reader, total_src_len, writer, key, on_progress)
    })();
    if res.is_err() {
        let _ = std::fs::remove_file(dst);
    }
    res
}

/// 内存字节智能加密落盘（可指定是否启用 v3 压缩）。
pub fn encrypt_bytes_to_file_smart(
    data: &[u8],
    dst: &Path,
    key: &[u8; KEY_LEN],
    compress: bool,
) -> Result<u64, String> {
    if !compress {
        return encrypt_bytes_to_file(data, dst, key);
    }
    let writer = File::create(dst).map_err(|e| format!("创建目标密文文件失败: {e}"))?;
    match encrypt_reader_to_writer_v3(
        std::io::Cursor::new(data),
        data.len() as u64,
        writer,
        key,
        |_, _| {},
    ) {
        Ok(n) => Ok(n),
        Err(e) => {
            let _ = std::fs::remove_file(dst);
            Err(e)
        }
    }
}

/// 超大文件流式分块加密：将 src 文件按 2MB 依次分块加密写入 dst，峰值内存占用稳定在 ~4MB，支持任意 GB 级超大文件。
/// 写出 v2 格式：每块的 AAD 绑定块大小、分块序号与结束标记，任何重排/截断/改写都会认证失败。
/// 失败时删除已写出的半成品文件，避免残留不完整密文。
pub fn encrypt_file_stream(src: &Path, dst: &Path, key: &[u8; KEY_LEN]) -> Result<u64, String> {
    encrypt_file_stream_with_progress(src, dst, key, |_, _| {})
}

/// 支持实时进度回调的流式加密，回调参数为 (当前已处理字节, 源文件总字节数)。
pub fn encrypt_file_stream_with_progress<F>(
    src: &Path,
    dst: &Path,
    key: &[u8; KEY_LEN],
    on_progress: F,
) -> Result<u64, String>
where
    F: FnMut(u64, u64),
{
    match encrypt_file_stream_inner(src, dst, key, on_progress) {
        Ok(n) => Ok(n),
        Err(e) => {
            let _ = std::fs::remove_file(dst);
            Err(e)
        }
    }
}

/// 将内存字节切片直接流式分块加密写入目标密文文件（采用标准分块 + AAD 机制）。
pub fn encrypt_bytes_to_file(data: &[u8], dst: &Path, key: &[u8; KEY_LEN]) -> Result<u64, String> {
    let writer = File::create(dst).map_err(|e| format!("创建目标密文文件失败: {e}"))?;
    match encrypt_reader_to_writer(
        std::io::Cursor::new(data),
        data.len() as u64,
        writer,
        key,
        |_, _| {},
    ) {
        Ok(n) => Ok(n),
        Err(e) => {
            let _ = std::fs::remove_file(dst);
            Err(e)
        }
    }
}

fn encrypt_file_stream_inner<F>(
    src: &Path,
    dst: &Path,
    key: &[u8; KEY_LEN],
    on_progress: F,
) -> Result<u64, String>
where
    F: FnMut(u64, u64),
{
    let reader = File::open(src).map_err(|e| format!("打开源文件失败: {e}"))?;
    let total_src_len = reader.metadata().map(|m| m.len()).unwrap_or(0);
    let writer = File::create(dst).map_err(|e| format!("创建目标密文文件失败: {e}"))?;
    encrypt_reader_to_writer(reader, total_src_len, writer, key, on_progress)
}

pub fn encrypt_reader_to_writer<R, W, F>(
    reader: R,
    total_src_len: u64,
    writer: W,
    key: &[u8; KEY_LEN],
    on_progress: F,
) -> Result<u64, String>
where
    R: Read,
    W: Write,
    F: FnMut(u64, u64),
{
    encrypt_reader_to_writer_impl(reader, total_src_len, writer, key, false, on_progress)
}

/// 写出 v3 压缩加密流（每块尝试 Deflate 压缩，仅当压缩确有收益时才存放压缩荷载）。
pub fn encrypt_reader_to_writer_v3<R, W, F>(
    reader: R,
    total_src_len: u64,
    writer: W,
    key: &[u8; KEY_LEN],
    on_progress: F,
) -> Result<u64, String>
where
    R: Read,
    W: Write,
    F: FnMut(u64, u64),
{
    encrypt_reader_to_writer_impl(reader, total_src_len, writer, key, true, on_progress)
}

fn encrypt_reader_to_writer_impl<R, W, F>(
    mut reader: R,
    total_src_len: u64,
    mut writer: W,
    key: &[u8; KEY_LEN],
    use_v3_compression: bool,
    mut on_progress: F,
) -> Result<u64, String>
where
    R: Read,
    W: Write,
    F: FnMut(u64, u64),
{
    let chunk_size = DEFAULT_CHUNK_SIZE;
    let magic = if use_v3_compression {
        CHUNK_MAGIC_V3
    } else {
        CHUNK_MAGIC
    };
    writer
        .write_all(magic)
        .map_err(|e| format!("写入头部失败: {e}"))?;
    writer
        .write_all(&(chunk_size as u32).to_be_bytes())
        .map_err(|e| format!("写入分块大小失败: {e}"))?;

    let cipher = Aes256Gcm::new_from_slice(key).map_err(|e| format!("密钥初始化失败: {e}"))?;
    let mut buffer = vec![0u8; chunk_size + 1];
    let mut carry: Option<u8> = None;
    let mut file_nonce_salt = [0u8; 4];
    rand::thread_rng().fill_bytes(&mut file_nonce_salt);

    let mut chunk_index: u64 = 0;
    let mut total_plain_bytes: u64 = 0;

    loop {
        let mut filled = 0usize;
        if let Some(b) = carry.take() {
            buffer[0] = b;
            filled = 1;
        }
        while filled < buffer.len() {
            let n = reader
                .read(&mut buffer[filled..])
                .map_err(|e| format!("读取源数据失败: {e}"))?;
            if n == 0 {
                break;
            }
            filled += n;
        }

        let is_last = filled <= chunk_size;
        let plain_len = if is_last { filled } else { chunk_size };
        if !is_last {
            carry = Some(buffer[chunk_size]);
        }

        let plain_slice = &buffer[..plain_len];
        let mut nonce_bytes = [0u8; NONCE_LEN];
        nonce_bytes[..4].copy_from_slice(&file_nonce_salt);
        nonce_bytes[4..].copy_from_slice(&chunk_index.to_be_bytes());
        let nonce = Nonce::from_slice(&nonce_bytes);

        if use_v3_compression {
            let mut flags: u8 = if is_last { CHUNK_V3_FLAG_LAST } else { 0 };
            let mut compressed_buf: Option<Vec<u8>> = None;
            if plain_len >= 64 {
                let mut encoder = DeflateEncoder::new(Vec::new(), Compression::fast());
                if encoder.write_all(plain_slice).is_ok() {
                    if let Ok(comp) = encoder.finish() {
                        if comp.len() < plain_len {
                            flags |= CHUNK_V3_FLAG_COMPRESSED;
                            compressed_buf = Some(comp);
                        }
                    }
                }
            }
            let payload_msg = compressed_buf.as_deref().unwrap_or(plain_slice);
            let raw_plain_len = plain_len as u32;
            let aad = chunk_aad_v3(chunk_size as u32, chunk_index, flags, raw_plain_len);
            let ciphertext = cipher
                .encrypt(
                    nonce,
                    Payload {
                        msg: payload_msg,
                        aad: &aad,
                    },
                )
                .map_err(|e| format!("分块加密失败: {e}"))?;
            let chunk_len = (NONCE_LEN + ciphertext.len()) as u32;
            writer
                .write_all(&chunk_len.to_be_bytes())
                .map_err(|e| format!("写入块长度失败: {e}"))?;
            writer
                .write_all(&nonce_bytes)
                .map_err(|e| format!("写入 nonce 失败: {e}"))?;
            writer
                .write_all(&ciphertext)
                .map_err(|e| format!("写入密文块失败: {e}"))?;
            let mut meta = [0u8; 5];
            meta[0] = flags;
            meta[1..5].copy_from_slice(&raw_plain_len.to_be_bytes());
            writer
                .write_all(&meta)
                .map_err(|e| format!("写入 v3 分块标记失败: {e}"))?;
        } else {
            let aad = chunk_aad(chunk_size as u32, chunk_index, is_last);
            let ciphertext = cipher
                .encrypt(
                    nonce,
                    Payload {
                        msg: plain_slice,
                        aad: &aad,
                    },
                )
                .map_err(|e| format!("分块加密失败: {e}"))?;

            let chunk_len = (NONCE_LEN + ciphertext.len()) as u32;
            writer
                .write_all(&chunk_len.to_be_bytes())
                .map_err(|e| format!("写入块长度失败: {e}"))?;
            writer
                .write_all(&nonce_bytes)
                .map_err(|e| format!("写入 nonce 失败: {e}"))?;
            writer
                .write_all(&ciphertext)
                .map_err(|e| format!("写入密文块失败: {e}"))?;
            writer
                .write_all(&[u8::from(is_last)])
                .map_err(|e| format!("写入结束标记失败: {e}"))?;
        }

        total_plain_bytes += plain_len as u64;
        chunk_index += 1;
        on_progress(total_plain_bytes, total_src_len);

        if is_last {
            break;
        }
    }

    writer
        .flush()
        .map_err(|e| format!("刷新目标文件失败: {e}"))?;
    Ok(total_plain_bytes)
}

/// 解析 16 字节分块流头部，返回 (格式版本, 块大小, 单块密文长度上限)。
fn parse_chunk_header(header: &[u8; 16], file_len: u64) -> Result<(ChunkFormat, u32, usize), String> {
    let format = if &header[..12] == CHUNK_MAGIC_V3 {
        ChunkFormat::V3
    } else if &header[..12] == CHUNK_MAGIC {
        ChunkFormat::V2
    } else if &header[..12] == CHUNK_MAGIC_V1 {
        ChunkFormat::V1
    } else {
        return Err("无效的分块流魔数".into());
    };

    match format {
        ChunkFormat::V3 => {
            let chunk_size = parse_v2_chunk_size(header)?;
            if file_len < 16 + 4 + NONCE_LEN as u64 + 16 + 5 {
                return Err("密文流被截断：缺少结束分块".into());
            }
            Ok((ChunkFormat::V3, chunk_size, NONCE_LEN + chunk_size as usize + 16))
        }
        ChunkFormat::V2 => {
            let chunk_size = parse_v2_chunk_size(header)?;
            if file_len < 16 + 4 + NONCE_LEN as u64 + 16 + 1 {
                return Err("密文流被截断：缺少结束分块".into());
            }
            Ok((ChunkFormat::V2, chunk_size, NONCE_LEN + chunk_size as usize + 16))
        }
        ChunkFormat::V1 => {
            // v1 头部未参与认证，块大小不可信，只能按全局上限约束。
            Ok((ChunkFormat::V1, MAX_CHUNK_SIZE as u32, NONCE_LEN + MAX_CHUNK_SIZE + 16))
        }
    }
}

fn is_chunk_magic_prefix(header: &[u8; 16]) -> bool {
    let prefix = &header[..12];
    prefix == CHUNK_MAGIC_V3 || prefix == CHUNK_MAGIC || prefix == CHUNK_MAGIC_V1
}

/// 公共流式解码器：统一处理 v1 / v2 / v3 头部识别、逐块解密与校验。
fn decode_chunk_stream_with_header<R: Read, F: FnMut(&[u8]) -> Result<(), String>>(
    reader: &mut R,
    header: &[u8; 16],
    stream_len: u64,
    key: &[u8; KEY_LEN],
    mut on_plain_chunk: F,
) -> Result<(ChunkFormat, u64), String> {
    let (format, chunk_size, max_chunk_len) = parse_chunk_header(header, stream_len)?;
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|e| format!("密钥初始化失败: {e}"))?;
    let mut total_plain: u64 = 0;
    let mut chunk_index: u64 = 0;

    loop {
        let chunk = read_chunk_frame(reader, max_chunk_len, format, chunk_size)?;
        let plain = decrypt_chunk_payload(&cipher, format, chunk_size, chunk_index, &chunk)?;
        total_plain += plain.len() as u64;
        on_plain_chunk(&plain)?;
        chunk_index += 1;
        if chunk.is_last {
            break;
        }
    }

    ensure_stream_end(reader)?;
    Ok((format, total_plain))
}

/// 超大文件流式解密：将 cipher_path 解密流式写入 dst。自动兼容 v3/v2/v1 分块流与历史老版单 blob 格式。
/// 失败时删除已写出的半成品文件，避免残留不完整明文。
pub fn decrypt_file_stream(
    cipher_path: &Path,
    dst: &Path,
    key: &[u8; KEY_LEN],
) -> Result<u64, String> {
    decrypt_file_stream_with_progress(cipher_path, dst, key, |_, _| {})
}

/// 支持实时进度回调的流式解密，回调参数为 (已解密字节数, 密文总字节数)。
pub fn decrypt_file_stream_with_progress<F>(
    cipher_path: &Path,
    dst: &Path,
    key: &[u8; KEY_LEN],
    on_progress: F,
) -> Result<u64, String>
where
    F: FnMut(u64, u64),
{
    match decrypt_file_stream_inner(cipher_path, dst, key, on_progress) {
        Ok(n) => Ok(n),
        Err(e) => {
            let _ = std::fs::remove_file(dst);
            Err(e)
        }
    }
}

fn decrypt_file_stream_inner<F>(
    cipher_path: &Path,
    dst: &Path,
    key: &[u8; KEY_LEN],
    mut on_progress: F,
) -> Result<u64, String>
where
    F: FnMut(u64, u64),
{
    let mut reader = File::open(cipher_path).map_err(|e| format!("打开密文文件失败: {e}"))?;
    let mut writer = File::create(dst).map_err(|e| format!("创建目标解密文件失败: {e}"))?;

    let file_len = reader.metadata().map(|m| m.len()).unwrap_or(0);
    if file_len >= 16 {
        let mut header = [0u8; 16];
        reader
            .read_exact(&mut header)
            .map_err(|e| format!("读取头部失败: {e}"))?;
        if is_chunk_magic_prefix(&header) {
            let mut written: u64 = 0;
            let (_, total_plain) =
                decode_chunk_stream_with_header(&mut reader, &header, file_len, key, |plain| {
                    written += plain.len() as u64;
                    writer
                        .write_all(plain)
                        .map_err(|e| format!("写入解密文件失败: {e}"))?;
                    on_progress(written, file_len);
                    Ok(())
                })?;
            writer
                .flush()
                .map_err(|e| format!("刷新解密文件失败: {e}"))?;
            return Ok(total_plain);
        }
        reader
            .seek(SeekFrom::Start(0))
            .map_err(|e| format!("回退文件流失败: {e}"))?;
    }

    // 传统单 blob 解密（向下兼容历史老文件）
    let mut cipher_all = Vec::new();
    reader
        .read_to_end(&mut cipher_all)
        .map_err(|e| format!("读取旧密文失败: {e}"))?;
    let plain = decrypt(&cipher_all, key)?;
    writer
        .write_all(&plain)
        .map_err(|e| format!("写入解密文件失败: {e}"))?;
    writer
        .flush()
        .map_err(|e| format!("刷新解密文件失败: {e}"))?;
    on_progress(plain.len() as u64, file_len);
    Ok(plain.len() as u64)
}

/// 解密文件到内存字节（适合解密 zip 文件夹）。自动识别 v3/v2/v1 分块流与单 blob 格式。
pub fn decrypt_file_to_bytes(cipher_path: &Path, key: &[u8; KEY_LEN]) -> Result<Vec<u8>, String> {
    let mut reader = File::open(cipher_path).map_err(|e| format!("打开密文文件失败: {e}"))?;
    let file_len = reader.metadata().map(|m| m.len()).unwrap_or(0);
    if file_len >= 16 {
        let mut header = [0u8; 16];
        reader
            .read_exact(&mut header)
            .map_err(|e| format!("读取头部失败: {e}"))?;
        if is_chunk_magic_prefix(&header) {
            let mut out = Vec::new();
            decode_chunk_stream_with_header(&mut reader, &header, file_len, key, |plain| {
                out.extend_from_slice(plain);
                Ok(())
            })?;
            return Ok(out);
        }
        reader
            .seek(SeekFrom::Start(0))
            .map_err(|e| format!("回退文件流失败: {e}"))?;
    }

    let mut cipher_all = Vec::new();
    reader
        .read_to_end(&mut cipher_all)
        .map_err(|e| format!("读取旧密文失败: {e}"))?;
    decrypt(&cipher_all, key)
}

/// 从任意已定位到分块流起点的 `Read` 读取并解密为字节向量（供 `.flock` 等自包含格式复用）。
pub fn decrypt_chunk_stream_from_reader<R: Read>(
    mut reader: R,
    stream_len: u64,
    key: &[u8; KEY_LEN],
) -> Result<Vec<u8>, String> {
    if stream_len < 16 {
        return Err("加密流数据损坏：长度不足".into());
    }
    let mut header = [0u8; 16];
    reader
        .read_exact(&mut header)
        .map_err(|e| format!("读取分块流头部失败: {e}"))?;
    if !is_chunk_magic_prefix(&header) {
        return Err("无效的加密分块流格式".into());
    }
    let mut out = Vec::new();
    decode_chunk_stream_with_header(&mut reader, &header, stream_len, key, |plain| {
        out.extend_from_slice(plain);
        Ok(())
    })?;
    Ok(out)
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

/// 计算内存字节的 SHA-256 十六进制指纹。
pub fn sha256_bytes(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex_lower(&hasher.finalize())
}

/// 流式计算本地明文文件的 SHA-256 十六进制指纹（内存占用恒定 64KB）。
pub fn sha256_file(path: &Path) -> Result<String, String> {
    let mut file = File::open(path).map_err(|e| format!("打开文件计算指纹失败: {e}"))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|e| format!("读取文件计算指纹失败: {e}"))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex_lower(&hasher.finalize()))
}

/// 流式解密并计算密文条目对应的明文 SHA-256 指纹（零磁盘写入，内存占用恒定 ~2MB）。
pub fn sha256_encrypted_file(cipher_path: &Path, key: &[u8; KEY_LEN]) -> Result<String, String> {
    let mut reader = File::open(cipher_path).map_err(|e| format!("打开密文文件失败: {e}"))?;
    let file_len = reader.metadata().map(|m| m.len()).unwrap_or(0);
    if file_len >= 16 {
        let mut header = [0u8; 16];
        reader
            .read_exact(&mut header)
            .map_err(|e| format!("读取头部失败: {e}"))?;
        if is_chunk_magic_prefix(&header) {
            let mut hasher = Sha256::new();
            decode_chunk_stream_with_header(&mut reader, &header, file_len, key, |plain| {
                hasher.update(plain);
                Ok(())
            })?;
            return Ok(hex_lower(&hasher.finalize()));
        }
        reader
            .seek(SeekFrom::Start(0))
            .map_err(|e| format!("回退文件流失败: {e}"))?;
    }

    let mut cipher_all = Vec::new();
    reader
        .read_to_end(&mut cipher_all)
        .map_err(|e| format!("读取旧密文失败: {e}"))?;
    let plain = decrypt(&cipher_all, key)?;
    Ok(sha256_bytes(&plain))
}

/// 逐块认证并校验密文文件完整性（不落盘、不拼接整文件明文，峰值内存 ~2MB）。
/// 返回经认证通过的明文总字节数。
pub fn verify_encrypted_file_integrity(
    cipher_path: &Path,
    key: &[u8; KEY_LEN],
) -> Result<u64, String> {
    let mut reader = File::open(cipher_path).map_err(|e| format!("打开密文文件失败: {e}"))?;
    let file_len = reader.metadata().map(|m| m.len()).unwrap_or(0);
    if file_len >= 16 {
        let mut header = [0u8; 16];
        reader
            .read_exact(&mut header)
            .map_err(|e| format!("读取头部失败: {e}"))?;
        if is_chunk_magic_prefix(&header) {
            let (_, total_plain) =
                decode_chunk_stream_with_header(&mut reader, &header, file_len, key, |_| Ok(()))?;
            return Ok(total_plain);
        }
        reader
            .seek(SeekFrom::Start(0))
            .map_err(|e| format!("回退文件流失败: {e}"))?;
    }

    let mut cipher_all = Vec::new();
    reader
        .read_to_end(&mut cipher_all)
        .map_err(|e| format!("读取旧密文失败: {e}"))?;
    let plain = decrypt(&cipher_all, key)?;
    Ok(plain.len() as u64)
}

/// 按明文字节区间随机访问解密（用于本地 HTTP Range 无痕流式音视频/PDF 预览）。
/// 对 `v2` 分块格式支持 O(1) 精确磁盘 Seek；对 `v3` 按分块元信息快速跳读，仅解密命中的 1~2 个分块。
/// 返回 `(总明文大小, 请求区间的明文切片)`。
pub fn read_encrypted_file_range(
    cipher_path: &Path,
    key: &[u8; KEY_LEN],
    start: u64,
    max_len: usize,
) -> Result<(u64, Vec<u8>), String> {
    let mut reader = File::open(cipher_path).map_err(|e| format!("打开密文文件失败: {e}"))?;
    let file_len = reader.metadata().map(|m| m.len()).unwrap_or(0);

    if file_len >= 16 {
        let mut header = [0u8; 16];
        reader
            .read_exact(&mut header)
            .map_err(|e| format!("读取头部失败: {e}"))?;
        if &header[..12] == CHUNK_MAGIC {
            let (_, chunk_size_u32, max_chunk_len) = parse_chunk_header(&header, file_len)?;
            let chunk_size = chunk_size_u32 as u64;
            let frame_len = 4 + NONCE_LEN as u64 + chunk_size + 16 + 1;
            let body_len = file_len - 16;
            if body_len < 33 {
                return Err("密文流被截断：缺少分块数据".into());
            }
            let last_chunk_idx = (body_len - 33) / frame_len;
            let last_plain_len = (body_len - 33) % frame_len;
            if last_plain_len > chunk_size {
                return Err("分块帧大小结构异常".into());
            }
            let total_plain = last_chunk_idx * chunk_size + last_plain_len;
            if start >= total_plain || max_len == 0 {
                return Ok((total_plain, Vec::new()));
            }

            let actual_len = (max_len as u64).min(total_plain - start) as usize;
            let end_exclusive = start + actual_len as u64;
            let first_idx = start / chunk_size;
            let last_needed_idx = (end_exclusive - 1) / chunk_size;

            let cipher =
                Aes256Gcm::new_from_slice(key).map_err(|e| format!("密钥初始化失败: {e}"))?;
            let seek_pos = 16 + first_idx * frame_len;
            reader
                .seek(SeekFrom::Start(seek_pos))
                .map_err(|e| format!("分块随机定位失败: {e}"))?;

            let mut out = Vec::with_capacity(actual_len);
            for idx in first_idx..=last_needed_idx {
                let chunk = read_chunk_frame(&mut reader, max_chunk_len, ChunkFormat::V2, chunk_size_u32)?;
                let expected_last = idx == last_chunk_idx;
                if chunk.is_last != expected_last {
                    return Err("分块结束标记与位置不一致".into());
                }
                let plain =
                    decrypt_chunk_payload(&cipher, ChunkFormat::V2, chunk_size_u32, idx, &chunk)?;
                let chunk_start = idx * chunk_size;
                let copy_start = start.saturating_sub(chunk_start) as usize;
                let copy_end = ((end_exclusive - chunk_start) as usize).min(plain.len());
                if copy_start < copy_end {
                    out.extend_from_slice(&plain[copy_start..copy_end]);
                }
            }
            return Ok((total_plain, out));
        } else if &header[..12] == CHUNK_MAGIC_V3 {
            let (_, chunk_size_u32, max_chunk_len) = parse_chunk_header(&header, file_len)?;
            struct V3IndexEntry {
                file_offset: u64,
                plain_offset: u64,
                plain_len: u32,
                chunk_idx: u64,
            }
            let mut entries = Vec::new();
            let mut pos = 16u64;
            let mut total_plain = 0u64;
            let mut chunk_idx = 0u64;
            loop {
                let mut len_buf = [0u8; 4];
                reader.read_exact(&mut len_buf).map_err(|e| {
                    if e.kind() == std::io::ErrorKind::UnexpectedEof {
                        "密文流被截断：缺少结束分块".to_string()
                    } else {
                        format!("读取分块长度失败: {e}")
                    }
                })?;
                let chunk_len = u32::from_be_bytes(len_buf) as usize;
                if chunk_len < NONCE_LEN + 16 || chunk_len > max_chunk_len {
                    return Err("v3 分块密文长度无效".into());
                }
                reader
                    .seek(SeekFrom::Current(chunk_len as i64))
                    .map_err(|e| format!("跳过 v3 分块失败: {e}"))?;
                let mut meta = [0u8; 5];
                reader
                    .read_exact(&mut meta)
                    .map_err(|e| format!("读取 v3 分块标记失败: {e}"))?;
                let flags = meta[0];
                if (flags & !CHUNK_V3_FLAGS_ALLOWED) != 0 {
                    return Err("v3 分块标记包含未知位".into());
                }
                let raw_plain_len = u32::from_be_bytes(meta[1..5].try_into().unwrap());
                if raw_plain_len > chunk_size_u32 {
                    return Err("v3 分块明文长度超出限制".into());
                }
                entries.push(V3IndexEntry {
                    file_offset: pos,
                    plain_offset: total_plain,
                    plain_len: raw_plain_len,
                    chunk_idx,
                });
                pos += 4 + chunk_len as u64 + 5;
                total_plain += raw_plain_len as u64;
                chunk_idx += 1;
                if (flags & CHUNK_V3_FLAG_LAST) != 0 {
                    break;
                }
            }
            ensure_stream_end(&mut reader)?;
            if start >= total_plain || max_len == 0 {
                return Ok((total_plain, Vec::new()));
            }
            let actual_len = (max_len as u64).min(total_plain - start) as usize;
            let end_exclusive = start + actual_len as u64;
            let cipher =
                Aes256Gcm::new_from_slice(key).map_err(|e| format!("密钥初始化失败: {e}"))?;
            let mut out = Vec::with_capacity(actual_len);
            for ent in entries {
                let ent_end = ent.plain_offset + ent.plain_len as u64;
                if ent_end <= start || ent.plain_offset >= end_exclusive {
                    continue;
                }
                reader
                    .seek(SeekFrom::Start(ent.file_offset))
                    .map_err(|e| format!("v3 分块定位失败: {e}"))?;
                let chunk = read_chunk_frame(&mut reader, max_chunk_len, ChunkFormat::V3, chunk_size_u32)?;
                let plain = decrypt_chunk_payload(
                    &cipher,
                    ChunkFormat::V3,
                    chunk_size_u32,
                    ent.chunk_idx,
                    &chunk,
                )?;
                let copy_start = start.saturating_sub(ent.plain_offset) as usize;
                let copy_end = ((end_exclusive - ent.plain_offset) as usize).min(plain.len());
                if copy_start < copy_end {
                    out.extend_from_slice(&plain[copy_start..copy_end]);
                }
            }
            return Ok((total_plain, out));
        } else if &header[..12] == CHUNK_MAGIC_V1 {
            // 兼容 v1：完整流式解密后切片
            reader
                .seek(SeekFrom::Start(0))
                .map_err(|e| format!("回退文件流失败: {e}"))?;
            let all = decrypt_file_to_bytes(cipher_path, key)?;
            let total = all.len() as u64;
            if start >= total || max_len == 0 {
                return Ok((total, Vec::new()));
            }
            let s = start as usize;
            let e = (s.saturating_add(max_len)).min(all.len());
            return Ok((total, all[s..e].to_vec()));
        }
        reader
            .seek(SeekFrom::Start(0))
            .map_err(|e| format!("回退文件流失败: {e}"))?;
    }

    // 兼容 v0 单 blob
    let mut cipher_all = Vec::new();
    reader
        .read_to_end(&mut cipher_all)
        .map_err(|e| format!("读取旧密文失败: {e}"))?;
    let plain = decrypt(&cipher_all, key)?;
    let total = plain.len() as u64;
    if start >= total || max_len == 0 {
        return Ok((total, Vec::new()));
    }
    let s = start as usize;
    let e = (s.saturating_add(max_len)).min(plain.len());
    Ok((total, plain[s..e].to_vec()))
}

/// 纯内存流式跨库重加密（用 src_key 逐块解密 src_cipher，直接用 dst_key 以原分块格式写入 dst_cipher）。
/// 全程 0 字节明文落盘，峰值内存占用 ~4MB，失败时自动清理 dst_cipher。
pub fn reencrypt_file_stream(
    src_cipher: &Path,
    src_key: &[u8; KEY_LEN],
    dst_cipher: &Path,
    dst_key: &[u8; KEY_LEN],
) -> Result<u64, String> {
    let res = reencrypt_file_stream_inner(src_cipher, src_key, dst_cipher, dst_key);
    if res.is_err() {
        let _ = std::fs::remove_file(dst_cipher);
    }
    res
}

fn reencrypt_file_stream_inner(
    src_cipher: &Path,
    src_key: &[u8; KEY_LEN],
    dst_cipher: &Path,
    dst_key: &[u8; KEY_LEN],
) -> Result<u64, String> {
    let mut reader = File::open(src_cipher).map_err(|e| format!("打开源密文失败: {e}"))?;
    let file_len = reader.metadata().map(|m| m.len()).unwrap_or(0);

    if file_len >= 16 {
        let mut header = [0u8; 16];
        reader
            .read_exact(&mut header)
            .map_err(|e| format!("读取源头部失败: {e}"))?;
        if is_chunk_magic_prefix(&header) {
            let (format, src_chunk_size, max_chunk_len) = parse_chunk_header(&header, file_len)?;
            let out_chunk_size = DEFAULT_CHUNK_SIZE as u32;
            if (format == ChunkFormat::V2 || format == ChunkFormat::V3) && src_chunk_size == out_chunk_size {
                let src_cipher_ctx = Aes256Gcm::new_from_slice(src_key)
                    .map_err(|e| format!("源密钥初始化失败: {e}"))?;
                let dst_cipher_ctx = Aes256Gcm::new_from_slice(dst_key)
                    .map_err(|e| format!("目标密钥初始化失败: {e}"))?;
                let mut writer =
                    File::create(dst_cipher).map_err(|e| format!("创建目标密文失败: {e}"))?;
                let out_magic = if format == ChunkFormat::V3 {
                    CHUNK_MAGIC_V3
                } else {
                    CHUNK_MAGIC
                };
                writer
                    .write_all(out_magic)
                    .map_err(|e| format!("写入目标头部失败: {e}"))?;
                writer
                    .write_all(&out_chunk_size.to_be_bytes())
                    .map_err(|e| format!("写入块大小失败: {e}"))?;

                let mut file_nonce_salt = [0u8; 4];
                rand::thread_rng().fill_bytes(&mut file_nonce_salt);
                let mut total_plain: u64 = 0;
                let mut chunk_index: u64 = 0;

                loop {
                    let chunk = read_chunk_frame(&mut reader, max_chunk_len, format, src_chunk_size)?;
                    let mut nonce_bytes = [0u8; NONCE_LEN];
                    nonce_bytes[..4].copy_from_slice(&file_nonce_salt);
                    nonce_bytes[4..].copy_from_slice(&chunk_index.to_be_bytes());
                    let dst_nonce = Nonce::from_slice(&nonce_bytes);

                    if format == ChunkFormat::V3 {
                        // 对于 v3，直接先解密认证（可保持压缩状态直接二次重加密，避免不必要解压再压缩！）
                        let src_aad = chunk_aad_v3(
                            src_chunk_size,
                            chunk_index,
                            chunk.flags,
                            chunk.raw_plain_len,
                        );
                        let inner_payload = src_cipher_ctx
                            .decrypt(
                                Nonce::from_slice(&chunk.nonce_bytes),
                                Payload {
                                    msg: &chunk.cipher_buf,
                                    aad: &src_aad,
                                },
                            )
                            .map_err(|_| "源块解密失败，密钥错误或数据损坏".to_string())?;
                        let dst_aad = chunk_aad_v3(
                            out_chunk_size,
                            chunk_index,
                            chunk.flags,
                            chunk.raw_plain_len,
                        );
                        let ciphertext = dst_cipher_ctx
                            .encrypt(
                                dst_nonce,
                                Payload {
                                    msg: &inner_payload,
                                    aad: &dst_aad,
                                },
                            )
                            .map_err(|e| format!("目标块加密失败: {e}"))?;
                        let chunk_len = (NONCE_LEN + ciphertext.len()) as u32;
                        writer
                            .write_all(&chunk_len.to_be_bytes())
                            .map_err(|e| format!("写入目标块长失败: {e}"))?;
                        writer
                            .write_all(&nonce_bytes)
                            .map_err(|e| format!("写入目标 nonce 失败: {e}"))?;
                        writer
                            .write_all(&ciphertext)
                            .map_err(|e| format!("写入目标密文失败: {e}"))?;
                        let mut meta = [0u8; 5];
                        meta[0] = chunk.flags;
                        meta[1..5].copy_from_slice(&chunk.raw_plain_len.to_be_bytes());
                        writer
                            .write_all(&meta)
                            .map_err(|e| format!("写入目标 v3 标记失败: {e}"))?;
                        total_plain += chunk.raw_plain_len as u64;
                    } else {
                        let plain = decrypt_chunk_payload(
                            &src_cipher_ctx,
                            format,
                            src_chunk_size,
                            chunk_index,
                            &chunk,
                        )?;
                        let dst_aad = chunk_aad(out_chunk_size, chunk_index, chunk.is_last);
                        let ciphertext = dst_cipher_ctx
                            .encrypt(
                                dst_nonce,
                                Payload {
                                    msg: &plain,
                                    aad: &dst_aad,
                                },
                            )
                            .map_err(|e| format!("目标块加密失败: {e}"))?;
                        let chunk_len = (NONCE_LEN + ciphertext.len()) as u32;
                        writer
                            .write_all(&chunk_len.to_be_bytes())
                            .map_err(|e| format!("写入目标块长失败: {e}"))?;
                        writer
                            .write_all(&nonce_bytes)
                            .map_err(|e| format!("写入目标 nonce 失败: {e}"))?;
                        writer
                            .write_all(&ciphertext)
                            .map_err(|e| format!("写入目标密文失败: {e}"))?;
                        writer
                            .write_all(&[u8::from(chunk.is_last)])
                            .map_err(|e| format!("写入目标标记失败: {e}"))?;
                        total_plain += plain.len() as u64;
                    }

                    chunk_index += 1;
                    if chunk.is_last {
                        break;
                    }
                }
                ensure_stream_end(&mut reader)?;
                writer
                    .flush()
                    .map_err(|e| format!("刷新目标密文失败: {e}"))?;
                return Ok(total_plain);
            }
        }
        reader
            .seek(SeekFrom::Start(0))
            .map_err(|e| format!("回退文件流失败: {e}"))?;
    }

    // 兼容非标准分块或 v1/v0 老格式
    let plain = decrypt_file_to_bytes(src_cipher, src_key)?;
    encrypt_bytes_to_file(&plain, dst_cipher, dst_key)
}

/// 使用密码学安全随机数生成器（CSPRNG）生成高强度随机密码。
pub fn generate_secure_password(
    length: usize,
    upper: bool,
    lower: bool,
    digits: bool,
    symbols: bool,
    exclude_ambiguous: bool,
) -> Result<String, String> {
    use rand::seq::SliceRandom;
    use rand::Rng;

    let target_len = length.clamp(8, 64);
    let filter_ambiguous = |chars: &[u8]| -> Vec<u8> {
        if exclude_ambiguous {
            chars
                .iter()
                .copied()
                .filter(|c| !matches!(c, b'0' | b'O' | b'o' | b'1' | b'l' | b'I'))
                .collect()
        } else {
            chars.to_vec()
        }
    };

    let mut groups: Vec<Vec<u8>> = Vec::new();
    if upper {
        groups.push(filter_ambiguous(b"ABCDEFGHIJKLMNOPQRSTUVWXYZ"));
    }
    if lower {
        groups.push(filter_ambiguous(b"abcdefghijklmnopqrstuvwxyz"));
    }
    if digits {
        groups.push(filter_ambiguous(b"0123456789"));
    }
    if symbols {
        groups.push(b"!@#$%^&*()-_=+[]{};:,.<>?".to_vec());
    }

    groups.retain(|g| !g.is_empty());
    if groups.is_empty() {
        return Err("请至少选择一种字符类型".into());
    }

    let pool: Vec<u8> = groups.iter().flatten().copied().collect();
    let mut rng = rand::thread_rng();
    let mut result: Vec<u8> = Vec::with_capacity(target_len);

    // 保证每种被勾选的字符类型至少包含 1 个字符
    for g in &groups {
        if result.len() < target_len {
            let idx = rng.gen_range(0..g.len());
            result.push(g[idx]);
        }
    }
    while result.len() < target_len {
        let idx = rng.gen_range(0..pool.len());
        result.push(pool[idx]);
    }

    result.shuffle(&mut rng);
    String::from_utf8(result).map_err(|e| format!("密码编码失败: {e}"))
}

// =========================================================================
// Base32 (RFC 4648)、RFC 6238 TOTP 动态口令与 GF(2^8) Shamir 门限密钥分片
// =========================================================================

const BASE32_STD_ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

pub fn encode_base32_std(data: &[u8]) -> String {
    let mut out = String::with_capacity((data.len() * 8 + 4) / 5);
    let mut buf: u32 = 0;
    let mut bits: u32 = 0;
    for &b in data {
        buf = (buf << 8) | (b as u32);
        bits += 8;
        while bits >= 5 {
            let idx = ((buf >> (bits - 5)) & 0x1F) as usize;
            out.push(BASE32_STD_ALPHABET[idx] as char);
            bits -= 5;
        }
    }
    if bits > 0 {
        let idx = ((buf << (5 - bits)) & 0x1F) as usize;
        out.push(BASE32_STD_ALPHABET[idx] as char);
    }
    out
}

pub fn decode_base32_std(input: &str) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut buf: u32 = 0;
    let mut bits: u32 = 0;
    for ch in input.chars() {
        if matches!(ch, ' ' | '-' | '\t' | '\r' | '\n' | '=') {
            continue;
        }
        let val = match ch.to_ascii_uppercase() {
            'A'..='Z' => (ch.to_ascii_uppercase() as u32) - ('A' as u32),
            '2'..='7' => (ch as u32) - ('2' as u32) + 26,
            _ => return Err(format!("Base32 密钥包含无效字符: {ch}")),
        };
        buf = (buf << 5) | val;
        bits += 5;
        if bits >= 8 {
            out.push(((buf >> (bits - 8)) & 0xFF) as u8);
            bits -= 8;
        }
    }
    if out.is_empty() {
        return Err("Base32 密钥不能为空".into());
    }
    Ok(out)
}

/// 纯 Rust RFC 3174 SHA-1 摘要（用于兼容 RFC 6238 TOTP 默认 SHA1 算法）
fn sha1_digest(data: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0];
    let bit_len = (data.len() as u64) * 8;
    let mut msg = data.to_vec();
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for block in msg.chunks_exact(64) {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let (mut a, mut b, mut c, mut d, mut e) = (h[0], h[1], h[2], h[3], h[4]);
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A827999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDCu32),
                _ => (b ^ c ^ d, 0xCA62C1D6u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    }

    let mut out = [0u8; 20];
    for (i, &word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

fn hmac_sha1(key: &[u8], msg: &[u8]) -> [u8; 20] {
    let mut key_block = [0u8; 64];
    if key.len() > 64 {
        let hashed = sha1_digest(key);
        key_block[..20].copy_from_slice(&hashed);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0u8; 64];
    let mut opad = [0u8; 64];
    for i in 0..64 {
        ipad[i] = key_block[i] ^ 0x36;
        opad[i] = key_block[i] ^ 0x5c;
    }
    let mut inner = Vec::with_capacity(64 + msg.len());
    inner.extend_from_slice(&ipad);
    inner.extend_from_slice(msg);
    let inner_hash = sha1_digest(&inner);

    let mut outer = Vec::with_capacity(64 + 20);
    outer.extend_from_slice(&opad);
    outer.extend_from_slice(&inner_hash);
    sha1_digest(&outer)
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(val) = u8::from_str_radix(hex, 16) {
                    out.push(val);
                    i += 3;
                    continue;
                }
            }
        } else if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).to_string()
}

/// 根据裸 Base32 密钥或完整 `otpauth://totp/...` URI 本地离线计算 RFC 6238 动态口令
pub fn compute_totp(
    secret_or_uri: &str,
    timestamp_secs: u64,
) -> Result<crate::models::TotpCodeResult, String> {
    let trimmed = secret_or_uri.trim();
    if trimmed.is_empty() {
        return Err("TOTP 密钥为空".into());
    }

    let mut raw_secret = trimmed.to_string();
    let mut algo = "SHA1".to_string();
    let mut digits: u32 = 6;
    let mut period: u64 = 30;
    let mut issuer: Option<String> = None;
    let mut account: Option<String> = None;

    if trimmed.to_ascii_lowercase().starts_with("otpauth://") {
        let rest = &trimmed["otpauth://".len()..];
        let (kind_and_label, query) = match rest.split_once('?') {
            Some((l, q)) => (l, q),
            None => (rest, ""),
        };
        let (otp_type, label_raw) = kind_and_label.split_once('/').unwrap_or((kind_and_label, ""));
        if !otp_type.eq_ignore_ascii_case("totp") {
            return Err(format!("暂仅支持 TOTP 协议，不支持 {otp_type}"));
        }
        let label = percent_decode(label_raw);
        if let Some((iss, acc)) = label.split_once(':') {
            if !iss.trim().is_empty() {
                issuer = Some(iss.trim().to_string());
            }
            if !acc.trim().is_empty() {
                account = Some(acc.trim().to_string());
            }
        } else if !label.trim().is_empty() {
            account = Some(label.trim().to_string());
        }

        raw_secret.clear();
        for pair in query.split('&') {
            if let Some((k, v)) = pair.split_once('=') {
                let key = k.to_ascii_lowercase();
                let val = percent_decode(v);
                match key.as_str() {
                    "secret" => raw_secret = val,
                    "algorithm" => algo = val.to_ascii_uppercase(),
                    "digits" => {
                        if let Ok(d) = val.parse::<u32>() {
                            if d == 6 || d == 7 || d == 8 {
                                digits = d;
                            }
                        }
                    }
                    "period" => {
                        if let Ok(p) = val.parse::<u64>() {
                            period = p.clamp(5, 300);
                        }
                    }
                    "issuer" => {
                        if !val.trim().is_empty() {
                            issuer = Some(val.trim().to_string());
                        }
                    }
                    _ => {}
                }
            }
        }
        if raw_secret.trim().is_empty() {
            return Err("otpauth URI 中缺少 secret 参数".into());
        }
    }

    let mut secret_bytes = decode_base32_std(&raw_secret)?;
    let counter = (timestamp_secs / period).to_be_bytes();

    let digest: Vec<u8> = match algo.as_str() {
        "SHA1" | "HMAC-SHA1" => hmac_sha1(&secret_bytes, &counter).to_vec(),
        "SHA256" | "HMAC-SHA256" => {
            let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&secret_bytes)
                .map_err(|e| format!("TOTP HMAC-SHA256 初始化失败: {e}"))?;
            mac.update(&counter);
            mac.finalize().into_bytes().to_vec()
        }
        "SHA512" | "HMAC-SHA512" => {
            let mut mac = <Hmac<sha2::Sha512> as Mac>::new_from_slice(&secret_bytes)
                .map_err(|e| format!("TOTP HMAC-SHA512 初始化失败: {e}"))?;
            mac.update(&counter);
            mac.finalize().into_bytes().to_vec()
        }
        other => {
            zeroize_slice(&mut secret_bytes);
            return Err(format!("不支持的 TOTP 算法: {other}"));
        }
    };
    zeroize_slice(&mut secret_bytes);

    let offset = (digest[digest.len() - 1] & 0x0F) as usize;
    let binary = ((digest[offset] as u32 & 0x7F) << 24)
        | ((digest[offset + 1] as u32) << 16)
        | ((digest[offset + 2] as u32) << 8)
        | (digest[offset + 3] as u32);
    let modulus = 10u32.pow(digits);
    let code_num = binary % modulus;
    let code = format!("{:0width$}", code_num, width = digits as usize);
    let remaining_secs = period - (timestamp_secs % period);

    Ok(crate::models::TotpCodeResult {
        code,
        remaining_secs,
        period,
        digits,
        issuer,
        account,
    })
}

// GF(2^8) 有限域乘法（不可约多项式 x^8 + x^4 + x^3 + x + 1, 0x11B）
fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut res = 0u8;
    for _ in 0..8 {
        if (b & 1) != 0 {
            res ^= a;
        }
        let hi = a & 0x80;
        a <<= 1;
        if hi != 0 {
            a ^= 0x1B;
        }
        b >>= 1;
    }
    res
}

fn gf_inv(a: u8) -> u8 {
    if a == 0 {
        return 0;
    }
    // a^254 == a^-1 in GF(2^8)
    let mut acc = 1u8;
    let mut base = a;
    let mut exp = 254u8;
    while exp > 0 {
        if (exp & 1) != 0 {
            acc = gf_mul(acc, base);
        }
        base = gf_mul(base, base);
        exp >>= 1;
    }
    acc
}

fn gf_eval_poly(coeffs: &[u8], x: u8) -> u8 {
    let mut y = 0u8;
    for &c in coeffs.iter().rev() {
        y = gf_mul(y, x) ^ c;
    }
    y
}

const SHAMIR_SHARD_MAGIC: u8 = 0x53; // 'S'

/// 将 32 字节秘密拆分为 `total` 份 Shamir 门限分片（任意 `threshold` 份即可无损复原）
pub fn split_secret_shamir(
    secret: &[u8; KEY_LEN],
    threshold: u8,
    total: u8,
) -> Result<Vec<String>, String> {
    if threshold < 2 || threshold > 5 {
        return Err("门限数量需设置在 2 到 5 之间".into());
    }
    if total < threshold || total > 6 {
        return Err("总分片数量需不小于门限且不超过 6".into());
    }

    // 在待分片明文中附带 6 字节 SHA-256 校验，共 38 字节；加上 3 字节头部与 4 字节分片校验共计 45 字节（360 bit，无 Base32 填充余位）
    let mut payload = [0u8; KEY_LEN + 6];
    payload[..KEY_LEN].copy_from_slice(secret);
    let check = Sha256::digest(secret);
    payload[KEY_LEN..].copy_from_slice(&check[..6]);

    let mut share_bytes = vec![vec![0u8; KEY_LEN + 6]; total as usize];
    let mut coeffs = vec![0u8; threshold as usize];
    let mut rng = rand::thread_rng();

    for (byte_idx, &secret_b) in payload.iter().enumerate() {
        coeffs[0] = secret_b;
        rng.fill_bytes(&mut coeffs[1..]);
        for s_idx in 0..(total as usize) {
            let x = (s_idx + 1) as u8;
            share_bytes[s_idx][byte_idx] = gf_eval_poly(&coeffs, x);
        }
    }
    zeroize_slice(&mut coeffs);
    zeroize_slice(&mut payload);

    let mut out = Vec::with_capacity(total as usize);
    for (s_idx, y_vec) in share_bytes.iter_mut().enumerate() {
        let index = (s_idx + 1) as u8;
        let mut raw = Vec::with_capacity(3 + y_vec.len() + 4);
        raw.push(SHAMIR_SHARD_MAGIC);
        raw.push(threshold);
        raw.push(index);
        raw.extend_from_slice(y_vec);
        let tag = Sha256::digest(&raw);
        raw.extend_from_slice(&tag[..4]);
        let b32 = encode_base32_std(&raw);
        zeroize_slice(y_vec);
        zeroize_slice(&mut raw);
        let grouped: Vec<String> = b32
            .as_bytes()
            .chunks(6)
            .map(|c| String::from_utf8_lossy(c).to_string())
            .collect();
        out.push(format!(
            "FLSHARD1-{threshold}O{total}-{index}-{}",
            grouped.join("-")
        ));
    }
    Ok(out)
}

/// 由不少于门限数量的 Shamir 分片重建 32 字节秘密，并验证单分片校验与整体完整性
pub fn combine_shards_shamir(shards: &[String]) -> Result<[u8; KEY_LEN], String> {
    if shards.is_empty() {
        return Err("请至少提供 2 份恢复分片".into());
    }
    struct ParsedShard {
        threshold: u8,
        index: u8,
        y: Vec<u8>,
    }
    let mut parsed: Vec<ParsedShard> = Vec::new();
    let mut seen_indices = std::collections::HashSet::new();

    for (raw_idx, line) in shards.iter().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let body = if let Some(rest) = trimmed.strip_prefix("FLSHARD1-") {
            // 跳过 "{T}O{N}-{IDX}-" 两段可读头
            let parts: Vec<&str> = rest.splitn(3, '-').collect();
            if parts.len() == 3 {
                parts[2]
            } else {
                rest
            }
        } else {
            trimmed
        };
        let mut raw = decode_base32_std(body)
            .map_err(|e| format!("第 {} 份分片格式有误: {e}", raw_idx + 1))?;
        if raw.len() != 3 + KEY_LEN + 6 + 4 || raw[0] != SHAMIR_SHARD_MAGIC {
            zeroize_slice(&mut raw);
            return Err(format!("第 {} 份分片校验结构无效", raw_idx + 1));
        }
        let expected_tag = Sha256::digest(&raw[..raw.len() - 4]);
        if raw[raw.len() - 4..] != expected_tag[..4] {
            zeroize_slice(&mut raw);
            return Err(format!("第 {} 份分片字符校验失败，请检查是否抄写有误", raw_idx + 1));
        }
        let threshold = raw[1];
        let index = raw[2];
        if threshold < 2 || index == 0 {
            zeroize_slice(&mut raw);
            return Err(format!("第 {} 份分片参数非法", raw_idx + 1));
        }
        if !seen_indices.insert(index) {
            zeroize_slice(&mut raw);
            return Err(format!("检测到重复的第 {index} 号分片，请提供互不相同的分片"));
        }
        let y = raw[3..3 + KEY_LEN + 6].to_vec();
        zeroize_slice(&mut raw);
        parsed.push(ParsedShard { threshold, index, y });
    }

    if parsed.is_empty() {
        return Err("未检测到有效恢复分片".into());
    }
    let threshold = parsed[0].threshold;
    if parsed.iter().any(|p| p.threshold != threshold) {
        return Err("混入了来自不同分片组的参数分片".into());
    }
    if parsed.len() < threshold as usize {
        return Err(format!(
            "当前仅提供 {} 份有效分片，至少需要凑齐 {} 份才可还原密钥",
            parsed.len(),
            threshold
        ));
    }

    let chosen = &parsed[..threshold as usize];
    let mut recovered = [0u8; KEY_LEN + 6];
    for byte_idx in 0..recovered.len() {
        let mut acc = 0u8;
        for (i, si) in chosen.iter().enumerate() {
            let mut basis = 1u8;
            for (j, sj) in chosen.iter().enumerate() {
                if i == j {
                    continue;
                }
                let num = sj.index;
                let den = si.index ^ sj.index;
                basis = gf_mul(basis, gf_mul(num, gf_inv(den)));
            }
            acc ^= gf_mul(si.y[byte_idx], basis);
        }
        recovered[byte_idx] = acc;
    }

    let mut out = [0u8; KEY_LEN];
    out.copy_from_slice(&recovered[..KEY_LEN]);
    let actual_check = Sha256::digest(&out);
    let ok = actual_check[..6] == recovered[KEY_LEN..];
    zeroize_slice(&mut recovered);
    for p in &mut parsed {
        zeroize_slice(&mut p.y);
    }
    if !ok {
        zeroize_slice(&mut out);
        return Err("分片未能配对还原出有效主密钥，请确认各分片属于同一保险箱版本".into());
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_zeroize_slice() {
        let mut secret = [0x5au8; 32];
        zeroize_slice(&mut secret);
        assert_eq!(secret, [0u8; 32]);
    }

    #[test]
    fn test_recovery_code_format() {
        let code = generate_recovery_code();
        // 24 个字符 + 5 个 '-' 分隔符 = 29
        assert_eq!(code.len(), 29);
        let parts: Vec<&str> = code.split('-').collect();
        assert_eq!(parts.len(), 6);
        for part in parts {
            assert_eq!(part.len(), 4);
        }
    }

    #[test]
    fn test_normalize_recovery_code() {
        // 测试大小写混淆、破折号/空格过滤、易混淆字符替换
        // 注意：Crockford Base32 字母表不含 L，'l' 会被归一化替换为 '1'
        let input = " abcd-efgh jklm-npqr-stvw-xyza \n";
        let norm = normalize_recovery_code(input);
        assert_eq!(norm, "ABCDEFGHJK1MNPQRSTVWXYZA");

        // O -> 0, I/L -> 1, U -> V
        let confused = "OI LU";
        let norm_confused = normalize_recovery_code(confused);
        assert_eq!(norm_confused, "011V");
    }

    #[test]
    fn test_encrypt_decrypt_roundtrip() {
        let key = [42u8; KEY_LEN];
        let plain = b"Hello, encrypted vault!";
        let cipher = encrypt(plain, &key).expect("加密应成功");
        assert_ne!(cipher.as_slice(), plain);

        let decrypted = decrypt(&cipher, &key).expect("解密应成功");
        assert_eq!(decrypted, plain);
    }

    #[test]
    fn test_decrypt_with_wrong_key() {
        let key1 = [42u8; KEY_LEN];
        let key2 = [99u8; KEY_LEN];
        let plain = b"Sensitive document";
        let cipher = encrypt(plain, &key1).expect("加密应成功");

        let res = decrypt(&cipher, &key2);
        assert!(res.is_err());
    }

    #[test]
    fn test_decrypt_corrupted_data() {
        let key = [42u8; KEY_LEN];
        let mut cipher = encrypt(b"test data", &key).expect("加密应成功");
        // 破坏密文字节
        let last = cipher.len() - 1;
        cipher[last] ^= 0xFF;
        assert!(decrypt(&cipher, &key).is_err());

        // 截断密文
        assert!(decrypt(&cipher[..15], &key).is_err());
    }

    fn temp_path(name: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!("flck_{}_{}", rand::random::<u64>(), name))
    }

    /// 按历史 v1 格式（无 AAD、明文 is_last）手工写出一个单块密文流。
    fn write_v1_stream(path: &Path, plain: &[u8], key: &[u8; KEY_LEN]) {
        let cipher = Aes256Gcm::new_from_slice(key).expect("密钥初始化应成功");
        let mut out = Vec::new();
        out.extend_from_slice(CHUNK_MAGIC_V1);
        out.extend_from_slice(&(DEFAULT_CHUNK_SIZE as u32).to_be_bytes());
        let mut nonce_bytes = [0u8; NONCE_LEN];
        rand::thread_rng().fill_bytes(&mut nonce_bytes);
        let ciphertext = cipher
            .encrypt(Nonce::from_slice(&nonce_bytes), plain)
            .expect("加密应成功");
        out.extend_from_slice(&((NONCE_LEN + ciphertext.len()) as u32).to_be_bytes());
        out.extend_from_slice(&nonce_bytes);
        out.extend_from_slice(&ciphertext);
        out.push(1);
        std::fs::write(path, out).expect("写入 v1 密文应成功");
    }

    #[test]
    fn test_stream_v1_compatible_read() {
        let key = [7u8; KEY_LEN];
        let plain = b"legacy v1 chunked payload".to_vec();
        let enc = temp_path("v1.enc");
        write_v1_stream(&enc, &plain, &key);

        let dec = temp_path("v1.dec");
        let n = decrypt_file_stream(&enc, &dec, &key).expect("v1 密文应可解密");
        assert_eq!(n, plain.len() as u64);
        assert_eq!(std::fs::read(&dec).unwrap(), plain);
        assert_eq!(decrypt_file_to_bytes(&enc, &key).unwrap(), plain);

        let _ = std::fs::remove_file(&enc);
        let _ = std::fs::remove_file(&dec);
    }

    #[test]
    fn test_stream_roundtrip_cross_chunks() {
        let key = [9u8; KEY_LEN];
        // 恰好两块整块 + 一块不完整，覆盖多分块与结束判定
        let plain = vec![0x5Au8; DEFAULT_CHUNK_SIZE * 2 + 12345];
        let src = temp_path("src.bin");
        let enc = temp_path("src.enc");
        let dec = temp_path("src.dec");
        std::fs::write(&src, &plain).unwrap();

        let n = encrypt_file_stream(&src, &enc, &key).unwrap();
        assert_eq!(n, plain.len() as u64);
        assert_eq!(&std::fs::read(&enc).unwrap()[..12], CHUNK_MAGIC);

        let n = decrypt_file_stream(&enc, &dec, &key).unwrap();
        assert_eq!(n, plain.len() as u64);
        assert_eq!(std::fs::read(&dec).unwrap(), plain);
        assert_eq!(decrypt_file_to_bytes(&enc, &key).unwrap(), plain);

        let _ = std::fs::remove_file(&src);
        let _ = std::fs::remove_file(&enc);
        let _ = std::fs::remove_file(&dec);
    }

    #[test]
    fn test_stream_rejects_truncation_and_removes_partial() {
        let key = [3u8; KEY_LEN];
        let plain = vec![0x11u8; DEFAULT_CHUNK_SIZE + 4096];
        let src = temp_path("trunc_src.bin");
        let enc = temp_path("trunc.enc");
        std::fs::write(&src, &plain).unwrap();
        encrypt_file_stream(&src, &enc, &key).unwrap();

        let mut bytes = std::fs::read(&enc).unwrap();
        bytes.truncate(bytes.len() - 10);
        std::fs::write(&enc, &bytes).unwrap();

        let dec = temp_path("trunc.dec");
        assert!(decrypt_file_stream(&enc, &dec, &key).is_err());
        assert!(!dec.exists(), "失败后应删除半成品明文");
        assert!(decrypt_file_to_bytes(&enc, &key).is_err());

        let _ = std::fs::remove_file(&src);
        let _ = std::fs::remove_file(&enc);
    }

    #[test]
    fn test_stream_rejects_reordered_and_trailing_data() {
        let key = [5u8; KEY_LEN];
        let plain = vec![0x22u8; DEFAULT_CHUNK_SIZE * 2 + 1];
        let src = temp_path("reorder_src.bin");
        let enc = temp_path("reorder.enc");
        std::fs::write(&src, &plain).unwrap();
        encrypt_file_stream(&src, &enc, &key).unwrap();
        let bytes = std::fs::read(&enc).unwrap();

        // 交换前两个完整分块（长度相同），AAD 中的序号绑定应使解密失败
        let block = 4 + NONCE_LEN + DEFAULT_CHUNK_SIZE + 16 + 1;
        let mut swapped = bytes.clone();
        let first = 16..16 + block;
        let second = 16 + block..16 + block * 2;
        swapped[first.clone()].copy_from_slice(&bytes[second.clone()]);
        swapped[second].copy_from_slice(&bytes[first]);
        let enc_swapped = temp_path("swapped.enc");
        std::fs::write(&enc_swapped, &swapped).unwrap();
        assert!(decrypt_file_to_bytes(&enc_swapped, &key).is_err());

        // 合法结束块后追加字节应被拒绝
        let mut trailing = bytes.clone();
        trailing.push(0);
        let enc_trailing = temp_path("trailing.enc");
        std::fs::write(&enc_trailing, &trailing).unwrap();
        assert!(decrypt_file_to_bytes(&enc_trailing, &key).is_err());

        let _ = std::fs::remove_file(&src);
        let _ = std::fs::remove_file(&enc);
        let _ = std::fs::remove_file(&enc_swapped);
        let _ = std::fs::remove_file(&enc_trailing);
    }

    #[test]
    fn test_argon2id_derivation_deterministic() {
        let salt = [0x5au8; 16];
        let key1 = derive_key_argon2id("MySecurePass!99", &salt, 1024, 2, 1).unwrap();
        let key2 = derive_key_argon2id("MySecurePass!99", &salt, 1024, 2, 1).unwrap();
        assert_eq!(key1, key2);

        let key3 = derive_key_argon2id("OtherSecurePass!99", &salt, 1024, 2, 1).unwrap();
        assert_ne!(key1, key3);

        let code = "ABCD-EFGH-JKLM-NPQR-STVW-XYZA";
        let rkey1 = derive_key_recovery_argon2id(code, &salt, 1024, 2, 1).unwrap();
        let rkey2 =
            derive_key_recovery_argon2id("abcd efgh jklm npqr stvw xyza", &salt, 1024, 2, 1)
                .unwrap();
        assert_eq!(rkey1, rkey2);
    }

    #[test]
    fn test_protected_master_key() {
        let raw = [42u8; 32];
        let protected = ProtectedMasterKey::new(raw);
        assert_eq!(*protected, raw);
        assert_eq!(protected.as_bytes(), &raw);

        let cloned = protected.clone();
        assert_eq!(*cloned, raw);
    }

    #[test]
    fn test_stream_encryption_progress() {
        let key = [9u8; KEY_LEN];
        let plain = vec![0x33u8; DEFAULT_CHUNK_SIZE + 1024];
        let src = temp_path("progress_src.bin");
        let enc = temp_path("progress.enc");
        let dec = temp_path("progress.dec");
        std::fs::write(&src, &plain).unwrap();

        let mut enc_updates = 0;
        let mut enc_last_bytes = 0;
        let n = encrypt_file_stream_with_progress(&src, &enc, &key, |done, total| {
            enc_updates += 1;
            enc_last_bytes = done;
            assert_eq!(total, plain.len() as u64);
        })
        .unwrap();
        assert_eq!(n, plain.len() as u64);
        assert_eq!(enc_last_bytes, plain.len() as u64);
        assert!(enc_updates >= 2);

        let mut dec_updates = 0;
        let mut dec_last_bytes = 0;
        let m = decrypt_file_stream_with_progress(&enc, &dec, &key, |done, _total| {
            dec_updates += 1;
            dec_last_bytes = done;
        })
        .unwrap();
        assert_eq!(m, plain.len() as u64);
        assert_eq!(dec_last_bytes, plain.len() as u64);
        assert!(dec_updates >= 2);

        let _ = std::fs::remove_file(&src);
        let _ = std::fs::remove_file(&enc);
        let _ = std::fs::remove_file(&dec);
    }

    #[test]
    fn test_hmac_sha256_verification() {
        let key = b"test_secret_key_12345";
        let data = b"filelocker security guard state data";
        let mac = compute_hmac_sha256(key, data);
        assert!(verify_hmac_sha256(key, data, &mac));

        // 篡改数据应校验失败
        let corrupted_data = b"filelocker security guard state data corrupted";
        assert!(!verify_hmac_sha256(key, corrupted_data, &mac));

        // 错误密钥应校验失败
        let wrong_key = b"wrong_secret_key_99999";
        assert!(!verify_hmac_sha256(wrong_key, data, &mac));
    }

    #[test]
    fn test_generate_secure_password() {
        // 基本长度与排除易混淆字符校验
        for _ in 0..10 {
            let p = generate_secure_password(20, true, true, true, true, true).unwrap();
            assert_eq!(p.len(), 20);
            assert!(p.chars().any(|c| c.is_ascii_uppercase()));
            assert!(p.chars().any(|c| c.is_ascii_lowercase()));
            assert!(p.chars().any(|c| c.is_ascii_digit()));
            assert!(p.chars().any(|c| !c.is_ascii_alphanumeric()));
            for amb in ['0', 'O', 'o', '1', 'l', 'I'] {
                assert!(!p.contains(amb), "不应包含易混淆字符 {amb}: {p}");
            }
        }
        // 未选任何字符集应报错
        assert!(generate_secure_password(16, false, false, false, false, false).is_err());
    }

    #[test]
    fn test_range_read_integrity_reencrypt_and_sha256() {
        let dir = std::env::temp_dir().join(format!("flck_crypto_ext_{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let src = dir.join("video.bin");
        let enc1 = dir.join("video1.enc");
        let enc2 = dir.join("video2.enc");

        // 构造跨越 2MB 分块边界的 4.5MB 测试数据
        let size = DEFAULT_CHUNK_SIZE * 2 + 512 * 1024;
        let plain: Vec<u8> = (0..size).map(|i| ((i * 31 + 7) % 251) as u8).collect();
        std::fs::write(&src, &plain).unwrap();

        let key1 = [0x11u8; KEY_LEN];
        let key2 = [0x22u8; KEY_LEN];
        encrypt_file_stream(&src, &enc1, &key1).unwrap();

        // 1. 完整性校验与指纹验证
        assert_eq!(verify_encrypted_file_integrity(&enc1, &key1).unwrap(), size as u64);
        assert_eq!(
            sha256_encrypted_file(&enc1, &key1).unwrap(),
            sha256_bytes(&plain)
        );
        assert_eq!(sha256_file(&src).unwrap(), sha256_bytes(&plain));

        // 2. O(1) 跨块区间随机解密验证
        let start = (DEFAULT_CHUNK_SIZE - 128) as u64;
        let req_len = 512usize;
        let (total, slice) = read_encrypted_file_range(&enc1, &key1, start, req_len).unwrap();
        assert_eq!(total, size as u64);
        assert_eq!(slice.as_slice(), &plain[start as usize..start as usize + req_len]);

        // 尾部区间读取
        let tail_start = (size - 300) as u64;
        let (_, tail_slice) = read_encrypted_file_range(&enc1, &key1, tail_start, 1024).unwrap();
        assert_eq!(tail_slice.as_slice(), &plain[tail_start as usize..]);

        // 3. 跨库无明文重加密验证
        let re_len = reencrypt_file_stream(&enc1, &key1, &enc2, &key2).unwrap();
        assert_eq!(re_len, size as u64);
        assert_eq!(
            sha256_encrypted_file(&enc2, &key2).unwrap(),
            sha256_bytes(&plain)
        );

        // 4. 篡改密文字节后完整性校验必须失败
        let mut tampered = std::fs::read(&enc1).unwrap();
        let mid = tampered.len() / 2;
        tampered[mid] ^= 0xFF;
        std::fs::write(&enc1, &tampered).unwrap();
        assert!(verify_encrypted_file_integrity(&enc1, &key1).is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_stream_v3_compression_roundtrip_and_tamper_guards() {
        let dir = std::env::temp_dir().join(format!("flck_crypto_v3_{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();

        assert!(should_compress_path(Path::new("contract.pdf")));
        assert!(should_compress_path(Path::new("logs.json")));
        assert!(!should_compress_path(Path::new("photo.JPG")));
        assert!(!should_compress_path(Path::new("video.mp4")));
        assert!(!should_compress_path(Path::new("archive.zip")));

        // 1. 高冗余文档 + 不可压缩随机尾巴混合（跨越 2MB 分块边界，测试自动降级不膨胀）
        let mut plain = vec![b'A'; DEFAULT_CHUNK_SIZE + 500_000];
        plain.extend_from_slice(b"\"filelocker_v3_compression_marker\"");
        let random_tail: Vec<u8> = (0..120_000)
            .map(|i| ((i * 73 + 19) ^ (i >> 3)) as u8)
            .collect();
        plain.extend_from_slice(&random_tail);

        let src = dir.join("doc.txt");
        let enc_v3 = dir.join("doc.v3.enc");
        let enc_v3_re = dir.join("doc.v3.re.enc");
        let dec = dir.join("doc.dec.txt");
        std::fs::write(&src, &plain).unwrap();

        let key1 = [0x61u8; KEY_LEN];
        let key2 = [0x72u8; KEY_LEN];
        let written = encrypt_file_stream_smart_with_progress(&src, &enc_v3, &key1, true, |_, _| {})
            .unwrap();
        assert_eq!(written, plain.len() as u64);

        let cipher_bytes = std::fs::read(&enc_v3).unwrap();
        assert_eq!(&cipher_bytes[..12], CHUNK_MAGIC_V3);
        assert!(
            cipher_bytes.len() < plain.len() / 2,
            "v3 压缩应显著缩小可压缩明文体积"
        );

        // 2. 流式解密、内存解密、SHA-256、完整性校验
        assert_eq!(decrypt_file_stream(&enc_v3, &dec, &key1).unwrap(), plain.len() as u64);
        assert_eq!(std::fs::read(&dec).unwrap(), plain);
        assert_eq!(decrypt_file_to_bytes(&enc_v3, &key1).unwrap(), plain);
        assert_eq!(sha256_encrypted_file(&enc_v3, &key1).unwrap(), sha256_bytes(&plain));
        assert_eq!(verify_encrypted_file_integrity(&enc_v3, &key1).unwrap(), plain.len() as u64);

        // 3. 跨块区间随机解密（Range Seek）
        let start = (DEFAULT_CHUNK_SIZE - 100) as u64;
        let (total, slice) = read_encrypted_file_range(&enc_v3, &key1, start, 600).unwrap();
        assert_eq!(total, plain.len() as u64);
        assert_eq!(slice.as_slice(), &plain[start as usize..start as usize + 600]);

        // 4. 跨库无解压重加密保持 v3 格式
        assert_eq!(reencrypt_file_stream(&enc_v3, &key1, &enc_v3_re, &key2).unwrap(), plain.len() as u64);
        assert_eq!(&std::fs::read(&enc_v3_re).unwrap()[..12], CHUNK_MAGIC_V3);
        assert_eq!(decrypt_file_to_bytes(&enc_v3_re, &key2).unwrap(), plain);

        // 5. 篡改 v3 分块 flags（最后一个字节中的标志位）必须触发拒绝
        let mut tampered_flags = cipher_bytes.clone();
        let meta_pos = tampered_flags.len() - 5;
        tampered_flags[meta_pos] ^= CHUNK_V3_FLAG_COMPRESSED;
        let enc_bad = dir.join("bad_flags.enc");
        std::fs::write(&enc_bad, &tampered_flags).unwrap();
        assert!(verify_encrypted_file_integrity(&enc_bad, &key1).is_err());

        // 篡改未知高比特位或 raw_plain_len 同样必须拒绝
        let mut tampered_len = cipher_bytes.clone();
        let len_pos = tampered_len.len() - 1;
        tampered_len[len_pos] ^= 0x01;
        let enc_bad_len = dir.join("bad_len.enc");
        std::fs::write(&enc_bad_len, &tampered_len).unwrap();
        assert!(decrypt_file_to_bytes(&enc_bad_len, &key1).is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_totp_rfc6238_and_otpauth_uri() {
        // RFC 6238 官方测试向量：secret = "12345678901234567890" (Base32 = GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ), t=59 => SHA1 8位 = 94287082
        let res_raw = compute_totp("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", 59).unwrap();
        assert_eq!(res_raw.code, "287082");
        assert_eq!(res_raw.remaining_secs, 1);

        let uri = "otpauth://totp/GitHub:alice%40example.com?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&algorithm=SHA1&digits=8&period=30&issuer=GitHub";
        let res_uri = compute_totp(uri, 59).unwrap();
        assert_eq!(res_uri.code, "94287082");
        assert_eq!(res_uri.issuer.as_deref(), Some("GitHub"));
        assert_eq!(res_uri.account.as_deref(), Some("alice@example.com"));

        // SHA256 与 SHA512 基本可用性校验
        assert_eq!(
            compute_totp(
                "otpauth://totp/Test:a?secret=JBSWY3DPEHPK3PXP&algorithm=SHA256&digits=6&period=30",
                1_700_000_000
            )
            .unwrap()
            .code
            .len(),
            6
        );
        assert!(compute_totp("invalid$secret", 100).is_err());
    }

    #[test]
    fn test_shamir_gf256_threshold_secret_sharing() {
        for x in 1..=255u8 {
            assert_eq!(gf_mul(x, gf_inv(x)), 1);
        }
        let mut secret = [0u8; KEY_LEN];
        for (i, b) in secret.iter_mut().enumerate() {
            *b = ((i * 37 + 11) ^ 0xA5) as u8;
        }
        let shards = split_secret_shamir(&secret, 2, 3).unwrap();
        assert_eq!(shards.len(), 3);

        // 单分片不足以恢复
        assert!(combine_shards_shamir(&shards[0..1]).is_err());
        // 任意两份均应无损重建
        assert_eq!(combine_shards_shamir(&[shards[0].clone(), shards[1].clone()]).unwrap(), secret);
        assert_eq!(combine_shards_shamir(&[shards[0].clone(), shards[2].clone()]).unwrap(), secret);
        assert_eq!(combine_shards_shamir(&[shards[1].clone(), shards[2].clone()]).unwrap(), secret);
        // 重复分片与篡改分片均应拦截
        assert!(combine_shards_shamir(&[shards[0].clone(), shards[0].clone()]).is_err());
        let mut tampered = shards[0].clone();
        let last = tampered.pop().unwrap();
        tampered.push(if last == 'A' { 'B' } else { 'A' });
        assert!(combine_shards_shamir(&[tampered, shards[1].clone()]).is_err());
    }
}
