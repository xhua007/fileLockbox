use chrono::Utc;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::{Cursor, Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};
use zeroize::Zeroize;
use zip::{write::FileOptions, CompressionMethod, ZipArchive, ZipWriter};

use crate::crypto;

pub const PACK_MAGIC: &[u8; 12] = b"FLCK_PACK\x01\x00\x00";
pub const VAULT_BACKUP_MAGIC: &[u8; 12] = b"FLCK_BKUP\x01\x00\x00";

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct FlockPackItem {
    pub name: String,
    pub kind: String,
    pub size: u64,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct FlockManifest {
    pub version: u32,
    pub created_at: i64,
    pub items: Vec<FlockPackItem>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct VaultBackupManifest {
    pub version: u32,
    pub vault_name: String,
    pub created_at: i64,
    pub entry_count: usize,
    pub payload_sha256: String,
}

/// 校验 zip 条目相对路径安全性（防御 Zip Slip 路径穿越攻击）。
fn safe_relative_path(raw: &str) -> Result<PathBuf, String> {
    let p = Path::new(raw);
    let mut clean = PathBuf::new();
    for comp in p.components() {
        match comp {
            Component::Normal(s) => clean.push(s),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(format!("检测到非法压缩包路径（拒绝穿越）: {raw}"));
            }
        }
    }
    if clean.as_os_str().is_empty() {
        return Err("压缩包条目路径为空".into());
    }
    Ok(clean)
}

/// 将内存 zip 字节与清单使用独立口令（Argon2id + AES-256-GCM 分块流）写为 `.flock` 加密包。
pub fn write_flock_pack_from_zip(
    zip_bytes: &[u8],
    manifest: &FlockManifest,
    password: &str,
    out_path: &Path,
) -> Result<(), String> {
    if password.chars().count() < 4 {
        return Err("传输口令至少需要 4 位字符".into());
    }

    let mut salt = [0u8; crypto::SALT_LEN];
    rand::thread_rng().fill_bytes(&mut salt);

    let mem_kib = crypto::ARGON2_DEFAULT_MEMORY_KIB;
    let iters = crypto::ARGON2_DEFAULT_ITERATIONS;
    let para = crypto::ARGON2_DEFAULT_PARALLELISM;
    let mut key = crypto::derive_key_argon2id(password, &salt, mem_kib, iters, para)?;

    let manifest_json =
        serde_json::to_vec(manifest).map_err(|e| format!("序列化包清单失败: {e}"))?;
    let manifest_cipher = crypto::encrypt(&manifest_json, &key)?;

    if let Some(parent) = out_path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("创建目标目录失败: {e}"))?;
    }

    let res = (|| -> Result<(), String> {
        let mut writer =
            File::create(out_path).map_err(|e| format!("创建 .flock 文件失败: {e}"))?;
        writer
            .write_all(PACK_MAGIC)
            .map_err(|e| format!("写入魔数失败: {e}"))?;
        writer
            .write_all(&salt)
            .map_err(|e| format!("写入盐值失败: {e}"))?;
        writer
            .write_all(&mem_kib.to_be_bytes())
            .map_err(|e| format!("写入 Argon2 参数失败: {e}"))?;
        writer
            .write_all(&iters.to_be_bytes())
            .map_err(|e| format!("写入 Argon2 参数失败: {e}"))?;
        writer
            .write_all(&para.to_be_bytes())
            .map_err(|e| format!("写入 Argon2 参数失败: {e}"))?;
        writer
            .write_all(&(manifest_cipher.len() as u32).to_be_bytes())
            .map_err(|e| format!("写入清单长度失败: {e}"))?;
        writer
            .write_all(&manifest_cipher)
            .map_err(|e| format!("写入加密清单失败: {e}"))?;

        crypto::encrypt_reader_to_writer(
            Cursor::new(zip_bytes),
            zip_bytes.len() as u64,
            &mut writer,
            &key,
            |_, _| {},
        )?;
        Ok(())
    })();

    key.zeroize();
    if res.is_err() {
        let _ = fs::remove_file(out_path);
    }
    res
}

struct PackHeader {
    key: [u8; crypto::KEY_LEN],
    manifest: FlockManifest,
    payload_offset: u64,
    payload_len: u64,
}

impl Drop for PackHeader {
    fn drop(&mut self) {
        self.key.zeroize();
    }
}

fn read_and_unlock_pack_header(pack_path: &Path, password: &str) -> Result<PackHeader, String> {
    let mut file = File::open(pack_path).map_err(|e| format!("打开 .flock 文件失败: {e}"))?;
    let file_len = file
        .metadata()
        .map_err(|e| format!("读取文件属性失败: {e}"))?
        .len();
    if file_len < 44 {
        return Err("无效的 .flock 文件（文件过小）".into());
    }

    let mut magic = [0u8; 12];
    file.read_exact(&mut magic)
        .map_err(|e| format!("读取头部失败: {e}"))?;
    if &magic != PACK_MAGIC {
        return Err("不是有效的 FileLocker 独立加密包（.flock）".into());
    }

    let mut salt = [0u8; crypto::SALT_LEN];
    file.read_exact(&mut salt)
        .map_err(|e| format!("读取盐值失败: {e}"))?;

    let mut u32_buf = [0u8; 4];
    file.read_exact(&mut u32_buf)
        .map_err(|e| format!("读取参数失败: {e}"))?;
    let mem_kib = u32::from_be_bytes(u32_buf);
    file.read_exact(&mut u32_buf)
        .map_err(|e| format!("读取参数失败: {e}"))?;
    let iters = u32::from_be_bytes(u32_buf);
    file.read_exact(&mut u32_buf)
        .map_err(|e| format!("读取参数失败: {e}"))?;
    let para = u32::from_be_bytes(u32_buf);

    file.read_exact(&mut u32_buf)
        .map_err(|e| format!("读取清单长度失败: {e}"))?;
    let manifest_len = u32::from_be_bytes(u32_buf) as usize;
    if manifest_len == 0 || manifest_len > 10 * 1024 * 1024 {
        return Err("加密包清单长度异常".into());
    }

    let mut manifest_cipher = vec![0u8; manifest_len];
    file.read_exact(&mut manifest_cipher)
        .map_err(|e| format!("读取加密清单失败: {e}"))?;

    let key = crypto::derive_key_argon2id(password, &salt, mem_kib, iters, para)?;
    let manifest_json = crypto::decrypt(&manifest_cipher, &key)
        .map_err(|_| "传输口令错误，或加密包已损坏".to_string())?;
    let manifest: FlockManifest = serde_json::from_slice(&manifest_json)
        .map_err(|e| format!("解析加密包清单失败: {e}"))?;

    let payload_offset = file
        .stream_position()
        .map_err(|e| format!("定位载荷偏移失败: {e}"))?;
    let payload_len = file_len.saturating_sub(payload_offset);

    Ok(PackHeader {
        key,
        manifest,
        payload_offset,
        payload_len,
    })
}

/// 校验口令并读取 `.flock` 包内清单信息（不解压有效载荷）。
pub fn inspect_flock_pack(pack_path: &Path, password: &str) -> Result<FlockManifest, String> {
    let header = read_and_unlock_pack_header(pack_path, password)?;
    Ok(header.manifest.clone())
}

/// 解密 `.flock` 加密包并解压还原到指定目录。
pub fn extract_flock_pack_to_dir(
    pack_path: &Path,
    password: &str,
    target_dir: &Path,
) -> Result<Vec<PathBuf>, String> {
    let header = read_and_unlock_pack_header(pack_path, password)?;
    let mut file = File::open(pack_path).map_err(|e| format!("打开 .flock 文件失败: {e}"))?;
    file.seek(SeekFrom::Start(header.payload_offset))
        .map_err(|e| format!("定位加密载荷失败: {e}"))?;

    let mut zip_bytes =
        crypto::decrypt_chunk_stream_from_reader(file, header.payload_len, &header.key)?;
    let res = extract_zip_bytes_safely(&zip_bytes, target_dir);
    zip_bytes.zeroize();
    res
}

fn extract_zip_bytes_safely(zip_bytes: &[u8], target_dir: &Path) -> Result<Vec<PathBuf>, String> {
    fs::create_dir_all(target_dir).map_err(|e| format!("创建目标目录失败: {e}"))?;
    let mut archive =
        ZipArchive::new(Cursor::new(zip_bytes)).map_err(|e| format!("打开归档流失败: {e}"))?;

    let mut top_level_paths: Vec<PathBuf> = Vec::new();
    for i in 0..archive.len() {
        let mut entry = archive
            .by_index(i)
            .map_err(|e| format!("读取压缩条目失败: {e}"))?;
        let rel = safe_relative_path(entry.name())?;
        let dest = target_dir.join(&rel);

        // 记录顶层路径以便返回或导入
        if let Some(first_comp) = rel.components().next() {
            let top = target_dir.join(first_comp.as_os_str());
            if !top_level_paths.contains(&top) {
                top_level_paths.push(top);
            }
        }

        if entry.is_dir() {
            fs::create_dir_all(&dest).map_err(|e| format!("创建目录失败: {e}"))?;
        } else {
            if let Some(parent) = dest.parent() {
                fs::create_dir_all(parent).map_err(|e| format!("创建父目录失败: {e}"))?;
            }
            let mut out = File::create(&dest).map_err(|e| format!("写入解压文件失败: {e}"))?;
            std::io::copy(&mut entry, &mut out)
                .map_err(|e| format!("复制解压内容失败: {e}"))?;
        }
    }

    Ok(top_level_paths)
}

/// 导出整库加密备份包（`.flockvault`）：原样打包所有已加密元文件与分块密文，0 明文接触。
pub fn export_vault_backup(
    vault_dir: &Path,
    vault_name: &str,
    entry_count: usize,
    out_path: &Path,
) -> Result<(), String> {
    let mut zip_buf: Vec<u8> = Vec::new();
    {
        let mut zip = ZipWriter::new(Cursor::new(&mut zip_buf));
        let opts = FileOptions::<'_, ()>::default().compression_method(CompressionMethod::Stored);

        for name in ["salt.bin", "keyring.json", "index.enc", "index.enc.bak"] {
            let p = vault_dir.join(name);
            if p.exists() && p.is_file() {
                zip.start_file(name, opts)
                    .map_err(|e| format!("打包元文件失败: {e}"))?;
                let bytes = fs::read(&p).map_err(|e| format!("读取 {name} 失败: {e}"))?;
                zip.write_all(&bytes)
                    .map_err(|e| format!("写入 {name} 失败: {e}"))?;
            }
        }

        let data_dir = vault_dir.join("data");
        if data_dir.exists() && data_dir.is_dir() {
            for entry in fs::read_dir(&data_dir).map_err(|e| format!("读取 data 目录失败: {e}"))? {
                let entry = entry.map_err(|e| format!("遍历密文失败: {e}"))?;
                let p = entry.path();
                if p.is_file() {
                    if let Some(fname) = p.file_name().and_then(|s| s.to_str()) {
                        if fname.starts_with('.') {
                            continue;
                        }
                        zip.start_file(format!("data/{fname}"), opts)
                            .map_err(|e| format!("打包密文条目失败: {e}"))?;
                        let mut f = File::open(&p).map_err(|e| format!("读取密文失败: {e}"))?;
                        std::io::copy(&mut f, &mut zip)
                            .map_err(|e| format!("写入密文流失败: {e}"))?;
                    }
                }
            }
        }

        zip.finish().map_err(|e| format!("完成备份归档失败: {e}"))?;
    }

    let mut hasher = Sha256::new();
    hasher.update(&zip_buf);
    let payload_sha256 = hex_encode(&hasher.finalize());

    let manifest = VaultBackupManifest {
        version: 1,
        vault_name: vault_name.to_string(),
        created_at: Utc::now().timestamp_millis(),
        entry_count,
        payload_sha256,
    };
    let manifest_bytes =
        serde_json::to_vec(&manifest).map_err(|e| format!("序列化备份清单失败: {e}"))?;

    if let Some(parent) = out_path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("创建目标目录失败: {e}"))?;
    }

    let mut out = File::create(out_path).map_err(|e| format!("创建备份文件失败: {e}"))?;
    out.write_all(VAULT_BACKUP_MAGIC)
        .map_err(|e| format!("写入备份魔数失败: {e}"))?;
    out.write_all(&(manifest_bytes.len() as u32).to_be_bytes())
        .map_err(|e| format!("写入清单长度失败: {e}"))?;
    out.write_all(&manifest_bytes)
        .map_err(|e| format!("写入备份清单失败: {e}"))?;
    out.write_all(&zip_buf)
        .map_err(|e| format!("写入备份数据失败: {e}"))?;
    out.flush().map_err(|e| format!("刷盘失败: {e}"))?;
    Ok(())
}

/// 从 `.flockvault` 整库备份恢复为独立的保险箱目录，校验完整性与路径安全。
pub fn import_vault_backup(
    backup_path: &Path,
    target_vault_dir: &Path,
) -> Result<VaultBackupManifest, String> {
    let mut file = File::open(backup_path).map_err(|e| format!("打开备份文件失败: {e}"))?;
    let mut magic = [0u8; 12];
    file.read_exact(&mut magic)
        .map_err(|e| format!("读取备份头部失败: {e}"))?;
    if &magic != VAULT_BACKUP_MAGIC {
        return Err("不是有效的 FileLocker 整库备份包（.flockvault）".into());
    }

    let mut len_buf = [0u8; 4];
    file.read_exact(&mut len_buf)
        .map_err(|e| format!("读取备份清单长度失败: {e}"))?;
    let manifest_len = u32::from_be_bytes(len_buf) as usize;
    if manifest_len == 0 || manifest_len > 2 * 1024 * 1024 {
        return Err("备份清单长度异常".into());
    }

    let mut manifest_bytes = vec![0u8; manifest_len];
    file.read_exact(&mut manifest_bytes)
        .map_err(|e| format!("读取备份清单失败: {e}"))?;
    let manifest: VaultBackupManifest = serde_json::from_slice(&manifest_bytes)
        .map_err(|e| format!("解析备份清单失败: {e}"))?;

    let mut zip_buf = Vec::new();
    file.read_to_end(&mut zip_buf)
        .map_err(|e| format!("读取备份载荷失败: {e}"))?;

    let mut hasher = Sha256::new();
    hasher.update(&zip_buf);
    let actual_sha = hex_encode(&hasher.finalize());
    if actual_sha != manifest.payload_sha256 {
        return Err("备份文件 SHA-256 完整性校验失败，文件可能已损坏或被篡改".into());
    }

    extract_zip_bytes_safely(&zip_buf, target_vault_dir)?;

    if !target_vault_dir.join("salt.bin").exists() || !target_vault_dir.join("index.enc").exists() {
        let _ = fs::remove_dir_all(target_vault_dir);
        return Err("备份包缺少必要的保险箱核心文件（salt.bin / index.enc）".into());
    }

    let _ = fs::create_dir_all(target_vault_dir.join("data"));
    let _ = fs::create_dir_all(target_vault_dir.join("tmp"));

    Ok(manifest)
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}
