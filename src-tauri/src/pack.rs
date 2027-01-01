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

fn guess_mime_for_html(name: &str) -> &'static str {
    let lower = name.to_ascii_lowercase();
    if lower.ends_with(".png") {
        "image/png"
    } else if lower.ends_with(".jpg") || lower.ends_with(".jpeg") {
        "image/jpeg"
    } else if lower.ends_with(".webp") {
        "image/webp"
    } else if lower.ends_with(".gif") {
        "image/gif"
    } else if lower.ends_with(".pdf") {
        "application/pdf"
    } else if lower.ends_with(".txt")
        || lower.ends_with(".md")
        || lower.ends_with(".csv")
        || lower.ends_with(".json")
    {
        "text/plain;charset=utf-8"
    } else {
        "application/octet-stream"
    }
}

/// 生成零客户端依赖、纯浏览器 WebCrypto (PBKDF2-HMAC-SHA256 60万轮 + AES-256-GCM) 自解密单文件 HTML 包。
pub fn write_self_decrypting_html(
    items: &[(String, Vec<u8>)],
    title: &str,
    password: &str,
    out_path: &Path,
) -> Result<(), String> {
    use aes_gcm::{
        aead::{Aead, KeyInit},
        Aes256Gcm, Nonce,
    };
    use base64::Engine as _;

    if password.chars().count() < 4 {
        return Err("传输口令至少需要 4 位字符".into());
    }
    if items.is_empty() {
        return Err("请至少包含一个可导出条目".into());
    }

    #[derive(Serialize)]
    struct HtmlBundleEntry {
        name: String,
        size: usize,
        offset: usize,
        mime: String,
    }

    let mut meta_list = Vec::with_capacity(items.len());
    let mut raw_concat = Vec::new();
    for (name, bytes) in items {
        let offset = raw_concat.len();
        raw_concat.extend_from_slice(bytes);
        meta_list.push(HtmlBundleEntry {
            name: name.clone(),
            size: bytes.len(),
            offset,
            mime: guess_mime_for_html(name).to_string(),
        });
    }

    let meta_json =
        serde_json::to_vec(&meta_list).map_err(|e| format!("序列化 HTML 清单失败: {e}"))?;
    let mut plain = Vec::with_capacity(8 + 4 + meta_json.len() + raw_concat.len());
    plain.extend_from_slice(b"FLHTML01");
    plain.extend_from_slice(&(meta_json.len() as u32).to_be_bytes());
    plain.extend_from_slice(&meta_json);
    plain.extend_from_slice(&raw_concat);
    raw_concat.zeroize();

    let mut salt = [0u8; 16];
    let mut iv = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut salt);
    rand::thread_rng().fill_bytes(&mut iv);
    let iterations: u32 = crypto::PBKDF2_ITERATIONS;
    let mut key = crypto::derive_key_password_with_iter(password, &salt, iterations);

    let cipher = Aes256Gcm::new_from_slice(&key).map_err(|e| format!("初始化 AES 失败: {e}"))?;
    let ciphertext = cipher
        .encrypt(Nonce::from_slice(&iv), plain.as_slice())
        .map_err(|e| format!("AES-GCM 加密失败: {e}"))?;
    key.zeroize();
    plain.zeroize();

    let b64 = base64::engine::general_purpose::STANDARD;
    let payload_obj = serde_json::json!({
        "v": 1,
        "title": title,
        "kdf": "PBKDF2-SHA256",
        "iter": iterations,
        "salt": b64.encode(salt),
        "iv": b64.encode(iv),
        "cipher": b64.encode(&ciphertext),
        "count": items.len(),
        "created_at": Utc::now().timestamp_millis(),
    });
    let safe_json = serde_json::to_string(&payload_obj)
        .map_err(|e| format!("序列化载荷 JSON 失败: {e}"))?
        .replace("</", "<\\/");

    let safe_title = title
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;");

    let html = format!(
        r#"<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="UTF-8"/>
<meta name="viewport" content="width=device-width,initial-scale=1"/>
<title>{safe_title} - FileLocker 安全加密包</title>
<style>
  :root {{ color-scheme: light dark; --bg:#f5f5f7; --card:#ffffff; --text:#1d1d1f; --sub:#6e6e73; --line:rgba(60,60,67,0.16); --blue:#007aff; --danger:#ff3b30; }}
  @media (prefers-color-scheme:dark) {{ :root {{ --bg:#161618; --card:#232326; --text:#f5f5f7; --sub:#98989d; --line:rgba(255,255,255,0.14); --blue:#0a84ff; }} }}
  * {{ box-sizing:border-box; }}
  body {{ margin:0; min-height:100vh; font-family:-apple-system,BlinkMacSystemFont,"SF Pro Text","PingFang SC",sans-serif; background:var(--bg); color:var(--text); display:flex; align-items:center; justify-content:center; padding:24px; }}
  .card {{ width:100%; max-width:560px; background:var(--card); border:0.5px solid var(--line); border-radius:18px; padding:28px; box-shadow:0 20px 50px rgba(0,0,0,0.12); }}
  .badge {{ display:inline-flex; align-items:center; gap:6px; padding:4px 10px; border-radius:999px; background:rgba(0,122,255,0.12); color:var(--blue); font-size:12px; font-weight:600; margin-bottom:12px; }}
  h1 {{ margin:0 0 6px; font-size:20px; letter-spacing:-0.3px; }}
  .desc {{ font-size:13px; color:var(--sub); line-height:1.55; margin-bottom:18px; }}
  input {{ width:100%; padding:11px 13px; border-radius:10px; border:1px solid var(--line); background:transparent; color:var(--text); font-size:14px; outline:none; margin-bottom:12px; }}
  input:focus {{ border-color:var(--blue); box-shadow:0 0 0 3px rgba(0,122,255,0.18); }}
  button {{ border:none; border-radius:10px; padding:10px 16px; font-size:14px; font-weight:600; cursor:pointer; background:var(--blue); color:#fff; width:100%; }}
  button:disabled {{ opacity:0.55; cursor:default; }}
  .err {{ color:var(--danger); font-size:12.5px; margin:8px 0 0; min-height:18px; }}
  .list {{ margin-top:16px; border:0.5px solid var(--line); border-radius:12px; overflow:hidden; }}
  .row {{ display:flex; align-items:center; justify-content:space-between; gap:10px; padding:10px 12px; border-bottom:0.5px solid var(--line); font-size:13px; }}
  .row:last-child {{ border-bottom:none; }}
  .row-name {{ flex:1; overflow:hidden; text-overflow:ellipsis; white-space:nowrap; font-weight:500; }}
  .row-meta {{ font-size:11.5px; color:var(--sub); font-variant-numeric:tabular-nums; }}
  .btn-sm {{ width:auto; padding:5px 11px; font-size:12px; border-radius:7px; background:rgba(0,122,255,0.12); color:var(--blue); }}
  .preview-box {{ margin-top:14px; padding:12px; border-radius:10px; border:0.5px solid var(--line); max-height:320px; overflow:auto; font-size:12.5px; }}
  .preview-box img {{ max-width:100%; border-radius:8px; display:block; margin:0 auto; }}
  .preview-box pre {{ margin:0; white-space:pre-wrap; word-break:break-word; font-family:ui-monospace,monospace; }}
</style>
</head>
<body>
<div class="card">
  <div class="badge">AES-256-GCM 离线浏览器自解密</div>
  <h1 id="pkgTitle">{safe_title}</h1>
  <div class="desc" id="pkgMeta">正在初始化安全解密环境…</div>
  <div id="unlockPane">
    <input id="pw" type="password" placeholder="输入提取口令（纯本地浏览器计算解密，不上传任何数据）"/>
    <button id="unlockBtn">立即解密查看</button>
    <div class="err" id="err"></div>
  </div>
  <div id="filesPane" style="display:none;">
    <div class="list" id="fileList"></div>
    <div class="preview-box" id="previewBox" style="display:none;"></div>
  </div>
</div>
<script id="fl-payload" type="application/json">{safe_json}</script>
<script>
(function(){{
  const payload = JSON.parse(document.getElementById('fl-payload').textContent);
  document.getElementById('pkgMeta').textContent = '共 ' + payload.count + ' 个加密文件 · PBKDF2-SHA256 (' + payload.iter.toLocaleString() + ' 轮) + AES-256-GCM';
  const b64ToBytes = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
  const fmtSize = n => n < 1024 ? n + ' B' : (n < 1048576 ? (n/1024).toFixed(1)+' KB' : (n/1048576).toFixed(2)+' MB');
  const btn = document.getElementById('unlockBtn');
  const pw = document.getElementById('pw');
  const err = document.getElementById('err');
  async function runUnlock(){{
    err.textContent = '';
    if(!window.crypto || !window.crypto.subtle){{ err.textContent = '当前浏览环境不支持 WebCrypto，请改用 Chrome / Safari / Edge 打开本文件。'; return; }}
    if(!pw.value){{ err.textContent = '请输入提取口令'; return; }}
    btn.disabled = true; btn.textContent = '正在派生密钥并解密…';
    try {{
      const enc = new TextEncoder();
      const baseKey = await crypto.subtle.importKey('raw', enc.encode(pw.value), 'PBKDF2', false, ['deriveKey']);
      const aesKey = await crypto.subtle.deriveKey(
        {{ name:'PBKDF2', salt:b64ToBytes(payload.salt), iterations:payload.iter, hash:'SHA-256' }},
        baseKey,
        {{ name:'AES-GCM', length:256 }},
        false,
        ['decrypt']
      );
      const decBuf = await crypto.subtle.decrypt({{ name:'AES-GCM', iv:b64ToBytes(payload.iv) }}, aesKey, b64ToBytes(payload.cipher));
      const bytes = new Uint8Array(decBuf);
      const magic = new TextDecoder().decode(bytes.slice(0, 8));
      if(magic !== 'FLHTML01') throw new Error('无效格式');
      const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
      const metaLen = dv.getUint32(8, false);
      const meta = JSON.parse(new TextDecoder().decode(bytes.slice(12, 12 + metaLen)));
      const dataStart = 12 + metaLen;
      document.getElementById('unlockPane').style.display = 'none';
      const filesPane = document.getElementById('filesPane');
      const list = document.getElementById('fileList');
      const preview = document.getElementById('previewBox');
      filesPane.style.display = 'block';
      list.innerHTML = '';
      meta.forEach(item => {{
        const slice = bytes.slice(dataStart + item.offset, dataStart + item.offset + item.size);
        const row = document.createElement('div'); row.className = 'row';
        const nm = document.createElement('span'); nm.className = 'row-name'; nm.textContent = item.name;
        const sz = document.createElement('span'); sz.className = 'row-meta'; sz.textContent = fmtSize(item.size);
        row.appendChild(nm); row.appendChild(sz);
        if(item.mime.startsWith('image/') || item.mime.startsWith('text/')){{
          const pvBtn = document.createElement('button'); pvBtn.className = 'btn-sm'; pvBtn.textContent = '预览';
          pvBtn.onclick = () => {{
            preview.style.display = 'block'; preview.innerHTML = '';
            if(item.mime.startsWith('image/')){{
              const img = document.createElement('img');
              img.src = URL.createObjectURL(new Blob([slice], {{ type:item.mime }}));
              preview.appendChild(img);
            }} else {{
              const pre = document.createElement('pre');
              pre.textContent = new TextDecoder().decode(slice);
              preview.appendChild(pre);
            }}
          }};
          row.appendChild(pvBtn);
        }}
        const dlBtn = document.createElement('button'); dlBtn.className = 'btn-sm'; dlBtn.textContent = '保存';
        dlBtn.onclick = () => {{
          const a = document.createElement('a');
          a.href = URL.createObjectURL(new Blob([slice], {{ type:item.mime }}));
          a.download = item.name.split('/').pop() || 'file';
          a.click();
        }};
        row.appendChild(dlBtn);
        list.appendChild(row);
      }});
    }} catch(e) {{
      err.textContent = '提取口令错误或文件已被篡改';
      btn.disabled = false; btn.textContent = '立即解密查看';
    }}
  }}
  btn.addEventListener('click', runUnlock);
  pw.addEventListener('keydown', e => {{ if(e.key === 'Enter') runUnlock(); }});
}})();
</script>
</body>
</html>"#
    );

    if let Some(parent) = out_path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("创建目标目录失败: {e}"))?;
    }
    fs::write(out_path, html.as_bytes()).map_err(|e| format!("写入自解密 HTML 文件失败: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_self_decrypting_html_roundtrip() {
        use aes_gcm::{aead::Aead, KeyInit, Aes256Gcm, Nonce};
        use base64::Engine as _;

        let dir = std::env::temp_dir().join(format!("fl_html_pack_{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let out_html = dir.join("share.html");

        let items = vec![
            ("contract</script>.txt".to_string(), b"Confidential Agreement 2027".to_vec()),
            ("photo.png".to_string(), vec![137, 80, 78, 71, 13, 10, 26, 10]),
        ];
        write_self_decrypting_html(&items, "Test<Share>", "share-pass-888", &out_html).unwrap();

        let html = fs::read_to_string(&out_html).unwrap();
        assert!(!html.contains("</script>.txt"), "文件名中的闭合 script 标签必须被转义");
        let start = html.find(r#"<script id="fl-payload" type="application/json">"#).unwrap()
            + r#"<script id="fl-payload" type="application/json">"#.len();
        let end = html[start..].find("</script>").unwrap() + start;
        let payload_json = html[start..end].replace("<\\/", "</");
        let val: serde_json::Value = serde_json::from_str(&payload_json).unwrap();

        let b64 = base64::engine::general_purpose::STANDARD;
        let salt = b64.decode(val["salt"].as_str().unwrap()).unwrap();
        let iv = b64.decode(val["iv"].as_str().unwrap()).unwrap();
        let cipher_bytes = b64.decode(val["cipher"].as_str().unwrap()).unwrap();
        let iter = val["iter"].as_u64().unwrap() as u32;

        let key = crypto::derive_key_password_with_iter("share-pass-888", &salt, iter);
        let dec = Aes256Gcm::new_from_slice(&key)
            .unwrap()
            .decrypt(Nonce::from_slice(&iv), cipher_bytes.as_slice())
            .unwrap();
        assert_eq!(&dec[..8], b"FLHTML01");
        let meta_len = u32::from_be_bytes([dec[8], dec[9], dec[10], dec[11]]) as usize;
        let meta: Vec<serde_json::Value> = serde_json::from_slice(&dec[12..12 + meta_len]).unwrap();
        assert_eq!(meta.len(), 2);
        assert_eq!(meta[0]["name"].as_str().unwrap(), "contract</script>.txt");
        let data_start = 12 + meta_len;
        let len0 = meta[0]["size"].as_u64().unwrap() as usize;
        assert_eq!(&dec[data_start..data_start + len0], b"Confidential Agreement 2027");

        let _ = fs::remove_dir_all(&dir);
    }
}
