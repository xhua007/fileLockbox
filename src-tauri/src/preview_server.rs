//! 本地回环无痕流式媒体预览服务器（127.0.0.1 + 一次性会话 Token + HTTP Range 随机分块解密）
//!
//! 设计要点：
//! 1. 仅监听本地回环 `127.0.0.1:0`（随机可用端口），外部网络不可达。
//! 2. 每次请求必须携带随机生成的 256-bit 会话 Token；锁屏 / 切库 / 紧急防窥时立即轮换吊销，旧 URL 瞬间返回 401。
//! 3. 支持 HTTP `Range` (`206 Partial Content`) 与 `HEAD`，对 `v2` 密文可 O(1) 定位到目标 2MB 分块解密，
//!    实现数 GB 视频与大 PDF **0 磁盘写入、秒级拖拽进度条**。
//! 4. 所有响应强制携带 `Cache-Control: no-store` 禁止 WebView 磁盘缓存明文分片。

use crate::crypto;
use crate::vault::VaultManager;
use rand::RngCore;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, RwLock};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use zeroize::Zeroize;

const STREAM_WINDOW_BYTES: usize = 1024 * 1024; // 每次 Range 响应最多返回 1MB

fn gen_token_hex() -> String {
    let mut bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut bytes);
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub fn mime_for_filename(name: &str) -> &'static str {
    let lower = name.to_ascii_lowercase();
    let ext = lower.rsplit('.').next().unwrap_or("");
    match ext {
        "mp4" | "m4v" => "video/mp4",
        "mov" => "video/quicktime",
        "webm" => "video/webm",
        "mkv" => "video/x-matroska",
        "avi" => "video/x-msvideo",
        "mp3" => "audio/mpeg",
        "m4a" | "aac" => "audio/mp4",
        "wav" => "audio/wav",
        "ogg" => "audio/ogg",
        "flac" => "audio/flac",
        "pdf" => "application/pdf",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "svg" => "image/svg+xml",
        "bmp" => "image/bmp",
        _ => "application/octet-stream",
    }
}

pub struct PreviewServer {
    port: Option<u16>,
    token: Arc<RwLock<String>>,
    shutdown_tx: Option<oneshot::Sender<()>>,
}

impl Default for PreviewServer {
    fn default() -> Self {
        Self::new()
    }
}

impl PreviewServer {
    pub fn new() -> Self {
        Self {
            port: None,
            token: Arc::new(RwLock::new(gen_token_hex())),
            shutdown_tx: None,
        }
    }

    /// 立即吊销之前颁发的所有流式预览 URL（在锁定、紧急防窥锁屏、切换保险箱时调用）
    pub fn revoke_tokens(&self) {
        if let Ok(mut guard) = self.token.write() {
            guard.zeroize();
            *guard = gen_token_hex();
        }
    }

    /// 停止服务器并吊销 Token
    pub fn stop(&mut self) {
        self.revoke_tokens();
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        self.port = None;
    }

    /// 确保本地回环预览服务已运行，并为指定条目生成携带当前有效 Token 的流式 URL
    pub fn get_stream_url(
        &mut self,
        vault_state: Arc<Mutex<VaultManager>>,
        entry_id: &str,
    ) -> Result<String, String> {
        let port = self.ensure_started(vault_state)?;
        let tok = self
            .token
            .read()
            .map_err(|_| "预览令牌锁被污染".to_string())?
            .clone();
        Ok(format!(
            "http://127.0.0.1:{}/stream/{}?token={}",
            port, entry_id, tok
        ))
    }

    fn ensure_started(&mut self, vault_state: Arc<Mutex<VaultManager>>) -> Result<u16, String> {
        if let Some(p) = self.port {
            return Ok(p);
        }

        let std_listener = std::net::TcpListener::bind("127.0.0.1:0")
            .map_err(|e| format!("启动本地流式预览端口失败: {e}"))?;
        std_listener
            .set_nonblocking(true)
            .map_err(|e| format!("设置非阻塞监听器失败: {e}"))?;
        let port = std_listener
            .local_addr()
            .map_err(|e| format!("获取预览端口失败: {e}"))?
            .port();

        let (tx, mut rx) = oneshot::channel::<()>();
        let token_ref = Arc::clone(&self.token);

        std::thread::spawn(move || {
            let rt = match tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()
            {
                Ok(r) => r,
                Err(_) => return,
            };
            rt.block_on(async move {
                let listener = match TcpListener::from_std(std_listener) {
                    Ok(l) => l,
                    Err(_) => return,
                };
                loop {
                    tokio::select! {
                        _ = &mut rx => break,
                        res = listener.accept() => {
                            if let Ok((stream, _addr)) = res {
                                let vs = Arc::clone(&vault_state);
                                let tk = Arc::clone(&token_ref);
                                tokio::spawn(async move {
                                    let _ = handle_connection(stream, vs, tk).await;
                                });
                            }
                        }
                    }
                }
            });
        });

        self.port = Some(port);
        self.shutdown_tx = Some(tx);
        Ok(port)
    }
}

async fn write_simple_status<S: AsyncWrite + Unpin>(
    stream: &mut S,
    code: u16,
    reason: &str,
) -> std::io::Result<()> {
    let resp = format!(
        "HTTP/1.1 {code} {reason}\r\n\
         Content-Length: 0\r\n\
         Cache-Control: no-store\r\n\
         Connection: close\r\n\r\n"
    );
    stream.write_all(resp.as_bytes()).await?;
    stream.flush().await
}

fn parse_range_header(val: &str, total: u64) -> Option<(u64, u64)> {
    let spec = val.trim().strip_prefix("bytes=")?;
    let first_range = spec.split(',').next()?.trim();
    let (s_part, e_part) = first_range.split_once('-')?;
    if total == 0 {
        return None;
    }
    if s_part.is_empty() {
        // bytes=-suffix
        let suffix: u64 = e_part.trim().parse().ok()?;
        if suffix == 0 {
            return None;
        }
        let start = total.saturating_sub(suffix);
        Some((start, total - 1))
    } else {
        let start: u64 = s_part.trim().parse().ok()?;
        if start >= total {
            return None;
        }
        let end = if e_part.trim().is_empty() {
            total - 1
        } else {
            let raw_end: u64 = e_part.trim().parse().ok()?;
            raw_end.min(total - 1)
        };
        if end < start {
            return None;
        }
        Some((start, end))
    }
}

async fn handle_connection<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    vault_state: Arc<Mutex<VaultManager>>,
    token_ref: Arc<RwLock<String>>,
) -> Result<(), String> {
    let mut reader = BufReader::new(&mut stream);
    let mut request_line = String::new();
    let n = reader
        .read_line(&mut request_line)
        .await
        .map_err(|e| format!("读取请求行失败: {e}"))?;
    if n == 0 {
        return Ok(());
    }

    let mut parts = request_line.trim_end().split_whitespace();
    let method = parts.next().unwrap_or("");
    let raw_target = parts.next().unwrap_or("");
    if method != "GET" && method != "HEAD" {
        let _ = write_simple_status(&mut stream, 405, "Method Not Allowed").await;
        return Ok(());
    }

    let mut range_header: Option<String> = None;
    loop {
        let mut line = String::new();
        let read_n = reader
            .read_line(&mut line)
            .await
            .map_err(|e| format!("读取请求头失败: {e}"))?;
        if read_n == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("range") {
                range_header = Some(v.trim().to_string());
            }
        }
    }

    let (path_only, query) = raw_target.split_once('?').unwrap_or((raw_target, ""));
    let entry_id = match path_only.strip_prefix("/stream/") {
        Some(id) if !id.is_empty() && !id.contains('/') => id,
        _ => {
            let _ = write_simple_status(&mut stream, 404, "Not Found").await;
            return Ok(());
        }
    };

    let req_token = query
        .split('&')
        .filter_map(|kv| kv.split_once('='))
        .find(|(k, _)| *k == "token")
        .map(|(_, v)| v)
        .unwrap_or("");

    let current_token = token_ref
        .read()
        .map(|g| g.clone())
        .unwrap_or_default();
    if req_token.is_empty() || !constant_time_eq(req_token.as_bytes(), current_token.as_bytes()) {
        let _ = write_simple_status(&mut stream, 401, "Unauthorized").await;
        return Ok(());
    }

    // 仅短暂持有状态锁读取条目位置与主密钥副本，随后立即释放锁避免阻塞其他操作
    struct TargetBlob {
        blob_path: PathBuf,
        mime: &'static str,
        key: [u8; crypto::KEY_LEN],
    }
    impl Drop for TargetBlob {
        fn drop(&mut self) {
            self.key.zeroize();
        }
    }

    let target_res: Result<TargetBlob, (u16, &'static str)> = {
        let vm = vault_state
            .lock()
            .map_err(|_| "状态锁异常".to_string())?;
        if let Some(pmk) = vm.master_key.as_ref().filter(|_| vm.is_unlocked) {
            if let Some(entry) = vm
                .entries
                .iter()
                .find(|e| e.id == entry_id && !e.is_deleted && e.kind != "vdir" && e.kind != "folder")
            {
                Ok(TargetBlob {
                    blob_path: vm.data_dir.join(&entry.cipher_path),
                    mime: mime_for_filename(&entry.name),
                    key: *pmk.as_bytes(),
                })
            } else {
                Err((404, "Not Found"))
            }
        } else {
            Err((403, "Vault Locked"))
        }
    };
    let target = match target_res {
        Ok(t) => t,
        Err((code, msg)) => {
            let _ = write_simple_status(&mut stream, code, msg).await;
            return Ok(());
        }
    };

    // 先读取 0 长度头部信息拿到权威的 total_plain 字节大小
    let (total_plain, _) = tokio::task::spawn_blocking({
        let path = target.blob_path.clone();
        let key = target.key;
        move || crypto::read_encrypted_file_range(&path, &key, 0, 0)
    })
    .await
    .map_err(|e| format!("预览任务执行失败: {e}"))??;

    if let Some(ref rng_val) = range_header {
        let (req_start, req_end) = match parse_range_header(rng_val, total_plain) {
            Some(pair) => pair,
            None => {
                let resp = format!(
                    "HTTP/1.1 416 Range Not Satisfiable\r\n\
                     Content-Range: bytes */{total_plain}\r\n\
                     Content-Length: 0\r\n\
                     Cache-Control: no-store\r\n\
                     Connection: close\r\n\r\n"
                );
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.flush().await;
                return Ok(());
            }
        };

        let clamped_len = ((req_end - req_start + 1) as usize).min(STREAM_WINDOW_BYTES);
        let actual_end = req_start + clamped_len as u64 - 1;

        let (_, slice) = tokio::task::spawn_blocking({
            let path = target.blob_path.clone();
            let key = target.key;
            move || crypto::read_encrypted_file_range(&path, &key, req_start, clamped_len)
        })
        .await
        .map_err(|e| format!("流式分块解密失败: {e}"))??;

        let slice_len = slice.len();
        let real_end = if slice_len == 0 {
            actual_end
        } else {
            req_start + slice_len as u64 - 1
        };

        let headers = format!(
            "HTTP/1.1 206 Partial Content\r\n\
             Content-Type: {mime}\r\n\
             Accept-Ranges: bytes\r\n\
             Content-Range: bytes {req_start}-{real_end}/{total_plain}\r\n\
             Content-Length: {slice_len}\r\n\
             Cache-Control: no-store, no-cache, must-revalidate, max-age=0\r\n\
             Pragma: no-cache\r\n\
             Connection: close\r\n\r\n",
            mime = target.mime
        );
        stream
            .write_all(headers.as_bytes())
            .await
            .map_err(|e| format!("写出响应头失败: {e}"))?;
        if method == "GET" && !slice.is_empty() {
            stream
                .write_all(&slice)
                .await
                .map_err(|e| format!("写出媒体切片失败: {e}"))?;
        }
        let _ = stream.flush().await;
        return Ok(());
    }

    // 无 Range 头（例如 PDF iframe 或 HEAD 检查）：返回 200 OK，并按 1MB 分块流式推送
    let headers = format!(
        "HTTP/1.1 200 OK\r\n\
         Content-Type: {mime}\r\n\
         Accept-Ranges: bytes\r\n\
         Content-Length: {total_plain}\r\n\
         Cache-Control: no-store, no-cache, must-revalidate, max-age=0\r\n\
         Pragma: no-cache\r\n\
         Connection: close\r\n\r\n",
        mime = target.mime
    );
    stream
        .write_all(headers.as_bytes())
        .await
        .map_err(|e| format!("写出响应头失败: {e}"))?;

    if method == "GET" && total_plain > 0 {
        let mut offset = 0u64;
        while offset < total_plain {
            let chunk_req = ((total_plain - offset) as usize).min(STREAM_WINDOW_BYTES);
            let (_, slice) = tokio::task::spawn_blocking({
                let path = target.blob_path.clone();
                let key = target.key;
                move || crypto::read_encrypted_file_range(&path, &key, offset, chunk_req)
            })
            .await
            .map_err(|e| format!("流式分块解密失败: {e}"))??;
            if slice.is_empty() {
                break;
            }
            offset += slice.len() as u64;
            if stream.write_all(&slice).await.is_err() {
                break;
            }
        }
    }
    let _ = stream.flush().await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_range_header() {
        assert_eq!(parse_range_header("bytes=0-99", 1000), Some((0, 99)));
        assert_eq!(parse_range_header("bytes=500-", 1000), Some((500, 999)));
        assert_eq!(parse_range_header("bytes=-128", 1000), Some((872, 999)));
        assert_eq!(parse_range_header("bytes=500-9999", 1000), Some((500, 999)));
        assert_eq!(parse_range_header("bytes=1000-1001", 1000), None);
        assert_eq!(parse_range_header("bytes=500-200", 1000), None);
    }

    #[test]
    fn test_token_rotation_invalidates_previous_token() {
        let srv = PreviewServer::new();
        let t1 = srv.token.read().unwrap().clone();
        assert_eq!(t1.len(), 64);
        srv.revoke_tokens();
        let t2 = srv.token.read().unwrap().clone();
        assert_ne!(t1, t2);
        assert!(!constant_time_eq(t1.as_bytes(), t2.as_bytes()));
    }

    #[test]
    fn test_stream_server_http_range_and_token_revocation() {
        let base = std::env::temp_dir().join(format!("fl_stream_srv_{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&base).unwrap();
        let mut vm = VaultManager::new_with_base_for_test(&base, "srv-test");
        vm.set_password("StreamPass!2026", false).unwrap();

        let sample = base.join("movie.mp4");
        let mut payload = vec![0u8; (2.2 * 1024.0 * 1024.0) as usize];
        for (i, b) in payload.iter_mut().enumerate() {
            *b = ((i * 17 + 3) & 0xFF) as u8;
        }
        std::fs::write(&sample, &payload).unwrap();
        let added = vm
            .add_files(vec![sample.to_string_lossy().to_string()])
            .unwrap();
        let eid = added[0].id.clone();

        let state = Arc::new(Mutex::new(vm));
        let mut srv = PreviewServer::new();
        let url = srv.get_stream_url(Arc::clone(&state), &eid).unwrap();

        let without_scheme = url.strip_prefix("http://").unwrap();
        let (addr, req_path) = without_scheme.split_once('/').unwrap();
        let path_with_slash = format!("/{req_path}");

        let start = (crypto::DEFAULT_CHUNK_SIZE as usize) - 100;
        let end = start + 255;
        let req = format!(
            "GET {path_with_slash} HTTP/1.1\r\nHost: {addr}\r\nRange: bytes={start}-{end}\r\nConnection: close\r\n\r\n"
        );

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();

        rt.block_on(async {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};

            // 1. 有效 Token + 跨 2MB 边界 HTTP Range 请求
            let (mut client, server) = tokio::io::duplex(64 * 1024);
            let vs = Arc::clone(&state);
            let tk = Arc::clone(&srv.token);
            let h = tokio::spawn(async move { handle_connection(server, vs, tk).await });

            client.write_all(req.as_bytes()).await.unwrap();
            let mut raw_resp = Vec::new();
            client.read_to_end(&mut raw_resp).await.unwrap();
            h.await.unwrap().unwrap();

            let header_end = raw_resp
                .windows(4)
                .position(|w| w == b"\r\n\r\n")
                .expect("HTTP response should contain header separator");
            let head = String::from_utf8_lossy(&raw_resp[..header_end]);
            let body = &raw_resp[header_end + 4..];
            assert!(head.contains("HTTP/1.1 206 Partial Content"));
            assert!(head.contains("Cache-Control: no-store"));
            assert_eq!(body, &payload[start..=end]);

            // 2. Token 吊销后同一 URL 必须立刻返回 401
            srv.revoke_tokens();
            let (mut client2, server2) = tokio::io::duplex(8 * 1024);
            let vs2 = Arc::clone(&state);
            let tk2 = Arc::clone(&srv.token);
            let h2 = tokio::spawn(async move { handle_connection(server2, vs2, tk2).await });

            client2.write_all(req.as_bytes()).await.unwrap();
            let mut resp2 = String::new();
            client2.read_to_string(&mut resp2).await.unwrap();
            h2.await.unwrap().unwrap();
            assert!(resp2.starts_with("HTTP/1.1 401"));
        });

        srv.stop();
        let _ = std::fs::remove_dir_all(&base);
    }
}
