use base64::Engine;
use chrono::{DateTime, Utc};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;

use crate::vault::VaultManager;

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct WebDavStatus {
    pub running: bool,
    pub port: u16,
    pub url: String,
    pub username: String,
    pub password: String,
}

pub struct WebDavServerHandle {
    pub status: WebDavStatus,
    shutdown_tx: Option<oneshot::Sender<()>>,
}

#[derive(Default)]
pub struct WebDavManager {
    handle: Option<WebDavServerHandle>,
}

impl WebDavManager {
    pub fn status(&self) -> WebDavStatus {
        match &self.handle {
            Some(h) => h.status.clone(),
            None => WebDavStatus {
                running: false,
                port: 0,
                url: String::new(),
                username: String::new(),
                password: String::new(),
            },
        }
    }

    pub fn start(&mut self, vault_state: Arc<Mutex<VaultManager>>) -> Result<WebDavStatus, String> {
        {
            let v = vault_state
                .lock()
                .map_err(|e| format!("状态锁已被污染: {e}"))?;
            if !v.is_unlocked {
                return Err("请先解锁保险箱后再开启虚拟盘服务".into());
            }
        }

        if let Some(h) = &self.handle {
            return Ok(h.status.clone());
        }

        let mut token_bytes = [0u8; 12];
        rand::thread_rng().fill_bytes(&mut token_bytes);
        let password: String = token_bytes.iter().map(|b| format!("{b:02x}")).collect();
        let username = "filelocker".to_string();

        // 绑定 127.0.0.1:0 获取系统分配的空闲回环端口
        let std_listener = std::net::TcpListener::bind("127.0.0.1:0")
            .map_err(|e| format!("绑定本地回环端口失败: {e}"))?;
        std_listener
            .set_nonblocking(true)
            .map_err(|e| format!("设置非阻塞模式失败: {e}"))?;
        let port = std_listener
            .local_addr()
            .map_err(|e| format!("获取本地端口失败: {e}"))?
            .port();

        let url = format!("http://{username}:{password}@127.0.0.1:{port}/");
        let status = WebDavStatus {
            running: true,
            port,
            url: url.clone(),
            username: username.clone(),
            password: password.clone(),
        };

        let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();

        let auth_expected = base64::engine::general_purpose::STANDARD
            .encode(format!("{username}:{password}").as_bytes());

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
                        _ = &mut shutdown_rx => {
                            break;
                        }
                        accept_res = listener.accept() => {
                            if let Ok((stream, _)) = accept_res {
                                let vs = vault_state.clone();
                                let expected = auth_expected.clone();
                                tokio::spawn(async move {
                                    let _ = handle_connection(stream, vs, expected).await;
                                });
                            }
                        }
                    }
                }
            });
        });

        self.handle = Some(WebDavServerHandle {
            status: status.clone(),
            shutdown_tx: Some(shutdown_tx),
        });

        Ok(status)
    }

    pub fn stop(&mut self) {
        if let Some(mut h) = self.handle.take() {
            if let Some(tx) = h.shutdown_tx.take() {
                let _ = tx.send(());
            }
            let port = h.status.port;
            #[cfg(target_os = "macos")]
            {
                // 若 Finder 已通过 WebDAV 挂载此端口，尝试主动优雅卸载对应挂载点
                std::thread::spawn(move || {
                    unmount_macos_webdav_port(port);
                });
            }
            #[cfg(not(target_os = "macos"))]
            let _ = port;
        }
    }
}

/// 在 macOS 上尝试通过 Finder / AppleScript 挂载本地 WebDAV 虚拟盘。
#[cfg(target_os = "macos")]
pub fn mount_macos_drive(url: &str) -> Result<(), String> {
    let escaped = url.replace('"', "\\\"");
    let script = format!("mount volume \"{escaped}\"");
    let output = std::process::Command::new("osascript")
        .arg("-e")
        .arg(&script)
        .output()
        .map_err(|e| format!("调用 Finder 挂载命令失败: {e}"))?;
    if output.status.success() {
        Ok(())
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr);
        Err(format!(
            "系统未允许自动挂载或已取消（您可在 Finder 按 Cmd+K 手动连接）：{}",
            stderr.trim()
        ))
    }
}

#[cfg(not(target_os = "macos"))]
pub fn mount_macos_drive(_url: &str) -> Result<(), String> {
    Err("请使用系统文件管理器映射网络驱动器连接上方本地 WebDAV 地址".into())
}

#[cfg(target_os = "macos")]
fn unmount_macos_webdav_port(port: u16) {
    if port == 0 {
        return;
    }
    if let Ok(output) = std::process::Command::new("mount").output() {
        let stdout = String::from_utf8_lossy(&output.stdout);
        let needle = format!("127.0.0.1:{port}");
        for line in stdout.lines() {
            if line.contains(&needle) {
                if let Some(rest) = line.split(" on ").nth(1) {
                    if let Some(mount_point) = rest.split(" (").next() {
                        let _ = std::process::Command::new("diskutil")
                            .args(["unmount", "force", mount_point.trim()])
                            .output();
                    }
                }
            }
        }
    }
}

async fn handle_connection(
    mut stream: TcpStream,
    vault_state: Arc<Mutex<VaultManager>>,
    auth_expected: String,
) -> Result<(), String> {
    loop {
        let mut buf = Vec::with_capacity(4096);
        let mut tmp = [0u8; 2048];
        let header_end;
        loop {
            let n = stream
                .read(&mut tmp)
                .await
                .map_err(|e| format!("读取请求失败: {e}"))?;
            if n == 0 {
                return Ok(());
            }
            buf.extend_from_slice(&tmp[..n]);
            if let Some(pos) = find_double_crlf(&buf) {
                header_end = pos;
                break;
            }
            if buf.len() > 64 * 1024 {
                write_response(&mut stream, "431 Request Header Fields Too Large", &[], b"")
                    .await?;
                return Ok(());
            }
        }

        let header_str = String::from_utf8_lossy(&buf[..header_end]);
        let mut lines = header_str.split("\r\n");
        let req_line = lines.next().unwrap_or("");
        let mut parts = req_line.split_whitespace();
        let method = parts.next().unwrap_or("").to_uppercase();
        let raw_target = parts.next().unwrap_or("/");

        let mut headers: HashMap<String, String> = HashMap::new();
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
            }
        }

        // 读取请求体（支持 Content-Length 与 Transfer-Encoding: chunked）
        let mut body = buf[(header_end + 4)..].to_vec();
        if let Some(te) = headers.get("transfer-encoding") {
            if te.to_ascii_lowercase().contains("chunked") {
                body = read_chunked_body(&mut stream, body).await?;
            }
        } else if let Some(cl_str) = headers.get("content-length") {
            if let Ok(cl) = cl_str.parse::<usize>() {
                while body.len() < cl {
                    let n = stream
                        .read(&mut tmp)
                        .await
                        .map_err(|e| format!("读取请求体失败: {e}"))?;
                    if n == 0 {
                        break;
                    }
                    body.extend_from_slice(&tmp[..n]);
                }
                body.truncate(cl);
            }
        } else {
            body.clear();
        }

        // 校验 Basic 认证
        let authed = headers
            .get("authorization")
            .and_then(|v| v.strip_prefix("Basic "))
            .map(|token| token.trim() == auth_expected)
            .unwrap_or(false);

        if !authed && method != "OPTIONS" {
            write_response(
                &mut stream,
                "401 Unauthorized",
                &[("WWW-Authenticate", "Basic realm=\"FileLocker Virtual Drive\"")],
                b"Unauthorized",
            )
            .await?;
            continue;
        }

        // 检查保险箱是否依然处于解锁态
        let unlocked = vault_state
            .lock()
            .map(|v| v.is_unlocked)
            .unwrap_or(false);
        if !unlocked && method != "OPTIONS" {
            write_response(&mut stream, "423 Locked", &[], b"Vault is locked").await?;
            return Ok(());
        }

        let path_only = raw_target.split('?').next().unwrap_or("/");
        let decoded = percent_decode(path_only);
        let rel_name = decoded.trim_matches('/').to_string();

        // 拦截路径穿越
        if rel_name.contains("..") {
            write_response(&mut stream, "403 Forbidden", &[], b"Forbidden").await?;
            continue;
        }

        let close_conn = headers
            .get("connection")
            .map(|v| v.eq_ignore_ascii_case("close"))
            .unwrap_or(false);

        match method.as_str() {
            "OPTIONS" => {
                write_response(
                    &mut stream,
                    "200 OK",
                    &[
                        ("DAV", "1, 2"),
                        (
                            "Allow",
                            "OPTIONS, GET, HEAD, PUT, DELETE, PROPFIND, PROPPATCH, LOCK, UNLOCK, MKCOL",
                        ),
                        ("MS-Author-Via", "DAV"),
                    ],
                    b"",
                )
                .await?;
            }
            "PROPFIND" => {
                let depth = headers.get("depth").map(|s| s.as_str()).unwrap_or("1");
                if rel_name.is_empty() {
                    let entries = vault_state
                        .lock()
                        .map_err(|_| "lock poisoned".to_string())?
                        .list_webdav_entries()
                        .unwrap_or_default();
                    let xml = build_propfind_root_xml(&entries, depth != "0");
                    write_response(
                        &mut stream,
                        "207 Multi-Status",
                        &[("Content-Type", "application/xml; charset=utf-8")],
                        xml.as_bytes(),
                    )
                    .await?;
                } else {
                    let entries = vault_state
                        .lock()
                        .map_err(|_| "lock poisoned".to_string())?
                        .list_webdav_entries()
                        .unwrap_or_default();
                    if let Some((vname, entry)) =
                        entries.into_iter().find(|(vn, _)| vn == &rel_name)
                    {
                        let xml = build_propfind_file_xml(&vname, entry.size, entry.added_at);
                        write_response(
                            &mut stream,
                            "207 Multi-Status",
                            &[("Content-Type", "application/xml; charset=utf-8")],
                            xml.as_bytes(),
                        )
                        .await?;
                    } else {
                        write_response(&mut stream, "404 Not Found", &[], b"Not Found").await?;
                    }
                }
            }
            "GET" | "HEAD" => {
                if rel_name.is_empty() {
                    write_response(&mut stream, "200 OK", &[], b"FileLocker WebDAV Virtual Drive")
                        .await?;
                } else if is_os_junk_file(&rel_name) {
                    write_response(&mut stream, "404 Not Found", &[], b"").await?;
                } else {
                    let res = vault_state
                        .lock()
                        .map_err(|_| "lock poisoned".to_string())?
                        .read_webdav_bytes(&rel_name);
                    match res {
                        Ok((_entry, data)) => {
                            if method == "HEAD" {
                                let len_str = data.len().to_string();
                                write_response(
                                    &mut stream,
                                    "200 OK",
                                    &[
                                        ("Content-Length", &len_str),
                                        ("Accept-Ranges", "bytes"),
                                    ],
                                    b"",
                                )
                                .await?;
                            } else if let Some(range_hdr) = headers.get("range") {
                                if let Some((start, end)) = parse_byte_range(range_hdr, data.len())
                                {
                                    let slice = &data[start..=end];
                                    let cr = format!("bytes {start}-{end}/{}", data.len());
                                    write_response(
                                        &mut stream,
                                        "206 Partial Content",
                                        &[
                                            ("Content-Range", &cr),
                                            ("Accept-Ranges", "bytes"),
                                        ],
                                        slice,
                                    )
                                    .await?;
                                } else {
                                    write_response(
                                        &mut stream,
                                        "416 Range Not Satisfiable",
                                        &[],
                                        b"",
                                    )
                                    .await?;
                                }
                            } else {
                                write_response(
                                    &mut stream,
                                    "200 OK",
                                    &[("Accept-Ranges", "bytes")],
                                    &data,
                                )
                                .await?;
                            }
                        }
                        Err(_) => {
                            write_response(&mut stream, "404 Not Found", &[], b"Not Found").await?;
                        }
                    }
                }
            }
            "PUT" => {
                if rel_name.is_empty() || rel_name.contains('/') {
                    write_response(&mut stream, "403 Forbidden", &[], b"Subfolders unsupported")
                        .await?;
                } else if is_os_junk_file(&rel_name) {
                    // 忽略 Finder AppleDouble (._*) 及 .DS_Store 垃圾文件，返回 201 保证拖拽流畅
                    write_response(&mut stream, "201 Created", &[], b"").await?;
                } else {
                    let res = vault_state
                        .lock()
                        .map_err(|_| "lock poisoned".to_string())?
                        .upsert_webdav_bytes(&rel_name, &body);
                    match res {
                        Ok(()) => {
                            write_response(&mut stream, "201 Created", &[], b"").await?;
                        }
                        Err(e) => {
                            write_response(
                                &mut stream,
                                "500 Internal Server Error",
                                &[],
                                e.as_bytes(),
                            )
                            .await?;
                        }
                    }
                }
            }
            "DELETE" => {
                if rel_name.is_empty() {
                    write_response(&mut stream, "403 Forbidden", &[], b"").await?;
                } else if is_os_junk_file(&rel_name) {
                    write_response(&mut stream, "204 No Content", &[], b"").await?;
                } else {
                    let deleted = {
                        let mut v = vault_state
                            .lock()
                            .map_err(|_| "lock poisoned".to_string())?;
                        let target_id = v
                            .list_webdav_entries()
                            .unwrap_or_default()
                            .into_iter()
                            .find(|(vn, _)| vn == &rel_name)
                            .map(|(_, e)| e.id);
                        if let Some(id) = target_id {
                            let _ = v.move_to_trash(&[id]);
                            true
                        } else {
                            false
                        }
                    };
                    if deleted {
                        write_response(&mut stream, "204 No Content", &[], b"").await?;
                    } else {
                        write_response(&mut stream, "404 Not Found", &[], b"").await?;
                    }
                }
            }
            "LOCK" => {
                let lock_xml = r#"<?xml version="1.0" encoding="utf-8" ?>
<D:prop xmlns:D="DAV:">
  <D:lockdiscovery>
    <D:activelock>
      <D:locktype><D:write/></D:locktype>
      <D:lockscope><D:exclusive/></D:lockscope>
      <D:depth>0</D:depth>
      <D:timeout>Second-3600</D:timeout>
      <D:locktoken><D:href>urn:uuid:filelocker-lock-token</D:href></D:locktoken>
    </D:activelock>
  </D:lockdiscovery>
</D:prop>"#;
                write_response(
                    &mut stream,
                    "200 OK",
                    &[
                        ("Content-Type", "application/xml; charset=utf-8"),
                        ("Lock-Token", "<urn:uuid:filelocker-lock-token>"),
                    ],
                    lock_xml.as_bytes(),
                )
                .await?;
            }
            "UNLOCK" => {
                write_response(&mut stream, "204 No Content", &[], b"").await?;
            }
            "PROPPATCH" => {
                let patch_xml = format!(
                    r#"<?xml version="1.0" encoding="utf-8" ?>
<D:multistatus xmlns:D="DAV:">
  <D:response>
    <D:href>{}</D:href>
    <D:propstat><D:prop/><D:status>HTTP/1.1 200 OK</D:status></D:propstat>
  </D:response>
</D:multistatus>"#,
                    xml_escape(path_only)
                );
                write_response(
                    &mut stream,
                    "207 Multi-Status",
                    &[("Content-Type", "application/xml; charset=utf-8")],
                    patch_xml.as_bytes(),
                )
                .await?;
            }
            "MKCOL" => {
                write_response(&mut stream, "405 Method Not Allowed", &[], b"").await?;
            }
            _ => {
                write_response(&mut stream, "405 Method Not Allowed", &[], b"").await?;
            }
        }

        if close_conn {
            break;
        }
    }
    Ok(())
}

async fn write_response(
    stream: &mut TcpStream,
    status: &str,
    extra_headers: &[(&str, &str)],
    body: &[u8],
) -> Result<(), String> {
    let mut resp = format!("HTTP/1.1 {status}\r\n");
    let has_len = extra_headers
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("Content-Length"));
    for (k, v) in extra_headers {
        resp.push_str(&format!("{k}: {v}\r\n"));
    }
    if !has_len {
        resp.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    resp.push_str("\r\n");

    stream
        .write_all(resp.as_bytes())
        .await
        .map_err(|e| format!("写入响应头失败: {e}"))?;
    if !body.is_empty() {
        stream
            .write_all(body)
            .await
            .map_err(|e| format!("写入响应体失败: {e}"))?;
    }
    stream
        .flush()
        .await
        .map_err(|e| format!("刷新响应失败: {e}"))?;
    Ok(())
}

fn find_double_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

async fn read_chunked_body(stream: &mut TcpStream, initial: Vec<u8>) -> Result<Vec<u8>, String> {
    let mut raw = initial;
    let mut out = Vec::new();
    let mut tmp = [0u8; 4096];

    loop {
        while find_crlf(&raw).is_none() {
            let n = stream
                .read(&mut tmp)
                .await
                .map_err(|e| format!("读取 chunk 大小失败: {e}"))?;
            if n == 0 {
                return Ok(out);
            }
            raw.extend_from_slice(&tmp[..n]);
        }
        let line_end = find_crlf(&raw).unwrap();
        let size_line = String::from_utf8_lossy(&raw[..line_end]);
        let size_hex = size_line.split(';').next().unwrap_or("0").trim();
        let chunk_size = usize::from_str_radix(size_hex, 16).unwrap_or(0);
        raw.drain(..line_end + 2);

        if chunk_size == 0 {
            break;
        }
        while raw.len() < chunk_size + 2 {
            let n = stream
                .read(&mut tmp)
                .await
                .map_err(|e| format!("读取 chunk 数据失败: {e}"))?;
            if n == 0 {
                break;
            }
            raw.extend_from_slice(&tmp[..n]);
        }
        if raw.len() >= chunk_size {
            out.extend_from_slice(&raw[..chunk_size]);
            let drain_len = (chunk_size + 2).min(raw.len());
            raw.drain(..drain_len);
        }
    }
    Ok(out)
}

fn find_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(2).position(|w| w == b"\r\n")
}

fn is_os_junk_file(name: &str) -> bool {
    name.starts_with("._") || name == ".DS_Store" || name == "desktop.ini" || name == "Thumbs.db"
}

fn parse_byte_range(hdr: &str, total: usize) -> Option<(usize, usize)> {
    if total == 0 {
        return None;
    }
    let val = hdr.strip_prefix("bytes=")?;
    let (s, e) = val.split_once('-')?;
    if s.is_empty() {
        let suffix: usize = e.parse().ok()?;
        let start = total.saturating_sub(suffix);
        return Some((start, total - 1));
    }
    let start: usize = s.parse().ok()?;
    let end = if e.is_empty() {
        total - 1
    } else {
        e.parse::<usize>().ok()?.min(total - 1)
    };
    if start <= end && end < total {
        Some((start, end))
    } else {
        None
    }
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(b) = u8::from_str_radix(hex, 16) {
                    out.push(b);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).to_string()
}

fn percent_encode_path(name: &str) -> String {
    let mut out = String::new();
    for b in name.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(*b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

fn format_rfc1123(ms: i64) -> String {
    DateTime::<Utc>::from_timestamp_millis(ms)
        .unwrap_or_else(Utc::now)
        .format("%a, %d %b %Y %H:%M:%S GMT")
        .to_string()
}

fn build_propfind_root_xml(entries: &[(String, crate::models::VaultEntry)], include_children: bool) -> String {
    let mut xml = String::from(
        r#"<?xml version="1.0" encoding="utf-8"?>
<D:multistatus xmlns:D="DAV:">
  <D:response>
    <D:href>/</D:href>
    <D:propstat>
      <D:prop>
        <D:displayname>FileLocker</D:displayname>
        <D:resourcetype><D:collection/></D:resourcetype>
        <D:getlastmodified>Thu, 01 Jan 2026 00:00:00 GMT</D:getlastmodified>
      </D:prop>
      <D:status>HTTP/1.1 200 OK</D:status>
    </D:propstat>
  </D:response>
"#,
    );

    if include_children {
        for (vname, e) in entries {
            let href = format!("/{}", percent_encode_path(vname));
            let mtime = format_rfc1123(e.added_at);
            xml.push_str(&format!(
                r#"  <D:response>
    <D:href>{href}</D:href>
    <D:propstat>
      <D:prop>
        <D:displayname>{}</D:displayname>
        <D:resourcetype/>
        <D:getcontentlength>{}</D:getcontentlength>
        <D:getlastmodified>{mtime}</D:getlastmodified>
      </D:prop>
      <D:status>HTTP/1.1 200 OK</D:status>
    </D:propstat>
  </D:response>
"#,
                xml_escape(vname),
                e.size
            ));
        }
    }

    xml.push_str("</D:multistatus>");
    xml
}

fn build_propfind_file_xml(vname: &str, size: u64, added_at: i64) -> String {
    let href = format!("/{}", percent_encode_path(vname));
    let mtime = format_rfc1123(added_at);
    format!(
        r#"<?xml version="1.0" encoding="utf-8"?>
<D:multistatus xmlns:D="DAV:">
  <D:response>
    <D:href>{href}</D:href>
    <D:propstat>
      <D:prop>
        <D:displayname>{}</D:displayname>
        <D:resourcetype/>
        <D:getcontentlength>{size}</D:getcontentlength>
        <D:getlastmodified>{mtime}</D:getlastmodified>
      </D:prop>
      <D:status>HTTP/1.1 200 OK</D:status>
    </D:propstat>
  </D:response>
</D:multistatus>"#,
        xml_escape(vname)
    )
}
