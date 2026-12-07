//! 媒体与文档无痕处理模块（零磁盘写入）：
//! 1. JPEG / PNG 纯内存无损 EXIF / 隐私元数据剥离
//! 2. macOS ImageIO 纯内存缩略图生成与 HEIC/RAW -> JPEG 转码
//! 3. Office（.docx / .xlsx）ZIP+XML 纯内存只读文本与表格预览提取

use std::io::{Cursor, Read};

const MAX_PREVIEW_TEXT_CHARS: usize = 200_000;

/// 判断扩展名是否支持无损剥离图片 EXIF / 隐私元数据
pub fn is_exif_strippable_ext(ext: &str) -> bool {
    matches!(ext.to_ascii_lowercase().as_str(), "jpg" | "jpeg" | "png")
}

/// 纯内存无损剥离图片 EXIF/IPTC/XMP/注释元数据。
/// 仅在检测到敏感元数据并完成清洗时返回 `Some(cleaned_bytes)`；若不含待清洗段或格式不匹配返回 `None`。
pub fn strip_image_metadata_bytes(ext: &str, data: &[u8]) -> Option<Vec<u8>> {
    match ext.to_ascii_lowercase().as_str() {
        "jpg" | "jpeg" => strip_jpeg_metadata(data),
        "png" => strip_png_metadata(data),
        _ => None,
    }
}

/// JPEG 段级无损过滤：保留 SOI、JFIF(APP0)、ICC(APP2)、DQT/DHT/SOF 等图像核心段及 SOS 扫描流；
/// 剔除 APP1(Exif/XMP)、APP12、APP13(IPTC)、COM(注释)。
fn strip_jpeg_metadata(data: &[u8]) -> Option<Vec<u8>> {
    if data.len() < 4 || data[0] != 0xFF || data[1] != 0xD8 {
        return None;
    }
    let mut out = Vec::with_capacity(data.len());
    out.extend_from_slice(&[0xFF, 0xD8]);
    let mut pos = 2usize;
    let mut removed_any = false;

    while pos < data.len() {
        // 跳过对齐填充 0xFF
        while pos < data.len() && data[pos] != 0xFF {
            out.push(data[pos]);
            pos += 1;
        }
        if pos + 1 >= data.len() {
            out.extend_from_slice(&data[pos..]);
            break;
        }
        while pos + 1 < data.len() && data[pos + 1] == 0xFF {
            pos += 1;
        }
        if pos + 1 >= data.len() {
            out.extend_from_slice(&data[pos..]);
            break;
        }

        let marker = data[pos + 1];
        // 无载荷标记：SOI(D8), EOI(D9), RST0..RST7(D0..D7), TEM(01)
        if marker == 0xD9 {
            out.extend_from_slice(&[0xFF, marker]);
            break;
        }
        if matches!(marker, 0x00 | 0x01 | 0xD0..=0xD8) {
            out.extend_from_slice(&[0xFF, marker]);
            pos += 2;
            continue;
        }
        // SOS (0xDA)：后续直到 EOI 为熵编码像素流，原样保留不再修改像素数据
        if marker == 0xDA {
            out.extend_from_slice(&data[pos..]);
            break;
        }
        if pos + 4 > data.len() {
            // 畸形 JPEG，放弃修改保持原样
            return None;
        }
        let seg_len = u16::from_be_bytes([data[pos + 2], data[pos + 3]]) as usize;
        if seg_len < 2 || pos + 2 + seg_len > data.len() {
            return None;
        }
        let seg_end = pos + 2 + seg_len;
        // 剥离 APP1(E1: Exif/XMP), APP12(EC), APP13(ED: IPTC), COM(FE)
        if matches!(marker, 0xE1 | 0xEC | 0xED | 0xFE) {
            removed_any = true;
        } else {
            out.extend_from_slice(&data[pos..seg_end]);
        }
        pos = seg_end;
    }

    if removed_any {
        Some(out)
    } else {
        None
    }
}

/// PNG 块级无损过滤：剔除 eXIf、tEXt、zTXt、iTXt、tIME 元数据块，保留关键与色彩渲染块。
fn strip_png_metadata(data: &[u8]) -> Option<Vec<u8>> {
    const PNG_SIG: [u8; 8] = [0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
    if data.len() < 8 || data[..8] != PNG_SIG {
        return None;
    }
    let mut out = Vec::with_capacity(data.len());
    out.extend_from_slice(&PNG_SIG);
    let mut pos = 8usize;
    let mut removed_any = false;

    while pos + 12 <= data.len() {
        let len = u32::from_be_bytes([data[pos], data[pos + 1], data[pos + 2], data[pos + 3]]) as usize;
        let chunk_end = pos.checked_add(12)?.checked_add(len)?;
        if chunk_end > data.len() {
            return None;
        }
        let chunk_type = &data[pos + 4..pos + 8];
        if matches!(chunk_type, b"eXIf" | b"tEXt" | b"zTXt" | b"iTXt" | b"tIME") {
            removed_any = true;
        } else {
            out.extend_from_slice(&data[pos..chunk_end]);
        }
        pos = chunk_end;
        if chunk_type == b"IEND" {
            break;
        }
    }

    if removed_any {
        Some(out)
    } else {
        None
    }
}

/// 生成小尺寸 JPEG 缩略图（纯内存，0 落盘）。
/// 在 macOS 上通过 ImageIO 支持 PNG/JPG/HEIC/HEIF/WebP/GIF/BMP/TIFF/RAW 等全部系统图像格式。
pub fn generate_image_thumbnail_jpeg(data: &[u8], max_pixel: u32) -> Option<Vec<u8>> {
    #[cfg(target_os = "macos")]
    {
        macos_imageio::render_jpeg_from_bytes(data, max_pixel, true, 0.78)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (data, max_pixel);
        None
    }
}

/// 将 HEIC / HEIF / TIFF / RAW 等浏览器不可直出的照片纯内存转码为 JPEG（默认限制最大边 2560px）。
pub fn transcode_image_to_jpeg(data: &[u8], max_pixel: u32) -> Option<Vec<u8>> {
    #[cfg(target_os = "macos")]
    {
        macos_imageio::render_jpeg_from_bytes(data, max_pixel, false, 0.88)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (data, max_pixel);
        None
    }
}

#[cfg(target_os = "macos")]
mod macos_imageio {
    use std::ffi::c_void;
    use std::ptr;

    type CFAllocatorRef = *const c_void;
    type CFDataRef = *const c_void;
    type CFMutableDataRef = *mut c_void;
    type CFStringRef = *const c_void;
    type CFDictionaryRef = *const c_void;
    type CFNumberRef = *const c_void;
    type CFTypeRef = *const c_void;
    type CGImageSourceRef = *const c_void;
    type CGImageDestinationRef = *mut c_void;
    type CGImageRef = *const c_void;

    const K_CF_STRING_ENCODING_UTF8: u32 = 0x0800_0100;
    const K_CF_NUMBER_SINT32_TYPE: isize = 3;
    const K_CF_NUMBER_FLOAT64_TYPE: isize = 6;

    #[link(name = "CoreFoundation", kind = "framework")]
    extern "C" {
        static kCFAllocatorDefault: CFAllocatorRef;
        static kCFBooleanTrue: CFTypeRef;
        static kCFTypeDictionaryKeyCallBacks: c_void;
        static kCFTypeDictionaryValueCallBacks: c_void;

        fn CFRelease(cf: CFTypeRef);
        fn CFDataCreate(allocator: CFAllocatorRef, bytes: *const u8, length: isize) -> CFDataRef;
        fn CFDataCreateMutable(allocator: CFAllocatorRef, capacity: isize) -> CFMutableDataRef;
        fn CFDataGetLength(the_data: CFDataRef) -> isize;
        fn CFDataGetBytePtr(the_data: CFDataRef) -> *const u8;
        fn CFStringCreateWithBytes(
            alloc: CFAllocatorRef,
            bytes: *const u8,
            num_bytes: isize,
            encoding: u32,
            is_external_representation: u8,
        ) -> CFStringRef;
        fn CFNumberCreate(
            allocator: CFAllocatorRef,
            the_type: isize,
            value_ptr: *const c_void,
        ) -> CFNumberRef;
        fn CFDictionaryCreate(
            allocator: CFAllocatorRef,
            keys: *const *const c_void,
            values: *const *const c_void,
            num_values: isize,
            key_callbacks: *const c_void,
            value_callbacks: *const c_void,
        ) -> CFDictionaryRef;
    }

    #[link(name = "ImageIO", kind = "framework")]
    extern "C" {
        static kCGImageSourceThumbnailMaxPixelSize: CFStringRef;
        static kCGImageSourceCreateThumbnailFromImageAlways: CFStringRef;
        static kCGImageSourceCreateThumbnailWithTransform: CFStringRef;
        static kCGImageDestinationLossyCompressionQuality: CFStringRef;

        fn CGImageSourceCreateWithData(
            data: CFDataRef,
            options: CFDictionaryRef,
        ) -> CGImageSourceRef;
        fn CGImageSourceCreateThumbnailAtIndex(
            isrc: CGImageSourceRef,
            index: usize,
            options: CFDictionaryRef,
        ) -> CGImageRef;
        fn CGImageSourceCreateImageAtIndex(
            isrc: CGImageSourceRef,
            index: usize,
            options: CFDictionaryRef,
        ) -> CGImageRef;
        fn CGImageDestinationCreateWithData(
            data: CFMutableDataRef,
            utype: CFStringRef,
            count: usize,
            options: CFDictionaryRef,
        ) -> CGImageDestinationRef;
        fn CGImageDestinationAddImage(
            idst: CGImageDestinationRef,
            image: CGImageRef,
            properties: CFDictionaryRef,
        );
        fn CGImageDestinationFinalize(idst: CGImageDestinationRef) -> u8;
        fn CGImageGetWidth(image: CGImageRef) -> usize;
        fn CGImageGetHeight(image: CGImageRef) -> usize;
    }

    struct CfPtr(CFTypeRef);
    impl Drop for CfPtr {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe { CFRelease(self.0) };
            }
        }
    }

    pub fn render_jpeg_from_bytes(
        bytes: &[u8],
        max_pixel: u32,
        always_thumbnail: bool,
        quality: f64,
    ) -> Option<Vec<u8>> {
        if bytes.is_empty() {
            return None;
        }
        unsafe {
            let cf_in = CfPtr(CFDataCreate(
                kCFAllocatorDefault,
                bytes.as_ptr(),
                bytes.len() as isize,
            ));
            if cf_in.0.is_null() {
                return None;
            }
            let src = CfPtr(CGImageSourceCreateWithData(cf_in.0, ptr::null()));
            if src.0.is_null() {
                return None;
            }

            let image_ptr: CFTypeRef = if always_thumbnail {
                let max_px_val = max_pixel as i32;
                let cf_max_px = CfPtr(CFNumberCreate(
                    kCFAllocatorDefault,
                    K_CF_NUMBER_SINT32_TYPE,
                    &max_px_val as *const i32 as *const c_void,
                ));
                let keys = [
                    kCGImageSourceThumbnailMaxPixelSize as *const c_void,
                    kCGImageSourceCreateThumbnailFromImageAlways as *const c_void,
                    kCGImageSourceCreateThumbnailWithTransform as *const c_void,
                ];
                let vals = [cf_max_px.0, kCFBooleanTrue, kCFBooleanTrue];
                let opts = CfPtr(CFDictionaryCreate(
                    kCFAllocatorDefault,
                    keys.as_ptr(),
                    vals.as_ptr(),
                    3,
                    &kCFTypeDictionaryKeyCallBacks,
                    &kCFTypeDictionaryValueCallBacks,
                ));
                CGImageSourceCreateThumbnailAtIndex(src.0, 0, opts.0)
            } else {
                // 全尺寸或限边解码（比如 HEIC -> JPEG 预览）
                let full = CfPtr(CGImageSourceCreateImageAtIndex(src.0, 0, ptr::null()));
                if full.0.is_null() {
                    return None;
                }
                let w = CGImageGetWidth(full.0);
                let h = CGImageGetHeight(full.0);
                let longest = w.max(h) as u32;
                if longest > max_pixel && max_pixel > 0 {
                    let max_px_val = max_pixel as i32;
                    let cf_max_px = CfPtr(CFNumberCreate(
                        kCFAllocatorDefault,
                        K_CF_NUMBER_SINT32_TYPE,
                        &max_px_val as *const i32 as *const c_void,
                    ));
                    let keys = [
                        kCGImageSourceThumbnailMaxPixelSize as *const c_void,
                        kCGImageSourceCreateThumbnailFromImageAlways as *const c_void,
                        kCGImageSourceCreateThumbnailWithTransform as *const c_void,
                    ];
                    let vals = [cf_max_px.0, kCFBooleanTrue, kCFBooleanTrue];
                    let opts = CfPtr(CFDictionaryCreate(
                        kCFAllocatorDefault,
                        keys.as_ptr(),
                        vals.as_ptr(),
                        3,
                        &kCFTypeDictionaryKeyCallBacks,
                        &kCFTypeDictionaryValueCallBacks,
                    ));
                    CGImageSourceCreateThumbnailAtIndex(src.0, 0, opts.0)
                } else {
                    std::mem::ManuallyDrop::new(full).0
                }
            };

            let cg_img = CfPtr(image_ptr);
            if cg_img.0.is_null() {
                return None;
            }

            let out_data = CfPtr(CFDataCreateMutable(kCFAllocatorDefault, 0) as CFTypeRef);
            if out_data.0.is_null() {
                return None;
            }
            let jpeg_uti = b"public.jpeg";
            let cf_uti = CfPtr(CFStringCreateWithBytes(
                kCFAllocatorDefault,
                jpeg_uti.as_ptr(),
                jpeg_uti.len() as isize,
                K_CF_STRING_ENCODING_UTF8,
                0,
            ));
            if cf_uti.0.is_null() {
                return None;
            }

            let dest = CfPtr(CGImageDestinationCreateWithData(
                out_data.0 as CFMutableDataRef,
                cf_uti.0,
                1,
                ptr::null(),
            ) as CFTypeRef);
            if dest.0.is_null() {
                return None;
            }

            let q = quality.clamp(0.1, 1.0);
            let cf_q = CfPtr(CFNumberCreate(
                kCFAllocatorDefault,
                K_CF_NUMBER_FLOAT64_TYPE,
                &q as *const f64 as *const c_void,
            ));
            let prop_keys = [kCGImageDestinationLossyCompressionQuality as *const c_void];
            let prop_vals = [cf_q.0];
            let props = CfPtr(CFDictionaryCreate(
                kCFAllocatorDefault,
                prop_keys.as_ptr(),
                prop_vals.as_ptr(),
                1,
                &kCFTypeDictionaryKeyCallBacks,
                &kCFTypeDictionaryValueCallBacks,
            ));

            CGImageDestinationAddImage(dest.0 as CGImageDestinationRef, cg_img.0, props.0);
            if CGImageDestinationFinalize(dest.0 as CGImageDestinationRef) == 0 {
                return None;
            }

            let len = CFDataGetLength(out_data.0);
            if len <= 0 {
                return None;
            }
            let ptr = CFDataGetBytePtr(out_data.0);
            if ptr.is_null() {
                return None;
            }
            let slice = std::slice::from_raw_parts(ptr, len as usize);
            Some(slice.to_vec())
        }
    }
}

/// 纯内存提取 Office 文档 (.docx / .xlsx) 只读文本与表格预览。
pub fn extract_office_preview_text(ext: &str, data: &[u8]) -> Option<String> {
    match ext.to_ascii_lowercase().as_str() {
        "docx" => extract_docx_text(data),
        "xlsx" => extract_xlsx_text(data),
        _ => None,
    }
}

fn unescape_xml(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(idx) = rest.find('&') {
        out.push_str(&rest[..idx]);
        rest = &rest[idx..];
        if let Some(semi) = rest.find(';') {
            let ent = &rest[1..semi];
            match ent {
                "lt" => out.push('<'),
                "gt" => out.push('>'),
                "amp" => out.push('&'),
                "quot" => out.push('"'),
                "apos" => out.push('\''),
                _ if ent.starts_with("#x") || ent.starts_with("#X") => {
                    if let Ok(code) = u32::from_str_radix(&ent[2..], 16) {
                        if let Some(ch) = char::from_u32(code) {
                            out.push(ch);
                        }
                    }
                }
                _ if ent.starts_with('#') => {
                    if let Ok(code) = ent[1..].parse::<u32>() {
                        if let Some(ch) = char::from_u32(code) {
                            out.push(ch);
                        }
                    }
                }
                _ => {
                    out.push('&');
                    out.push_str(ent);
                    out.push(';');
                }
            }
            rest = &rest[semi + 1..];
        } else {
            out.push('&');
            rest = &rest[1..];
        }
    }
    out.push_str(rest);
    out
}

fn extract_docx_text(data: &[u8]) -> Option<String> {
    let mut archive = zip::ZipArchive::new(Cursor::new(data)).ok()?;
    let mut entry = archive.by_name("word/document.xml").ok()?;
    let mut xml = String::new();
    entry.read_to_string(&mut xml).ok()?;

    let mut out = String::new();
    let mut i = 0usize;
    let bytes = xml.as_bytes();
    while i < bytes.len() && out.len() < MAX_PREVIEW_TEXT_CHARS {
        if bytes[i] == b'<' {
            let close = xml[i..].find('>')? + i;
            let tag = &xml[i + 1..close];
            if tag.starts_with("/w:p") || tag.starts_with("w:br") {
                if !out.ends_with('\n') && !out.is_empty() {
                    out.push('\n');
                }
            } else if tag.starts_with("w:tab") {
                out.push('\t');
            }
            i = close + 1;
        } else {
            let next_tag = xml[i..].find('<').map(|d| i + d).unwrap_or(xml.len());
            out.push_str(&unescape_xml(&xml[i..next_tag]));
            i = next_tag;
        }
    }
    let trimmed = out.trim().to_string();
    if trimmed.is_empty() {
        Some("（Word 文档内容为空或仅包含图片/表格对象）".to_string())
    } else {
        Some(trimmed)
    }
}

fn read_tag_text_segments(xml: &str, open_tag: &str, close_tag: &str) -> Vec<String> {
    let mut res = Vec::new();
    let mut pos = 0usize;
    while let Some(start) = xml[pos..].find(open_tag) {
        let tag_end = match xml[pos + start..].find('>') {
            Some(e) => pos + start + e + 1,
            None => break,
        };
        let end = match xml[tag_end..].find(close_tag) {
            Some(e) => tag_end + e,
            None => break,
        };
        res.push(unescape_xml(&xml[tag_end..end]));
        pos = end + close_tag.len();
    }
    res
}

fn extract_xlsx_text(data: &[u8]) -> Option<String> {
    let mut archive = zip::ZipArchive::new(Cursor::new(data)).ok()?;

    // 读取共享字符串表
    let mut shared_strings: Vec<String> = Vec::new();
    if let Ok(mut ss) = archive.by_name("xl/sharedStrings.xml") {
        let mut ss_xml = String::new();
        if ss.read_to_string(&mut ss_xml).is_ok() {
            for si in read_tag_text_segments(&ss_xml, "<si", "</si>") {
                let parts = read_tag_text_segments(&si, "<t", "</t>");
                shared_strings.push(parts.concat());
            }
        }
    }

    let mut sheet_names: Vec<String> = Vec::new();
    for idx in 0..archive.len() {
        if let Ok(f) = archive.by_index(idx) {
            let name = f.name().to_string();
            if name.starts_with("xl/worksheets/sheet") && name.ends_with(".xml") {
                sheet_names.push(name);
            }
        }
    }
    sheet_names.sort();

    let mut out = String::new();
    for sheet_path in sheet_names.into_iter().take(5) {
        let mut f = match archive.by_name(&sheet_path) {
            Ok(f) => f,
            Err(_) => continue,
        };
        let mut s_xml = String::new();
        if f.read_to_string(&mut s_xml).is_err() {
            continue;
        }
        let short_name = sheet_path
            .rsplit('/')
            .next()
            .unwrap_or(&sheet_path)
            .trim_end_matches(".xml");
        out.push_str(&format!("=== 工作表 {short_name} ===\n"));

        for row_xml in read_tag_text_segments(&s_xml, "<row", "</row>") {
            let mut row_vals = Vec::new();
            let mut pos = 0usize;
            while let Some(c_start) = row_xml[pos..].find("<c") {
                let abs_c = pos + c_start;
                let tag_close = match row_xml[abs_c..].find('>') {
                    Some(e) => abs_c + e,
                    None => break,
                };
                let c_header = &row_xml[abs_c..tag_close];
                let is_self_closing = row_xml[..tag_close].ends_with('/');
                let cell_end = if is_self_closing {
                    tag_close + 1
                } else {
                    match row_xml[tag_close..].find("</c>") {
                        Some(e) => tag_close + e + 4,
                        None => tag_close + 1,
                    }
                };
                let cell_body = &row_xml[abs_c..cell_end];
                let is_shared = c_header.contains("t=\"s\"");
                let is_inline = c_header.contains("t=\"inlineStr\"");

                let val = if is_inline {
                    read_tag_text_segments(cell_body, "<t", "</t>").concat()
                } else if let Some(raw) = read_tag_text_segments(cell_body, "<v", "</v>").into_iter().next() {
                    if is_shared {
                        raw.trim()
                            .parse::<usize>()
                            .ok()
                            .and_then(|idx| shared_strings.get(idx).cloned())
                            .unwrap_or(raw)
                    } else {
                        raw
                    }
                } else {
                    String::new()
                };
                row_vals.push(val);
                pos = cell_end;
            }
            if row_vals.iter().any(|v| !v.is_empty()) {
                out.push_str(&row_vals.join("  |  "));
                out.push('\n');
            }
            if out.len() >= MAX_PREVIEW_TEXT_CHARS {
                out.push_str("\n...（表格过长，仅展示前段内容）\n");
                break;
            }
        }
        out.push('\n');
    }

    let trimmed = out.trim().to_string();
    if trimmed.is_empty() {
        Some("（Excel 工作簿内容为空）".to_string())
    } else {
        Some(trimmed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn test_strip_jpeg_exif_preserves_image_stream() {
        // 构造带 APP1(EXIF) 与 COM 的合成 JPEG
        let mut jpeg = vec![0xFF, 0xD8];
        // APP0 (应保留)
        jpeg.extend_from_slice(&[0xFF, 0xE0, 0x00, 0x05, 1, 2, 3]);
        // APP1 Exif (应剥离)
        jpeg.extend_from_slice(&[0xFF, 0xE1, 0x00, 0x08, b'E', b'x', b'i', b'f', 0, 0]);
        // COM 注释 (应剥离)
        jpeg.extend_from_slice(&[0xFF, 0xFE, 0x00, 0x05, b'G', b'P', b'S']);
        // SOS + 图像数据 + EOI (应原样保留)
        jpeg.extend_from_slice(&[0xFF, 0xDA, 0x00, 0x04, 0x11, 0x22, 0xAA, 0xBB, 0xFF, 0xD9]);

        let stripped = strip_image_metadata_bytes("jpg", &jpeg).unwrap();
        assert!(!stripped.windows(4).any(|w| w == b"Exif"));
        assert!(!stripped.windows(3).any(|w| w == b"GPS"));
        assert!(stripped.windows(4).any(|w| w == [0xFF, 0xE0, 0x00, 0x05]));
        assert!(stripped.ends_with(&[0xAA, 0xBB, 0xFF, 0xD9]));
        // 再次剥离已无残留，应返回 None
        assert!(strip_image_metadata_bytes("jpeg", &stripped).is_none());
    }

    #[test]
    fn test_strip_png_metadata_preserves_idat() {
        let mut png = vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
        // tEXt 隐私文本块 (应剥离)
        png.extend_from_slice(&4u32.to_be_bytes());
        png.extend_from_slice(b"tEXt");
        png.extend_from_slice(b"Loc1");
        png.extend_from_slice(&[0; 4]);
        // IDAT 像素块 (应保留)
        png.extend_from_slice(&2u32.to_be_bytes());
        png.extend_from_slice(b"IDAT");
        png.extend_from_slice(&[0x78, 0x9C]);
        png.extend_from_slice(&[0; 4]);
        // IEND
        png.extend_from_slice(&0u32.to_be_bytes());
        png.extend_from_slice(b"IEND");
        png.extend_from_slice(&[0; 4]);

        let stripped = strip_image_metadata_bytes("png", &png).unwrap();
        assert!(!stripped.windows(4).any(|w| w == b"tEXt"));
        assert!(stripped.windows(4).any(|w| w == b"IDAT"));
        assert!(stripped.windows(4).any(|w| w == b"IEND"));
    }

    #[test]
    fn test_extract_docx_and_xlsx_preview() {
        let mut docx_buf = Cursor::new(Vec::new());
        {
            let mut zw = zip::ZipWriter::new(&mut docx_buf);
            let opts: zip::write::SimpleFileOptions = zip::write::SimpleFileOptions::default();
            zw.start_file("word/document.xml", opts).unwrap();
            zw.write_all(br#"<w:document><w:body><w:p><w:r><w:t>Hello &amp; Vault</w:t></w:r></w:p><w:p><w:r><w:t>Line 2</w:t></w:r></w:p></w:body></w:document>"#).unwrap();
            zw.finish().unwrap();
        }
        let doc_text = extract_office_preview_text("docx", &docx_buf.into_inner()).unwrap();
        assert!(doc_text.contains("Hello & Vault"));
        assert!(doc_text.contains("Line 2"));

        let mut xlsx_buf = Cursor::new(Vec::new());
        {
            let mut zw = zip::ZipWriter::new(&mut xlsx_buf);
            let opts: zip::write::SimpleFileOptions = zip::write::SimpleFileOptions::default();
            zw.start_file("xl/sharedStrings.xml", opts).unwrap();
            zw.write_all(br#"<sst><si><t>Name</t></si><si><t>Alice</t></si></sst>"#).unwrap();
            zw.start_file("xl/worksheets/sheet1.xml", opts).unwrap();
            zw.write_all(br#"<worksheet><sheetData><row><c t="s"><v>0</v></c><c><v>100</v></c></row><row><c t="s"><v>1</v></c><c><v>200</v></c></row></sheetData></worksheet>"#).unwrap();
            zw.finish().unwrap();
        }
        let xls_text = extract_office_preview_text("xlsx", &xlsx_buf.into_inner()).unwrap();
        assert!(xls_text.contains("Name  |  100"));
        assert!(xls_text.contains("Alice  |  200"));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn test_macos_in_memory_thumbnail_bmp_to_jpeg() {
        // 构造一个极简 2x2 24bpp 无压缩 BMP（无需 zlib/CRC 即可被 ImageIO 解码）
        let mut bmp = Vec::new();
        // BITMAPFILEHEADER (14 bytes)
        bmp.extend_from_slice(b"BM");
        let file_size: u32 = 54 + 16;
        bmp.extend_from_slice(&file_size.to_le_bytes());
        bmp.extend_from_slice(&0u32.to_le_bytes());
        bmp.extend_from_slice(&54u32.to_le_bytes());
        // BITMAPINFOHEADER (40 bytes)
        bmp.extend_from_slice(&40u32.to_le_bytes());
        bmp.extend_from_slice(&2i32.to_le_bytes()); // width = 2
        bmp.extend_from_slice(&2i32.to_le_bytes()); // height = 2
        bmp.extend_from_slice(&1u16.to_le_bytes()); // planes
        bmp.extend_from_slice(&24u16.to_le_bytes()); // bpp
        bmp.extend_from_slice(&0u32.to_le_bytes()); // compression
        bmp.extend_from_slice(&16u32.to_le_bytes()); // image size
        bmp.extend_from_slice(&[0u8; 16]);
        // 2 rows * (6 bytes + 2 padding) = 16 bytes
        bmp.extend_from_slice(&[255, 0, 0, 0, 255, 0, 0, 0]);
        bmp.extend_from_slice(&[0, 0, 255, 255, 255, 255, 0, 0]);

        let jpeg = generate_image_thumbnail_jpeg(&bmp, 320).expect("macOS ImageIO 缩略图应生成成功");
        assert!(jpeg.starts_with(&[0xFF, 0xD8]), "输出应为有效 JPEG 头");
    }
}
