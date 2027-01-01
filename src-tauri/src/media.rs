//! 媒体与文档无痕处理模块（零磁盘写入）：
//! 1. JPEG / PNG 纯内存无损 EXIF / 隐私元数据剥离
//! 2. macOS ImageIO 纯内存缩略图生成与 HEIC/RAW -> JPEG 转码
//! 3. Office（.docx / .xlsx）ZIP+XML 纯内存只读文本与表格预览提取

use std::io::{Cursor, Read};
use std::path::Path;

const MAX_PREVIEW_TEXT_CHARS: usize = 200_000;
const MAX_INDEXED_TEXT_CHARS: usize = 8_000;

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

        pub fn CFRelease(cf: CFTypeRef);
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
                // 全尺寸或限边解码（比如 HEIC -> JPEG 预览）并遵循 EXIF 方向变换
                let full = CfPtr(CGImageSourceCreateImageAtIndex(src.0, 0, ptr::null()));
                if full.0.is_null() {
                    return None;
                }
                let w = CGImageGetWidth(full.0);
                let h = CGImageGetHeight(full.0);
                let longest = w.max(h) as u32;
                if max_pixel > 0 && longest > 0 {
                    let target_px = longest.min(max_pixel) as i32;
                    let cf_max_px = CfPtr(CFNumberCreate(
                        kCFAllocatorDefault,
                        K_CF_NUMBER_SINT32_TYPE,
                        &target_px as *const i32 as *const c_void,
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
            encode_cgimage_to_jpeg(cg_img.0, quality)
        }
    }

    pub fn decode_oriented_cgimage_from_bytes(bytes: &[u8]) -> Option<CGImageRef> {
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
            let raw = CfPtr(CGImageSourceCreateImageAtIndex(src.0, 0, ptr::null()));
            if raw.0.is_null() {
                return None;
            }
            let w = CGImageGetWidth(raw.0);
            let h = CGImageGetHeight(raw.0);
            let max_px = (w.max(h) as i32).clamp(1, 4096);
            let cf_max_px = CfPtr(CFNumberCreate(
                kCFAllocatorDefault,
                K_CF_NUMBER_SINT32_TYPE,
                &max_px as *const i32 as *const c_void,
            ));
            let t_keys = [
                kCGImageSourceThumbnailMaxPixelSize as *const c_void,
                kCGImageSourceCreateThumbnailFromImageAlways as *const c_void,
                kCGImageSourceCreateThumbnailWithTransform as *const c_void,
            ];
            let t_vals = [cf_max_px.0, kCFBooleanTrue, kCFBooleanTrue];
            let t_opts = CfPtr(CFDictionaryCreate(
                kCFAllocatorDefault,
                t_keys.as_ptr(),
                t_vals.as_ptr(),
                3,
                &kCFTypeDictionaryKeyCallBacks,
                &kCFTypeDictionaryValueCallBacks,
            ));
            let oriented = CGImageSourceCreateThumbnailAtIndex(src.0, 0, t_opts.0);
            if !oriented.is_null() {
                Some(oriented)
            } else {
                Some(std::mem::ManuallyDrop::new(raw).0)
            }
        }
    }

    pub unsafe fn encode_cgimage_to_jpeg(cg_img: CGImageRef, quality: f64) -> Option<Vec<u8>> {
        if cg_img.is_null() {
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
        CGImageDestinationAddImage(dest.0 as CGImageDestinationRef, cg_img, props.0);
        if CGImageDestinationFinalize(dest.0 as CGImageDestinationRef) == 0 {
            return None;
        }
        let len = CFDataGetLength(out_data.0);
        if len <= 0 {
            return None;
        }
        let p = CFDataGetBytePtr(out_data.0);
        if p.is_null() {
            return None;
        }
        Some(std::slice::from_raw_parts(p, len as usize).to_vec())
    }

    #[repr(C)]
    #[derive(Copy, Clone)]
    struct CGPoint {
        x: f64,
        y: f64,
    }

    #[repr(C)]
    #[derive(Copy, Clone)]
    struct CGSize {
        width: f64,
        height: f64,
    }

    #[repr(C)]
    #[derive(Copy, Clone)]
    struct CGRect {
        origin: CGPoint,
        size: CGSize,
    }

    #[repr(C)]
    #[derive(Copy, Clone)]
    struct CGAffineTransform {
        a: f64,
        b: f64,
        c: f64,
        d: f64,
        tx: f64,
        ty: f64,
    }

    #[link(name = "CoreGraphics", kind = "framework")]
    extern "C" {
        fn CGColorSpaceCreateDeviceRGB() -> CFTypeRef;
        fn CGColorSpaceCreateDeviceGray() -> CFTypeRef;
        fn CGColorCreate(space: CFTypeRef, components: *const f64) -> CFTypeRef;
        fn CGBitmapContextCreate(
            data: *mut c_void,
            width: usize,
            height: usize,
            bits_per_component: usize,
            bytes_per_row: usize,
            space: CFTypeRef,
            bitmap_info: u32,
        ) -> CFTypeRef;
        fn CGBitmapContextCreateImage(context: CFTypeRef) -> CGImageRef;
        fn CGContextDrawImage(context: CFTypeRef, rect: CGRect, image: CGImageRef);
        fn CGContextSaveGState(context: CFTypeRef);
        fn CGContextRestoreGState(context: CFTypeRef);
        fn CGContextTranslateCTM(context: CFTypeRef, tx: f64, ty: f64);
        fn CGContextRotateCTM(context: CFTypeRef, angle: f64);
        fn CGContextConcatCTM(context: CFTypeRef, transform: CGAffineTransform);
        fn CGContextSetTextPosition(context: CFTypeRef, x: f64, y: f64);
        fn CGContextSetRGBFillColor(context: CFTypeRef, r: f64, g: f64, b: f64, a: f64);
        fn CGContextFillRect(context: CFTypeRef, rect: CGRect);
        fn CGDataProviderCreateWithData(
            info: *mut c_void,
            data: *const c_void,
            size: usize,
            release_data: *const c_void,
        ) -> CFTypeRef;
        fn CGPDFDocumentCreateWithProvider(provider: CFTypeRef) -> CFTypeRef;
        fn CGPDFDocumentGetNumberOfPages(doc: CFTypeRef) -> usize;
        fn CGPDFDocumentGetPage(doc: CFTypeRef, page_number: usize) -> CFTypeRef;
        fn CGPDFPageGetBoxRect(page: CFTypeRef, box_type: i32) -> CGRect;
        fn CGPDFPageGetDrawingTransform(
            page: CFTypeRef,
            box_type: i32,
            rect: CGRect,
            rotate: i32,
            preserve_aspect_ratio: bool,
        ) -> CGAffineTransform;
        fn CGContextDrawPDFPage(context: CFTypeRef, page: CFTypeRef);
    }

    #[link(name = "CoreText", kind = "framework")]
    extern "C" {
        static kCTFontAttributeName: CFStringRef;
        static kCTForegroundColorAttributeName: CFStringRef;

        fn CTFontCreateWithName(name: CFStringRef, size: f64, matrix: *const c_void) -> CFTypeRef;
        fn CTLineCreateWithAttributedString(attr_str: CFTypeRef) -> CFTypeRef;
        fn CTLineGetBoundsWithOptions(line: CFTypeRef, options: usize) -> CGRect;
        fn CTLineDraw(line: CFTypeRef, context: CFTypeRef);
    }

    #[link(name = "CoreFoundation", kind = "framework")]
    extern "C" {
        fn CFAttributedStringCreate(
            alloc: CFAllocatorRef,
            str_: CFStringRef,
            attributes: CFDictionaryRef,
        ) -> CFTypeRef;
    }

    const K_CG_IMAGE_ALPHA_PREMULTIPLIED_LAST: u32 = 1;

    pub fn draw_text_watermark(
        bytes: &[u8],
        text: &str,
        color_mode: &str,
        opacity: f64,
        tiled: bool,
    ) -> Result<Vec<u8>, String> {
        let trimmed = text.trim();
        if trimmed.is_empty() {
            return Err("水印文字不能为空".into());
        }
        unsafe {
            let cf_in = CfPtr(CFDataCreate(
                kCFAllocatorDefault,
                bytes.as_ptr(),
                bytes.len() as isize,
            ));
            if cf_in.0.is_null() {
                return Err("无法读取图片数据".into());
            }
            let src = CfPtr(CGImageSourceCreateWithData(cf_in.0, ptr::null()));
            if src.0.is_null() {
                return Err("不支持的图片格式".into());
            }
            let raw_full = CfPtr(CGImageSourceCreateImageAtIndex(src.0, 0, ptr::null()));
            if raw_full.0.is_null() {
                return Err("无法解码图片像素".into());
            }
            let raw_w = CGImageGetWidth(raw_full.0);
            let raw_h = CGImageGetHeight(raw_full.0);
            let max_px = (raw_w.max(raw_h) as i32).clamp(1, 4096);
            let cf_max_px = CfPtr(CFNumberCreate(
                kCFAllocatorDefault,
                K_CF_NUMBER_SINT32_TYPE,
                &max_px as *const i32 as *const c_void,
            ));
            let t_keys = [
                kCGImageSourceThumbnailMaxPixelSize as *const c_void,
                kCGImageSourceCreateThumbnailFromImageAlways as *const c_void,
                kCGImageSourceCreateThumbnailWithTransform as *const c_void,
            ];
            let t_vals = [cf_max_px.0, kCFBooleanTrue, kCFBooleanTrue];
            let t_opts = CfPtr(CFDictionaryCreate(
                kCFAllocatorDefault,
                t_keys.as_ptr(),
                t_vals.as_ptr(),
                3,
                &kCFTypeDictionaryKeyCallBacks,
                &kCFTypeDictionaryValueCallBacks,
            ));
            let oriented = CfPtr(CGImageSourceCreateThumbnailAtIndex(src.0, 0, t_opts.0));
            let base_img = if !oriented.0.is_null() {
                oriented.0
            } else {
                raw_full.0
            };

            let w = CGImageGetWidth(base_img);
            let h = CGImageGetHeight(base_img);
            if w == 0 || h == 0 {
                return Err("图片尺寸无效".into());
            }
            let cs = CfPtr(CGColorSpaceCreateDeviceRGB());
            if cs.0.is_null() {
                return Err("无法创建色彩空间".into());
            }
            let ctx = CfPtr(CGBitmapContextCreate(
                ptr::null_mut(),
                w,
                h,
                8,
                w * 4,
                cs.0,
                K_CG_IMAGE_ALPHA_PREMULTIPLIED_LAST,
            ));
            if ctx.0.is_null() {
                return Err("无法创建绘图上下文".into());
            }

            let full_rect = CGRect {
                origin: CGPoint { x: 0.0, y: 0.0 },
                size: CGSize {
                    width: w as f64,
                    height: h as f64,
                },
            };
            CGContextDrawImage(ctx.0, full_rect, base_img);

            let min_side = (w.min(h) as f64).max(120.0);
            let font_size = if tiled {
                (min_side / 18.0).clamp(16.0, 68.0)
            } else {
                (min_side / 10.5).clamp(24.0, 110.0)
            };

            let font_name_bytes = b"PingFangSC-Semibold";
            let cf_font_name = CfPtr(CFStringCreateWithBytes(
                kCFAllocatorDefault,
                font_name_bytes.as_ptr(),
                font_name_bytes.len() as isize,
                K_CF_STRING_ENCODING_UTF8,
                0,
            ));
            let ct_font = CfPtr(CTFontCreateWithName(cf_font_name.0, font_size, ptr::null()));
            if ct_font.0.is_null() {
                return Err("无法加载系统字体".into());
            }

            let alpha = opacity.clamp(0.12, 0.90);
            let rgba: [f64; 4] = match color_mode {
                "crimson" => [0.78, 0.10, 0.12, alpha],
                "white" => [1.0, 1.0, 1.0, alpha],
                _ => [0.16, 0.18, 0.22, alpha],
            };
            let fg_color = CfPtr(CGColorCreate(cs.0, rgba.as_ptr()));
            let cf_text = CfPtr(CFStringCreateWithBytes(
                kCFAllocatorDefault,
                trimmed.as_ptr(),
                trimmed.len() as isize,
                K_CF_STRING_ENCODING_UTF8,
                0,
            ));
            let attr_keys = [
                kCTFontAttributeName as *const c_void,
                kCTForegroundColorAttributeName as *const c_void,
            ];
            let attr_vals = [ct_font.0, fg_color.0];
            let attrs = CfPtr(CFDictionaryCreate(
                kCFAllocatorDefault,
                attr_keys.as_ptr(),
                attr_vals.as_ptr(),
                2,
                &kCFTypeDictionaryKeyCallBacks,
                &kCFTypeDictionaryValueCallBacks,
            ));
            let attr_str = CfPtr(CFAttributedStringCreate(kCFAllocatorDefault, cf_text.0, attrs.0));
            let ct_line = CfPtr(CTLineCreateWithAttributedString(attr_str.0));
            if ct_line.0.is_null() {
                return Err("无法排印水印文字".into());
            }

            let bounds = CTLineGetBoundsWithOptions(ct_line.0, 0);
            let line_w = bounds.size.width.max(40.0);
            let line_h = bounds.size.height.max(font_size);
            let angle = -28.0_f64.to_radians();

            if tiled {
                let step_x = (line_w * 1.45).max(font_size * 4.0);
                let step_y = (line_h * 3.8).max(font_size * 4.2);
                let wf = w as f64;
                let hf = h as f64;
                let mut row_idx = 0i32;
                let mut y = -hf * 0.25;
                while y <= hf * 1.25 {
                    let stagger = if row_idx % 2 == 1 { step_x * 0.5 } else { 0.0 };
                    let mut x = -wf * 0.25 + stagger;
                    while x <= wf * 1.25 {
                        CGContextSaveGState(ctx.0);
                        CGContextTranslateCTM(ctx.0, x, y);
                        CGContextRotateCTM(ctx.0, angle);
                        CGContextSetTextPosition(ctx.0, -line_w * 0.5, -line_h * 0.35);
                        CTLineDraw(ct_line.0, ctx.0);
                        CGContextRestoreGState(ctx.0);
                        x += step_x;
                    }
                    row_idx += 1;
                    y += step_y;
                }
            } else {
                CGContextSaveGState(ctx.0);
                CGContextTranslateCTM(ctx.0, w as f64 * 0.5, h as f64 * 0.5);
                CGContextRotateCTM(ctx.0, angle);
                CGContextSetTextPosition(ctx.0, -line_w * 0.5, -line_h * 0.35);
                CTLineDraw(ct_line.0, ctx.0);
                CGContextRestoreGState(ctx.0);
            }

            let out_cg = CfPtr(CGBitmapContextCreateImage(ctx.0));
            encode_cgimage_to_jpeg(out_cg.0, 0.92)
                .ok_or_else(|| "导出水印 JPEG 编码失败".to_string())
        }
    }

    pub fn render_pdf_pages_as_jpegs(pdf_bytes: &[u8], max_pages: usize) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        if pdf_bytes.is_empty() || max_pages == 0 {
            return out;
        }
        unsafe {
            let provider = CfPtr(CGDataProviderCreateWithData(
                ptr::null_mut(),
                pdf_bytes.as_ptr() as *const c_void,
                pdf_bytes.len(),
                ptr::null(),
            ));
            if provider.0.is_null() {
                return out;
            }
            let doc = CfPtr(CGPDFDocumentCreateWithProvider(provider.0));
            if doc.0.is_null() {
                return out;
            }
            let total = CGPDFDocumentGetNumberOfPages(doc.0);
            let count = total.min(max_pages);
            let cs = CfPtr(CGColorSpaceCreateDeviceRGB());
            if cs.0.is_null() {
                return out;
            }
            for idx in 1..=count {
                let page = CGPDFDocumentGetPage(doc.0, idx);
                if page.is_null() {
                    continue;
                }
                let media_box = CGPDFPageGetBoxRect(page, 1); // CropBox
                let box_rect = if media_box.size.width > 1.0 && media_box.size.height > 1.0 {
                    media_box
                } else {
                    CGPDFPageGetBoxRect(page, 0) // MediaBox
                };
                if box_rect.size.width <= 1.0 || box_rect.size.height <= 1.0 {
                    continue;
                }
                let scale = (1500.0 / box_rect.size.width.max(box_rect.size.height)).clamp(1.0, 2.5);
                let px_w = ((box_rect.size.width * scale).round() as usize).clamp(16, 2600);
                let px_h = ((box_rect.size.height * scale).round() as usize).clamp(16, 2600);
                let ctx = CfPtr(CGBitmapContextCreate(
                    ptr::null_mut(),
                    px_w,
                    px_h,
                    8,
                    px_w * 4,
                    cs.0,
                    K_CG_IMAGE_ALPHA_PREMULTIPLIED_LAST,
                ));
                if ctx.0.is_null() {
                    continue;
                }
                let target_rect = CGRect {
                    origin: CGPoint { x: 0.0, y: 0.0 },
                    size: CGSize {
                        width: px_w as f64,
                        height: px_h as f64,
                    },
                };
                CGContextSetRGBFillColor(ctx.0, 1.0, 1.0, 1.0, 1.0);
                CGContextFillRect(ctx.0, target_rect);
                let xform = CGPDFPageGetDrawingTransform(page, 0, target_rect, 0, true);
                CGContextSaveGState(ctx.0);
                CGContextConcatCTM(ctx.0, xform);
                CGContextDrawPDFPage(ctx.0, page);
                CGContextRestoreGState(ctx.0);
                let cg_img = CfPtr(CGBitmapContextCreateImage(ctx.0));
                if let Some(jpeg) = encode_cgimage_to_jpeg(cg_img.0, 0.85) {
                    out.push(jpeg);
                }
            }
        }
        out
    }

    pub fn compute_dhash(bytes: &[u8]) -> Option<u64> {
        let cg = decode_oriented_cgimage_from_bytes(bytes)?;
        let _guard = CfPtr(cg);
        unsafe {
            let cs = CfPtr(CGColorSpaceCreateDeviceGray());
            if cs.0.is_null() {
                return None;
            }
            let mut gray = [0u8; 9 * 8];
            let ctx = CfPtr(CGBitmapContextCreate(
                gray.as_mut_ptr() as *mut c_void,
                9,
                8,
                8,
                9,
                cs.0,
                0, // kCGImageAlphaNone
            ));
            if ctx.0.is_null() {
                return None;
            }
            CGContextDrawImage(
                ctx.0,
                CGRect {
                    origin: CGPoint { x: 0.0, y: 0.0 },
                    size: CGSize {
                        width: 9.0,
                        height: 8.0,
                    },
                },
                cg,
            );
            let mut hash: u64 = 0;
            for row in 0..8 {
                for col in 0..8 {
                    let idx = row * 9 + col;
                    if gray[idx] > gray[idx + 1] {
                        hash |= 1u64 << (row * 8 + col);
                    }
                }
            }
            Some(hash)
        }
    }

    pub fn apply_image_redaction(
        bytes: &[u8],
        rects: &[crate::models::RedactRect],
        mode: &str,
    ) -> Result<Vec<u8>, String> {
        if rects.is_empty() {
            return Err("请至少框选一个需要打码遮盖的区域".into());
        }
        let cg = decode_oriented_cgimage_from_bytes(bytes)
            .ok_or_else(|| "无法解码图片数据进行局部打码".to_string())?;
        let _guard = CfPtr(cg);
        unsafe {
            let w = CGImageGetWidth(cg);
            let h = CGImageGetHeight(cg);
            if w == 0 || h == 0 {
                return Err("图片分辨率无效".into());
            }
            let cs = CfPtr(CGColorSpaceCreateDeviceRGB());
            if cs.0.is_null() {
                return Err("无法创建色彩空间".into());
            }
            let mut rgba = vec![0u8; w * h * 4];
            let ctx = CfPtr(CGBitmapContextCreate(
                rgba.as_mut_ptr() as *mut c_void,
                w,
                h,
                8,
                w * 4,
                cs.0,
                K_CG_IMAGE_ALPHA_PREMULTIPLIED_LAST,
            ));
            if ctx.0.is_null() {
                return Err("无法创建位图绘图上下文".into());
            }
            CGContextDrawImage(
                ctx.0,
                CGRect {
                    origin: CGPoint { x: 0.0, y: 0.0 },
                    size: CGSize {
                        width: w as f64,
                        height: h as f64,
                    },
                },
                cg,
            );

            let cell = ((w.min(h) as f64 / 36.0).round() as usize).clamp(8, 28);
            for r in rects {
                let x0 = ((r.x.clamp(0.0, 1.0)) * w as f64).floor() as usize;
                let y0 = ((r.y.clamp(0.0, 1.0)) * h as f64).floor() as usize;
                let x1 = (((r.x + r.w).clamp(0.0, 1.0)) * w as f64).ceil() as usize;
                let y1 = (((r.y + r.h).clamp(0.0, 1.0)) * h as f64).ceil() as usize;
                let rx0 = x0.min(w);
                let rx1 = x1.min(w);
                let ry0 = y0.min(h);
                let ry1 = y1.min(h);
                if rx1 <= rx0 || ry1 <= ry0 {
                    continue;
                }

                if mode == "solid" {
                    for py in ry0..ry1 {
                        for px in rx0..rx1 {
                            let off = (py * w + px) * 4;
                            rgba[off] = 18;
                            rgba[off + 1] = 20;
                            rgba[off + 2] = 24;
                            rgba[off + 3] = 255;
                        }
                    }
                } else {
                    let mut by = ry0;
                    while by < ry1 {
                        let by_end = (by + cell).min(ry1);
                        let mut bx = rx0;
                        while bx < rx1 {
                            let bx_end = (bx + cell).min(rx1);
                            let mut sum_r = 0u64;
                            let mut sum_g = 0u64;
                            let mut sum_b = 0u64;
                            let mut cnt = 0u64;
                            for py in by..by_end {
                                for px in bx..bx_end {
                                    let off = (py * w + px) * 4;
                                    sum_r += rgba[off] as u64;
                                    sum_g += rgba[off + 1] as u64;
                                    sum_b += rgba[off + 2] as u64;
                                    cnt += 1;
                                }
                            }
                            if cnt > 0 {
                                let avg_r = (sum_r / cnt) as u8;
                                let avg_g = (sum_g / cnt) as u8;
                                let avg_b = (sum_b / cnt) as u8;
                                for py in by..by_end {
                                    for px in bx..bx_end {
                                        let off = (py * w + px) * 4;
                                        rgba[off] = avg_r;
                                        rgba[off + 1] = avg_g;
                                        rgba[off + 2] = avg_b;
                                        rgba[off + 3] = 255;
                                    }
                                }
                            }
                            bx += cell;
                        }
                        by += cell;
                    }
                }
            }

            let out_cg = CfPtr(CGBitmapContextCreateImage(ctx.0));
            encode_cgimage_to_jpeg(out_cg.0, 0.92)
                .ok_or_else(|| "打码后图像编码失败".to_string())
        }
    }

    pub fn render_id_card_a4_collage(
        images: &[Vec<u8>],
        watermark_text: Option<&str>,
        color_mode: &str,
        opacity: f64,
        tiled: bool,
    ) -> Result<Vec<u8>, String> {
        if images.is_empty() || images.len() > 2 {
            return Err("A4 证件拼图仅支持选择 1 至 2 张图片（正反面）".into());
        }
        unsafe {
            let a4_w = 1240usize;
            let a4_h = 1754usize;
            let cs = CfPtr(CGColorSpaceCreateDeviceRGB());
            if cs.0.is_null() {
                return Err("无法创建 A4 色彩空间".into());
            }
            let ctx = CfPtr(CGBitmapContextCreate(
                ptr::null_mut(),
                a4_w,
                a4_h,
                8,
                a4_w * 4,
                cs.0,
                K_CG_IMAGE_ALPHA_PREMULTIPLIED_LAST,
            ));
            if ctx.0.is_null() {
                return Err("无法创建 A4 画布上下文".into());
            }
            let full_rect = CGRect {
                origin: CGPoint { x: 0.0, y: 0.0 },
                size: CGSize {
                    width: a4_w as f64,
                    height: a4_h as f64,
                },
            };
            CGContextSetRGBFillColor(ctx.0, 1.0, 1.0, 1.0, 1.0);
            CGContextFillRect(ctx.0, full_rect);

            let max_card_w = 720.0_f64;
            let max_card_h = 460.0_f64;
            let centers: Vec<f64> = if images.len() == 1 {
                vec![a4_h as f64 * 0.5]
            } else {
                vec![a4_h as f64 * 0.67, a4_h as f64 * 0.33]
            };

            for (idx, raw) in images.iter().enumerate() {
                let cg_raw = decode_oriented_cgimage_from_bytes(raw)
                    .ok_or_else(|| format!("无法解码第 {} 张证件照片", idx + 1))?;
                let cg = CfPtr(cg_raw);
                let iw = CGImageGetWidth(cg.0);
                let ih = CGImageGetHeight(cg.0);
                if iw == 0 || ih == 0 {
                    return Err(format!("第 {} 张证件照片尺寸无效", idx + 1));
                }
                let scale = (max_card_w / iw as f64).min(max_card_h / ih as f64);
                let draw_w = iw as f64 * scale;
                let draw_h = ih as f64 * scale;
                let x = (a4_w as f64 - draw_w) * 0.5;
                let y = centers[idx] - draw_h * 0.5;

                // 细边框衬底（模拟真实复印件纸面效果）
                CGContextSetRGBFillColor(ctx.0, 0.84, 0.86, 0.90, 1.0);
                CGContextFillRect(
                    ctx.0,
                    CGRect {
                        origin: CGPoint { x: x - 2.0, y: y - 2.0 },
                        size: CGSize {
                            width: draw_w + 4.0,
                            height: draw_h + 4.0,
                        },
                    },
                );
                CGContextDrawImage(
                    ctx.0,
                    CGRect {
                        origin: CGPoint { x, y },
                        size: CGSize {
                            width: draw_w,
                            height: draw_h,
                        },
                    },
                    cg.0,
                );
            }

            let out_cg = CfPtr(CGBitmapContextCreateImage(ctx.0));
            let a4_jpeg = encode_cgimage_to_jpeg(out_cg.0, 0.92)
                .ok_or_else(|| "A4 证件拼图 JPEG 编码失败".to_string())?;
            if let Some(wm) = watermark_text.map(|s| s.trim()).filter(|s| !s.is_empty()) {
                draw_text_watermark(&a4_jpeg, wm, color_mode, opacity, tiled)
            } else {
                Ok(a4_jpeg)
            }
        }
    }
}

#[cfg(target_os = "macos")]
#[allow(unexpected_cfgs)]
mod macos_native_media {
    use objc::{msg_send, sel, sel_impl};
    use std::ffi::{c_void, CStr};
    use std::path::Path;
    use std::ptr;
    use std::sync::Once;

    #[repr(C)]
    #[derive(Copy, Clone)]
    struct CGSizeObjC {
        width: f64,
        height: f64,
    }

    unsafe impl objc::Encode for CGSizeObjC {
        fn encode() -> objc::Encoding {
            unsafe { objc::Encoding::from_str("{CGSize=dd}") }
        }
    }

    #[repr(C)]
    #[derive(Copy, Clone)]
    struct CMTime {
        value: i64,
        timescale: i32,
        flags: u32,
        epoch: i64,
    }

    unsafe impl objc::Encode for CMTime {
        fn encode() -> objc::Encoding {
            unsafe { objc::Encoding::from_str("{?=qiIq}") }
        }
    }

    #[link(name = "CoreMedia", kind = "framework")]
    extern "C" {
        fn CMTimeMakeWithSeconds(seconds: f64, preferred_timescale: i32) -> CMTime;
    }

    static VISION_ONCE: Once = Once::new();
    static PDFKIT_ONCE: Once = Once::new();
    static AV_ONCE: Once = Once::new();

    fn load_vision() {
        VISION_ONCE.call_once(|| unsafe {
            let p = b"/System/Library/Frameworks/Vision.framework/Vision\0";
            libc::dlopen(p.as_ptr() as *const _, libc::RTLD_LAZY);
        });
    }

    fn load_pdfkit() {
        PDFKIT_ONCE.call_once(|| unsafe {
            let p1 = b"/System/Library/Frameworks/PDFKit.framework/PDFKit\0";
            if libc::dlopen(p1.as_ptr() as *const _, libc::RTLD_LAZY).is_null() {
                let p2 = b"/System/Library/Frameworks/Quartz.framework/Frameworks/PDFKit.framework/PDFKit\0";
                libc::dlopen(p2.as_ptr() as *const _, libc::RTLD_LAZY);
            }
        });
    }

    fn load_avfoundation() {
        AV_ONCE.call_once(|| unsafe {
            let p = b"/System/Library/Frameworks/AVFoundation.framework/AVFoundation\0";
            libc::dlopen(p.as_ptr() as *const _, libc::RTLD_LAZY);
        });
    }

    unsafe fn nsstring_from_str(s: &str) -> *mut objc::runtime::Object {
        let cls = objc::runtime::Class::get("NSString").unwrap();
        let bytes = s.as_bytes();
        let obj: *mut objc::runtime::Object = msg_send![cls, alloc];
        msg_send![
            obj,
            initWithBytes: bytes.as_ptr()
            length: bytes.len()
            encoding: 4usize // NSUTF8StringEncoding
        ]
    }

    pub fn recognize_text_from_image_bytes(bytes: &[u8]) -> Option<String> {
        if bytes.is_empty() {
            return None;
        }
        load_vision();
        let cls_handler = objc::runtime::Class::get("VNImageRequestHandler")?;
        let cls_req = objc::runtime::Class::get("VNRecognizeTextRequest")?;
        let cls_data = objc::runtime::Class::get("NSData")?;
        let cls_arr = objc::runtime::Class::get("NSArray")?;
        let cls_dict = objc::runtime::Class::get("NSDictionary")?;
        let cg_opt = super::macos_imageio::decode_oriented_cgimage_from_bytes(bytes);

        objc::rc::autoreleasepool(|| unsafe {
            let empty_dict: *mut objc::runtime::Object = msg_send![cls_dict, dictionary];
            let handler: *mut objc::runtime::Object = msg_send![cls_handler, alloc];
            let handler: *mut objc::runtime::Object = if let Some(cg) = cg_opt {
                msg_send![handler, initWithCGImage: cg options: empty_dict]
            } else {
                let ns_data: *mut objc::runtime::Object =
                    msg_send![cls_data, dataWithBytes: bytes.as_ptr() length: bytes.len()];
                if ns_data.is_null() {
                    if let Some(cg) = cg_opt {
                        super::macos_imageio::CFRelease(cg);
                    }
                    return None;
                }
                msg_send![handler, initWithData: ns_data options: empty_dict]
            };
            if let Some(cg) = cg_opt {
                super::macos_imageio::CFRelease(cg);
            }
            if handler.is_null() {
                return None;
            }

            let req: *mut objc::runtime::Object = msg_send![cls_req, alloc];
            let req: *mut objc::runtime::Object = msg_send![req, init];
            if req.is_null() {
                let _: () = msg_send![handler, release];
                return None;
            }

            let _: () = msg_send![req, setRecognitionLevel: 0isize];
            let _: () = msg_send![req, setUsesLanguageCorrection: true];
            let cpu_sel = sel!(setUsesCPUOnly:);
            let supports_cpu: bool = msg_send![req, respondsToSelector: cpu_sel];
            if supports_cpu {
                let _: () = msg_send![req, setUsesCPUOnly: true];
            }

            let l1 = nsstring_from_str("zh-Hans");
            let l2 = nsstring_from_str("en-US");
            if !l1.is_null() && !l2.is_null() {
                let langs_ptrs = [l1, l2];
                let langs: *mut objc::runtime::Object =
                    msg_send![cls_arr, arrayWithObjects: langs_ptrs.as_ptr() count: 2usize];
                let _: () = msg_send![req, setRecognitionLanguages: langs];
                let _: () = msg_send![l1, release];
                let _: () = msg_send![l2, release];
            }

            let reqs_arr: *mut objc::runtime::Object = msg_send![cls_arr, arrayWithObject: req];
            let mut err: *mut objc::runtime::Object = ptr::null_mut();
            let ok: bool = msg_send![handler, performRequests: reqs_arr error: &mut err];

            let mut out = String::new();
            if ok {
                let results: *mut objc::runtime::Object = msg_send![req, results];
                if !results.is_null() {
                    let count: usize = msg_send![results, count];
                    for idx in 0..count {
                        let obs: *mut objc::runtime::Object = msg_send![results, objectAtIndex: idx];
                        let top: *mut objc::runtime::Object = msg_send![obs, topCandidates: 1usize];
                        let top_cnt: usize = msg_send![top, count];
                        if top_cnt > 0 {
                            let cand: *mut objc::runtime::Object = msg_send![top, objectAtIndex: 0usize];
                            let s_obj: *mut objc::runtime::Object = msg_send![cand, string];
                            let cstr: *const libc::c_char = msg_send![s_obj, UTF8String];
                            if !cstr.is_null() {
                                let part = CStr::from_ptr(cstr).to_string_lossy();
                                let t = part.trim();
                                if !t.is_empty() {
                                    if !out.is_empty() {
                                        out.push('\n');
                                    }
                                    out.push_str(t);
                                }
                            }
                        }
                    }
                }
            }

            let _: () = msg_send![req, release];
            let _: () = msg_send![handler, release];
            if out.is_empty() {
                None
            } else {
                Some(out)
            }
        })
    }

    pub fn extract_pdf_text_bytes(pdf_bytes: &[u8]) -> Option<String> {
        if pdf_bytes.is_empty() {
            return None;
        }
        load_pdfkit();
        let cls_doc = objc::runtime::Class::get("PDFDocument");
        let cls_data = objc::runtime::Class::get("NSData");
        let mut extracted = String::new();

        if let (Some(c_doc), Some(c_data)) = (cls_doc, cls_data) {
            objc::rc::autoreleasepool(|| unsafe {
                let ns_data: *mut objc::runtime::Object =
                    msg_send![c_data, dataWithBytes: pdf_bytes.as_ptr() length: pdf_bytes.len()];
                if !ns_data.is_null() {
                    let doc: *mut objc::runtime::Object = msg_send![c_doc, alloc];
                    let doc: *mut objc::runtime::Object = msg_send![doc, initWithData: ns_data];
                    if !doc.is_null() {
                        let s_obj: *mut objc::runtime::Object = msg_send![doc, string];
                        if !s_obj.is_null() {
                            let cstr: *const libc::c_char = msg_send![s_obj, UTF8String];
                            if !cstr.is_null() {
                                extracted = CStr::from_ptr(cstr).to_string_lossy().trim().to_string();
                            }
                        }
                        let _: () = msg_send![doc, release];
                    }
                }
            });
        }

        if !extracted.is_empty() {
            return Some(extracted);
        }

        // 扫描件 PDF：离线渲染前 3 页通过 Vision OCR 识别
        let page_jpegs = super::macos_imageio::render_pdf_pages_as_jpegs(pdf_bytes, 3);
        let mut ocr_out = String::new();
        for jpg in page_jpegs {
            if let Some(txt) = recognize_text_from_image_bytes(&jpg) {
                if !ocr_out.is_empty() {
                    ocr_out.push('\n');
                }
                ocr_out.push_str(&txt);
            }
        }
        if ocr_out.is_empty() {
            None
        } else {
            Some(ocr_out)
        }
    }

    pub fn generate_video_thumbnail_jpeg(path: &Path, max_pixel: u32) -> Option<Vec<u8>> {
        if !path.is_file() {
            return None;
        }
        load_avfoundation();
        let cls_url = objc::runtime::Class::get("NSURL")?;
        let cls_asset = objc::runtime::Class::get("AVURLAsset")?;
        let cls_gen = objc::runtime::Class::get("AVAssetImageGenerator")?;
        let path_str = path.to_str()?;

        objc::rc::autoreleasepool(|| unsafe {
            let ns_path = nsstring_from_str(path_str);
            if ns_path.is_null() {
                return None;
            }
            let url: *mut objc::runtime::Object = msg_send![cls_url, fileURLWithPath: ns_path];
            let _: () = msg_send![ns_path, release];
            if url.is_null() {
                return None;
            }
            let nil_ptr: *mut objc::runtime::Object = ptr::null_mut();
            let asset: *mut objc::runtime::Object =
                msg_send![cls_asset, URLAssetWithURL: url options: nil_ptr];
            if asset.is_null() {
                return None;
            }
            let gen: *mut objc::runtime::Object =
                msg_send![cls_gen, assetImageGeneratorWithAsset: asset];
            if gen.is_null() {
                return None;
            }
            let _: () = msg_send![gen, setAppliesPreferredTrackTransform: true];
            let max_px = max_pixel.clamp(64, 1024) as f64;
            let _: () = msg_send![gen, setMaximumSize: CGSizeObjC { width: max_px, height: max_px }];

            #[link(name = "CoreFoundation", kind = "framework")]
            extern "C" {
                fn CFRelease(cf: *const c_void);
            }

            for sec in [0.5_f64, 0.0_f64] {
                let req_time = CMTimeMakeWithSeconds(sec, 600);
                let mut err: *mut objc::runtime::Object = ptr::null_mut();
                let cg_img: *const c_void = msg_send![
                    gen,
                    copyCGImageAtTime: req_time
                    actualTime: ptr::null_mut::<CMTime>()
                    error: &mut err
                ];
                if !cg_img.is_null() {
                    let res = super::macos_imageio::encode_cgimage_to_jpeg(cg_img, 0.78);
                    CFRelease(cg_img);
                    if res.is_some() {
                        return res;
                    }
                }
            }
            None
        })
    }
}

/// 生成视频首帧/关键帧 JPEG 缩略图（macOS 通过 AVFoundation 提取，0 临时视频落盘）
pub fn generate_video_thumbnail_jpeg(path: &Path, max_pixel: u32) -> Option<Vec<u8>> {
    #[cfg(target_os = "macos")]
    {
        macos_native_media::generate_video_thumbnail_jpeg(path, max_pixel)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (path, max_pixel);
        None
    }
}

/// 在图片上绘制斜向铺满或居中半透明防盗用文字水印（纯内存处理，输出 JPEG 并自动剥离 EXIF）
pub fn watermark_image_bytes(
    data: &[u8],
    text: &str,
    color_mode: &str,
    opacity: f64,
    tiled: bool,
) -> Result<Vec<u8>, String> {
    #[cfg(target_os = "macos")]
    {
        macos_imageio::draw_text_watermark(data, text, color_mode, opacity, tiled)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (data, text, color_mode, opacity, tiled);
        Err("当前平台暂不支持纯内存图片水印渲染".into())
    }
}

/// 纯内存解析 JPEG 宽高与颜色通道数 (SOF0/SOF1/SOF2)
fn parse_jpeg_dimensions(jpeg: &[u8]) -> Option<(u32, u32, u8)> {
    if jpeg.len() < 4 || jpeg[0] != 0xFF || jpeg[1] != 0xD8 {
        return None;
    }
    let mut pos = 2usize;
    while pos + 3 < jpeg.len() {
        while pos < jpeg.len() && jpeg[pos] != 0xFF {
            pos += 1;
        }
        while pos + 1 < jpeg.len() && jpeg[pos + 1] == 0xFF {
            pos += 1;
        }
        if pos + 1 >= jpeg.len() {
            break;
        }
        let marker = jpeg[pos + 1];
        if marker == 0xD9 || marker == 0xDA {
            break;
        }
        if matches!(marker, 0x00 | 0x01 | 0xD0..=0xD8) {
            pos += 2;
            continue;
        }
        if pos + 4 > jpeg.len() {
            break;
        }
        let seg_len = u16::from_be_bytes([jpeg[pos + 2], jpeg[pos + 3]]) as usize;
        if seg_len < 2 || pos + 2 + seg_len > jpeg.len() {
            break;
        }
        if matches!(marker, 0xC0 | 0xC1 | 0xC2 | 0xC3) && pos + 9 < jpeg.len() {
            let h = u16::from_be_bytes([jpeg[pos + 5], jpeg[pos + 6]]) as u32;
            let w = u16::from_be_bytes([jpeg[pos + 7], jpeg[pos + 8]]) as u32;
            let comps = jpeg[pos + 9];
            if w > 0 && h > 0 && matches!(comps, 1 | 3 | 4) {
                return Some((w, h, comps));
            }
        }
        pos += 2 + seg_len;
    }
    None
}

/// 纯 Rust 将多张图片（支持可选防盗用水印）直接拼合或分页编码为标准 PDF 1.4 字节流（零磁盘临时文件）
pub fn images_to_pdf_bytes(
    images: &[Vec<u8>],
    watermark_text: Option<&str>,
    color_mode: &str,
    opacity: f64,
    tiled_watermark: bool,
    merge_two_per_page: bool,
) -> Result<Vec<u8>, String> {
    if images.is_empty() {
        return Err("请至少选择一张图片生成 PDF".into());
    }
    let wm = watermark_text.map(|s| s.trim()).filter(|s| !s.is_empty());

    struct PreparedImg {
        jpeg: Vec<u8>,
        w: u32,
        h: u32,
        comps: u8,
    }
    let mut prepared = Vec::with_capacity(images.len());
    for (idx, raw) in images.iter().enumerate() {
        let processed = if let Some(text) = wm {
            watermark_image_bytes(raw, text, color_mode, opacity, tiled_watermark)?
        } else if let Some(j) = transcode_image_to_jpeg(raw, 2400) {
            j
        } else if parse_jpeg_dimensions(raw).is_some() {
            raw.clone()
        } else {
            return Err(format!("第 {} 张图片格式不受支持，无法转为 PDF", idx + 1));
        };
        let (w, h, comps) = parse_jpeg_dimensions(&processed)
            .ok_or_else(|| format!("第 {} 张图片解析分辨率失败", idx + 1))?;
        prepared.push(PreparedImg {
            jpeg: processed,
            w,
            h,
            comps,
        });
    }

    // 组织 PDF 页面分组：要么每页 1 图（自适应横竖 A4），要么 2 图竖向拼合一页 A4（适合身份证/证件正反面）
    let mut page_groups: Vec<Vec<usize>> = Vec::new();
    if merge_two_per_page {
        for chunk in (0..prepared.len()).collect::<Vec<_>>().chunks(2) {
            page_groups.push(chunk.to_vec());
        }
    } else {
        for i in 0..prepared.len() {
            page_groups.push(vec![i]);
        }
    }

    // PDF 对象编号分配：
    // 1: Catalog
    // 2: Pages
    // 每个页面占 2 个对象 (Page, ContentStream)，随后每张图片占 1 个 Image XObject
    let page_count = page_groups.len();
    let img_base_id = 3 + page_count * 2;
    let total_objs = img_base_id + prepared.len();

    let mut pdf: Vec<u8> = Vec::with_capacity(64 * 1024);
    pdf.extend_from_slice(b"%PDF-1.4\n%\xE2\xE3\xCF\xD3\n");
    let mut offsets: Vec<usize> = vec![0; total_objs];

    let page_ids_str: String = (0..page_count)
        .map(|pi| format!("{} 0 R", 3 + pi * 2))
        .collect::<Vec<_>>()
        .join(" ");

    // Obj 1: Catalog
    offsets[0] = pdf.len();
    pdf.extend_from_slice(b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n");

    // Obj 2: Pages
    offsets[1] = pdf.len();
    pdf.extend_from_slice(
        format!("2 0 obj\n<< /Type /Pages /Kids [ {page_ids_str} ] /Count {page_count} >>\nendobj\n")
            .as_bytes(),
    );

    // Page & Content objects
    for (pi, group) in page_groups.iter().enumerate() {
        let page_obj_id = 3 + pi * 2;
        let content_obj_id = page_obj_id + 1;

        let (page_w, page_h) = if !merge_two_per_page && group.len() == 1 {
            let im = &prepared[group[0]];
            if im.w > im.h {
                (841.89_f64, 595.28_f64)
            } else {
                (595.28_f64, 841.89_f64)
            }
        } else {
            (595.28_f64, 841.89_f64)
        };

        let mut xobj_entries = Vec::new();
        let mut stream_cmd = String::new();
        let margin = 28.0_f64;

        if group.len() == 1 {
            let idx = group[0];
            let im = &prepared[idx];
            let avail_w = page_w - margin * 2.0;
            let avail_h = page_h - margin * 2.0;
            let scale = (avail_w / im.w as f64).min(avail_h / im.h as f64);
            let draw_w = im.w as f64 * scale;
            let draw_h = im.h as f64 * scale;
            let x = (page_w - draw_w) * 0.5;
            let y = (page_h - draw_h) * 0.5;
            xobj_entries.push(format!("/Im{idx} {} 0 R", img_base_id + idx));
            stream_cmd.push_str(&format!(
                "q {draw_w:.2} 0 0 {draw_h:.2} {x:.2} {y:.2} cm /Im{idx} Do Q\n"
            ));
        } else {
            // 双图上下拼版（A4 竖向分两栏）
            let slot_h = (page_h - margin * 3.0) * 0.5;
            let avail_w = page_w - margin * 2.0;
            for (slot_i, &idx) in group.iter().enumerate() {
                let im = &prepared[idx];
                let scale = (avail_w / im.w as f64).min(slot_h / im.h as f64);
                let draw_w = im.w as f64 * scale;
                let draw_h = im.h as f64 * scale;
                let x = (page_w - draw_w) * 0.5;
                let slot_bottom = if slot_i == 0 {
                    margin * 2.0 + slot_h
                } else {
                    margin
                };
                let y = slot_bottom + (slot_h - draw_h) * 0.5;
                xobj_entries.push(format!("/Im{idx} {} 0 R", img_base_id + idx));
                stream_cmd.push_str(&format!(
                    "q {draw_w:.2} 0 0 {draw_h:.2} {x:.2} {y:.2} cm /Im{idx} Do Q\n"
                ));
            }
        }

        offsets[page_obj_id - 1] = pdf.len();
        pdf.extend_from_slice(
            format!(
                "{page_obj_id} 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {page_w:.2} {page_h:.2}] /Resources << /XObject << {} >> >> /Contents {content_obj_id} 0 R >>\nendobj\n",
                xobj_entries.join(" ")
            )
            .as_bytes(),
        );

        let stream_bytes = stream_cmd.as_bytes();
        offsets[content_obj_id - 1] = pdf.len();
        pdf.extend_from_slice(
            format!(
                "{content_obj_id} 0 obj\n<< /Length {} >>\nstream\n",
                stream_bytes.len()
            )
            .as_bytes(),
        );
        pdf.extend_from_slice(stream_bytes);
        pdf.extend_from_slice(b"endstream\nendobj\n");
    }

    // Image XObjects
    for (idx, im) in prepared.iter().enumerate() {
        let obj_id = img_base_id + idx;
        let cs_name = match im.comps {
            1 => "/DeviceGray",
            4 => "/DeviceCMYK",
            _ => "/DeviceRGB",
        };
        offsets[obj_id - 1] = pdf.len();
        pdf.extend_from_slice(
            format!(
                "{obj_id} 0 obj\n<< /Type /XObject /Subtype /Image /Width {} /Height {} /ColorSpace {cs_name} /BitsPerComponent 8 /Filter /DCTDecode /Length {} >>\nstream\n",
                im.w,
                im.h,
                im.jpeg.len()
            )
            .as_bytes(),
        );
        pdf.extend_from_slice(&im.jpeg);
        pdf.extend_from_slice(b"\nendstream\nendobj\n");
    }

    let xref_pos = pdf.len();
    pdf.extend_from_slice(format!("xref\n0 {}\n0000000000 65535 f \n", total_objs + 1).as_bytes());
    for off in &offsets {
        pdf.extend_from_slice(format!("{off:010} 00000 n \n").as_bytes());
    }
    pdf.extend_from_slice(
        format!(
            "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n",
            total_objs + 1
        )
        .as_bytes(),
    );
    Ok(pdf)
}

/// 纯内存列出 `.zip` 压缩包（含库内打包文件夹）的只读目录树列表
pub fn inspect_zip_archive(data: &[u8]) -> Result<Vec<crate::models::ZipArchiveEntryInfo>, String> {
    let mut archive = zip::ZipArchive::new(Cursor::new(data))
        .map_err(|e| format!("无法解析压缩包目录结构: {e}"))?;
    let total = archive.len().min(2000);
    let mut items = Vec::with_capacity(total);
    for idx in 0..total {
        let entry = archive
            .by_index(idx)
            .map_err(|e| format!("读取压缩包条目失败: {e}"))?;
        let raw_path = entry.name().to_string();
        let trimmed_path = raw_path.trim_end_matches('/');
        if trimmed_path.is_empty() {
            continue;
        }
        let is_dir = entry.is_dir();
        let name = trimmed_path
            .rsplit('/')
            .next()
            .unwrap_or(trimmed_path)
            .to_string();
        let modified = entry.last_modified().map(|dt| {
            format!(
                "{:04}-{:02}-{:02} {:02}:{:02}",
                dt.year(),
                dt.month(),
                dt.day(),
                dt.hour(),
                dt.minute()
            )
        });
        items.push(crate::models::ZipArchiveEntryInfo {
            path: raw_path,
            name,
            size: entry.size(),
            compressed_size: entry.compressed_size(),
            is_dir,
            modified,
        });
    }
    items.sort_by(|a, b| match (a.is_dir, b.is_dir) {
        (true, false) => std::cmp::Ordering::Less,
        (false, true) => std::cmp::Ordering::Greater,
        _ => a.path.cmp(&b.path),
    });
    Ok(items)
}

/// 从内存 `.zip` 字节流中安全提取单个成员文件字节（防御 Zip-Slip 与内存爆炸）
pub fn extract_zip_member(data: &[u8], member_path: &str) -> Result<Vec<u8>, String> {
    if member_path.contains("..") || member_path.starts_with('/') {
        return Err("非法压缩包路径".into());
    }
    let mut archive =
        zip::ZipArchive::new(Cursor::new(data)).map_err(|e| format!("无法解析压缩包: {e}"))?;
    let mut file = archive
        .by_name(member_path)
        .map_err(|_| "未在压缩包中找到该文件".to_string())?;
    if file.is_dir() {
        return Err("所选条目是目录而非文件".into());
    }
    if file.size() > 256 * 1024 * 1024 {
        return Err("单文件解压体积超过 256 MB 限制，请完整导出后再解压".into());
    }
    let mut buf = Vec::with_capacity((file.size() as usize).min(4 * 1024 * 1024));
    let mut limited = (&mut file).take(256 * 1024 * 1024 + 1);
    limited
        .read_to_end(&mut buf)
        .map_err(|e| format!("读取压缩成员失败: {e}"))?;
    if buf.len() > 256 * 1024 * 1024 {
        return Err("压缩包成员实际大小超出安全上限".into());
    }
    Ok(buf)
}

fn compact_search_text(raw: &str) -> Option<String> {
    let mut out = String::new();
    let mut prev_ws = false;
    let mut char_count = 0usize;
    for ch in raw.chars() {
        if ch == '\0' {
            continue;
        }
        if ch.is_whitespace() {
            if !prev_ws && !out.is_empty() {
                out.push(' ');
                char_count += 1;
            }
            prev_ws = true;
        } else {
            out.push(ch);
            char_count += 1;
            prev_ws = false;
        }
        if char_count >= MAX_INDEXED_TEXT_CHARS {
            break;
        }
    }
    let trimmed = out.trim().to_string();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed)
    }
}

/// 计算图片 64 位感知哈希 (dHash)，用于在内存中识别不同压缩/分辨率的视觉相似图片
pub fn compute_image_dhash(data: &[u8]) -> Option<u64> {
    #[cfg(target_os = "macos")]
    {
        macos_imageio::compute_dhash(data)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = data;
        None
    }
}

/// 在图片指定归一化区域叠加马赛克或纯黑块遮盖（纯内存处理，输出 JPEG 并自动抹除 EXIF）
pub fn redact_image_bytes(
    data: &[u8],
    rects: &[crate::models::RedactRect],
    mode: &str,
) -> Result<Vec<u8>, String> {
    #[cfg(target_os = "macos")]
    {
        macos_imageio::apply_image_redaction(data, rects, mode)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (data, rects, mode);
        Err("当前平台暂不支持纯内存图片打码".into())
    }
}

/// 将 1~2 张证件照片（正面/反面）在纯内存按 A4 标准比例居中排版并支持叠防水印，导出为 `.pdf` 或 `.jpg`
pub fn id_card_a4_collage_bytes(
    images: &[Vec<u8>],
    watermark_text: Option<&str>,
    color_mode: &str,
    opacity: f64,
    tiled: bool,
    output_format: &str,
) -> Result<Vec<u8>, String> {
    #[cfg(target_os = "macos")]
    {
        let jpeg = macos_imageio::render_id_card_a4_collage(
            images,
            watermark_text,
            color_mode,
            opacity,
            tiled,
        )?;
        if output_format.eq_ignore_ascii_case("pdf") {
            images_to_pdf_bytes(&[jpeg], None, color_mode, opacity, false, false)
        } else {
            Ok(jpeg)
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (images, watermark_text, color_mode, opacity, tiled, output_format);
        Err("当前平台暂不支持证件 A4 合版排版导出".into())
    }
}

/// 将敏感 PDF 逐页在内存栅格化渲染、叠加防篡改斜纹水印并合成为扁平只读 PDF（剥离原可选文字与注释层）
pub fn pdf_with_watermark_bytes(
    pdf_bytes: &[u8],
    text: &str,
    color_mode: &str,
    opacity: f64,
    tiled: bool,
) -> Result<Vec<u8>, String> {
    if text.trim().is_empty() {
        return Err("水印文字不能为空".into());
    }
    #[cfg(target_os = "macos")]
    {
        let pages = macos_imageio::render_pdf_pages_as_jpegs(pdf_bytes, 60);
        if pages.is_empty() {
            return Err("无法渲染此 PDF 页面，请确认 PDF 文件未损坏且未设置打开密码".into());
        }
        images_to_pdf_bytes(&pages, Some(text), color_mode, opacity, tiled, false)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (pdf_bytes, text, color_mode, opacity, tiled);
        Err("当前平台暂不支持 PDF 栅格化水印导出".into())
    }
}

/// 纯离线提取可供全文/OCR检索的文本摘要（便签与卡片、文本代码、Office、PDF、图片 Vision OCR）
pub fn extract_searchable_text(ext: &str, data: &[u8], is_note: bool) -> Option<String> {
    if data.is_empty() {
        return None;
    }
    if is_note {
        if let Ok(json_val) = serde_json::from_slice::<serde_json::Value>(data) {
            if json_val
                .get("__fl_card_v1")
                .and_then(|v| v.as_bool())
                .unwrap_or(false)
            {
                let mut parts = Vec::new();
                if let Some(fields) = json_val.get("fields").and_then(|f| f.as_array()) {
                    for f in fields {
                        if let Some(lbl) = f.get("label").and_then(|v| v.as_str()) {
                            if !lbl.trim().is_empty() {
                                parts.push(lbl.trim().to_string());
                            }
                        }
                        if let Some(val) = f.get("value").and_then(|v| v.as_str()) {
                            if !val.trim().is_empty() {
                                parts.push(val.trim().to_string());
                            }
                        }
                    }
                }
                return compact_search_text(&parts.join(" "));
            }
        }
        let s = String::from_utf8_lossy(&data[..data.len().min(256 * 1024)]);
        return compact_search_text(&s);
    }

    let lower = ext.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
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
    ) {
        let s = String::from_utf8_lossy(&data[..data.len().min(256 * 1024)]);
        return compact_search_text(&s);
    }

    if matches!(lower.as_str(), "docx" | "xlsx" | "pptx") {
        if let Some(txt) = extract_office_preview_text(&lower, data) {
            return compact_search_text(&txt);
        }
        return None;
    }

    #[cfg(target_os = "macos")]
    {
        if lower == "pdf" && data.len() <= 30 * 1024 * 1024 {
            if let Some(txt) = macos_native_media::extract_pdf_text_bytes(data) {
                return compact_search_text(&txt);
            }
            return None;
        }
        if matches!(
            lower.as_str(),
            "png" | "jpg" | "jpeg" | "gif" | "webp" | "bmp" | "tif" | "tiff" | "heic" | "heif"
        ) && data.len() <= 40 * 1024 * 1024
        {
            if let Some(txt) = macos_native_media::recognize_text_from_image_bytes(data) {
                return compact_search_text(&txt);
            }
            return None;
        }
    }

    None
}

/// 纯内存提取 Office 文档 (.docx / .xlsx / .pptx) 只读文本与表格/幻灯片预览。
pub fn extract_office_preview_text(ext: &str, data: &[u8]) -> Option<String> {
    match ext.to_ascii_lowercase().as_str() {
        "docx" => extract_docx_text(data),
        "xlsx" => extract_xlsx_text(data),
        "pptx" => extract_pptx_text(data),
        _ => None,
    }
}

fn extract_pptx_text(data: &[u8]) -> Option<String> {
    let mut archive = zip::ZipArchive::new(Cursor::new(data)).ok()?;
    let mut slides: Vec<(u32, String)> = Vec::new();
    for idx in 0..archive.len() {
        if let Ok(f) = archive.by_index(idx) {
            let name = f.name().to_string();
            if name.starts_with("ppt/slides/slide") && name.ends_with(".xml") {
                let num = name
                    .trim_start_matches("ppt/slides/slide")
                    .trim_end_matches(".xml")
                    .parse::<u32>()
                    .unwrap_or(u32::MAX);
                slides.push((num, name));
            }
        }
    }
    slides.sort_by_key(|(num, name)| (*num, name.clone()));

    let mut out = String::new();
    for (num, path) in slides {
        let mut f = match archive.by_name(&path) {
            Ok(f) => f,
            Err(_) => continue,
        };
        let mut xml = String::new();
        if f.read_to_string(&mut xml).is_err() {
            continue;
        }
        let mut slide_text = String::new();
        let mut i = 0usize;
        let bytes = xml.as_bytes();
        let mut in_t = false;
        while i < bytes.len() {
            if bytes[i] == b'<' {
                let close = match xml[i..].find('>') {
                    Some(d) => i + d,
                    None => break,
                };
                let tag_raw = &xml[i + 1..close];
                let tag = tag_raw.trim();
                let self_close = tag.ends_with('/');
                let tag_name = tag
                    .trim_end_matches('/')
                    .split_whitespace()
                    .next()
                    .unwrap_or("");
                if tag_name == "a:t" && !self_close {
                    in_t = true;
                } else if tag_name == "/a:t" {
                    in_t = false;
                } else if (tag_name == "/a:p" || tag_name == "a:br")
                    && !slide_text.is_empty()
                    && !slide_text.ends_with('\n')
                {
                    slide_text.push('\n');
                }
                i = close + 1;
            } else {
                let next_tag = xml[i..].find('<').map(|d| i + d).unwrap_or(xml.len());
                if in_t {
                    slide_text.push_str(&unescape_xml(&xml[i..next_tag]));
                }
                i = next_tag;
            }
        }
        if !slide_text.trim().is_empty() {
            out.push_str(&format!("=== 第 {num} 页幻灯片 ===\n{}\n\n", slide_text.trim()));
        }
        if out.len() >= MAX_PREVIEW_TEXT_CHARS {
            out.push_str("...（演示文稿过长，仅展示前段内容）\n");
            break;
        }
    }

    let trimmed = out.trim().to_string();
    if trimmed.is_empty() {
        Some("（PowerPoint 演示文稿无可见文本内容）".to_string())
    } else {
        Some(trimmed)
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

    #[test]
    fn test_zip_archive_inspect_and_extract() {
        let mut zip_buf = Cursor::new(Vec::new());
        {
            let mut zw = zip::ZipWriter::new(&mut zip_buf);
            let opts: zip::write::SimpleFileOptions = zip::write::SimpleFileOptions::default();
            zw.add_directory("docs/", opts).unwrap();
            zw.start_file("docs/secret.txt", opts).unwrap();
            zw.write_all(b"ARCHIVE_INNER_SECRET_2027").unwrap();
            zw.finish().unwrap();
        }
        let zip_bytes = zip_buf.into_inner();
        let list = inspect_zip_archive(&zip_bytes).unwrap();
        assert_eq!(list.len(), 2);
        assert!(list[0].is_dir);
        assert_eq!(list[1].path, "docs/secret.txt");

        let member = extract_zip_member(&zip_bytes, "docs/secret.txt").unwrap();
        assert_eq!(member, b"ARCHIVE_INNER_SECRET_2027");
        assert!(extract_zip_member(&zip_bytes, "../evil").is_err());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn test_macos_watermark_pdf_and_ocr() {
        let mut bmp = Vec::new();
        bmp.extend_from_slice(b"BM");
        let row_stride = 640 * 3; // 640px width -> divisible by 4
        let file_size: u32 = 54 + (row_stride * 240) as u32;
        bmp.extend_from_slice(&file_size.to_le_bytes());
        bmp.extend_from_slice(&0u32.to_le_bytes());
        bmp.extend_from_slice(&54u32.to_le_bytes());
        bmp.extend_from_slice(&40u32.to_le_bytes());
        bmp.extend_from_slice(&640i32.to_le_bytes());
        bmp.extend_from_slice(&240i32.to_le_bytes());
        bmp.extend_from_slice(&1u16.to_le_bytes());
        bmp.extend_from_slice(&24u16.to_le_bytes());
        bmp.extend_from_slice(&0u32.to_le_bytes());
        bmp.extend_from_slice(&((row_stride * 240) as u32).to_le_bytes());
        bmp.extend_from_slice(&[0u8; 16]);
        bmp.extend(std::iter::repeat(255u8).take(row_stride * 240)); // white canvas

        let plain_jpeg = transcode_image_to_jpeg(&bmp, 2400).unwrap_or_default();
        let wm_jpeg = watermark_image_bytes(&bmp, "FILELOCKER 2027", "slate", 0.85, false).unwrap();
        assert!(wm_jpeg.starts_with(&[0xFF, 0xD8]));
        assert_ne!(wm_jpeg, plain_jpeg, "加水印后的图像像素应发生可见变化");

        let pdf_single = images_to_pdf_bytes(
            &[wm_jpeg.clone(), wm_jpeg.clone()],
            None,
            "slate",
            0.35,
            true,
            true,
        )
        .unwrap();
        assert!(pdf_single.starts_with(b"%PDF-1.4"));
        assert!(String::from_utf8_lossy(&pdf_single).contains("/Filter /DCTDecode"));

        // 测试 PDFKit 文本 PDF 纯内存提取（精确计算 xref 偏移量避免 stderr 警告）
        let mut text_pdf = Vec::from(&b"%PDF-1.4\n"[..]);
        let objs: [&[u8]; 5] = [
            b"1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n",
            b"2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n",
            b"3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 300 200] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >> endobj\n",
            b"4 0 obj << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> endobj\n",
            b"5 0 obj << /Length 44 >>\nstream\nBT /F1 14 Tf 20 100 Td (PDFSearchKeyword) Tj ET\nendstream\nendobj\n",
        ];
        let mut offs = Vec::new();
        for o in &objs {
            offs.push(text_pdf.len());
            text_pdf.extend_from_slice(o);
        }
        let xref_pos = text_pdf.len();
        text_pdf.extend_from_slice(b"xref\n0 6\n0000000000 65535 f \n");
        for off in offs {
            text_pdf.extend_from_slice(format!("{off:010} 00000 n \n").as_bytes());
        }
        text_pdf.extend_from_slice(
            format!("trailer << /Size 6 /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n").as_bytes(),
        );
        let pdf_txt = extract_searchable_text("pdf", &text_pdf, false).unwrap_or_default();
        assert!(
            pdf_txt.contains("PDFSearchKeyword"),
            "PDFKit 应从 PDF 字节流中提取文本: {pdf_txt:?}"
        );

        // Vision OCR 在部分沙盒终端下可能因 IOSurface 权限受限而静默回退 None，不得崩溃
        if let Some(ocr_text) = extract_searchable_text("jpg", &wm_jpeg, false) {
            assert!(!ocr_text.trim().is_empty());
        }
    }

    #[test]
    fn test_extract_pptx_preview() {
        let mut pptx_buf = Cursor::new(Vec::new());
        {
            let mut zw = zip::ZipWriter::new(&mut pptx_buf);
            let opts: zip::write::SimpleFileOptions = zip::write::SimpleFileOptions::default();
            zw.start_file("ppt/slides/slide10.xml", opts).unwrap();
            zw.write_all(br#"<p:sld><a:path w="1"/><a:p><a:pPr/><a:r><a:t>Slide Ten Conclusion</a:t></a:r></a:p></p:sld>"#)
                .unwrap();
            zw.start_file("ppt/slides/slide2.xml", opts).unwrap();
            zw.write_all(br#"<p:sld><a:p><a:r><a:t>Slide Two Agenda</a:t></a:r></a:p></p:sld>"#)
                .unwrap();
            zw.finish().unwrap();
        }
        let bytes = pptx_buf.into_inner();
        let text = extract_office_preview_text("pptx", &bytes).unwrap();
        let pos2 = text.find("第 2 页幻灯片").unwrap();
        let pos10 = text.find("第 10 页幻灯片").unwrap();
        assert!(pos2 < pos10, "PPTX 应按数字页码顺序而非字典序排列");
        assert!(text.contains("Slide Two Agenda"));
        assert!(text.contains("Slide Ten Conclusion"));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn test_macos_dhash_and_image_redaction() {
        // 构造 64x40 BMP：上半部红、下半部蓝 (BMP 为自底向上存储)
        let w = 64usize;
        let h = 40usize;
        let row_stride = w * 3;
        let mut bmp = Vec::new();
        bmp.extend_from_slice(b"BM");
        let file_size: u32 = 54 + (row_stride * h) as u32;
        bmp.extend_from_slice(&file_size.to_le_bytes());
        bmp.extend_from_slice(&0u32.to_le_bytes());
        bmp.extend_from_slice(&54u32.to_le_bytes());
        bmp.extend_from_slice(&40u32.to_le_bytes());
        bmp.extend_from_slice(&(w as i32).to_le_bytes());
        bmp.extend_from_slice(&(h as i32).to_le_bytes());
        bmp.extend_from_slice(&1u16.to_le_bytes());
        bmp.extend_from_slice(&24u16.to_le_bytes());
        bmp.extend_from_slice(&0u32.to_le_bytes());
        bmp.extend_from_slice(&((row_stride * h) as u32).to_le_bytes());
        bmp.extend_from_slice(&[0u8; 16]);
        for row in 0..h {
            // BMP 前半数据为底部行 -> 蓝色 (B=240, G=10, R=10); 后半数据为顶部行 -> 红色 (B=10, G=10, R=240)
            let is_top_visual = row >= h / 2;
            for col in 0..w {
                let grad = (col * 2) as u8;
                if is_top_visual {
                    bmp.extend_from_slice(&[10, 10, 200u8.saturating_add(grad / 4)]);
                } else {
                    bmp.extend_from_slice(&[200u8.saturating_add(grad / 4), 10, 10]);
                }
            }
        }

        let jpeg = transcode_image_to_jpeg(&bmp, 200).unwrap();
        let h_bmp = compute_image_dhash(&bmp).unwrap();
        let h_jpg = compute_image_dhash(&jpeg).unwrap();
        assert!(
            (h_bmp ^ h_jpg).count_ones() <= 6,
            "同一图像的 BMP 与重压缩 JPEG dHash 汉明距离应很小，实际 {}",
            (h_bmp ^ h_jpg).count_ones()
        );

        let rects = vec![crate::models::RedactRect {
            x: 0.0,
            y: 0.0,
            w: 1.0,
            h: 0.5,
        }];
        let solid_out = redact_image_bytes(&bmp, &rects, "solid").unwrap();
        assert!(solid_out.starts_with(&[0xFF, 0xD8]));
        let mosaic_out = redact_image_bytes(&bmp, &rects, "mosaic").unwrap();
        assert!(mosaic_out.starts_with(&[0xFF, 0xD8]));

        // 测试证件正反面 A4 合版（JPEG 与 PDF 输出）及 PDF 栅格化防伪水印导出
        let collage_jpg = id_card_a4_collage_bytes(
            &[bmp.clone(), jpeg.clone()],
            Some("仅供办理业务使用"),
            "crimson",
            0.35,
            true,
            "jpg",
        )
        .unwrap();
        assert!(collage_jpg.starts_with(&[0xFF, 0xD8]));
        assert_eq!(parse_jpeg_dimensions(&collage_jpg), Some((1240, 1754, 3)));

        let collage_pdf = id_card_a4_collage_bytes(
            &[bmp, jpeg],
            Some("仅限审核"),
            "slate",
            0.30,
            true,
            "pdf",
        )
        .unwrap();
        assert!(collage_pdf.starts_with(b"%PDF-1.4"));

        let watermarked_pdf =
            pdf_with_watermark_bytes(&collage_pdf, "内部合同禁止外传", "crimson", 0.4, true)
                .unwrap();
        assert!(watermarked_pdf.starts_with(b"%PDF-1.4"));
    }
}
