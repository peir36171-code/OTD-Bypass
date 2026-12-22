//! Извлечение иконок .exe для split tunneling: Win32 ExtractIconEx -> PNG Base64.
//!
//! Все Win32-хендлы обернуты в RAII-типы: при любой ошибке (GetObjectW,
//! GetDIBits, кодирование PNG) ресурсы освобождаются автоматически.

use std::path::Path;

use windows::Win32::Graphics::Gdi::{
    BI_RGB, BITMAP, BITMAPINFO, BITMAPINFOHEADER, CreateCompatibleDC, DIB_RGB_COLORS, DeleteDC,
    DeleteObject, GetDIBits, GetObjectW, HBITMAP, HDC,
};
use windows::Win32::UI::Shell::ExtractIconExW;
use windows::Win32::UI::WindowsAndMessaging::{DestroyIcon, GetIconInfo, HICON, ICONINFO};
use windows::core::PCWSTR;

use crate::error::{GuiError, GuiResult};

/// Максимальный размер стороны иконки (защита от битого BITMAP).
const MAX_ICON_SIDE: u32 = 1024;

/// Владеющий HICON: освобождается через DestroyIcon.
struct OwnedIcon(HICON);

impl Drop for OwnedIcon {
    fn drop(&mut self) {
        // SAFETY: хендл получен из ExtractIconExW и освобождается ровно один раз.
        unsafe {
            let _ = DestroyIcon(self.0);
        }
    }
}

/// Владеющий HBITMAP: освобождается через DeleteObject.
struct OwnedBitmap(HBITMAP);

impl OwnedBitmap {
    fn is_valid(&self) -> bool {
        !self.0.is_invalid()
    }
}

impl Drop for OwnedBitmap {
    fn drop(&mut self) {
        if self.0.is_invalid() {
            return;
        }
        // SAFETY: хендл получен из GetIconInfo и освобождается ровно один раз.
        unsafe {
            let _ = DeleteObject(self.0.into());
        }
    }
}

/// Владеющий HDC: освобождается через DeleteDC.
struct OwnedDc(HDC);

impl Drop for OwnedDc {
    fn drop(&mut self) {
        // SAFETY: DC создан CreateCompatibleDC и освобождается ровно один раз.
        unsafe {
            let _ = DeleteDC(self.0);
        }
    }
}

/// Извлекает большую иконку .exe и возвращает PNG в Base64.
pub fn extract_icon_png_base64(exe_path: &Path) -> GuiResult<String> {
    let wide: Vec<u16> = exe_path
        .as_os_str()
        .to_string_lossy()
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();

    let mut large = [HICON::default()];
    // SAFETY: ExtractIconExW читает валидную нуль-терминированную строку;
    // полученный HICON сразу оборачивается во владеющий тип.
    let count =
        unsafe { ExtractIconExW(PCWSTR(wide.as_ptr()), 0, Some(large.as_mut_ptr()), None, 1) };
    if count == 0 || large[0].is_invalid() {
        return Err(GuiError::Windows(format!(
            "no icon in {}",
            exe_path.display()
        )));
    }
    let icon = OwnedIcon(large[0]);

    let png = hicon_to_png(icon.0)?;

    use base64::Engine;
    Ok(base64::engine::general_purpose::STANDARD.encode(png))
}

/// Конвертирует HICON в PNG-байты через GetIconInfo + GetDIBits.
fn hicon_to_png(hicon: HICON) -> GuiResult<Vec<u8>> {
    let mut info = ICONINFO::default();
    // SAFETY: GetIconInfo заполняет структуру валидными хендлами битмапов.
    unsafe {
        GetIconInfo(hicon, &mut info).map_err(|e| GuiError::Windows(e.to_string()))?;
    }

    // Оба битмапа нужно освобождать, даже если используется только один.
    let color = OwnedBitmap(info.hbmColor);
    let mask = OwnedBitmap(info.hbmMask);

    let hbmp = if color.is_valid() { color.0 } else { mask.0 };
    if hbmp.is_invalid() {
        return Err(GuiError::Windows("icon has no bitmaps".into()));
    }

    let mut bmp = BITMAP::default();
    // SAFETY: GetObjectW читает BITMAP из валидного хендла битмапа.
    unsafe {
        let written = GetObjectW(
            hbmp.into(),
            std::mem::size_of::<BITMAP>() as i32,
            Some(&mut bmp as *mut _ as *mut core::ffi::c_void),
        );
        if written == 0 {
            return Err(GuiError::Windows("GetObjectW failed".into()));
        }
    }

    let width = bmp.bmWidth.unsigned_abs();
    let height = bmp.bmHeight.unsigned_abs();
    if width == 0 || height == 0 {
        return Err(GuiError::Windows("empty icon bitmap".into()));
    }
    if width > MAX_ICON_SIDE || height > MAX_ICON_SIDE {
        return Err(GuiError::Windows(format!(
            "icon bitmap too large: {width}x{height}"
        )));
    }

    let mut bi = BITMAPINFO {
        bmiHeader: BITMAPINFOHEADER {
            biSize: std::mem::size_of::<BITMAPINFOHEADER>() as u32,
            biWidth: width as i32,
            biHeight: -(height as i32), // top-down
            biPlanes: 1,
            biBitCount: 32,
            biCompression: BI_RGB.0,
            ..Default::default()
        },
        ..Default::default()
    };

    let mut pixels = vec![0u8; (width * height * 4) as usize];
    // SAFETY: memory DC + GetDIBits читают битмап в буфер точного размера.
    let dc = OwnedDc(unsafe { CreateCompatibleDC(None) });
    let scanlines = unsafe {
        GetDIBits(
            dc.0,
            hbmp,
            0,
            height,
            Some(pixels.as_mut_ptr().cast()),
            &mut bi,
            DIB_RGB_COLORS,
        )
    };
    if scanlines == 0 {
        return Err(GuiError::Windows("GetDIBits failed".into()));
    }

    // BGRA -> RGBA.
    for px in pixels.chunks_exact_mut(4) {
        px.swap(0, 2);
    }

    // Старые иконки без альфа-канала: считаем их полностью непрозрачными.
    if pixels.chunks_exact(4).all(|px| px[3] == 0) {
        for px in pixels.chunks_exact_mut(4) {
            px[3] = 255;
        }
    }

    let img = image::RgbaImage::from_raw(width, height, pixels)
        .ok_or_else(|| GuiError::Windows("image buffer mismatch".into()))?;
    let mut png = Vec::new();
    img.write_to(&mut std::io::Cursor::new(&mut png), image::ImageFormat::Png)
        .map_err(|e| GuiError::Windows(format!("png encode: {e}")))?;
    Ok(png)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_icon_from_system_exe() {
        let path = Path::new(r"C:\Windows\System32\notepad.exe");
        if path.exists() {
            let result = extract_icon_png_base64(path);
            assert!(result.is_ok(), "icon extraction failed: {result:?}");
        }
    }

    #[test]
    fn rejects_missing_file() {
        let path = Path::new(r"C:\definitely-missing-otd\app.exe");
        assert!(extract_icon_png_base64(path).is_err());
    }
}
