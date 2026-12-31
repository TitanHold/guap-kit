use std::ffi::c_void;
use std::mem::size_of;

use windows::Win32::Foundation::HWND as WinHwnd;
use windows::Win32::Graphics::Dwm::{DWMWA_USE_IMMERSIVE_DARK_MODE, DWMWINDOWATTRIBUTE, DwmSetWindowAttribute};
use windows::Win32::UI::Controls::SetWindowTheme;
use windows::core::PCWSTR;
use winsafe::{self as w, co, gui, msg, prelude::*};

pub const DARK_BG: w::COLORREF = w::COLORREF::from_rgb(0x1e, 0x1e, 0x1e);
pub const DARK_SURFACE: w::COLORREF = w::COLORREF::from_rgb(0x25, 0x25, 0x26);
pub const DARK_TEXT: w::COLORREF = w::COLORREF::from_rgb(0xe4, 0xe4, 0xe7);
pub const DARK_HEADER_TEXT: w::COLORREF = w::COLORREF::from_rgb(0xd4, 0xd4, 0xd8);

pub struct DarkPalette {
    pub bg_brush: w::guard::DeleteObjectGuard<w::HBRUSH>,
    pub surface_brush: w::guard::DeleteObjectGuard<w::HBRUSH>,
    pub mono_font: Option<w::guard::DeleteObjectGuard<w::HFONT>>,
}

impl DarkPalette {
    pub fn new() -> w::SysResult<Self> {
        let bg_brush = w::HBRUSH::CreateSolidBrush(DARK_BG)?;
        let surface_brush = w::HBRUSH::CreateSolidBrush(DARK_SURFACE)?;
        let mono_font = w::HFONT::CreateFont(
            w::SIZE::with(0, -gui::dpi_y(13)),
            0,
            0,
            co::FW::NORMAL,
            false,
            false,
            false,
            co::CHARSET::DEFAULT,
            co::OUT_PRECIS::DEFAULT,
            co::CLIP::DEFAULT_PRECIS,
            co::QUALITY::CLEARTYPE,
            co::PITCH::FIXED,
            "Consolas",
        )
        .ok();

        Ok(Self {
            bg_brush,
            surface_brush,
            mono_font,
        })
    }
}

pub fn apply_title_bar_dark_mode(hwnd: &w::HWND, dark: bool) {
    let win_hwnd = WinHwnd(hwnd.ptr());
    let enabled: i32 = i32::from(dark);
    let cb_size = u32::try_from(size_of::<i32>()).expect("i32 size fits u32");
    // SAFETY: `win_hwnd` wraps a live window handle owned by `winsafe`, and `&raw const enabled`
    // points to a valid stack-allocated `i32` whose byte size matches `cb_size`.
    let primary_res = unsafe {
        DwmSetWindowAttribute(
            win_hwnd,
            DWMWA_USE_IMMERSIVE_DARK_MODE,
            (&raw const enabled).cast::<c_void>(),
            cb_size,
        )
    };
    if primary_res.is_err() {
        // SAFETY: Fallback attribute 19 uses the same live `win_hwnd` and stack `enabled` pointer.
        let _ = unsafe {
            DwmSetWindowAttribute(
                win_hwnd,
                DWMWINDOWATTRIBUTE(19),
                (&raw const enabled).cast::<c_void>(),
                cb_size,
            )
        };
    }
}

pub fn apply_control_theme(hwnd: &w::HWND, subapp: Option<&str>) {
    let win_hwnd = WinHwnd(hwnd.ptr());
    let wide: Option<Vec<u16>> = subapp.map(|s| s.encode_utf16().chain(Some(0)).collect());
    let pcw = match &wide {
        Some(buf) => PCWSTR::from_raw(buf.as_ptr()),
        None => PCWSTR::null(),
    };
    // SAFETY: `win_hwnd` is a valid Win32 control handle, and `pcw` is either null or borrows
    // `wide`, a NUL-terminated UTF-16 buffer that outlives the `SetWindowTheme` call.
    unsafe {
        let _ = SetWindowTheme(win_hwnd, pcw, PCWSTR::null());
    }
}

pub fn apply_listview_dark_mode(list: &gui::ListView, dark: bool) {
    if dark {
        apply_control_theme(list.hwnd(), Some("DarkMode_Explorer"));
        if let Some(header) = list.header() {
            apply_control_theme(header.hwnd(), Some("DarkMode_ItemsView"));
        }
        // SAFETY: Sending `LVM_SETBKCOLOR` with a plain `COLORREF` value to a live `SysListView32` control is memory-safe.
        unsafe {
            let _ = list.hwnd().SendMessage(msg::LvmSetBkColor {
                color: Some(DARK_SURFACE),
            });
        }
        // SAFETY: Sending `LVM_SETTEXTBKCOLOR` with a plain `COLORREF` value to a live `SysListView32` control is memory-safe.
        unsafe {
            let _ = list.hwnd().SendMessage(msg::LvmSetTextBkColor {
                color: Some(DARK_SURFACE),
            });
        }
        // SAFETY: Sending `LVM_SETTEXTCOLOR` with a plain `COLORREF` value to a live `SysListView32` control is memory-safe.
        unsafe {
            let _ = list.hwnd().SendMessage(msg::LvmSetTextColor { color: Some(DARK_TEXT) });
        }
    } else {
        apply_control_theme(list.hwnd(), Some("Explorer"));
        if let Some(header) = list.header() {
            apply_control_theme(header.hwnd(), None);
        }
    }
    let _ = list.hwnd().InvalidateRect(None, true);
}
