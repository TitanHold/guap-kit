use std::cell::RefCell;
use std::rc::Rc;
use std::slice;
use std::sync::Arc;

use guap_export::ExportFormat;
use guap_mcp::{ActionCommand, ActionRiskLevel};
use guap_table::{GuapShellAction, GuapShellMode, InspectorTab, SuiteWorkbenchHost, TableProvider, UiPolicyPosture};
use serde_json::Value;
use winsafe::{self as w, co, gui, msg, prelude::*};

use crate::cockpit::Win32CockpitWindow;
use crate::dialogs::{copy_to_clipboard, pick_save_export};
use crate::state::{
    Win32GridState, Win32TableHostConfig, format_missing_action_params_message, format_mutating_action_confirm_prompt,
    truncate_dialog_text, write_utf16_into_buf,
};
use crate::theme::{
    DARK_BG, DARK_HEADER_TEXT, DARK_SURFACE, DARK_TEXT, DarkPalette, apply_control_theme, apply_listview_dark_mode,
    apply_title_bar_dark_mode,
};

const IDM_EXPORT_CSV: u16 = 1001;
const IDM_EXPORT_TSV: u16 = 1002;
const IDM_EXPORT_JSON: u16 = 1003;
const IDM_EXPORT_JSONL: u16 = 1004;
const IDM_EXPORT_HTML: u16 = 1005;
const IDM_EXPORT_HTML_V: u16 = 1006;
const IDM_EXPORT_MD: u16 = 1007;
const IDM_EXIT: u16 = 1099;

const IDM_VIEW_REFRESH: u16 = 2001;
const IDM_VIEW_HEX: u16 = 2002;
const IDM_VIEW_REGEX: u16 = 2003;

const IDM_HELP_ABOUT: u16 = 4001;
const IDM_ACTION_BASE: u16 = 10_000;
const MAX_ACTION_MENU_ITEMS: usize = 50_000;

struct OwnedMenu(w::HMENU);

impl OwnedMenu {
    fn new(hmenu: w::HMENU) -> Self {
        Self(hmenu)
    }

    fn as_hmenu(&self) -> &w::HMENU {
        &self.0
    }

    fn into_raw(mut self) -> w::HMENU {
        std::mem::replace(&mut self.0, w::HMENU::INVALID)
    }
}

impl Drop for OwnedMenu {
    fn drop(&mut self) {
        if self.0 != w::HMENU::NULL && self.0 != w::HMENU::INVALID {
            let _ = self.0.DestroyMenu();
        }
    }
}

fn build_main_menu(actions: &[Arc<dyn ActionCommand>], include_regex_item: bool) -> w::SysResult<OwnedMenu> {
    let menu = OwnedMenu::new(w::HMENU::CreateMenu()?);

    let file_m = OwnedMenu::new(w::HMENU::CreatePopupMenu()?);
    file_m.as_hmenu().append_item(&[
        w::MenuItem::Entry {
            cmd_id: IDM_EXPORT_CSV,
            text: "Export &CSV...",
        },
        w::MenuItem::Entry {
            cmd_id: IDM_EXPORT_TSV,
            text: "Export &TSV...",
        },
        w::MenuItem::Entry {
            cmd_id: IDM_EXPORT_JSON,
            text: "Export &JSON...",
        },
        w::MenuItem::Entry {
            cmd_id: IDM_EXPORT_JSONL,
            text: "Export JSON&L...",
        },
        w::MenuItem::Entry {
            cmd_id: IDM_EXPORT_HTML,
            text: "Export &HTML (Horizontal)...",
        },
        w::MenuItem::Entry {
            cmd_id: IDM_EXPORT_HTML_V,
            text: "Export HTML (&Vertical)...",
        },
        w::MenuItem::Entry {
            cmd_id: IDM_EXPORT_MD,
            text: "Export &Markdown...",
        },
        w::MenuItem::Separator,
        w::MenuItem::Entry {
            cmd_id: IDM_EXIT,
            text: "E&xit",
        },
    ])?;

    let view_m = OwnedMenu::new(w::HMENU::CreatePopupMenu()?);
    let mut view_items = vec![
        w::MenuItem::Entry {
            cmd_id: IDM_VIEW_REFRESH,
            text: "&Refresh",
        },
        w::MenuItem::Entry {
            cmd_id: IDM_VIEW_HEX,
            text: "Toggle &Hex Pane",
        },
    ];
    if include_regex_item {
        view_items.push(w::MenuItem::Entry {
            cmd_id: IDM_VIEW_REGEX,
            text: "Toggle Rege&x Filter",
        });
    }
    view_m.as_hmenu().append_item(&view_items)?;

    let actions_m = if !actions.is_empty() {
        let m = OwnedMenu::new(w::HMENU::CreatePopupMenu()?);
        for (idx, action) in actions.iter().take(MAX_ACTION_MENU_ITEMS).enumerate() {
            let badge = match action.risk_level() {
                ActionRiskLevel::ReadOnly => "[ReadOnly]",
                ActionRiskLevel::Mutating => "[Mutating]",
                ActionRiskLevel::PrivilegedMutating => "[Privileged]",
            };
            let label = format!("{} {}", badge, action.command_id());
            m.as_hmenu().append_item(&[w::MenuItem::Entry {
                cmd_id: IDM_ACTION_BASE + u16::try_from(idx).expect("action menu index fits u16"),
                text: &label,
            }])?;
        }
        Some(m)
    } else {
        None
    };

    let help_m = OwnedMenu::new(w::HMENU::CreatePopupMenu()?);
    help_m.as_hmenu().append_item(&[w::MenuItem::Entry {
        cmd_id: IDM_HELP_ABOUT,
        text: "&About...",
    }])?;

    menu.as_hmenu().append_item(&[w::MenuItem::Submenu {
        submenu: file_m.as_hmenu(),
        text: "&File",
    }])?;
    let _ = file_m.into_raw();

    menu.as_hmenu().append_item(&[w::MenuItem::Submenu {
        submenu: view_m.as_hmenu(),
        text: "&View",
    }])?;
    let _ = view_m.into_raw();

    if let Some(m) = actions_m {
        menu.as_hmenu().append_item(&[w::MenuItem::Submenu {
            submenu: m.as_hmenu(),
            text: "&Actions",
        }])?;
        let _ = m.into_raw();
    }

    menu.as_hmenu().append_item(&[w::MenuItem::Submenu {
        submenu: help_m.as_hmenu(),
        text: "&Help",
    }])?;
    let _ = help_m.into_raw();

    Ok(menu)
}

fn load_icon_safe() -> gui::Icon {
    if let Ok(hinst) = w::HINSTANCE::GetModuleHandle(None)
        && let Ok(mut icon) = hinst.LoadIcon(w::IdIdiStr::Id(101))
    {
        return gui::Icon::Handle(icon.leak());
    }
    gui::Icon::Idi(co::IDI::APPLICATION)
}

struct ListViewColumnsSnapshot {
    columns: Vec<(String, u16)>,
    row_count: u32,
    status_message: String,
}

struct ListViewRowsSnapshot {
    row_count: u32,
    status_message: String,
}

fn sync_listview_columns_and_rows(list: &gui::ListView, state: &RefCell<Win32GridState>, status: &gui::StatusBar) {
    // Extract an owned snapshot in an inner block so the RefCell borrow drops BEFORE
    // any synchronous Win32 message (LVM_DELETECOLUMN / LVM_SETITEMCOUNT) that can
    // re-enter `lvn_item_changed` (`borrow_mut()`).
    let snap = {
        let st = state.borrow();
        ListViewColumnsSnapshot {
            columns: st.columns().iter().map(|c| (c.label.clone(), c.width_hint)).collect(),
            row_count: u32::try_from(st.row_count()).unwrap_or(u32::MAX),
            status_message: st.status_message.clone(),
        }
    };

    loop {
        let count = list.cols().count().unwrap_or(0);
        if count == 0 {
            break;
        }
        // SAFETY: `list.hwnd()` is a live `SysListView32` handle on the UI thread; deleting column 0
        // takes an integer index and borrows no external pointers.
        if unsafe { list.hwnd().SendMessage(msg::LvmDeleteColumn { index: 0 }) }.is_err() {
            break;
        }
    }

    for (label, width_hint) in &snap.columns {
        let width = gui::dpi_x(i32::from((*width_hint).max(60)));
        let _ = list.cols().add(label, width);
    }

    let _ = list
        .items()
        .set_count(snap.row_count, Some(co::LVSICF::NOINVALIDATEALL));
    let _ = list.hwnd().InvalidateRect(None, false);
    status.parts().set_texts(&[Some(&snap.status_message)]);
}

fn sync_listview_rows_only(list: &gui::ListView, state: &RefCell<Win32GridState>, status: &gui::StatusBar) {
    // Drop the RefCell borrow BEFORE `LVM_SETITEMCOUNT` can synchronously dispatch
    // `LVN_ITEMCHANGED` into `lvn_item_changed`.
    let snap = {
        let st = state.borrow();
        ListViewRowsSnapshot {
            row_count: u32::try_from(st.row_count()).unwrap_or(u32::MAX),
            status_message: st.status_message.clone(),
        }
    };

    let _ = list
        .items()
        .set_count(snap.row_count, Some(co::LVSICF::NOINVALIDATEALL));
    let _ = list.hwnd().InvalidateRect(None, false);
    status.parts().set_texts(&[Some(&snap.status_message)]);
}

pub fn run_win32_suite(
    config: Win32TableHostConfig,
    providers: Vec<Arc<dyn TableProvider>>,
    actions: Vec<Arc<dyn ActionCommand>>,
) -> anyhow::Result<()> {
    let dark_mode = config.dark_mode;
    let app_title = config.app_title.clone();
    let hmenu = build_main_menu(&actions, true).map_err(|e| anyhow::anyhow!("Menu build failed: {e}"))?;
    let palette = DarkPalette::new().map_err(|e| anyhow::anyhow!("Palette init failed: {e}"))?;
    let state = Rc::new(RefCell::new(Win32GridState::new(config, providers, actions)));

    let wnd = gui::WindowMain::new(gui::WindowMainOpts {
        title: &app_title,
        size: gui::dpi(1240, 760),
        style: co::WS::CAPTION
            | co::WS::SYSMENU
            | co::WS::CLIPCHILDREN
            | co::WS::BORDER
            | co::WS::VISIBLE
            | co::WS::SIZEBOX
            | co::WS::MINIMIZEBOX
            | co::WS::MAXIMIZEBOX,
        class_icon: load_icon_safe(),
        class_bg_brush: if dark_mode {
            // SAFETY: `palette` outlives `wnd.run_main`, so the non-owning `HBRUSH` handle remains valid.
            gui::Brush::Handle(unsafe { palette.bg_brush.raw_copy() })
        } else {
            gui::Brush::Color(co::COLOR::BTNFACE)
        },
        menu: hmenu.into_raw(),
        ..Default::default()
    });

    let tool_names: Vec<String> = state.borrow().providers.iter().map(|p| p.schema().title).collect();
    let tool_refs: Vec<&str> = tool_names.iter().map(String::as_str).collect();

    let tool_list = gui::ListBox::new(
        &wnd,
        gui::ListBoxOpts {
            position: gui::dpi(8, 8),
            size: gui::dpi(210, 690),
            items: &tool_refs,
            ..Default::default()
        },
    );

    let filter_lbl = gui::Label::new(
        &wnd,
        gui::LabelOpts {
            text: "Filter:",
            position: gui::dpi(228, 12),
            size: gui::dpi(42, 20),
            ..Default::default()
        },
    );

    let filter_edit = gui::Edit::new(
        &wnd,
        gui::EditOpts {
            position: gui::dpi(274, 9),
            width: gui::dpi_x(260),
            height: gui::dpi_y(23),
            ..Default::default()
        },
    );

    let chk_regex = gui::CheckBox::new(
        &wnd,
        gui::CheckBoxOpts {
            text: "Regex",
            position: gui::dpi(544, 11),
            size: gui::dpi(64, 20),
            ..Default::default()
        },
    );

    let btn_refresh = gui::Button::new(
        &wnd,
        gui::ButtonOpts {
            text: "Refresh",
            position: gui::dpi(616, 8),
            width: gui::dpi_x(76),
            height: gui::dpi_y(25),
            ..Default::default()
        },
    );

    let btn_export = gui::Button::new(
        &wnd,
        gui::ButtonOpts {
            text: "Export CSV...",
            position: gui::dpi(698, 8),
            width: gui::dpi_x(92),
            height: gui::dpi_y(25),
            ..Default::default()
        },
    );

    let btn_hex = gui::Button::new(
        &wnd,
        gui::ButtonOpts {
            text: "Hex Pane",
            position: gui::dpi(796, 8),
            width: gui::dpi_x(78),
            height: gui::dpi_y(25),
            ..Default::default()
        },
    );

    let btn_copy = gui::Button::new(
        &wnd,
        gui::ButtonOpts {
            text: "Copy Row",
            position: gui::dpi(880, 8),
            width: gui::dpi_x(78),
            height: gui::dpi_y(25),
            ..Default::default()
        },
    );

    let list = gui::ListView::new(
        &wnd,
        gui::ListViewOpts {
            position: gui::dpi(228, 40),
            size: gui::dpi(640, 658),
            control_style: co::LVS::REPORT | co::LVS::OWNERDATA | co::LVS::SHOWSELALWAYS | co::LVS::SINGLESEL,
            control_ex_style: co::LVS_EX::FULLROWSELECT | co::LVS_EX::DOUBLEBUFFER | co::LVS_EX::GRIDLINES,
            ..Default::default()
        },
    );

    let inspector = gui::Edit::new(
        &wnd,
        gui::EditOpts {
            position: gui::dpi(876, 40),
            width: gui::dpi_x(356),
            height: gui::dpi_y(658),
            control_style: co::ES::MULTILINE | co::ES::READONLY | co::ES::AUTOVSCROLL | co::ES::AUTOHSCROLL,
            window_style: co::WS::CHILD | co::WS::TABSTOP | co::WS::VISIBLE | co::WS::VSCROLL | co::WS::HSCROLL,
            ..Default::default()
        },
    );

    let status = gui::StatusBar::new(&wnd, &[gui::SbPart::Proportional(1)]);

    // Window creation: apply dark mode, monospace font, initial columns & virtual row count
    {
        let wnd_c = wnd.clone();
        let tool_list_c = tool_list.clone();
        let list_c = list.clone();
        let inspector_c = inspector.clone();
        let filter_edit_c = filter_edit.clone();
        let status_c = status.clone();
        let state_c = state.clone();
        // SAFETY: `palette` outlives the window message loop; copying the non-owning `HFONT` handle
        // does not transfer ownership or double-free the `DeleteObjectGuard`.
        let mono_raw = palette.mono_font.as_ref().map(|f| unsafe { f.raw_copy() });

        wnd.on().wm_create(move |_| {
            apply_title_bar_dark_mode(wnd_c.hwnd(), dark_mode);
            if dark_mode {
                apply_control_theme(tool_list_c.hwnd(), Some("DarkMode_Explorer"));
                apply_control_theme(filter_edit_c.hwnd(), Some("DarkMode_CFD"));
                apply_control_theme(inspector_c.hwnd(), Some("DarkMode_Explorer"));
            }
            apply_listview_dark_mode(&list_c, dark_mode);
            if let Some(hfont) = &mono_raw {
                // SAFETY: `hfont` references the `DarkPalette` GDI font kept alive for the lifetime of the window.
                let hfont_copy = unsafe { hfont.raw_copy() };
                // SAFETY: `inspector_c` is a live `EDIT` child window and `hfont_copy` is a live GDI font handle.
                unsafe {
                    inspector_c.hwnd().SendMessage(msg::WmSetFont {
                        hfont: hfont_copy,
                        redraw: true,
                    });
                }
            }
            let has_providers = !state_c.borrow().providers.is_empty();
            if has_providers {
                // SAFETY: `LB_SETCURSEL` passes an integer index to a live `LISTBOX` handle.
                let _ = unsafe { tool_list_c.hwnd().SendMessage(msg::LbSetCurSel { index: Some(0) }) };
            }
            sync_listview_columns_and_rows(&list_c, &state_c, &status_c);
            let inspector_text = state_c.borrow().format_inspector_crlf();
            let _ = inspector_c.set_text(&inspector_text);
            Ok(0)
        });
    }

    // Responsive layout on resize
    {
        let tool_list_c = tool_list.clone();
        let list_c = list.clone();
        let inspector_c = inspector.clone();
        let status_c = status.clone();
        let _keep = (&filter_lbl, &chk_regex, &btn_refresh, &btn_export, &btn_hex, &btn_copy);
        wnd.on().wm_size(move |p| {
            if p.request == co::SIZE_R::MINIMIZED || p.client_area.cx <= 0 || p.client_area.cy <= 0 {
                return Ok(());
            }
            // SAFETY: Forwarding `WM_SIZE` value parameters to the live status bar control is memory-safe.
            unsafe {
                status_c.hwnd().SendMessage(msg::WmSize {
                    request: p.request,
                    client_area: p.client_area,
                });
            }
            let w = p.client_area.cx;
            let h = p.client_area.cy;
            let pad = gui::dpi_x(8);
            let top = gui::dpi_y(40);
            let sb_h = gui::dpi_y(24);
            let body_h = (h - top - sb_h - gui::dpi_y(6)).max(gui::dpi_y(120));
            let sidebar_w = gui::dpi_x(210);
            let right_x = pad + sidebar_w + pad;
            let remaining = (w - right_x - pad).max(gui::dpi_x(300));
            let insp_w = (remaining / 3).clamp(gui::dpi_x(260), gui::dpi_x(460));
            let list_w = (remaining - insp_w - pad).max(gui::dpi_x(240));

            let _ = tool_list_c.hwnd().SetWindowPos(
                w::HwndPlace::None,
                w::POINT::with(pad, pad),
                w::SIZE::with(sidebar_w, (h - 2 * pad - sb_h).max(gui::dpi_y(120))),
                co::SWP::NOZORDER,
            );
            let _ = list_c.hwnd().SetWindowPos(
                w::HwndPlace::None,
                w::POINT::with(right_x, top),
                w::SIZE::with(list_w, body_h),
                co::SWP::NOZORDER,
            );
            let _ = inspector_c.hwnd().SetWindowPos(
                w::HwndPlace::None,
                w::POINT::with(right_x + list_w + pad, top),
                w::SIZE::with(insp_w, body_h),
                co::SWP::NOZORDER,
            );
            Ok(())
        });
    }

    // Dark CTLCOLOR handlers
    if dark_mode {
        // SAFETY: `palette` outlives the window message loop; `raw_copy()` yields non-owning
        // `HBRUSH` handles required by `WM_CTLCOLOR*` without transferring GDI ownership.
        let bg_raw = unsafe { palette.bg_brush.raw_copy() };
        // SAFETY: Same lifetime invariant as `bg_raw` above (`palette` outlives `wnd.run_main`).
        let surf_raw = unsafe { palette.surface_brush.raw_copy() };
        wnd.on().wm_ctl_color_static(move |p| {
            p.hdc.SetTextColor(DARK_HEADER_TEXT)?;
            p.hdc.SetBkColor(DARK_BG)?;
            // SAFETY: Returning a non-owning copy of `bg_raw` satisfies Win32 `WM_CTLCOLORSTATIC`,
            // which borrows the brush for painting without deleting it.
            Ok(unsafe { bg_raw.raw_copy() })
        });
        // SAFETY: `palette` outlives the window message loop.
        let surf_raw2 = unsafe { palette.surface_brush.raw_copy() };
        wnd.on().wm_ctl_color_edit(move |p| {
            p.hdc.SetTextColor(DARK_TEXT)?;
            p.hdc.SetBkColor(DARK_SURFACE)?;
            // SAFETY: Returning a non-owning copy of `surf_raw2` satisfies `WM_CTLCOLOREDIT`.
            Ok(unsafe { surf_raw2.raw_copy() })
        });
        wnd.on().wm_ctl_color_list_box(move |p| {
            p.hdc.SetTextColor(DARK_TEXT)?;
            p.hdc.SetBkColor(DARK_SURFACE)?;
            // SAFETY: Returning a non-owning copy of `surf_raw` satisfies `WM_CTLCOLORLISTBOX`.
            Ok(unsafe { surf_raw.raw_copy() })
        });
    }

    // Virtual SysListView32 LVN_GETDISPINFO — direct UTF-16 write without WString empty-string bug
    {
        let state_c = state.clone();
        list.on().lvn_get_disp_info(move |p: &mut w::NMLVDISPINFO| {
            if p.item.mask.has(co::LVIF::TEXT) && p.item.iItem >= 0 && p.item.iSubItem >= 0 {
                let (ptr, cch_max) = p.item.raw_pszText();
                if !ptr.is_null() && cch_max > 0 {
                    let row_idx = p.item.iItem as usize;
                    let col_idx = p.item.iSubItem as usize;
                    let text = state_c
                        .try_borrow()
                        .map(|st| st.cell_text(row_idx, col_idx))
                        .unwrap_or_default();
                    // SAFETY: During synchronous `LVN_GETDISPINFO` handling when `LVIF_TEXT` is set,
                    // ComCtl32 provides a valid writable `u16` buffer at non-null `ptr` of length `cch_max`.
                    let buf = unsafe { slice::from_raw_parts_mut(ptr, cch_max as usize) };
                    write_utf16_into_buf(&text, buf);
                }
            }
            Ok(())
        });
    }

    // Column sort click
    {
        let state_c = state.clone();
        let list_c = list.clone();
        let status_c = status.clone();
        list.on().lvn_column_click(move |p| {
            let sorted = p.iSubItem >= 0 && state_c.borrow_mut().toggle_sort(p.iSubItem as usize);
            if sorted {
                sync_listview_rows_only(&list_c, &state_c, &status_c);
            }
            Ok(())
        });
    }

    // O(1) selection lookup via LvmGetNextItem(LVNI::SELECTED)
    {
        let state_c = state.clone();
        let list_c = list.clone();
        let inspector_c = inspector.clone();
        list.on().lvn_item_changed(move |_| {
            // SAFETY: `LVM_GETNEXTITEM` passes integer flags to a live `SysListView32` handle.
            let sel = unsafe {
                list_c.hwnd().SendMessage(msg::LvmGetNextItem {
                    initial_index: None,
                    relationship: co::LVNI::SELECTED,
                })
            };
            if let Ok(mut st) = state_c.try_borrow_mut() {
                st.selected_row = sel.map(|idx| idx as usize);
            }
            let text = state_c
                .try_borrow()
                .map(|st| st.format_inspector_crlf())
                .unwrap_or_default();
            let _ = inspector_c.set_text(&text);
            Ok(())
        });
    }

    // Tool sidebar selection
    {
        let state_c = state.clone();
        let tool_list_c = tool_list.clone();
        let list_c = list.clone();
        let inspector_c = inspector.clone();
        let status_c = status.clone();
        tool_list.on().lbn_sel_change(move || {
            // SAFETY: `LB_GETCURSEL` queries the integer selection index of a live `LISTBOX` control.
            let selected = unsafe { tool_list_c.hwnd().SendMessage(msg::LbGetCurSel {}) };
            let changed = selected.is_some_and(|idx| state_c.borrow_mut().select_tool(idx as usize));
            if changed {
                sync_listview_columns_and_rows(&list_c, &state_c, &status_c);
                let inspector_text = state_c.borrow().format_inspector_crlf();
                let _ = inspector_c.set_text(&inspector_text);
            }
            Ok(())
        });
    }

    // Live filter edit
    {
        let state_c = state.clone();
        let filter_edit_c = filter_edit.clone();
        let list_c = list.clone();
        let status_c = status.clone();
        filter_edit.on().en_change(move || {
            let text = filter_edit_c.text().unwrap_or_default();
            state_c.borrow_mut().set_filter(text);
            sync_listview_rows_only(&list_c, &state_c, &status_c);
            Ok(())
        });
    }

    // Regex checkbox
    {
        let state_c = state.clone();
        let chk_regex_c = chk_regex.clone();
        let list_c = list.clone();
        let status_c = status.clone();
        chk_regex.on().bn_clicked(move || {
            let checked = chk_regex_c.is_checked();
            state_c.borrow_mut().set_use_regex(checked);
            sync_listview_rows_only(&list_c, &state_c, &status_c);
            Ok(())
        });
    }

    // Toolbar buttons
    {
        let state_c = state.clone();
        let list_c = list.clone();
        let status_c = status.clone();
        btn_refresh.on().bn_clicked(move || {
            state_c.borrow_mut().refresh();
            sync_listview_rows_only(&list_c, &state_c, &status_c);
            Ok(())
        });
    }

    {
        let state_c = state.clone();
        let inspector_c = inspector.clone();
        btn_hex.on().bn_clicked(move || {
            {
                let mut st = state_c.borrow_mut();
                st.show_hex_pane = !st.show_hex_pane;
            }
            let text = state_c.borrow().format_inspector_crlf();
            let _ = inspector_c.set_text(&text);
            Ok(())
        });
    }

    {
        let state_c = state.clone();
        let status_c = status.clone();
        btn_copy.on().bn_clicked(move || {
            let text = state_c.borrow().format_inspector_crlf();
            if copy_to_clipboard(&text) {
                status_c.parts().set_texts(&[Some("Copied row details to clipboard")]);
            }
            Ok(())
        });
    }

    let do_export = |wnd_ref: &gui::WindowMain,
                     state_ref: &Rc<RefCell<Win32GridState>>,
                     status_ref: &gui::StatusBar,
                     fmt: ExportFormat| {
        let (tool_id, default_dir) = {
            let st = state_ref.borrow();
            (
                st.active_tool_id().unwrap_or("export").to_string(),
                st.default_export_dir.clone(),
            )
        };
        let safe_stem = guap_table::sanitize_export_filename_stem(&tool_id);
        let default_name = format!("{safe_stem}.{}", fmt.extension());
        if let Ok(Some(path)) = pick_save_export(wnd_ref.hwnd(), &default_name, fmt, default_dir.as_deref()) {
            // Evaluate export_to_path in an inner scope so the Ref<Win32GridState> drops
            // BEFORE any modal MessageBox or StatusBar Win32 message call.
            let export_result = {
                let st = state_ref.borrow();
                st.export_to_path(&path, fmt)
            };
            match export_result {
                Ok(manifest) => {
                    let msg_txt = format!(
                        "Exported {} (Merkle SHA-256: {}...)",
                        path.display(),
                        &manifest.merkle_root_sha256[..12.min(manifest.merkle_root_sha256.len())]
                    );
                    status_ref.parts().set_texts(&[Some(msg_txt)]);
                }
                Err(err) => {
                    let err_txt = err.to_string();
                    status_ref.parts().set_texts(&[Some(&err_txt)]);
                    let dialog_txt = if err_txt.starts_with("-32003") {
                        err_txt
                    } else {
                        format!("Export failed: {err_txt}")
                    };
                    let _ = wnd_ref
                        .hwnd()
                        .MessageBox(&dialog_txt, "Export Error", co::MB::OK | co::MB::ICONERROR);
                }
            }
        }
    };

    {
        let wnd_c = wnd.clone();
        let state_c = state.clone();
        let status_c = status.clone();
        btn_export.on().bn_clicked(move || {
            do_export(&wnd_c, &state_c, &status_c, ExportFormat::Csv);
            Ok(())
        });
    }

    // Menu commands
    for (cmd_id, fmt) in [
        (IDM_EXPORT_CSV, ExportFormat::Csv),
        (IDM_EXPORT_TSV, ExportFormat::Tsv),
        (IDM_EXPORT_JSON, ExportFormat::Json),
        (IDM_EXPORT_JSONL, ExportFormat::Jsonl),
        (IDM_EXPORT_HTML, ExportFormat::Html),
        (IDM_EXPORT_HTML_V, ExportFormat::HtmlVertical),
        (IDM_EXPORT_MD, ExportFormat::Markdown),
    ] {
        let wnd_c = wnd.clone();
        let state_c = state.clone();
        let status_c = status.clone();
        wnd.on().wm_command(cmd_id, co::CMD::Menu, move || {
            do_export(&wnd_c, &state_c, &status_c, fmt);
            Ok(())
        });
    }

    {
        let wnd_c = wnd.clone();
        wnd.on().wm_command(IDM_EXIT, co::CMD::Menu, move || {
            wnd_c.close();
            Ok(())
        });
    }

    {
        let state_c = state.clone();
        let list_c = list.clone();
        let status_c = status.clone();
        wnd.on().wm_command(IDM_VIEW_REFRESH, co::CMD::Menu, move || {
            state_c.borrow_mut().refresh();
            sync_listview_rows_only(&list_c, &state_c, &status_c);
            Ok(())
        });
    }

    {
        let state_c = state.clone();
        let inspector_c = inspector.clone();
        wnd.on().wm_command(IDM_VIEW_HEX, co::CMD::Menu, move || {
            {
                let mut st = state_c.borrow_mut();
                st.show_hex_pane = !st.show_hex_pane;
            }
            let inspector_text = state_c.borrow().format_inspector_crlf();
            let _ = inspector_c.set_text(&inspector_text);
            Ok(())
        });
    }

    {
        let state_c = state.clone();
        let chk_regex_c = chk_regex.clone();
        let list_c = list.clone();
        let status_c = status.clone();
        wnd.on().wm_command(IDM_VIEW_REGEX, co::CMD::Menu, move || {
            let next = !state_c.borrow().use_regex;
            chk_regex_c.set_check(next);
            state_c.borrow_mut().set_use_regex(next);
            sync_listview_rows_only(&list_c, &state_c, &status_c);
            Ok(())
        });
    }

    // Dynamic ActionCommands menu handlers: bind selected-row parameters, enforce dry-run preview
    // + explicit operator confirmation for mutating actions, and refresh the grid on success.
    let action_count = state.borrow().actions.len().min(MAX_ACTION_MENU_ITEMS);
    for idx in 0..action_count {
        let cmd_id = IDM_ACTION_BASE + u16::try_from(idx).expect("action menu index fits u16");
        let wnd_c = wnd.clone();
        let state_c = state.clone();
        let list_c = list.clone();
        let inspector_c = inspector.clone();
        let status_c = status.clone();
        wnd.on().wm_command(cmd_id, co::CMD::Menu, move || {
            let (action, bound, has_selected_row, active_tool) = {
                let st = state_c.borrow();
                let action = st.actions[idx].clone();
                let bound = st.bind_action_args(action.as_ref());
                let has_selected_row = st.selected_row.is_some();
                let active_tool = st.active_tool_id().map(str::to_string);
                (action, bound, has_selected_row, active_tool)
            };

            if !bound.missing_required.is_empty() {
                let msg_text = format_missing_action_params_message(
                    action.as_ref(),
                    &bound.missing_required,
                    has_selected_row,
                    active_tool.as_deref(),
                );
                status_c.parts().set_texts(&[Some(format!(
                    "Action '{}' requires: {}",
                    action.command_id(),
                    bound.missing_required.join(", ")
                ))]);
                let _ = wnd_c
                    .hwnd()
                    .MessageBox(&msg_text, action.command_id(), co::MB::OK | co::MB::ICONINFORMATION);
                return Ok(());
            }

            let mut exec_map = bound.args;
            if action.risk_level().is_mutating() {
                let preview_args = Value::Object(exec_map.clone());
                let preview_val = match action.execute(&preview_args, true) {
                    Ok(val) => val,
                    Err(err) => {
                        status_c
                            .parts()
                            .set_texts(&[Some(format!("Action '{}' dry-run preview failed", action.command_id()))]);
                        let _ = wnd_c.hwnd().MessageBox(
                            &format!("Action '{}' dry-run preview failed:\n{err}", action.command_id()),
                            "Dry-Run Preview Error",
                            co::MB::OK | co::MB::ICONERROR,
                        );
                        return Ok(());
                    }
                };

                let prompt = format_mutating_action_confirm_prompt(action.as_ref(), &preview_val);
                let resp = wnd_c.hwnd().MessageBox(
                    &prompt,
                    "Confirm Mutating Action",
                    co::MB::YESNO | co::MB::ICONWARNING | co::MB::DEFBUTTON2,
                )?;
                if resp != co::DLGID::YES {
                    status_c.parts().set_texts(&[Some(format!(
                        "Action '{}' cancelled after dry-run preview",
                        action.command_id()
                    ))]);
                    return Ok(());
                }
                exec_map.insert("confirm_destructive".to_string(), Value::Bool(true));
            }

            let exec_args = Value::Object(exec_map);
            match action.execute(&exec_args, false) {
                Ok(val) => {
                    state_c.borrow_mut().refresh();
                    sync_listview_rows_only(&list_c, &state_c, &status_c);
                    let inspector_text = state_c.borrow().format_inspector_crlf();
                    let _ = inspector_c.set_text(&inspector_text);

                    let done_msg = format!("Action '{}' completed", action.command_id());
                    status_c.parts().set_texts(&[Some(done_msg)]);
                    let pretty = serde_json::to_string_pretty(&val).unwrap_or_else(|_| val.to_string());
                    let _ = wnd_c.hwnd().MessageBox(
                        &truncate_dialog_text(&pretty, 3000),
                        action.command_id(),
                        co::MB::OK | co::MB::ICONINFORMATION,
                    );
                }
                Err(err) => {
                    status_c
                        .parts()
                        .set_texts(&[Some(format!("Action '{}' failed", action.command_id()))]);
                    let _ = wnd_c.hwnd().MessageBox(
                        &format!("Action '{}' failed: {err}", action.command_id()),
                        "Action Error",
                        co::MB::OK | co::MB::ICONERROR,
                    );
                }
            }
            Ok(())
        });
    }

    {
        let wnd_c = wnd.clone();
        let title_copy = app_title.clone();
        wnd.on().wm_command(IDM_HELP_ABOUT, co::CMD::Menu, move || {
            let _ = wnd_c.hwnd().MessageBox(
                &format!("{title_copy}\nPowered by guap-gui-win32 (WinSafe LVS_OWNERDATA)"),
                "About",
                co::MB::OK | co::MB::ICONINFORMATION,
            );
            Ok(())
        });
    }

    let _ = wnd.run_main(None).map_err(|e| anyhow::anyhow!("{e}"))?;
    Ok(())
}

fn format_cockpit_inspector<H: SuiteWorkbenchHost>(cockpit: &Win32CockpitWindow<H>) -> String {
    let shell = &cockpit.state().shell;
    let Some(snapshot) = &shell.current_snapshot else {
        return "Select a tool from Zone 2 to load tabular output.".to_string();
    };
    let row_opt = shell.selected_row.and_then(|idx| snapshot.data.rows.get(idx));
    let raw = match shell.inspector_tab {
        InspectorTab::StructuredJson => match row_opt {
            Some(row) => row
                .detail_json
                .as_ref()
                .and_then(|j| serde_json::to_string_pretty(j).ok())
                .unwrap_or_else(|| {
                    let pairs: Vec<String> = snapshot
                        .data
                        .schema
                        .columns
                        .iter()
                        .enumerate()
                        .map(|(i, col)| {
                            let val = row.cells.get(i).map(ToString::to_string).unwrap_or_default();
                            format!("  \"{}\": {:?}", col.id, val)
                        })
                        .collect();
                    format!("{{\n{}\n}}", pairs.join(",\n"))
                }),
            None => "No row selected.".to_string(),
        },
        InspectorTab::HexAndStream => match row_opt.and_then(|r| r.raw_bytes.as_deref()) {
            Some(bytes) if !bytes.is_empty() => crate::state::format_hex_dump(bytes, 4096),
            _ => "No raw byte payload attached to selected row.".to_string(),
        },
        InspectorTab::ValidationAndDiff => match &shell.latest_diff {
            Some(diff) => format!(
                "Pinned Diff Summary: +{} added, -{} removed, ~{} modified, {} unchanged",
                diff.summary.added, diff.summary.removed, diff.summary.modified, diff.summary.unchanged
            ),
            None => "No baseline pinned. Click Pin Baseline (Ctrl+B) to compare.".to_string(),
        },
        InspectorTab::ExportAndCustody => format!(
            "7-Format CWE-1236 Exporter Ready (File -> Export)\r\nCustody SHA-256: {}",
            snapshot.custody_root_sha256.as_deref().unwrap_or("pending")
        ),
    };
    raw.replace('\n', "\r\n")
}

fn sync_cockpit_listview<H: SuiteWorkbenchHost>(
    list: &gui::ListView,
    cockpit: &RefCell<Win32CockpitWindow<H>>,
    status: &gui::StatusBar,
    reset_columns: bool,
) {
    let (columns, row_count, status_text) = {
        let st = cockpit.borrow();
        let shell = &st.state().shell;
        let cols = shell
            .current_snapshot
            .as_ref()
            .map(|s| {
                s.data
                    .schema
                    .columns
                    .iter()
                    .map(|c| (c.label.clone(), c.width_hint))
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        let count = shell
            .current_snapshot
            .as_ref()
            .and_then(|s| u32::try_from(s.data.rows.len()).ok())
            .unwrap_or(0);
        let banner = shell
            .status_banner
            .clone()
            .unwrap_or_else(|| format!("{} | {}", shell.effective_policy().badge_label(), shell.selected_tool));
        (cols, count, banner)
    };

    if reset_columns {
        loop {
            let count = list.cols().count().unwrap_or(0);
            if count == 0 {
                break;
            }
            // SAFETY: `list.hwnd()` is a live `SysListView32` handle; `LVM_DELETECOLUMN` takes an integer index.
            if unsafe { list.hwnd().SendMessage(msg::LvmDeleteColumn { index: 0 }) }.is_err() {
                break;
            }
        }
        for (label, width_hint) in &columns {
            let width = gui::dpi_x(i32::from((*width_hint).max(60)));
            let _ = list.cols().add(label, width);
        }
    }

    let _ = list.items().set_count(row_count, Some(co::LVSICF::NOINVALIDATEALL));
    let _ = list.hwnd().InvalidateRect(None, false);
    status.parts().set_texts(&[Some(&status_text)]);
}

pub(crate) fn run_win32_cockpit_native<H: SuiteWorkbenchHost + 'static>(
    host: H,
    mode: GuapShellMode,
    title: String,
) -> anyhow::Result<()> {
    let cockpit = Rc::new(RefCell::new(Win32CockpitWindow::new(host, mode)));
    let dark_mode = cockpit.borrow().state().shell.dark_mode;
    let hmenu = build_main_menu(&[], false).map_err(|e| anyhow::anyhow!("Menu build failed: {e}"))?;
    let palette = DarkPalette::new().map_err(|e| anyhow::anyhow!("Palette init failed: {e}"))?;

    let wnd = gui::WindowMain::new(gui::WindowMainOpts {
        title: &title,
        size: gui::dpi(1360, 840),
        style: co::WS::CAPTION
            | co::WS::SYSMENU
            | co::WS::CLIPCHILDREN
            | co::WS::BORDER
            | co::WS::VISIBLE
            | co::WS::SIZEBOX
            | co::WS::MINIMIZEBOX
            | co::WS::MAXIMIZEBOX,
        class_icon: load_icon_safe(),
        class_bg_brush: if dark_mode {
            // SAFETY: `palette` outlives `wnd.run_main`, keeping the non-owning `HBRUSH` valid.
            gui::Brush::Handle(unsafe { palette.bg_brush.raw_copy() })
        } else {
            gui::Brush::Color(co::COLOR::BTNFACE)
        },
        menu: hmenu.into_raw(),
        ..Default::default()
    });

    let mut tool_ids: Vec<String> = Vec::new();
    let mut tool_labels: Vec<String> = Vec::new();
    for cat in cockpit.borrow().host().domain_tree() {
        for tool in cat.tools {
            let badge = if tool.is_mutating { "[MUT]" } else { "[RO]" };
            tool_labels.push(format!("{badge} {}", tool.label));
            tool_ids.push(tool.tool_id);
        }
    }
    let tool_refs: Vec<&str> = tool_labels.iter().map(String::as_str).collect();

    let tool_list = gui::ListBox::new(
        &wnd,
        gui::ListBoxOpts {
            position: gui::dpi(8, 8),
            size: gui::dpi(220, 770),
            items: &tool_refs,
            ..Default::default()
        },
    );

    let query_lbl = gui::Label::new(
        &wnd,
        gui::LabelOpts {
            text: "GuapQuery:",
            position: gui::dpi(236, 12),
            size: gui::dpi(70, 20),
            ..Default::default()
        },
    );

    let query_edit = gui::Edit::new(
        &wnd,
        gui::EditOpts {
            position: gui::dpi(310, 9),
            width: gui::dpi_x(320),
            height: gui::dpi_y(23),
            ..Default::default()
        },
    );

    let btn_refresh = gui::Button::new(
        &wnd,
        gui::ButtonOpts {
            text: "Refresh (F5)",
            position: gui::dpi(638, 8),
            width: gui::dpi_x(88),
            height: gui::dpi_y(25),
            ..Default::default()
        },
    );

    let btn_pin = gui::Button::new(
        &wnd,
        gui::ButtonOpts {
            text: "Pin Baseline",
            position: gui::dpi(732, 8),
            width: gui::dpi_x(92),
            height: gui::dpi_y(25),
            ..Default::default()
        },
    );

    let btn_policy = gui::Button::new(
        &wnd,
        gui::ButtonOpts {
            text: "Cycle Policy",
            position: gui::dpi(830, 8),
            width: gui::dpi_x(92),
            height: gui::dpi_y(25),
            ..Default::default()
        },
    );

    let profile_label_text = cockpit.borrow().profile_badge_label();
    let profile_label = gui::Label::new(
        &wnd,
        gui::LabelOpts {
            text: &profile_label_text,
            position: gui::dpi(930, 12),
            size: gui::dpi(150, 20),
            ..Default::default()
        },
    );

    let mount_label_text = cockpit.borrow().mount_badge_label();
    let mount_label = gui::Label::new(
        &wnd,
        gui::LabelOpts {
            text: &mount_label_text,
            position: gui::dpi(1086, 12),
            size: gui::dpi(150, 20),
            ..Default::default()
        },
    );

    let list = gui::ListView::new(
        &wnd,
        gui::ListViewOpts {
            position: gui::dpi(236, 40),
            size: gui::dpi(700, 738),
            control_style: co::LVS::REPORT | co::LVS::OWNERDATA | co::LVS::SHOWSELALWAYS | co::LVS::SINGLESEL,
            control_ex_style: co::LVS_EX::FULLROWSELECT | co::LVS_EX::DOUBLEBUFFER | co::LVS_EX::GRIDLINES,
            ..Default::default()
        },
    );

    let inspector = gui::Edit::new(
        &wnd,
        gui::EditOpts {
            position: gui::dpi(944, 40),
            width: gui::dpi_x(404),
            height: gui::dpi_y(738),
            control_style: co::ES::MULTILINE | co::ES::READONLY | co::ES::AUTOVSCROLL | co::ES::AUTOHSCROLL,
            window_style: co::WS::CHILD | co::WS::TABSTOP | co::WS::VISIBLE | co::WS::VSCROLL | co::WS::HSCROLL,
            ..Default::default()
        },
    );

    let status = gui::StatusBar::new(&wnd, &[gui::SbPart::Proportional(1)]);

    {
        let wnd_c = wnd.clone();
        let tool_list_c = tool_list.clone();
        let list_c = list.clone();
        let inspector_c = inspector.clone();
        let query_edit_c = query_edit.clone();
        let status_c = status.clone();
        let cockpit_c = cockpit.clone();
        // SAFETY: `palette` outlives the cockpit message loop; `raw_copy()` does not transfer ownership.
        let mono_raw = palette.mono_font.as_ref().map(|f| unsafe { f.raw_copy() });

        wnd.on().wm_create(move |_| {
            apply_title_bar_dark_mode(wnd_c.hwnd(), dark_mode);
            if dark_mode {
                apply_control_theme(tool_list_c.hwnd(), Some("DarkMode_Explorer"));
                apply_control_theme(query_edit_c.hwnd(), Some("DarkMode_CFD"));
                apply_control_theme(inspector_c.hwnd(), Some("DarkMode_Explorer"));
            }
            apply_listview_dark_mode(&list_c, dark_mode);
            if let Some(ref f) = mono_raw {
                // SAFETY: `f` borrows the GDI font owned by `palette` for the lifetime of the window.
                let list_font = unsafe { f.raw_copy() };
                // SAFETY: `list_c` is a live child control and `list_font` is a valid GDI font handle.
                unsafe {
                    list_c.hwnd().SendMessage(msg::WmSetFont {
                        hfont: list_font,
                        redraw: true,
                    });
                }
                // SAFETY: `f` borrows the GDI font owned by `palette` for the lifetime of the window.
                let insp_font = unsafe { f.raw_copy() };
                // SAFETY: `inspector_c` is a live child control and `insp_font` is a valid GDI font handle.
                unsafe {
                    inspector_c.hwnd().SendMessage(msg::WmSetFont {
                        hfont: insp_font,
                        redraw: true,
                    });
                }
            }
            if !tool_labels.is_empty() {
                // SAFETY: `LB_SETCURSEL` passes an integer index to a live `LISTBOX` handle.
                let _ = unsafe { tool_list_c.hwnd().SendMessage(msg::LbSetCurSel { index: Some(0) }) };
            }
            sync_cockpit_listview(&list_c, &cockpit_c, &status_c, true);
            let _ = inspector_c.set_text(&format_cockpit_inspector(&cockpit_c.borrow()));
            Ok(0)
        });
    }

    {
        let tool_list_c = tool_list.clone();
        let list_c = list.clone();
        let inspector_c = inspector.clone();
        let status_c = status.clone();
        let _keep_header_labels = (query_lbl, profile_label, mount_label);
        wnd.on().wm_size(move |p| {
            if p.request == co::SIZE_R::MINIMIZED || p.client_area.cx <= 0 || p.client_area.cy <= 0 {
                return Ok(());
            }
            // SAFETY: Forwarding `WM_SIZE` value parameters to the live status bar control is memory-safe.
            unsafe {
                status_c.hwnd().SendMessage(msg::WmSize {
                    request: p.request,
                    client_area: p.client_area,
                });
            }
            let w = p.client_area.cx;
            let h = p.client_area.cy;
            let pad = gui::dpi_x(8);
            let top = gui::dpi_y(40);
            let sb_h = gui::dpi_y(24);
            let body_h = (h - top - sb_h - gui::dpi_y(6)).max(gui::dpi_y(120));
            let sidebar_w = gui::dpi_x(220);
            let right_x = pad + sidebar_w + pad;
            let remaining = (w - right_x - pad).max(gui::dpi_x(300));
            let insp_w = (remaining / 3).clamp(gui::dpi_x(260), gui::dpi_x(460));
            let list_w = (remaining - insp_w - pad).max(gui::dpi_x(240));

            let _ = tool_list_c.hwnd().SetWindowPos(
                w::HwndPlace::None,
                w::POINT::with(pad, pad),
                w::SIZE::with(sidebar_w, (h - 2 * pad - sb_h).max(gui::dpi_y(120))),
                co::SWP::NOZORDER,
            );
            let _ = list_c.hwnd().SetWindowPos(
                w::HwndPlace::None,
                w::POINT::with(right_x, top),
                w::SIZE::with(list_w, body_h),
                co::SWP::NOZORDER,
            );
            let _ = inspector_c.hwnd().SetWindowPos(
                w::HwndPlace::None,
                w::POINT::with(right_x + list_w + pad, top),
                w::SIZE::with(insp_w, body_h),
                co::SWP::NOZORDER,
            );
            Ok(())
        });
    }

    if dark_mode {
        // SAFETY: `palette` outlives the cockpit message loop; `raw_copy()` yields non-owning handles.
        let bg_raw = unsafe { palette.bg_brush.raw_copy() };
        // SAFETY: `palette` outlives the cockpit message loop.
        let surf_raw = unsafe { palette.surface_brush.raw_copy() };
        wnd.on().wm_ctl_color_static(move |p| {
            p.hdc.SetTextColor(DARK_HEADER_TEXT)?;
            p.hdc.SetBkColor(DARK_BG)?;
            // SAFETY: Returning a non-owning `HBRUSH` copy satisfies `WM_CTLCOLORSTATIC`.
            Ok(unsafe { bg_raw.raw_copy() })
        });
        // SAFETY: `palette` outlives the cockpit message loop.
        let surf_raw2 = unsafe { palette.surface_brush.raw_copy() };
        wnd.on().wm_ctl_color_edit(move |p| {
            p.hdc.SetTextColor(DARK_TEXT)?;
            p.hdc.SetBkColor(DARK_SURFACE)?;
            // SAFETY: Returning a non-owning `HBRUSH` copy satisfies `WM_CTLCOLOREDIT`.
            Ok(unsafe { surf_raw2.raw_copy() })
        });
        wnd.on().wm_ctl_color_list_box(move |p| {
            p.hdc.SetTextColor(DARK_TEXT)?;
            p.hdc.SetBkColor(DARK_SURFACE)?;
            // SAFETY: Returning a non-owning `HBRUSH` copy satisfies `WM_CTLCOLORLISTBOX`.
            Ok(unsafe { surf_raw.raw_copy() })
        });
    }

    {
        let cockpit_c = cockpit.clone();
        list.on().lvn_get_disp_info(move |p: &mut w::NMLVDISPINFO| {
            if p.item.mask.has(co::LVIF::TEXT) && p.item.iItem >= 0 && p.item.iSubItem >= 0 {
                let (ptr, cch_max) = p.item.raw_pszText();
                if !ptr.is_null() && cch_max > 0 {
                    let row_idx = p.item.iItem as usize;
                    let col_idx = p.item.iSubItem as usize;
                    let text = cockpit_c
                        .try_borrow()
                        .ok()
                        .and_then(|st| {
                            let snap = st.current_snapshot()?;
                            let col_def = snap.data.schema.columns.get(col_idx)?;
                            let row = snap.data.rows.get(row_idx)?;
                            row.cells.get(col_idx).map(|c| c.format_human(col_def.col_type))
                        })
                        .unwrap_or_default();
                    // SAFETY: During synchronous `LVN_GETDISPINFO` handling when `LVIF_TEXT` is set,
                    // ComCtl32 supplies a valid writable `u16` buffer at non-null `ptr` of length `cch_max`.
                    let buf = unsafe { slice::from_raw_parts_mut(ptr, cch_max as usize) };
                    write_utf16_into_buf(&text, buf);
                }
            }
            Ok(())
        });
    }

    {
        let cockpit_c = cockpit.clone();
        let list_c = list.clone();
        let inspector_c = inspector.clone();
        list.on().lvn_item_changed(move |_| {
            // SAFETY: `LVM_GETNEXTITEM` passes integer flags to a live `SysListView32` handle.
            let sel = unsafe {
                list_c.hwnd().SendMessage(msg::LvmGetNextItem {
                    initial_index: None,
                    relationship: co::LVNI::SELECTED,
                })
            };
            if let Ok(mut st) = cockpit_c.try_borrow_mut()
                && let Some(idx) = sel
                && let Ok(row_idx) = usize::try_from(idx)
            {
                st.dispatch(GuapShellAction::SelectRow(row_idx));
                let _ = inspector_c.set_text(&format_cockpit_inspector(&st));
            }
            Ok(())
        });
    }

    {
        let cockpit_c = cockpit.clone();
        let tool_list_c = tool_list.clone();
        let list_c = list.clone();
        let inspector_c = inspector.clone();
        let status_c = status.clone();
        tool_list.on().lbn_sel_change(move || {
            // SAFETY: `LB_GETCURSEL` queries the integer selection index of a live `LISTBOX` control.
            let selected = unsafe { tool_list_c.hwnd().SendMessage(msg::LbGetCurSel {}) };
            if let Some(idx) = selected
                && let Some(tool_id) = tool_ids.get(idx as usize)
            {
                let suite = cockpit_c.borrow().host().suite_id().to_string();
                cockpit_c.borrow_mut().dispatch(GuapShellAction::SelectTool {
                    suite,
                    tool_id: tool_id.clone(),
                });
                sync_cockpit_listview(&list_c, &cockpit_c, &status_c, true);
                let _ = inspector_c.set_text(&format_cockpit_inspector(&cockpit_c.borrow()));
            }
            Ok(())
        });
    }

    {
        let cockpit_c = cockpit.clone();
        let query_edit_c = query_edit.clone();
        let list_c = list.clone();
        let inspector_c = inspector.clone();
        let status_c = status.clone();
        btn_refresh.on().bn_clicked(move || {
            let qtext = query_edit_c.text().unwrap_or_default();
            {
                let mut st = cockpit_c.borrow_mut();
                let suite = st.host().suite_id().to_string();
                let tool_id = st.state().shell.selected_tool.clone();
                if !tool_id.is_empty() {
                    if qtext.trim().is_empty() {
                        if st.state().shell.query_text.trim().is_empty() {
                            st.dispatch(GuapShellAction::RefreshActiveTool);
                        } else {
                            st.dispatch(GuapShellAction::ApplyCliString(format!("{suite} {tool_id}")));
                        }
                    } else {
                        let escaped = qtext.replace('\\', "\\\\").replace('"', "\\\"");
                        let cli = format!("{suite} {tool_id} --filter \"{escaped}\"");
                        st.dispatch(GuapShellAction::ApplyCliString(cli));
                    }
                }
            }
            sync_cockpit_listview(&list_c, &cockpit_c, &status_c, false);
            let _ = inspector_c.set_text(&format_cockpit_inspector(&cockpit_c.borrow()));
            Ok(())
        });
    }

    {
        let cockpit_c = cockpit.clone();
        let list_c = list.clone();
        let inspector_c = inspector.clone();
        let status_c = status.clone();
        btn_pin.on().bn_clicked(move || {
            cockpit_c.borrow_mut().dispatch(GuapShellAction::TogglePinBaseline);
            sync_cockpit_listview(&list_c, &cockpit_c, &status_c, false);
            let _ = inspector_c.set_text(&format_cockpit_inspector(&cockpit_c.borrow()));
            Ok(())
        });
    }

    {
        let cockpit_c = cockpit.clone();
        let list_c = list.clone();
        let status_c = status.clone();
        btn_policy.on().bn_clicked(move || {
            {
                let mut st = cockpit_c.borrow_mut();
                let next = match st.state().shell.effective_policy() {
                    UiPolicyPosture::ReadOnlyOnly => UiPolicyPosture::DryRunOnly,
                    UiPolicyPosture::DryRunOnly => UiPolicyPosture::AllowMutating,
                    UiPolicyPosture::AllowMutating => UiPolicyPosture::ReadOnlyOnly,
                };
                st.dispatch(GuapShellAction::SetPolicyPosture(next));
            }
            sync_cockpit_listview(&list_c, &cockpit_c, &status_c, false);
            Ok(())
        });
    }

    for (cmd_id, fmt) in [
        (IDM_EXPORT_CSV, ExportFormat::Csv),
        (IDM_EXPORT_TSV, ExportFormat::Tsv),
        (IDM_EXPORT_JSON, ExportFormat::Json),
        (IDM_EXPORT_JSONL, ExportFormat::Jsonl),
        (IDM_EXPORT_HTML, ExportFormat::Html),
        (IDM_EXPORT_HTML_V, ExportFormat::HtmlVertical),
        (IDM_EXPORT_MD, ExportFormat::Markdown),
    ] {
        let wnd_c = wnd.clone();
        let cockpit_c = cockpit.clone();
        let status_c = status.clone();
        wnd.on().wm_command(cmd_id, co::CMD::Menu, move || {
            let tool_id_opt = cockpit_c.borrow().current_snapshot().map(|snap| snap.tool_id.clone());
            let Some(tool_id) = tool_id_opt else {
                return Ok(());
            };
            let safe_stem = guap_table::sanitize_export_filename_stem(&tool_id);
            let default_name = format!("{safe_stem}.{}", fmt.extension());
            if let Ok(Some(path)) = pick_save_export(wnd_c.hwnd(), &default_name, fmt, None) {
                let export_result = cockpit_c.borrow_mut().export_snapshot_to_path(&path, fmt);
                match export_result {
                    Ok(_) => {
                        let status_msg = cockpit_c
                            .borrow()
                            .state()
                            .shell
                            .status_banner
                            .clone()
                            .unwrap_or_else(|| format!("Exported {fmt} -> {}", path.display()));
                        status_c.parts().set_texts(&[Some(&status_msg)]);
                    }
                    Err(err_msg) => {
                        status_c.parts().set_texts(&[Some(&err_msg)]);
                        let _ = wnd_c
                            .hwnd()
                            .MessageBox(&err_msg, "Export Error", co::MB::OK | co::MB::ICONERROR);
                    }
                }
            }
            Ok(())
        });
    }

    {
        let cockpit_c = cockpit.clone();
        let list_c = list.clone();
        let inspector_c = inspector.clone();
        let status_c = status.clone();
        wnd.on().wm_command(IDM_VIEW_REFRESH, co::CMD::Menu, move || {
            cockpit_c.borrow_mut().dispatch(GuapShellAction::RefreshActiveTool);
            sync_cockpit_listview(&list_c, &cockpit_c, &status_c, false);
            let _ = inspector_c.set_text(&format_cockpit_inspector(&cockpit_c.borrow()));
            Ok(())
        });
    }

    {
        let cockpit_c = cockpit.clone();
        let inspector_c = inspector.clone();
        wnd.on().wm_command(IDM_VIEW_HEX, co::CMD::Menu, move || {
            cockpit_c.borrow_mut().toggle_hex_inspector();
            let _ = inspector_c.set_text(&format_cockpit_inspector(&cockpit_c.borrow()));
            Ok(())
        });
    }

    {
        let wnd_c = wnd.clone();
        wnd.on().wm_command(IDM_EXIT, co::CMD::Menu, move || {
            wnd_c.close();
            Ok(())
        });
    }

    {
        let wnd_c = wnd.clone();
        let title_copy = title.clone();
        wnd.on().wm_command(IDM_HELP_ABOUT, co::CMD::Menu, move || {
            let _ = wnd_c.hwnd().MessageBox(
                &format!("{title_copy}\nPowered by guap-gui-win32 Cockpit"),
                "About",
                co::MB::OK | co::MB::ICONINFORMATION,
            );
            Ok(())
        });
    }

    let _ = wnd.run_main(None).map_err(|e| anyhow::anyhow!("{e}"))?;
    Ok(())
}
