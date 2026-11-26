use std::path::{Path, PathBuf};

use guap_export::ExportFormat;
use winsafe::{self as w, co, prelude::*};

pub fn pick_save_export(
    parent: &w::HWND,
    default_name: &str,
    fmt: ExportFormat,
    default_dir: Option<&Path>,
) -> w::AnyResult<Option<PathBuf>> {
    let dlg = w::CoCreateInstance::<w::IFileSaveDialog>(
        &co::CLSID::FileSaveDialog,
        None::<&w::IUnknown>,
        co::CLSCTX::INPROC_SERVER,
    )?;
    dlg.SetTitle(&format!("Export Table as {}", fmt.extension().to_uppercase()))?;
    dlg.SetOptions(dlg.GetOptions()? | co::FOS::FORCEFILESYSTEM | co::FOS::OVERWRITEPROMPT)?;
    let filter_label = format!("{} Files (*.{})", fmt.extension().to_uppercase(), fmt.extension());
    let filter_pattern = format!("*.{}", fmt.extension());
    dlg.SetFileTypes(&[
        (filter_label.as_str(), filter_pattern.as_str()),
        ("All Files (*.*)", "*.*"),
    ])?;
    dlg.SetFileTypeIndex(1)?;
    dlg.SetFileName(default_name)?;
    dlg.SetDefaultExtension(fmt.extension())?;

    if let Some(dir) = default_dir
        && dir.is_dir()
        && let Some(dir_str) = dir.to_str()
        && let Ok(folder) = w::SHCreateItemFromParsingName::<w::IShellItem>(dir_str, None::<&w::IBindCtx>)
    {
        let _ = dlg.SetFolder(&folder);
    }

    if dlg.Show(parent)? {
        let item = dlg.GetResult()?;
        let path = item.GetDisplayName(co::SIGDN::FILESYSPATH)?;
        return Ok(Some(PathBuf::from(path)));
    }
    Ok(None)
}

pub fn copy_to_clipboard(text: &str) -> bool {
    if let Ok(mut cb) = arboard::Clipboard::new() {
        return cb.set_text(text.to_string()).is_ok();
    }
    false
}
