#![deny(clippy::undocumented_unsafe_blocks)]

//! Read-only volume probes for GUAP forensic evidence roots.
//!
//! Runbook #7 (`usb_offline_triage`) must not start until the evidence root is confirmed to be on a
//! read-only volume. On Linux the runbook parses `/proc/mounts` itself. This crate covers the other
//! two hosts (audit item W05):
//!
//! - **macOS:** `statfs(2)` mount flags, mapped to the same option names Linux uses (`ro`, `noatime`,
//!   `nodev`, `noexec`, `nosuid`). All five are required, as on Linux.
//! - **Windows:** the volume must report `FILE_READ_ONLY_VOLUME` (`GetVolumeInformationW`), and the
//!   underlying disk must refuse writes (`IOCTL_DISK_IS_WRITABLE` failing with
//!   `ERROR_WRITE_PROTECT`). Windows has no equivalent of `noexec`, `nosuid` or `nodev`, so those
//!   are not required there (owner decision, 2026-12-11).
//!
//! The probes only read metadata; they never open the volume for reading or writing data.

use std::fmt;
use std::path::Path;

pub use guap_export::custody::MountVerification;

/// Mount option name for a read-only volume.
pub const FLAG_RO: &str = "ro";
/// Windows only: the disk under the volume refuses writes (`IOCTL_DISK_IS_WRITABLE`).
pub const FLAG_DISK_WRITE_PROTECTED: &str = "disk-write-protected";

/// Flags required on Linux and macOS (identical option names on both).
pub const UNIX_STRICT_FLAGS: [&str; 5] = ["ro", "noatime", "nodev", "noexec", "nosuid"];
/// Flags required on Windows.
pub const WINDOWS_STRICT_FLAGS: [&str; 2] = [FLAG_RO, FLAG_DISK_WRITE_PROTECTED];

/// Host family whose evidence-root policy applies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostPlatform {
    Linux,
    MacOs,
    Windows,
    Other,
}

impl HostPlatform {
    /// The platform this binary was compiled for.
    pub const fn current() -> Self {
        if cfg!(target_os = "linux") {
            Self::Linux
        } else if cfg!(target_os = "macos") {
            Self::MacOs
        } else if cfg!(windows) {
            Self::Windows
        } else {
            Self::Other
        }
    }

    /// Mount flags that must all be present before offline triage may start.
    /// `Other` platforms are never supported, so they require the Unix set and always fail closed
    /// because [`probe_volume`] returns [`ProbeError::Unsupported`] there.
    pub fn required_flags(self) -> &'static [&'static str] {
        match self {
            Self::Windows => &WINDOWS_STRICT_FLAGS,
            Self::Linux | Self::MacOs | Self::Other => &UNIX_STRICT_FLAGS,
        }
    }
}

/// Returns the required flags missing from `verification` for `platform` (empty means strict).
pub fn missing_required_flags(platform: HostPlatform, verification: &MountVerification) -> Vec<&'static str> {
    platform
        .required_flags()
        .iter()
        .copied()
        .filter(|required| !verification.mount_flags.iter().any(|flag| flag == required))
        .collect()
}

/// True when `verification` is read-only verified and carries every flag `platform` requires.
pub fn is_strict_for(platform: HostPlatform, verification: &MountVerification) -> bool {
    verification.is_read_only_verified && missing_required_flags(platform, verification).is_empty()
}

/// Why a volume could not be probed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProbeError {
    /// No native probe exists for this host (Linux callers use `/proc/mounts`).
    Unsupported(&'static str),
    /// The operating system refused or failed the query.
    Os(String),
}

impl fmt::Display for ProbeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unsupported(msg) => write!(f, "volume probe unsupported: {msg}"),
            Self::Os(msg) => write!(f, "volume probe failed: {msg}"),
        }
    }
}

impl std::error::Error for ProbeError {}

/// Maps set bits in `flags` to option names using `table` (bit, name), in table order.
pub fn names_from_bits(flags: u64, table: &[(u64, &'static str)]) -> Vec<String> {
    table
        .iter()
        .filter(|(bit, _)| flags & bit != 0)
        .map(|(_, name)| (*name).to_string())
        .collect()
}

/// Builds the Windows flag list from the volume read-only bit and the disk writability answer.
/// `disk_writable == None` means the disk could not be queried, so write protection is not claimed.
pub fn windows_flag_names(volume_read_only: bool, disk_writable: Option<bool>) -> Vec<String> {
    let mut flags = Vec::new();
    if volume_read_only {
        flags.push(FLAG_RO.to_string());
    }
    if disk_writable == Some(false) {
        flags.push(FLAG_DISK_WRITE_PROTECTED.to_string());
    }
    flags
}

/// Probes the volume holding `path` on macOS or Windows.
#[cfg(target_os = "macos")]
pub fn probe_volume(path: &Path) -> Result<MountVerification, ProbeError> {
    macos::probe(path)
}

/// Probes the volume holding `path` on macOS or Windows.
#[cfg(windows)]
pub fn probe_volume(path: &Path) -> Result<MountVerification, ProbeError> {
    win::probe(path)
}

/// Probes the volume holding `path` on macOS or Windows.
#[cfg(not(any(target_os = "macos", windows)))]
pub fn probe_volume(_path: &Path) -> Result<MountVerification, ProbeError> {
    Err(ProbeError::Unsupported(
        "no native probe on this host; Linux callers verify /proc/mounts instead",
    ))
}

#[cfg(target_os = "macos")]
mod macos {
    use std::ffi::{CString, c_char};
    use std::mem::MaybeUninit;
    use std::os::unix::ffi::OsStrExt;
    use std::path::Path;

    use super::{MountVerification, ProbeError, names_from_bits};

    // Mount flag bits from XNU `bsd/sys/mount.h` (stable ABI values).
    const MNT_RDONLY: u64 = 0x0000_0001;
    const MNT_NOEXEC: u64 = 0x0000_0004;
    const MNT_NOSUID: u64 = 0x0000_0008;
    const MNT_NODEV: u64 = 0x0000_0010;
    const MNT_NOATIME: u64 = 0x1000_0000;

    const FLAG_TABLE: [(u64, &str); 5] = [
        (MNT_RDONLY, "ro"),
        (MNT_NOATIME, "noatime"),
        (MNT_NODEV, "nodev"),
        (MNT_NOEXEC, "noexec"),
        (MNT_NOSUID, "nosuid"),
    ];

    fn c_chars_to_string(chars: &[c_char]) -> String {
        let bytes: Vec<u8> = chars.iter().take_while(|&&c| c != 0).map(|&c| c as u8).collect();
        String::from_utf8_lossy(&bytes).into_owned()
    }

    pub(super) fn probe(path: &Path) -> Result<MountVerification, ProbeError> {
        let c_path = CString::new(path.as_os_str().as_bytes())
            .map_err(|_| ProbeError::Os(format!("path {} contains a NUL byte", path.display())))?;
        let mut stat = MaybeUninit::<libc::statfs>::zeroed();
        // SAFETY: `c_path` is a valid NUL-terminated C string that outlives the call, and `stat` points to
        // writable storage of exactly `size_of::<libc::statfs>()` bytes, which `statfs(2)` fills on success.
        let rc = unsafe { libc::statfs(c_path.as_ptr(), stat.as_mut_ptr()) };
        if rc != 0 {
            return Err(ProbeError::Os(format!(
                "statfs({}) failed: {}",
                path.display(),
                std::io::Error::last_os_error()
            )));
        }
        // SAFETY: `statfs` returned 0, so it initialized the whole structure; it was also zeroed beforehand.
        let stat = unsafe { stat.assume_init() };
        let mount_flags = names_from_bits(u64::from(stat.f_flags), &FLAG_TABLE);
        Ok(MountVerification {
            block_device: c_chars_to_string(&stat.f_mntfromname),
            fs_type: c_chars_to_string(&stat.f_fstypename),
            is_read_only_verified: mount_flags.iter().any(|f| f == "ro"),
            mount_flags,
        })
    }
}

#[cfg(windows)]
mod win {
    use std::path::Path;

    use windows::Win32::Foundation::{CloseHandle, HANDLE};
    use windows::Win32::Storage::FileSystem::{
        CreateFileW, FILE_FLAGS_AND_ATTRIBUTES, FILE_SHARE_READ, FILE_SHARE_WRITE, GetVolumeInformationW,
        GetVolumeNameForVolumeMountPointW, GetVolumePathNameW, OPEN_EXISTING,
    };
    use windows::Win32::System::IO::DeviceIoControl;
    use windows::core::HSTRING;

    use super::{MountVerification, ProbeError, windows_flag_names};

    /// `FILE_READ_ONLY_VOLUME` from `winnt.h`.
    const FILE_READ_ONLY_VOLUME: u32 = 0x0008_0000;
    /// `IOCTL_DISK_IS_WRITABLE` = `CTL_CODE(IOCTL_DISK_BASE, 0x0009, METHOD_BUFFERED, FILE_ANY_ACCESS)`.
    const IOCTL_DISK_IS_WRITABLE: u32 = 0x0007_0024;
    /// `ERROR_WRITE_PROTECT` from `winerror.h`.
    const ERROR_WRITE_PROTECT: u32 = 19;

    struct OwnedHandle(HANDLE);

    impl Drop for OwnedHandle {
        fn drop(&mut self) {
            // SAFETY: `self.0` came from a successful `CreateFileW` and is closed exactly once, here.
            let _ = unsafe { CloseHandle(self.0) };
        }
    }

    fn wide_to_string(buf: &[u16]) -> String {
        let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        String::from_utf16_lossy(&buf[..end])
    }

    fn os_err(what: &str, path: &Path, err: &windows::core::Error) -> ProbeError {
        ProbeError::Os(format!("{what} for {} failed: {err}", path.display()))
    }

    pub(super) fn probe(path: &Path) -> Result<MountVerification, ProbeError> {
        let canonical = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
        let path_w = HSTRING::from(canonical.as_os_str());

        let mut root_buf = [0u16; 1024];
        // SAFETY: `path_w` is a valid NUL-terminated wide string and `root_buf` is a writable 1024-`u16` buffer.
        unsafe { GetVolumePathNameW(&path_w, &mut root_buf) }.map_err(|e| os_err("GetVolumePathNameW", path, &e))?;
        let root = wide_to_string(&root_buf);
        let root_w = HSTRING::from(root.as_str());

        let mut fs_name_buf = [0u16; 64];
        let mut fs_flags = 0u32;
        // SAFETY: `root_w` is a valid volume root with a trailing backslash; `fs_flags` and `fs_name_buf` are
        // writable stack storage, and the unused out-parameters are `None`.
        unsafe {
            GetVolumeInformationW(
                &root_w,
                None,
                None,
                None,
                Some(&raw mut fs_flags),
                Some(&mut fs_name_buf),
            )
        }
        .map_err(|e| os_err("GetVolumeInformationW", path, &e))?;
        let volume_read_only = fs_flags & FILE_READ_ONLY_VOLUME != 0;

        let mut guid_buf = [0u16; 64];
        // SAFETY: `root_w` is a valid volume mount point and `guid_buf` is a writable 64-`u16` buffer, larger than
        // the 50 characters of a `\\?\Volume{GUID}\` name.
        unsafe { GetVolumeNameForVolumeMountPointW(&root_w, &mut guid_buf) }
            .map_err(|e| os_err("GetVolumeNameForVolumeMountPointW", path, &e))?;
        let volume_name = wide_to_string(&guid_buf);
        let device = volume_name.trim_end_matches('\\').to_string();
        let device_w = HSTRING::from(device.as_str());

        // SAFETY: `device_w` is a valid volume device path; access mask 0 opens the volume for metadata queries
        // only (no read or write access to its data), and the returned handle is owned by `OwnedHandle`.
        let disk_writable = match unsafe {
            CreateFileW(
                &device_w,
                0,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                None,
                OPEN_EXISTING,
                FILE_FLAGS_AND_ATTRIBUTES(0),
                None,
            )
        } {
            Ok(handle) => {
                let handle = OwnedHandle(handle);
                let mut bytes_returned = 0u32;
                // SAFETY: `handle.0` is an open volume handle; `IOCTL_DISK_IS_WRITABLE` (FILE_ANY_ACCESS) takes
                // no input or output buffer, and `bytes_returned` is writable stack storage.
                match unsafe {
                    DeviceIoControl(
                        handle.0,
                        IOCTL_DISK_IS_WRITABLE,
                        None,
                        0,
                        None,
                        0,
                        Some(&raw mut bytes_returned),
                        None,
                    )
                } {
                    Ok(()) => Some(true),
                    Err(e) if e.code() == windows::core::HRESULT::from_win32(ERROR_WRITE_PROTECT) => Some(false),
                    Err(_) => None,
                }
            }
            Err(_) => None,
        };

        Ok(MountVerification {
            block_device: device,
            fs_type: wide_to_string(&fs_name_buf),
            is_read_only_verified: volume_read_only,
            mount_flags: windows_flag_names(volume_read_only, disk_writable),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mv(flags: &[&str], ro: bool) -> MountVerification {
        MountVerification {
            block_device: "dev".to_string(),
            fs_type: "fs".to_string(),
            mount_flags: flags.iter().map(|f| (*f).to_string()).collect(),
            is_read_only_verified: ro,
        }
    }

    #[test]
    fn unix_policy_requires_all_five_flags() {
        let full = mv(&UNIX_STRICT_FLAGS, true);
        assert!(is_strict_for(HostPlatform::Linux, &full));
        assert!(is_strict_for(HostPlatform::MacOs, &full));
        let partial = mv(&["ro", "noatime", "nodev", "noexec"], true);
        assert_eq!(missing_required_flags(HostPlatform::MacOs, &partial), vec!["nosuid"]);
        assert!(!is_strict_for(HostPlatform::MacOs, &partial));
    }

    #[test]
    fn windows_policy_requires_volume_and_disk_write_protection() {
        assert!(is_strict_for(HostPlatform::Windows, &mv(&WINDOWS_STRICT_FLAGS, true)));
        assert_eq!(
            missing_required_flags(HostPlatform::Windows, &mv(&["ro"], true)),
            vec![FLAG_DISK_WRITE_PROTECTED]
        );
        // The disk alone being write-protected is not enough: the volume must say read-only too.
        assert!(!is_strict_for(
            HostPlatform::Windows,
            &mv(&[FLAG_DISK_WRITE_PROTECTED], false)
        ));
    }

    #[test]
    fn read_only_verification_is_required_even_with_flags_listed() {
        assert!(!is_strict_for(HostPlatform::Linux, &mv(&UNIX_STRICT_FLAGS, false)));
        assert!(!is_strict_for(HostPlatform::Windows, &mv(&WINDOWS_STRICT_FLAGS, false)));
    }

    #[test]
    fn windows_flag_names_only_claims_what_was_observed() {
        assert_eq!(
            windows_flag_names(true, Some(false)),
            vec![FLAG_RO, FLAG_DISK_WRITE_PROTECTED]
        );
        assert_eq!(windows_flag_names(true, Some(true)), vec![FLAG_RO]);
        assert_eq!(windows_flag_names(true, None), vec![FLAG_RO]);
        assert!(windows_flag_names(false, Some(true)).is_empty());
    }

    #[test]
    fn names_from_bits_maps_set_bits_in_table_order() {
        let table = [(0x1, "ro"), (0x4, "noexec"), (0x10, "nodev")];
        assert_eq!(names_from_bits(0x15, &table), vec!["ro", "noexec", "nodev"]);
        assert_eq!(names_from_bits(0x4, &table), vec!["noexec"]);
        assert!(names_from_bits(0x2, &table).is_empty());
    }

    #[cfg(not(any(target_os = "macos", windows)))]
    #[test]
    fn probe_is_unsupported_off_macos_and_windows() {
        assert!(matches!(probe_volume(Path::new("/")), Err(ProbeError::Unsupported(_))));
    }

    #[cfg(any(target_os = "macos", windows))]
    #[test]
    fn probe_reports_a_writable_temp_volume_as_not_strict() {
        let dir = tempfile::tempdir().expect("tempdir");
        let probed = probe_volume(dir.path()).expect("probe temp volume");
        assert!(!probed.block_device.is_empty(), "device should be reported: {probed:?}");
        assert!(
            !probed.fs_type.is_empty(),
            "filesystem type should be reported: {probed:?}"
        );
        assert!(
            !probed.is_read_only_verified,
            "temp dir volume must be writable: {probed:?}"
        );
        assert!(!is_strict_for(HostPlatform::current(), &probed));
    }
}
