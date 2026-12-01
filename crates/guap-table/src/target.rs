use std::path::PathBuf;

use serde::{Deserialize, Serialize};

/// Mode defining execution context availability for a tool.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TargetMode {
    LiveHost,
    OfflineArtifact,
    #[default]
    Dual,
}

/// Operational profile selected at runtime.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TargetProfile {
    #[default]
    LiveHost,
    UsbForensics,
}

/// Target operating system supported by a tool or suite.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OperatingSystem {
    Windows,
    Linux,
    Macos,
}

/// Runtime target context provided to query and runbook executions.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct TargetContext {
    pub active_profile: TargetProfile,
    pub evidence_root: PathBuf,
    pub custody_dir: PathBuf,
    pub is_read_only_mount: bool,
    pub elevated_privileges: bool,
}

/// Tool metadata specifying target operating mode constraints.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct GuapToolTargetMetadata {
    #[serde(default)]
    pub target_mode: TargetMode,
    #[serde(default)]
    pub is_mutating: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub offline_args: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub supported_os: Vec<OperatingSystem>,
    #[serde(default)]
    pub requires_elevation_live: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unavailable_reason_offline: Option<String>,
}

impl GuapToolTargetMetadata {
    /// Returns true if a tool with this metadata can run under the active [`TargetProfile`].
    pub fn is_available_in(&self, profile: TargetProfile) -> bool {
        matches!(
            (profile, self.target_mode),
            (TargetProfile::LiveHost, TargetMode::LiveHost | TargetMode::Dual)
                | (
                    TargetProfile::UsbForensics,
                    TargetMode::OfflineArtifact | TargetMode::Dual
                )
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn target_mode_availability_matrix_matches_profile_contract() {
        let live_only = GuapToolTargetMetadata {
            target_mode: TargetMode::LiveHost,
            requires_elevation_live: true,
            unavailable_reason_offline: Some("Physical RAM capture requires live kernel access.".to_string()),
            ..Default::default()
        };
        assert!(live_only.is_available_in(TargetProfile::LiveHost));
        assert!(!live_only.is_available_in(TargetProfile::UsbForensics));

        let offline_only = GuapToolTargetMetadata {
            target_mode: TargetMode::OfflineArtifact,
            offline_args: vec!["--file".to_string()],
            ..Default::default()
        };
        assert!(!offline_only.is_available_in(TargetProfile::LiveHost));
        assert!(offline_only.is_available_in(TargetProfile::UsbForensics));

        let dual = GuapToolTargetMetadata::default();
        assert_eq!(dual.target_mode, TargetMode::Dual);
        assert!(dual.is_available_in(TargetProfile::LiveHost));
        assert!(dual.is_available_in(TargetProfile::UsbForensics));
    }

    #[test]
    fn target_metadata_serde_roundtrip_and_kebab_case_enums() {
        let json = r#"{
            "target_mode": "offline-artifact",
            "is_mutating": false,
            "offline_args": ["--hive", "--system-root"],
            "supported_os": ["windows", "linux"],
            "requires_elevation_live": false,
            "unavailable_reason_offline": null
        }"#;
        let parsed: GuapToolTargetMetadata = serde_json::from_str(json).expect("deserialize target metadata");
        assert_eq!(parsed.target_mode, TargetMode::OfflineArtifact);
        assert_eq!(
            parsed.supported_os,
            vec![OperatingSystem::Windows, OperatingSystem::Linux]
        );
        assert_eq!(parsed.offline_args, vec!["--hive", "--system-root"]);
        assert!(parsed.is_available_in(TargetProfile::UsbForensics));
        assert!(!parsed.is_available_in(TargetProfile::LiveHost));

        let profile_json = serde_json::to_string(&TargetProfile::UsbForensics).expect("serialize profile");
        assert_eq!(profile_json, "\"usb-forensics\"");

        // Empty JSON object uses defaults cleanly for backwards-compatible metadata.json parsing
        let defaulted: GuapToolTargetMetadata = serde_json::from_str("{}").expect("default metadata");
        assert_eq!(defaulted, GuapToolTargetMetadata::default());
    }
}
