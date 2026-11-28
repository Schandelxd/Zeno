use crate::error::{Result, ZenoError};
use crate::strategy::Strategy;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

/// UI theme preference.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum Theme {
    System,
    Dark,
    Light,
}

/// Application installation mode.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum InstallMode {
    Portable,
    Installed { path: String },
}

/// Top-level Zeno configuration persisted as TOML.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ZenoConfig {
    pub strategy: Strategy,
    pub sites: Vec<String>,
    pub check_interval_secs: u64,
    pub autostart: bool,
    pub start_minimized: bool,
    pub theme: Theme,
    pub install_mode: InstallMode,
}

impl Default for ZenoConfig {
    fn default() -> Self {
        Self {
            strategy: Strategy::default(),
            sites: vec![
                "store.steampowered.com".to_owned(),
                "www.gog.com".to_owned(),
                "www.epicgames.com".to_owned(),
                "store.epicgames.com".to_owned(),
            ],
            check_interval_secs: 90,
            autostart: false,
            start_minimized: false,
            theme: Theme::Dark,
            install_mode: InstallMode::Portable,
        }
    }
}

impl ZenoConfig {
    /// Load configuration from `path`, or create and save the default if missing.
    pub fn load(path: &Path) -> Result<Self> {
        if !path.exists() {
            let cfg = Self::default();
            cfg.save(path)?;
            return Ok(cfg);
        }
        let raw = fs::read_to_string(path)?;
        toml::from_str(&raw).map_err(|e| ZenoError::Config(format!("Invalid TOML config: {e}")))
    }

    /// Save configuration to `path` as human-readable TOML.
    pub fn save(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        let serialized = toml::to_string_pretty(self)
            .map_err(|e| ZenoError::Config(format!("Failed to serialize config: {e}")))?;
        fs::write(path, serialized)?;
        Ok(())
    }

    /// Resolve the data directory for config and logs based on `install_mode`.
    pub fn data_dir(&self) -> PathBuf {
        match &self.install_mode {
            InstallMode::Portable => {
                let exe_dir = std::env::current_exe()
                    .ok()
                    .and_then(|p| p.parent().map(Path::to_path_buf))
                    .unwrap_or_else(|| PathBuf::from("."));
                exe_dir.join("Zeno-data")
            }
            InstallMode::Installed { path } => PathBuf::from(path),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_config_has_expected_sites_and_interval() {
        let cfg = ZenoConfig::default();
        assert_eq!(cfg.check_interval_secs, 90);
        assert!(cfg.sites.contains(&"store.steampowered.com".to_owned()));
        assert!(cfg.sites.contains(&"www.gog.com".to_owned()));
    }

    #[test]
    fn save_and_load_roundtrip() {
        let dir = std::env::temp_dir().join("zeno_cfg_test");
        let _ = fs::remove_dir_all(&dir);
        let path = dir.join("config.toml");

        let cfg = ZenoConfig {
            check_interval_secs: 45,
            autostart: true,
            ..Default::default()
        };
        cfg.save(&path).expect("save config");

        let loaded = ZenoConfig::load(&path).expect("load config");
        assert_eq!(cfg, loaded);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn load_missing_creates_default() {
        let dir = std::env::temp_dir().join("zeno_cfg_missing_test");
        let _ = fs::remove_dir_all(&dir);
        let path = dir.join("config.toml");

        let loaded = ZenoConfig::load(&path).expect("load missing");
        assert_eq!(loaded, ZenoConfig::default());
        assert!(path.exists());

        let _ = fs::remove_dir_all(&dir);
    }
}
