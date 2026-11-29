use crate::error::{Result, ZenoError};
use crate::speedtest::{DEFAULT_SPEED_TEST_HOST, SpeedTestResult};
use crate::strategy::{BypassPreset, DecoyMethod, SplitPosition, Strategy};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

/// Maximum config file size (64 KB) to prevent memory exhaustion from untrusted files.
pub const MAX_CONFIG_BYTES: u64 = 64 * 1024;
/// Maximum number of monitored test sites.
pub const MAX_TEST_SITES: usize = 20;
/// Maximum RFC 1123 hostname length.
pub const MAX_HOSTNAME_LEN: usize = 253;

/// UI theme preference.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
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

fn default_true() -> bool {
    true
}

fn deserialize_bool_default_true<'de, D>(deserializer: D) -> std::result::Result<bool, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let val = toml::Value::deserialize(deserializer)?;
    Ok(val.as_bool().unwrap_or(true))
}

fn default_speed_host() -> String {
    DEFAULT_SPEED_TEST_HOST.to_owned()
}

/// Top-level Zeno configuration persisted as TOML.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ZenoConfig {
    pub strategy: Strategy,
    #[serde(default = "default_true")]
    pub strategy_auto: bool,
    pub sites: Vec<String>,
    pub check_interval_secs: u64,
    pub autostart: bool,
    #[serde(default)]
    pub auto_enable_on_launch: bool,
    pub start_minimized: bool,
    #[serde(
        default = "default_true",
        deserialize_with = "deserialize_bool_default_true"
    )]
    pub close_to_tray: bool,
    #[serde(default = "default_true")]
    pub show_tray_notice: bool,
    #[serde(default)]
    pub tray_notice_shown: bool,
    pub theme: Theme,
    pub install_mode: InstallMode,
    #[serde(default = "default_speed_host")]
    pub speed_test_host: String,
    #[serde(default)]
    pub last_speed_test: Option<SpeedTestResult>,
}

impl Default for ZenoConfig {
    fn default() -> Self {
        Self {
            strategy: Strategy::default(),
            strategy_auto: true,
            sites: vec![
                "steampowered.com".to_owned(),
                "reddit.com".to_owned(),
                "instagram.com".to_owned(),
            ],
            check_interval_secs: 90,
            autostart: false,
            auto_enable_on_launch: false,
            start_minimized: false,
            close_to_tray: true,
            show_tray_notice: true,
            tray_notice_shown: false,
            theme: Theme::System,
            install_mode: InstallMode::Portable,
            speed_test_host: DEFAULT_SPEED_TEST_HOST.to_owned(),
            last_speed_test: None,
        }
    }
}

/// Validate and normalize an RFC 1123 hostname.
/// Rejects schemes (`http://`), paths (`/`), wildcards (`*`), ports (`:`), whitespace,
/// and lengths > 253.
pub fn validate_hostname(input: &str) -> Result<String> {
    let trimmed = input.trim().to_ascii_lowercase();
    if trimmed.is_empty() || trimmed.len() > MAX_HOSTNAME_LEN {
        return Err(ZenoError::Config("Hostname length invalid".into()));
    }
    if trimmed.contains("://")
        || trimmed.contains('/')
        || trimmed.contains('*')
        || trimmed.contains(':')
        || trimmed.contains(' ')
    {
        return Err(ZenoError::Config(
            "Enter a plain hostname without scheme, path, port, or wildcards".into(),
        ));
    }

    let labels: Vec<&str> = trimmed.split('.').collect();
    if labels.len() < 2 {
        return Err(ZenoError::Config(
            "Hostname must include a domain suffix".into(),
        ));
    }

    for label in &labels {
        if label.is_empty() || label.len() > 63 {
            return Err(ZenoError::Config("Invalid hostname label length".into()));
        }
        let bytes = label.as_bytes();
        if !bytes[0].is_ascii_alphanumeric() || !bytes[bytes.len() - 1].is_ascii_alphanumeric() {
            return Err(ZenoError::Config(
                "Hostname labels must start and end with alphanumeric characters".into(),
            ));
        }
        if !bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
        {
            return Err(ZenoError::Config(
                "Hostname contains invalid characters".into(),
            ));
        }
    }

    // TLD must be at least 2 alphabetic characters
    let tld = labels[labels.len() - 1];
    if tld.len() < 2 || !tld.bytes().all(|b| b.is_ascii_alphabetic()) {
        return Err(ZenoError::Config("Invalid top-level domain".into()));
    }

    Ok(trimmed)
}

impl ZenoConfig {
    /// Normalize and clamp all loaded fields to safe bounds.
    pub fn normalize(&mut self) {
        self.check_interval_secs = match self.check_interval_secs {
            0..=45 => 30,
            46..=150 => 90,
            _ => 300,
        };

        let mut clean_sites = Vec::new();
        for site in &self.sites {
            if let Ok(valid) = validate_hostname(site)
                && !clean_sites.contains(&valid)
            {
                clean_sites.push(valid);
                if clean_sites.len() >= MAX_TEST_SITES {
                    break;
                }
            }
        }
        self.sites = clean_sites;

        if validate_hostname(&self.strategy.decoy_sni).is_err() {
            self.strategy.decoy_sni = "www.google.com".to_owned();
        }
        if let DecoyMethod::LowTtl(ref mut ttl) = self.strategy.decoy_method {
            *ttl = (*ttl).clamp(1, 12);
        }
        if let BypassPreset::PassiveLowTtl(ref mut ttl) = self.strategy.preset {
            *ttl = (*ttl).clamp(1, 12);
        }
        if let SplitPosition::Offset(ref mut off) = self.strategy.split_position {
            *off = (*off).clamp(1, 64);
        }
        if let Some(p) = self.strategy.gaming_port
            && !crate::strategy::ALLOWED_GAMING_PORTS.contains(&p)
        {
            self.strategy.gaming_port = None;
        }
        if validate_hostname(&self.speed_test_host).is_err() {
            self.speed_test_host = DEFAULT_SPEED_TEST_HOST.to_owned();
        }
        // Autostart is only permitted in Installed mode
        if matches!(self.install_mode, InstallMode::Portable) {
            self.autostart = false;
        }
    }

    /// Load configuration from `path`.
    /// If missing, creates and saves the default.
    /// If oversized or corrupt, renames the bad file to `.corrupt` and falls back to defaults.
    pub fn load(path: &Path) -> Result<Self> {
        if !path.exists() {
            let cfg = Self::default();
            cfg.save(path)?;
            return Ok(cfg);
        }

        let meta = fs::metadata(path)?;
        if meta.len() > MAX_CONFIG_BYTES {
            Self::quarantine_corrupt(path);
            let cfg = Self::default();
            cfg.save(path)?;
            return Ok(cfg);
        }

        let raw = match fs::read_to_string(path) {
            Ok(s) => s,
            Err(_) => {
                Self::quarantine_corrupt(path);
                let cfg = Self::default();
                cfg.save(path)?;
                return Ok(cfg);
            }
        };

        match toml::from_str::<Self>(&raw) {
            Ok(mut cfg) => {
                cfg.normalize();
                Ok(cfg)
            }
            Err(_) => {
                Self::quarantine_corrupt(path);
                let cfg = Self::default();
                cfg.save(path)?;
                Ok(cfg)
            }
        }
    }

    fn quarantine_corrupt(path: &Path) {
        let mut corrupt_path = path.to_path_buf();
        corrupt_path.set_extension("toml.corrupt");
        let _ = fs::rename(path, corrupt_path);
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
    /// Portable writes only to `Zeno-data` beside the exe; Installed uses `%LOCALAPPDATA%\Zeno`.
    pub fn data_dir(&self) -> PathBuf {
        match &self.install_mode {
            InstallMode::Portable => {
                let exe_dir = std::env::current_exe()
                    .ok()
                    .and_then(|p| p.parent().map(Path::to_path_buf))
                    .unwrap_or_else(|| PathBuf::from("."));
                exe_dir.join("Zeno-data")
            }
            InstallMode::Installed { .. } => std::env::var_os("LOCALAPPDATA")
                .map(|p| PathBuf::from(p).join("Zeno"))
                .unwrap_or_else(|| PathBuf::from("Zeno-data")),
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
        assert_eq!(
            cfg.sites,
            vec!["steampowered.com", "reddit.com", "instagram.com"]
        );
    }

    #[test]
    fn validate_hostname_strict_rfc1123() {
        assert_eq!(
            validate_hostname("  Store.SteamPowered.com ").unwrap(),
            "store.steampowered.com"
        );
        assert!(validate_hostname("https://reddit.com").is_err());
        assert!(validate_hostname("reddit.com/r/rust").is_err());
        assert!(validate_hostname("*.reddit.com").is_err());
        assert!(validate_hostname("reddit.com:443").is_err());
        assert!(validate_hostname("localhost").is_err());
        assert!(validate_hostname(&"a".repeat(254)).is_err());
    }

    #[test]
    fn corrupt_config_is_quarantined_and_recovered() {
        let dir = std::env::temp_dir().join("zeno_cfg_corrupt_test");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("config.toml");
        fs::write(&path, "not valid toml = [[[").unwrap();

        let loaded = ZenoConfig::load(&path).expect("recover corrupt config");
        assert_eq!(loaded, ZenoConfig::default());
        assert!(dir.join("config.toml.corrupt").exists());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn save_and_load_roundtrip() {
        let dir = std::env::temp_dir().join("zeno_cfg_test");
        let _ = fs::remove_dir_all(&dir);
        let path = dir.join("config.toml");

        let cfg = ZenoConfig {
            check_interval_secs: 30,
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

    #[test]
    fn missing_or_invalid_close_to_tray_defaults_true() {
        let dir = std::env::temp_dir().join("zeno_cfg_tray_default_test");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("config.toml");

        let mut base = toml::to_string_pretty(&ZenoConfig::default()).unwrap();
        base = base.replace("close_to_tray = true", "close_to_tray = \"invalid\"");
        fs::write(&path, &base).unwrap();
        let loaded_invalid = ZenoConfig::load(&path).expect("load invalid close_to_tray");
        assert!(loaded_invalid.close_to_tray);

        let missing_line: String = base
            .lines()
            .filter(|l| !l.starts_with("close_to_tray"))
            .collect::<Vec<_>>()
            .join("\n");
        fs::write(&path, missing_line).unwrap();
        let loaded_missing = ZenoConfig::load(&path).expect("load missing close_to_tray");
        assert!(loaded_missing.close_to_tray);

        let _ = fs::remove_dir_all(&dir);
    }
}
