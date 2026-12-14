use configparser::ini::Ini;
use dirs::config_dir;
use std::net::Ipv6Addr;
use std::path::{Path, PathBuf};

const CFG_PATH: &str = "rock5/config.ini";
const MAIN_CFG: &str = "config";

pub const DEFAULT_HOST: &str = "0.0.0.0";
pub const DEFAULT_PORT: u16 = 1080;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    pub host: String,
    pub port: u16,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            host: DEFAULT_HOST.to_string(),
            port: DEFAULT_PORT,
        }
    }
}

impl Config {
    pub fn new(host: impl Into<String>, port: u16) -> Self {
        Self {
            host: host.into(),
            port,
        }
    }

    pub fn get_host_str(&self) -> String {
        let host = self.host.trim();
        if host.parse::<Ipv6Addr>().is_ok() {
            format!("[{host}]:{}", self.port)
        } else {
            format!("{host}:{}", self.port)
        }
    }

    pub fn from_ini_str(content: &str) -> Result<Self, String> {
        let mut config = Ini::new();
        let map = config
            .read(content.to_string())
            .map_err(|e| format!("failed to parse config: {e}"))?;

        let mut cfg = Self::default();

        if let Some(section) = map.get(MAIN_CFG) {
            if let Some(Some(pstr)) = section.get("port") {
                let trimmed = pstr.trim();
                if !trimmed.is_empty() {
                    cfg.port = trimmed
                        .parse::<u16>()
                        .map_err(|e| format!("invalid port in config: '{trimmed}' ({e})"))?;
                }
            }

            if let Some(Some(hstr)) = section.get("host") {
                let trimmed = hstr.trim();
                if !trimmed.is_empty() {
                    cfg.host = trimmed.to_string();
                }
            }
        }

        Ok(cfg)
    }

    pub fn from_path(path: &Path) -> Result<Self, String> {
        let content = std::fs::read_to_string(path)
            .map_err(|e| format!("failed to read config from {path:?}: {e}"))?;
        Self::from_ini_str(&content)
    }
}

pub fn default_config_path() -> PathBuf {
    config_dir().unwrap_or_default().join(CFG_PATH)
}

pub fn get_config() -> Config {
    let cfg_path = default_config_path();
    println!(" -> Trying to read config from {cfg_path:?}");

    if !cfg_path.exists() {
        println!(" -> Config file not found, using defaults");
        return Config::default();
    }

    match Config::from_path(&cfg_path) {
        Ok(cfg) => cfg,
        Err(e) => {
            eprintln!("invalid config: {e}, falling back to defaults");
            Config::default()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn default_config_values() {
        let cfg = Config::default();
        assert_eq!(cfg.host, "0.0.0.0");
        assert_eq!(cfg.port, 1080);
        assert_eq!(cfg.get_host_str(), "0.0.0.0:1080");
    }

    #[test]
    fn get_host_str_formats_ipv4_ipv6_and_hostname() {
        assert_eq!(
            Config::new("127.0.0.1", 8080).get_host_str(),
            "127.0.0.1:8080"
        );
        assert_eq!(
            Config::new("localhost", 1080).get_host_str(),
            "localhost:1080"
        );
        assert_eq!(Config::new("::1", 1080).get_host_str(), "[::1]:1080");
        assert_eq!(Config::new("::", 9050).get_host_str(), "[::]:9050");
        assert_eq!(Config::new("[::1]", 1080).get_host_str(), "[::1]:1080");
        assert_eq!(
            Config::new("  127.0.0.1  ", 1080).get_host_str(),
            "127.0.0.1:1080"
        );
    }

    #[test]
    fn from_ini_str_parses_host_and_port() {
        let ini = "[config]\nhost = 127.0.0.1\nport = 9050\n";
        let cfg = Config::from_ini_str(ini).unwrap();
        assert_eq!(cfg, Config::new("127.0.0.1", 9050));
    }

    #[test]
    fn from_ini_str_uses_defaults_for_missing_or_empty_fields() {
        assert_eq!(Config::from_ini_str("").unwrap(), Config::default());
        assert_eq!(
            Config::from_ini_str("[other]\nport = 1234\n").unwrap(),
            Config::default()
        );
        assert_eq!(
            Config::from_ini_str("[config]\nhost = \nport = \n").unwrap(),
            Config::default()
        );
        assert_eq!(
            Config::from_ini_str("[config]\nport = 1081\n").unwrap(),
            Config::new(DEFAULT_HOST, 1081)
        );
        assert_eq!(
            Config::from_ini_str("[config]\nhost = ::1\n").unwrap(),
            Config::new("::1", DEFAULT_PORT)
        );
    }

    #[test]
    fn from_ini_str_rejects_invalid_ports_with_clear_error() {
        for bad_port in ["abc", "-1", "70000", "65536"] {
            let ini = format!("[config]\nport = {bad_port}\n");
            let err = Config::from_ini_str(&ini).unwrap_err();
            assert!(
                err.contains(bad_port),
                "expected error '{err}' to mention invalid port '{bad_port}'"
            );
        }
    }

    #[test]
    fn from_path_reads_file_and_errors_when_missing() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!("rock5_test_cfg_{nanos}.ini"));

        let missing_err = Config::from_path(&path).unwrap_err();
        assert!(missing_err.contains("failed to read config"));

        std::fs::write(&path, "[config]\nhost = 127.0.0.1\nport = 1099\n").unwrap();
        let cfg = Config::from_path(&path).unwrap();
        let _ = std::fs::remove_file(&path);

        assert_eq!(cfg, Config::new("127.0.0.1", 1099));
    }
}
