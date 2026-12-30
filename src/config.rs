use configparser::ini::Ini;
use dirs::config_dir;
use std::net::Ipv6Addr;
use std::path::{Path, PathBuf};

const CFG_PATH: &str = "rock5/config.ini";
const MAIN_CFG: &str = "config";

pub const DEFAULT_HOST: &str = "0.0.0.0";
pub const DEFAULT_PORT: u16 = 1080;
pub const DEFAULT_MAX_CONNECTIONS: usize = 1024;
pub const DEFAULT_HANDSHAKE_TIMEOUT_SECS: u64 = 30;
pub const DEFAULT_CONNECT_TIMEOUT_SECS: u64 = 30;
pub const DEFAULT_CONNECT_ATTEMPT_TIMEOUT_SECS: u64 = 10;
pub const DEFAULT_SHUTDOWN_DRAIN_TIMEOUT_SECS: u64 = 5;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    pub host: String,
    pub port: u16,
    pub username: Option<String>,
    pub password: Option<String>,
    pub max_connections: usize,
    pub handshake_timeout_secs: u64,
    pub connect_timeout_secs: u64,
    pub connect_attempt_timeout_secs: u64,
    pub shutdown_drain_timeout_secs: u64,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            host: DEFAULT_HOST.to_string(),
            port: DEFAULT_PORT,
            username: None,
            password: None,
            max_connections: DEFAULT_MAX_CONNECTIONS,
            handshake_timeout_secs: DEFAULT_HANDSHAKE_TIMEOUT_SECS,
            connect_timeout_secs: DEFAULT_CONNECT_TIMEOUT_SECS,
            connect_attempt_timeout_secs: DEFAULT_CONNECT_ATTEMPT_TIMEOUT_SECS,
            shutdown_drain_timeout_secs: DEFAULT_SHUTDOWN_DRAIN_TIMEOUT_SECS,
        }
    }
}

fn parse_positive_usize(
    section_val: Option<&Option<String>>,
    key: &str,
) -> Result<Option<usize>, String> {
    if let Some(Some(raw)) = section_val {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            let val = trimmed
                .parse::<usize>()
                .map_err(|e| format!("invalid {key} in config: '{trimmed}' ({e})"))?;
            if val == 0 {
                return Err(format!("invalid {key} in config: must be greater than 0"));
            }
            return Ok(Some(val));
        }
    }
    Ok(None)
}

fn parse_positive_u64(
    section_val: Option<&Option<String>>,
    key: &str,
) -> Result<Option<u64>, String> {
    if let Some(Some(raw)) = section_val {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            let val = trimmed
                .parse::<u64>()
                .map_err(|e| format!("invalid {key} in config: '{trimmed}' ({e})"))?;
            if val == 0 {
                return Err(format!("invalid {key} in config: must be greater than 0"));
            }
            return Ok(Some(val));
        }
    }
    Ok(None)
}

impl Config {
    pub fn new(host: impl Into<String>, port: u16) -> Self {
        Self {
            host: host.into(),
            port,
            ..Self::default()
        }
    }

    pub fn with_credentials(
        mut self,
        username: impl Into<String>,
        password: impl Into<String>,
    ) -> Self {
        self.username = Some(username.into());
        self.password = Some(password.into());
        self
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

            if let Some(Some(ustr)) = section.get("username") {
                let trimmed = ustr.trim();
                if !trimmed.is_empty() {
                    cfg.username = Some(trimmed.to_string());
                }
            }

            if let Some(Some(pwstr)) = section.get("password")
                && !pwstr.is_empty()
            {
                cfg.password = Some(pwstr.to_string());
            }

            if let Some(val) =
                parse_positive_usize(section.get("max_connections"), "max_connections")?
            {
                cfg.max_connections = val;
            }
            if let Some(val) = parse_positive_u64(
                section.get("handshake_timeout_secs"),
                "handshake_timeout_secs",
            )? {
                cfg.handshake_timeout_secs = val;
            }
            if let Some(val) =
                parse_positive_u64(section.get("connect_timeout_secs"), "connect_timeout_secs")?
            {
                cfg.connect_timeout_secs = val;
            }
            if let Some(val) = parse_positive_u64(
                section.get("connect_attempt_timeout_secs"),
                "connect_attempt_timeout_secs",
            )? {
                cfg.connect_attempt_timeout_secs = val;
            }
            if let Some(val) = parse_positive_u64(
                section.get("shutdown_drain_timeout_secs"),
                "shutdown_drain_timeout_secs",
            )? {
                cfg.shutdown_drain_timeout_secs = val;
            }
        }

        match (&cfg.username, &cfg.password) {
            (Some(_), None) | (None, Some(_)) => {
                return Err(
                    "both 'username' and 'password' must be set in config to enable authentication"
                        .to_string(),
                );
            }
            (Some(u), Some(p)) => {
                if u.len() > u8::MAX as usize {
                    return Err("username exceeds maximum RFC 1929 length of 255 bytes".to_string());
                }
                if p.len() > u8::MAX as usize {
                    return Err("password exceeds maximum RFC 1929 length of 255 bytes".to_string());
                }
            }
            (None, None) => {}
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

pub fn get_config() -> Result<Config, String> {
    let cfg_path = default_config_path();
    println!(" -> Trying to read config from {cfg_path:?}");

    if !cfg_path.exists() {
        println!(" -> Config file not found, using defaults");
        return Ok(Config::default());
    }

    Config::from_path(&cfg_path)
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

    #[test]
    fn from_ini_str_parses_credentials() {
        let ini = "[config]\nhost = 127.0.0.1\nport = 1080\nusername = alice\npassword = secret\n";
        let cfg = Config::from_ini_str(ini).unwrap();
        assert_eq!(
            cfg,
            Config::new("127.0.0.1", 1080).with_credentials("alice", "secret")
        );
    }

    #[test]
    fn from_ini_str_rejects_partial_credentials() {
        let err_user_only = Config::from_ini_str("[config]\nusername = alice\n").unwrap_err();
        assert!(err_user_only.contains("username"));
        assert!(err_user_only.contains("password"));

        let err_pass_only = Config::from_ini_str("[config]\npassword = secret\n").unwrap_err();
        assert!(err_pass_only.contains("username"));
        assert!(err_pass_only.contains("password"));
    }

    #[test]
    fn from_ini_str_rejects_overlong_credentials() {
        let long_val = "a".repeat(256);
        let ini_user = format!("[config]\nusername = {long_val}\npassword = ok\n");
        let err = Config::from_ini_str(&ini_user).unwrap_err();
        assert!(err.contains("255"));

        let ini_pass = format!("[config]\nusername = ok\npassword = {long_val}\n");
        let err = Config::from_ini_str(&ini_pass).unwrap_err();
        assert!(err.contains("255"));
    }

    #[test]
    fn from_ini_str_parses_limits_and_timeouts() {
        let ini = "[config]\n\
            max_connections = 256\n\
            handshake_timeout_secs = 15\n\
            connect_timeout_secs = 20\n\
            connect_attempt_timeout_secs = 5\n\
            shutdown_drain_timeout_secs = 3\n";
        let cfg = Config::from_ini_str(ini).unwrap();
        assert_eq!(cfg.max_connections, 256);
        assert_eq!(cfg.handshake_timeout_secs, 15);
        assert_eq!(cfg.connect_timeout_secs, 20);
        assert_eq!(cfg.connect_attempt_timeout_secs, 5);
        assert_eq!(cfg.shutdown_drain_timeout_secs, 3);
    }

    #[test]
    fn from_ini_str_rejects_zero_or_invalid_limits_and_timeouts() {
        for key in [
            "max_connections",
            "handshake_timeout_secs",
            "connect_timeout_secs",
            "connect_attempt_timeout_secs",
            "shutdown_drain_timeout_secs",
        ] {
            for bad in ["0", "-1", "abc"] {
                let ini = format!("[config]\n{key} = {bad}\n");
                let err = Config::from_ini_str(&ini).unwrap_err();
                assert!(
                    err.contains(key),
                    "expected error '{err}' to mention '{key}' for value '{bad}'"
                );
            }
        }
    }
}
