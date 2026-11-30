use anyhow::{Context, Result, ensure};
use clap::ValueEnum;
use serde::{Deserialize, Serialize};
use std::{
    env, fs,
    io::Write,
    net::SocketAddr,
    path::{Path, PathBuf},
};

const CONFIG_LIMIT: u64 = 64 * 1024;
pub(crate) const CONFIG_NAME: &str = "config.json";
pub(crate) const TELEGRAM_NAME: &str = "telegram.json";

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ValueEnum)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum Profile {
    Direct,
    TlsRecords,
}

impl Profile {
    pub fn name(self) -> &'static str {
        match self {
            Self::Direct => "direct",
            Self::TlsRecords => "tls-records",
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct Settings {
    pub listen: SocketAddr,
    pub profile: Profile,
    pub domains: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub upstream: Option<SocketAddr>,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            listen: "127.0.0.1:1080".parse().expect("loopback address"),
            profile: Profile::TlsRecords,
            domains: [
                "discord.com",
                "discord.gg",
                "discordapp.com",
                "discordapp.net",
                "googlevideo.com",
                "youtu.be",
                "youtube.com",
                "youtubei.googleapis.com",
                "ytimg.com",
            ]
            .into_iter()
            .map(str::to_owned)
            .collect(),
            upstream: None,
        }
    }
}

impl Settings {
    pub fn load(directory: &Path) -> Result<Self> {
        let path = directory.join(CONFIG_NAME);
        let settings = if path.try_exists()? {
            read_json(&path)?
        } else {
            Self::default()
        };
        settings.validate()
    }

    pub fn validate(mut self) -> Result<Self> {
        ensure!(
            self.listen.ip().is_loopback() && self.listen.port() > 0,
            "SOCKS5 должен слушать адрес loopback и ненулевой порт"
        );
        if let Some(upstream) = self.upstream {
            ensure!(
                upstream.ip().is_loopback() && upstream.port() > 0 && upstream != self.listen,
                "Следующий SOCKS5 должен быть другим адресом loopback с ненулевым портом"
            );
        }
        ensure!(self.domains.len() <= 512, "Слишком много доменов");
        for domain in &mut self.domains {
            *domain = zapret_core::normalize_domain(domain)?;
        }
        self.domains.sort_unstable();
        self.domains.dedup();
        Ok(self)
    }

    pub fn applies_to(&self, domain: &str, port: u16) -> bool {
        self.profile == Profile::TlsRecords
            && port == 443
            && self.domains.iter().any(|rule| {
                domain == rule
                    || domain
                        .strip_suffix(rule)
                        .is_some_and(|prefix| prefix.ends_with('.'))
            })
    }
}

pub(crate) fn directory(explicit: Option<PathBuf>) -> Result<PathBuf> {
    if let Some(path) = explicit {
        return Ok(path);
    }
    if let Some(path) = env::var_os("XDG_CONFIG_HOME").map(PathBuf::from)
        && path.is_absolute()
    {
        return Ok(path.join("zapret-rust"));
    }
    let home = env::var_os("HOME").map(PathBuf::from).or_else(|| {
        if cfg!(windows) {
            env::var_os("USERPROFILE").map(PathBuf::from)
        } else {
            None
        }
    });
    Ok(home
        .filter(|path| path.is_absolute())
        .context("Укажите --config-dir или настройте домашний каталог")?
        .join(".config/zapret-rust"))
}

pub(crate) fn read_json<T: serde::de::DeserializeOwned>(file: &Path) -> Result<T> {
    let bytes = zapret_core::read_bounded(file, CONFIG_LIMIT)?;
    serde_json::from_slice(&bytes)
        .with_context(|| format!("Некорректный JSON в {}", file.display()))
}

/// Initial setup never replaces a previously installed configuration.
pub(crate) fn write_new_json(path: &Path, value: &impl Serialize) -> Result<()> {
    let parent = path
        .parent()
        .context("У файла нет родительского каталога")?;
    fs::create_dir_all(parent)?;
    let mut staging = tempfile::NamedTempFile::new_in(parent)?;
    serde_json::to_writer_pretty(&mut staging, value)?;
    staging.write_all(b"\n")?;
    staging.as_file().sync_all()?;
    staging
        .persist_noclobber(path)
        .with_context(|| format!("Не удалось создать {}", path.display()))?;
    #[cfg(unix)]
    fs::File::open(parent)?.sync_all()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_domains_at_label_boundaries_and_only_https_port() {
        let settings = Settings::default().validate().unwrap();
        assert!(settings.applies_to("video.youtube.com", 443));
        assert!(!settings.applies_to("another-youtube.com", 443));
        assert!(!settings.applies_to("youtube.com.other.test", 443));
        assert!(!settings.applies_to("youtube.com", 80));
    }

    #[test]
    fn config_creation_keeps_an_existing_file() {
        let temp = tempfile::tempdir().unwrap();
        let file = temp.path().join(CONFIG_NAME);
        write_new_json(&file, &Settings::default()).unwrap();
        let before = fs::read(&file).unwrap();
        assert!(write_new_json(&file, &false).is_err());
        assert_eq!(fs::read(file).unwrap(), before);
    }
}
