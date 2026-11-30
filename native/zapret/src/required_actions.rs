use crate::runtime_file;
use anyhow::{Context, Result, ensure};
use clap::ValueEnum;
use serde::{Deserialize, Serialize};
use std::{collections::BTreeSet, path::Path};
use zapret_core::read_bounded;

pub(crate) const PREFERENCES: &str = "required-actions.json";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, ValueEnum)]
#[serde(rename_all = "kebab-case")]
pub enum RequiredAction {
    DiscordMedia,
    DiscordVoice,
    NbaContent,
    NbaCity,
    NbaMatch,
    YoutubePlayback,
    TelegramFile,
    TelegramMessage,
}

impl RequiredAction {
    pub(crate) const ALL: [Self; 8] = [
        Self::DiscordMedia,
        Self::DiscordVoice,
        Self::NbaContent,
        Self::NbaCity,
        Self::NbaMatch,
        Self::YoutubePlayback,
        Self::TelegramFile,
        Self::TelegramMessage,
    ];

    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::DiscordMedia => "Discord — контрольное вложение",
            Self::DiscordVoice => "Discord — двусторонний звук",
            Self::NbaContent => "NBA 2K — файл магазина",
            Self::NbaCity => "NBA 2K — вход в City",
            Self::NbaMatch => "NBA 2K — матч",
            Self::YoutubePlayback => "YouTube — воспроизведение",
            Self::TelegramFile => "Telegram — контрольный файл",
            Self::TelegramMessage => "Telegram — подтверждение сообщения",
        }
    }

    pub(crate) fn manual(self) -> bool {
        matches!(
            self,
            Self::DiscordVoice | Self::NbaCity | Self::NbaMatch | Self::TelegramMessage
        )
    }
}

#[derive(Serialize, Deserialize)]
struct Preferences {
    schema: u32,
    actions: BTreeSet<RequiredAction>,
}

pub(crate) fn required(root: &Path) -> Result<BTreeSet<RequiredAction>> {
    let path = runtime_file(root, PREFERENCES)?;
    if !path.try_exists()? {
        return Ok(BTreeSet::new());
    }
    let data: Preferences = serde_json::from_slice(&read_bounded(&path, 4096)?)
        .context("Проверьте список обязательных действий")?;
    ensure!(
        data.schema == 1,
        "Неизвестная версия списка обязательных действий"
    );
    Ok(data.actions)
}
