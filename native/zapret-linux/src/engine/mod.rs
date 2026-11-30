mod lua;
mod output;

use self::{
    lua::{Action, Lua},
    output::Output,
};
use anyhow::{Context, Result, ensure};
use clap::Args;
use nfq::{Message, Queue, Verdict};
use serde::Serialize;
use std::{io::ErrorKind, path::PathBuf};
use tokio::io::unix::AsyncFd;
use zapret_wincompat::dataplane::{SplitPosition, TcpPacket};

const LOCAL_OUT: u8 = 3;
const MAX_SPLIT_POSITIONS: usize = 16;
const DEFAULT_SPLIT_POSITIONS: &str = "1,midsld";

#[derive(Args, Default)]
pub(super) struct EngineArgs {
    /// Очередь NFQUEUE в цепочке output.
    #[arg(long, required_unless_present = "dry_run")]
    qnum: Option<u16>,
    /// Загрузить собственный файл Lua с функцией обработки.
    #[arg(long, value_name = "FILE")]
    lua_init: Option<PathBuf>,
    /// Функция Lua. Для multisplit и multidisorder поддерживается :pos=1,midsld.
    #[arg(long, default_value = "multisplit", value_name = "FUNCTION")]
    lua_desync: String,
    /// Зарезервированный бит метки для повторно отправленных пакетов.
    #[arg(long, default_value = "0x20000000", value_parser = mark)]
    fwmark: u32,
    /// Загрузить и проверить Lua, не подключаясь к очереди.
    #[arg(long)]
    dry_run: bool,
}

fn mark(text: &str) -> std::result::Result<u32, String> {
    let number = match text.strip_prefix("0x") {
        Some(hex) => u32::from_str_radix(hex, 16),
        None => text.parse(),
    };
    number
        .ok()
        .filter(|value| value.is_power_of_two())
        .ok_or_else(|| "Метка должна содержать один установленный бит".into())
}

impl EngineArgs {
    pub(super) fn preview() -> Self {
        Self {
            lua_desync: "multisplit".into(),
            fwmark: 0x20000000,
            dry_run: true,
            ..Self::default()
        }
    }
}

struct Engine {
    script: Option<Lua>,
    positions: Vec<SplitPosition>,
    mark: u32,
    output: Output,
    stats: Stats,
}

#[derive(Default, Serialize)]
struct Stats {
    received: u64,
    lua_calls: u64,
    split_packets: u64,
    segments_sent: u64,
    modified: u64,
    dropped: u64,
    lua_errors: u64,
    send_errors: u64,
}

pub(super) async fn run(
    EngineArgs {
        qnum,
        lua_init,
        lua_desync,
        fwmark,
        dry_run,
    }: EngineArgs,
    json: bool,
) -> Result<()> {
    let (rule, positions) = lua_desync
        .split_once(":pos=")
        .unwrap_or((&lua_desync, DEFAULT_SPLIT_POSITIONS));
    let parsed = positions
        .split(',')
        .map(|text| {
            SplitPosition::parse(text)
                .with_context(|| format!("Недопустимая позиция разбиения: {text}"))
        })
        .take(MAX_SPLIT_POSITIONS + 1)
        .collect::<Result<Vec<_>>>()?;
    ensure!(
        parsed.len() <= MAX_SPLIT_POSITIONS,
        "Допустимо не более {MAX_SPLIT_POSITIONS} позиций"
    );
    let lua = Lua::load(lua_init.as_deref(), rule, positions.into())?;
    if dry_run {
        if json {
            super::encode(
                &serde_json::json!({"backend":"NFQUEUE","lua":"Luna Core","rule":rule,"ok":true}),
            )?;
        } else {
            println!(
                "Пакетный движок Rust · Linux NFQUEUE · Lua (Luna Core) · функция {rule} проверена"
            );
        }
        return Ok(());
    }
    let qnum = qnum.context("Укажите --qnum с номером очереди NFQUEUE")?;
    let mut queue = Queue::open().context("Не удалось открыть NETLINK_NETFILTER")?;
    queue
        .bind(qnum)
        .with_context(|| format!("Не удалось подключиться к NFQUEUE {qnum}"))?;
    queue
        .set_fail_open(qnum, true)
        .context("Не удалось включить пропуск пакетов при переполнении очереди")?;
    queue.set_nonblocking(true);
    // Queue owns one stable netlink descriptor. Its receive and verdict
    // methods never replace the descriptor registered with Tokio.
    let mut queue = unsafe { AsyncFd::register(queue)? };
    let mut engine = Engine {
        script: Some(lua),
        positions: parsed,
        mark: fwmark,
        output: Output::default(),
        stats: Stats::default(),
    };
    eprintln!("Пакетный движок Rust · NFQUEUE {qnum} · Lua {rule} · fwmark {fwmark:#x}");
    tokio::select! {
        biased;
        result = super::signal() => result?,
        result = engine.serve(&mut queue) => result?,
    }
    if json {
        super::encode(&engine.stats)?;
    } else {
        println!(
            "Пакетов: {}. Обработано Lua: {}. Разделено: {}. Изменено: {}. Отклонено: {}.",
            engine.stats.received,
            engine.stats.lua_calls,
            engine.stats.split_packets,
            engine.stats.modified,
            engine.stats.dropped
        );
    }
    Ok(())
}

impl Engine {
    async fn serve(&mut self, queue: &mut AsyncFd<Queue>) -> Result<()> {
        loop {
            let mut message = match queue.get_mut().recv() {
                Ok(message) => message,
                Err(error) if error.kind() == ErrorKind::WouldBlock => {
                    let mut ready = queue.readable_mut().await?;
                    match ready.try_io(|fd| fd.get_mut().recv()) {
                        Ok(Ok(message)) => message,
                        Ok(Err(error)) if error.kind() == ErrorKind::Interrupted => continue,
                        Ok(Err(error)) => return Err(error).context("Ошибка чтения NFQUEUE"),
                        Err(_) => continue,
                    }
                }
                Err(error) if error.kind() == ErrorKind::Interrupted => continue,
                Err(error) => return Err(error).context("Ошибка чтения NFQUEUE"),
            };
            self.stats.received += 1;
            message.set_verdict(Verdict::Accept);
            self.process(&mut message);
            queue
                .get_mut()
                .verdict(message)
                .context("Не удалось вернуть вердикт в NFQUEUE")?;
            if self.stats.received.is_multiple_of(64) {
                tokio::task::yield_now().await;
            }
        }
    }

    fn process(&mut self, message: &mut Message) {
        let mark = message.get_nfmark();
        let bytes = message.get_payload();
        if message.get_hook() != LOCAL_OUT
            || mark & self.mark != 0
            || message.get_original_len() != bytes.len()
            || message.is_seg_offloaded()
        {
            return;
        }
        let Some((script, packet)) = self.script.as_mut().zip(TcpPacket::parse(bytes)) else {
            return;
        };
        let kind = packet.payload_kind();
        self.stats.lua_calls += 1;
        let action = match script.apply(&packet, kind, mark) {
            Ok(action) => action,
            Err(error) => {
                self.stats.lua_errors += 1;
                eprintln!("{error:#}. Обработка Lua остановлена, включён пропуск пакетов.");
                self.script = None;
                return;
            }
        };
        match action {
            Action::Pass => {}
            Action::Drop => {
                message.set_verdict(Verdict::Drop);
                self.stats.dropped += 1;
            }
            Action::Replace(bytes) => {
                if let Some(packet) = packet.replace_payload(&bytes) {
                    message.set_payload(packet);
                    self.stats.modified += 1;
                }
            }
            Action::Split { reverse } => {
                let Some(mut parts) = packet.split(kind, &self.positions) else {
                    return;
                };
                if reverse {
                    parts.reverse();
                }
                match self.output.segments(
                    packet.destination(),
                    message.get_outdev(),
                    mark | self.mark,
                    &parts,
                ) {
                    Ok(()) => {
                        self.stats.split_packets += 1;
                        self.stats.segments_sent += parts.len() as u64;
                        message.set_verdict(Verdict::Drop);
                    }
                    Err(error) => {
                        if self.stats.send_errors == 0 {
                            eprintln!(
                                "Отправка сегментов не удалась: {error}. Исходный пакет пропущен."
                            );
                        }
                        self.stats.send_errors += 1;
                    }
                }
            }
        }
    }
}
