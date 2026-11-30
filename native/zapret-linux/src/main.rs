mod check;
mod config;
#[cfg(target_os = "linux")]
mod engine;
mod proxy;
mod tls;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use config::{Profile, Settings};
use serde::Serialize;
use serde_json::{Value, json};
use std::{
    future::Future,
    io::{self, IsTerminal, Write},
    net::SocketAddr,
    path::{Path, PathBuf},
    process::ExitCode,
    sync::Arc,
    time::Duration,
};
use tokio::{net::TcpListener, time::timeout};

#[derive(Parser)]
#[command(
    name = "zapret-rust",
    version = zapret_core::PACKAGE_VERSION,
    about = "Пакетный движок Linux NFQUEUE с Lua, SOCKS5 и мост Telegram"
)]
struct Cli {
    /// Каталог с config.json и telegram.json.
    #[arg(long, global = true)]
    config_dir: Option<PathBuf>,
    /// Выводить результаты проверок как JSON.
    #[arg(long, global = true)]
    json: bool,
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    /// Открыть консольное меню.
    Menu,
    /// Запустить пакетный движок Rust с Lua на Linux NFQUEUE.
    #[cfg(target_os = "linux")]
    Engine(engine::EngineArgs),
    /// Запустить локальный SOCKS5.
    Start {
        /// Адрес loopback и порт для этого запуска.
        #[arg(long)]
        listen: Option<SocketAddr>,
        /// Передавать подключения через существующий локальный SOCKS5.
        #[arg(long)]
        upstream: Option<SocketAddr>,
        /// Выбрать профиль на этот запуск.
        #[arg(long, conflicts_with = "auto")]
        profile: Option<Profile>,
        /// Сравнить профили на стандартных HTTPS-целях перед запуском.
        #[arg(long)]
        auto: bool,
    },
    /// Проверить локальный слушатель и показать сохранённые настройки.
    Status,
    /// Сравнить два профиля на HTTPS в обоих порядках.
    Test {
        /// HTTPS URL цели. Флаг можно указать несколько раз.
        #[arg(long = "target")]
        targets: Vec<String>,
        /// HTTPS URL контроля. Укажите два разных сервера.
        #[arg(long = "control")]
        controls: Vec<String>,
        /// Проверить маршрут через существующий локальный SOCKS5.
        #[arg(long)]
        upstream: Option<SocketAddr>,
    },
    /// Создать настройки SOCKS5, если файла ещё нет.
    Init,
    /// Настроить и запустить локальный мост MTProto.
    Telegram {
        #[command(subcommand)]
        command: Telegram,
    },
}

#[derive(Subcommand)]
enum Telegram {
    /// Сохранить новый секрет и локальный порт.
    Init {
        #[arg(long, default_value_t = 1443)]
        port: u16,
    },
    /// Запустить мост в текущем терминале.
    Start,
    /// Проверить ответ Telegram через запущенный мост.
    Check,
    /// Вывести ссылку подключения для Telegram Desktop.
    Link,
}

fn encode(value: &impl Serialize) -> Result<()> {
    let mut output = io::stdout().lock();
    serde_json::to_writer_pretty(&mut output, value)?;
    writeln!(output)?;
    Ok(())
}

async fn signal() -> Result<()> {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut terminate = signal(SignalKind::terminate())?;
        tokio::select! {
            result = tokio::signal::ctrl_c() => result?,
            _ = terminate.recv() => {}
        }
    }
    #[cfg(not(unix))]
    tokio::signal::ctrl_c().await?;
    Ok(())
}

async fn until_signal(service: impl Future<Output = Result<()>>) -> Result<()> {
    tokio::select! {
        result = service => result,
        result = signal() => result,
    }
}

async fn start(settings: Settings) -> Result<()> {
    let listener = TcpListener::bind(settings.listen)
        .await
        .with_context(|| format!("Не удалось открыть SOCKS5 на {}", settings.listen))?;
    println!(
        "SOCKS5 с разрешением имён через прокси · {} · {}",
        listener.local_addr()?,
        settings.profile.name(),
    );
    if let Some(upstream) = settings.upstream {
        println!("Маршрут через SOCKS5 {upstream}.");
    }
    until_signal(proxy::serve(listener, Arc::new(settings))).await
}

async fn status(settings: Settings, json_output: bool) -> Result<()> {
    let responding = matches!(
        timeout(Duration::from_secs(1), proxy::greet(settings.listen)).await,
        Ok(Ok(_))
    );
    if json_output {
        encode(
            &json!({"listen": settings.listen, "configured_profile": settings.profile,
            "configured_upstream": settings.upstream, "socks5_responding": responding}),
        )
    } else {
        println!(
            "{} · SOCKS5 {} · профиль в настройках {}",
            settings.listen,
            if responding {
                "отвечает"
            } else {
                "недоступен"
            },
            settings.profile.name()
        );
        Ok(())
    }
}

async fn compare(
    settings: &Settings,
    targets: Vec<String>,
    controls: Vec<String>,
) -> Result<check::Comparison> {
    let defaults = |values: Vec<String>, fallback: &[&str]| {
        if values.is_empty() {
            fallback.iter().map(|value| (*value).into()).collect()
        } else {
            values
        }
    };
    let targets = defaults(
        targets,
        &["https://www.youtube.com/", "https://discord.com/"],
    );
    let controls = defaults(
        controls,
        &["https://example.com/", "https://www.kernel.org/"],
    );
    check::compare(settings, &targets, &controls).await
}

fn print_comparison(report: &check::Comparison, json_output: bool) -> Result<()> {
    if json_output {
        encode(report)
    } else {
        report.print();
        Ok(())
    }
}

async fn telegram(directory: &Path, command: Telegram) -> Result<()> {
    let path = directory.join(config::TELEGRAM_NAME);
    if let Telegram::Init { port } = command {
        let mut bytes = [0u8; 16];
        getrandom::fill(&mut bytes)
            .map_err(|error| anyhow::anyhow!("Не удалось создать секрет: {error}"))?;
        let secret: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
        let value = json!({"host":"127.0.0.1","port":port,"secret":secret});
        telegram_core::Config::from_value(&value)?;
        config::write_new_json(&path, &value)?;
        println!("Настройки моста созданы в {}.", path.display());
        return Ok(());
    }
    let raw: Value = config::read_json(&path).context("Сначала выполните telegram init")?;
    let config = telegram_core::Config::from_value(&raw)?;
    let listen = config.listener_addr();
    match command {
        Telegram::Start => {
            let listener = TcpListener::bind(listen)
                .await
                .with_context(|| format!("Не удалось открыть мост на {listen}"))?;
            println!("Мост Telegram слушает {listen}.");
            until_signal(telegram_core::serve(config, listener)).await
        }
        Telegram::Check => {
            let report =
                tokio::task::spawn_blocking(move || telegram_core::check_media(config)).await??;
            encode(&report)
        }
        Telegram::Link => {
            let mut link = url::Url::parse("tg://proxy")?;
            link.query_pairs_mut()
                .append_pair("server", &listen.ip().to_string())
                .append_pair("port", &listen.port().to_string())
                .append_pair(
                    "secret",
                    raw["secret"].as_str().context("Не найден секрет")?,
                );
            println!("{link}");
            Ok(())
        }
        Telegram::Init { .. } => unreachable!("handled before reading config"),
    }
}

async fn menu(directory: &Path) -> Result<()> {
    println!("zapret-rust {} · Linux", zapret_core::PACKAGE_VERSION);
    loop {
        println!(
            "\n1  Запустить SOCKS5\n2  Проверить HTTPS и сравнить профили\n\
             3  Запустить мост Telegram\n4  Проверить локальный SOCKS5"
        );
        #[cfg(target_os = "linux")]
        println!("5  Проверить пакетный движок NFQUEUE и Lua");
        println!("0  Выход");
        print!("Выбор > ");
        io::stdout().flush()?;
        let mut line = String::new();
        if io::stdin().read_line(&mut line)? == 0 {
            return Ok(());
        }
        let result = match line.trim() {
            "1" => return start(Settings::load(directory)?).await,
            "2" => compare(&Settings::load(directory)?, vec![], vec![])
                .await
                .and_then(|report| print_comparison(&report, false)),
            "3" => return telegram(directory, Telegram::Start).await,
            "4" => status(Settings::load(directory)?, false).await,
            #[cfg(target_os = "linux")]
            "5" => engine::run(engine::EngineArgs::preview(), false).await,
            "0" => return Ok(()),
            _ => continue,
        };
        if let Err(error) = result {
            eprintln!("{error:#}");
        }
    }
}

async fn run(cli: Cli) -> Result<()> {
    let directory = config::directory(cli.config_dir)?;
    match cli.command {
        #[cfg(target_os = "linux")]
        Some(Command::Engine(args)) => engine::run(args, cli.json).await,
        Some(Command::Start {
            listen,
            upstream,
            profile,
            auto,
        }) => {
            let mut settings = Settings::load(&directory)?;
            settings.listen = listen.unwrap_or(settings.listen);
            settings.upstream = upstream.or(settings.upstream);
            settings.profile = profile.unwrap_or(settings.profile);
            let mut settings = settings.validate()?;
            if auto {
                let report = compare(&settings, vec![], vec![]).await?;
                print_comparison(&report, cli.json)?;
                settings.profile = report.recommended.unwrap_or(settings.profile);
            }
            start(settings).await
        }
        Some(Command::Test {
            targets,
            controls,
            upstream,
        }) => {
            let mut settings = Settings::load(&directory)?;
            settings.upstream = upstream.or(settings.upstream);
            let report = compare(&settings.validate()?, targets, controls).await?;
            print_comparison(&report, cli.json)
        }
        Some(Command::Telegram { command }) => telegram(&directory, command).await,
        Some(Command::Init) => {
            let path = directory.join(config::CONFIG_NAME);
            config::write_new_json(&path, &Settings::default())?;
            println!("Настройки созданы в {}.", path.display());
            Ok(())
        }
        Some(Command::Status) => status(Settings::load(&directory)?, cli.json).await,
        Some(Command::Menu) => menu(&directory).await,
        None if io::stdin().is_terminal() => menu(&directory).await,
        None => {
            use clap::CommandFactory;
            Cli::command().print_help()?;
            println!();
            Ok(())
        }
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let result = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(8)
        .build()
        .map_err(anyhow::Error::from)
        .and_then(|runtime| {
            let result = runtime.block_on(run(cli));
            runtime.shutdown_background();
            result
        });
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("zapret-rust: {error:#}");
            ExitCode::FAILURE
        }
    }
}
