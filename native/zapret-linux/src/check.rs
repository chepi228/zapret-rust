use crate::{
    config::{Profile, Settings},
    proxy::{self, Destination},
};
use anyhow::{Context, Result, ensure};
use http_body_util::Empty;
use hyper::{
    Request,
    body::Bytes,
    header::{CONNECTION, HOST, USER_AGENT},
};
use hyper_util::rt::TokioIo;
use serde::Serialize;
use std::{collections::BTreeSet, net::SocketAddr, sync::Arc, time::Duration};
use tokio::{
    net::TcpListener,
    task::{AbortHandle, JoinSet},
    time::{Instant, timeout},
};
use url::Url;

const DEADLINE: Duration = Duration::from_secs(10);
const MAX_TARGETS: usize = 8;

#[derive(Clone)]
struct Target {
    url: Url,
    destination: Destination,
}

impl Target {
    fn parse(text: &str) -> Result<Self> {
        ensure!(text.len() <= 2048, "URL проверки слишком длинный");
        let url = Url::parse(text)?;
        ensure!(
            url.scheme() == "https"
                && url.username().is_empty()
                && url.password().is_none()
                && url.query().is_none()
                && url.fragment().is_none(),
            "Нужен HTTPS URL без учётных данных, параметров и фрагмента"
        );
        let destination = Destination::from_url(&url)?;
        Ok(Self { url, destination })
    }
}

#[derive(Clone, Debug, Serialize)]
pub(crate) struct Probe {
    url: String,
    status: Option<u16>,
    ms: u64,
    error: Option<String>,
}

impl Probe {
    fn ok(&self) -> bool {
        self.status
            .is_some_and(|status| (200..300).contains(&status))
    }
}

#[derive(Serialize)]
pub(crate) struct Comparison {
    pub recommended: Option<Profile>,
    state: &'static str,
    upstream: Option<SocketAddr>,
    runs: Vec<Run>,
}

impl Comparison {
    pub fn print(&self) {
        if let Some(upstream) = self.upstream {
            println!("Маршрут проверки через SOCKS5 {upstream}.");
        }
        for run in &self.runs {
            println!("Круг {} · {}", run.round, run.profile.name());
            for probe in run.controls.iter().chain(&run.targets) {
                if let Some(status) = probe.status {
                    println!("  HTTP {status} · {} мс · {}", probe.ms, probe.url);
                } else {
                    println!(
                        "  Сбой · {} мс · {} · {}",
                        probe.ms,
                        probe.url,
                        probe.error.as_deref().unwrap_or("")
                    );
                }
            }
        }
        if let Some(profile) = self.recommended {
            println!("Рекомендуемый профиль — {}.", profile.name());
        } else if self.state == "controls_failed" {
            println!("Контрольные HTTPS-серверы отвечали нестабильно.");
        } else {
            println!("Ни один профиль не подтвердил доступность всех целей.");
        }
    }
}

#[derive(Serialize)]
struct Run {
    round: u8,
    profile: Profile,
    controls: Vec<Probe>,
    targets: Vec<Probe>,
}

struct AbortOnDrop(AbortHandle);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

async fn request(
    server: SocketAddr,
    target: &Target,
    tls: &tokio_native_tls::TlsConnector,
) -> Result<u16> {
    let stream = proxy::open(server, &target.destination).await?;
    let host = target.url.host_str().context("Нет имени сервера")?;
    let stream = tls
        .connect(host.trim_matches(['[', ']']), stream)
        .await
        .context("Не удалось установить TLS с проверкой сертификата")?;
    let authority = target.url[url::Position::BeforeHost..url::Position::AfterPort].to_owned();
    let mut builder = hyper::client::conn::http1::Builder::new();
    builder.max_headers(64).max_buf_size(32 * 1024);
    let (mut client, connection) = builder.handshake(TokioIo::new(stream)).await?;
    let connection = AbortOnDrop(tokio::spawn(connection).abort_handle());
    let request = Request::builder()
        .method("GET")
        .uri(target.url.path())
        .header(HOST, authority)
        .header(CONNECTION, "close")
        .header(
            USER_AGENT,
            concat!("zapret-rust-linux/", env!("CARGO_PKG_VERSION")),
        )
        .body(Empty::<Bytes>::new())?;
    let response = client.send_request(request).await?;
    let status = response.status().as_u16();
    drop(connection);
    Ok(status)
}

async fn single(
    server: SocketAddr,
    target: Target,
    connector: tokio_native_tls::TlsConnector,
) -> Probe {
    let time = Instant::now();
    let (status, error) = match timeout(DEADLINE, request(server, &target, &connector)).await {
        Ok(Ok(status)) => (Some(status), None),
        Ok(Err(error)) => (None, Some(format!("{error:#}"))),
        Err(_) => (None, Some("Истёк лимит HTTPS-проверки".into())),
    };
    Probe {
        url: target.url.to_string(),
        status,
        ms: time.elapsed().as_millis() as u64,
        error,
    }
}

async fn trial(
    round: u8,
    settings: &Settings,
    profile: Profile,
    connector: &tokio_native_tls::TlsConnector,
    controls: &[Target],
    targets: &[Target],
) -> Result<Run> {
    let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await?;
    let address = listener.local_addr()?;
    let settings = Settings {
        profile,
        ..settings.clone()
    };
    let _proxy =
        AbortOnDrop(tokio::spawn(proxy::serve(listener, Arc::new(settings))).abort_handle());
    let mut completed = Vec::with_capacity(controls.len() + targets.len());
    let mut probes = JoinSet::new();
    for (index, target) in controls.iter().chain(targets).cloned().enumerate() {
        let tls = connector.clone();
        probes.spawn(async move { (index, single(address, target, tls).await) });
    }
    while let Some(result) = probes.join_next().await {
        completed.push(result?);
    }
    completed.sort_unstable_by_key(|(index, _)| *index);
    let mut rows: Vec<_> = completed.into_iter().map(|(_, row)| row).collect();
    let targets = rows.split_off(controls.len());
    Ok(Run {
        round,
        profile,
        controls: rows,
        targets,
    })
}

fn choose(runs: &[Run]) -> (Option<Profile>, &'static str) {
    if runs
        .iter()
        .flat_map(|run| &run.controls)
        .any(|probe| !probe.ok())
    {
        return (None, "controls_failed");
    }
    let direct = runs.iter().filter(|run| run.profile == Profile::Direct);
    if direct.clone().flat_map(|run| &run.targets).all(Probe::ok) {
        return (Some(Profile::Direct), "direct_works");
    }
    let tls = runs.iter().filter(|run| run.profile == Profile::TlsRecords);
    let all_tls_work = tls.flat_map(|run| &run.targets).all(Probe::ok);
    let any_repeated_direct_failure =
        (0..runs[0].targets.len()).any(|index| direct.clone().all(|run| !run.targets[index].ok()));
    if all_tls_work && any_repeated_direct_failure {
        return (Some(Profile::TlsRecords), "tls_records_restore_target");
    }
    (None, "inconclusive")
}

pub(crate) async fn compare(
    settings: &Settings,
    targets: &[String],
    controls: &[String],
) -> Result<Comparison> {
    ensure!(
        (1..=MAX_TARGETS).contains(&targets.len()) && controls.len() == 2,
        "Укажите 1–8 целей и два контрольных HTTPS-сервера"
    );
    let parse = |items: &[String]| {
        items
            .iter()
            .map(|s| Target::parse(s))
            .collect::<Result<Vec<_>>>()
    };
    let targets = parse(targets)?;
    let controls = parse(controls)?;
    let hosts: BTreeSet<_> = controls
        .iter()
        .filter_map(|target| target.url.host_str())
        .collect();
    ensure!(
        hosts.len() == 2
            && targets
                .iter()
                .all(|target| !hosts.contains(target.url.host_str().unwrap_or(""))),
        "Контрольные серверы должны отличаться друг от друга и от целей"
    );
    let connector = native_tls::TlsConnector::builder()
        .min_protocol_version(Some(native_tls::Protocol::Tlsv12))
        .build()?
        .into();
    let mut runs = Vec::new();
    for (index, order) in [
        [Profile::Direct, Profile::TlsRecords],
        [Profile::TlsRecords, Profile::Direct],
    ]
    .into_iter()
    .enumerate()
    {
        for profile in order {
            runs.push(
                trial(
                    index as u8 + 1,
                    settings,
                    profile,
                    &connector,
                    &controls,
                    &targets,
                )
                .await?,
            );
        }
    }
    let (recommended, state) = choose(&runs);
    Ok(Comparison {
        recommended,
        state,
        upstream: settings.upstream,
        runs,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(status: u16) -> Probe {
        Probe {
            url: "https://example.test/".into(),
            status: Some(status),
            ms: 12,
            error: None,
        }
    }

    #[test]
    fn needs_both_controls_and_repeated_improvement() {
        let run = |profile, status| Run {
            round: 1,
            profile,
            controls: vec![sample(200), sample(200)],
            targets: vec![sample(status)],
        };
        let mut runs = [
            run(Profile::Direct, 503),
            run(Profile::TlsRecords, 200),
            run(Profile::TlsRecords, 200),
            run(Profile::Direct, 503),
        ];
        assert_eq!(choose(&runs).0, Some(Profile::TlsRecords));
        runs[3].targets[0].status = Some(200);
        assert_eq!(choose(&runs).0, None);
        runs[0].targets[0].status = Some(200);
        assert_eq!(choose(&runs).0, Some(Profile::Direct));
        runs[1].controls[0].status = None;
        assert_eq!(choose(&runs).0, None);
    }
}
