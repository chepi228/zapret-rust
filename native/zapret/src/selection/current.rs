//! Verify the active installation in place. A short success never installs or ranks a strategy.
use super::{App, OwnedChild, RunOptions, interrupt, measurement_network, runtime_file};
use anyhow::{Context, Result, bail, ensure};
use chrono::Utc;
use clap::ValueEnum;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::BTreeSet,
    ffi::OsString,
    path::Path,
    thread,
    time::{Duration, Instant},
};
use zapret_core::{Settings, TestResultContext, atomic_write, read_bounded, read_settings, sha256};
use zapret_platform::ControlGuard;

const SHORT_LIMIT: Duration = Duration::from_secs(30);
const SELECTION_TTL: i64 = 7 * 24 * 60 * 60;
const MANUAL_TTL: i64 = 24 * 60 * 60;
use crate::required_actions::{PREFERENCES, RequiredAction, required};

#[derive(Debug)]
struct Deadline;

impl std::fmt::Display for Deadline {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Истёк срок проверки")
    }
}
impl std::error::Error for Deadline {}

fn optional_json(path: &Path, limit: u64) -> Result<Option<Value>> {
    if !path.try_exists()? {
        return Ok(None);
    }
    Ok(Some(serde_json::from_slice(&read_bounded(path, limit)?)?))
}

pub(crate) fn configure(app: &App, actions: Vec<RequiredAction>, clear: bool) -> Result<Value> {
    let selected = if clear || !actions.is_empty() {
        let _control = ControlGuard::acquire(&app.root, "required-actions")?;
        let selected = actions.into_iter().collect::<BTreeSet<_>>();
        let path = runtime_file(&app.root, PREFERENCES)?;
        atomic_write(
            &path,
            &serde_json::to_vec_pretty(&json!({"schema":1,"actions":selected}))?,
        )?;
        selected
    } else {
        required(&app.root)?
    };
    let text = if selected.is_empty() {
        "Действует обычный подбор. Для короткой проверки используются контрольные сайты и вложение Discord.".into()
    } else {
        selected
            .iter()
            .map(|action| action.label())
            .collect::<Vec<_>>()
            .join("\n")
    };
    Ok(json!({"schema":1,"actions":selected,"text":text}))
}

fn digest(value: &Value) -> Option<&str> {
    value
        .as_str()
        .filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
}

fn verified_launch(status: &Value, state: &Value, settings: &Settings) -> Result<()> {
    let processes = status["processes"]
        .as_array()
        .context("Windows не предоставила список движков")?;
    ensure!(
        status["known"] == true
            && status["ownership_known"] == true
            && status["running"] == true
            && processes.len() == 1
            && processes[0].is_object()
            && processes[0] == state["identity"],
        "Нужен работающий движок этой установки с подтверждённой идентичностью"
    );
    ensure!(
        state["schema"] == 1
            && digest(&state["config_hash"]).is_some()
            && digest(&state["inputs_hash"]).is_some(),
        "Состояние запуска движка неполно"
    );
    let observed = state["settings"]
        .as_object()
        .context("Отсутствуют настройки запуска")?;
    for name in [
        "alt", "auto", "game", "ipset", "gametcp", "gameudp", "autolist",
    ] {
        ensure!(
            observed.contains_key(name),
            "Отсутствует настройка запуска {name}"
        );
    }
    ensure!(
        observed
            .iter()
            .all(|(name, value)| value.as_str() == Some(settings.get(name))),
        "Сохранённые настройки отличаются от работающего профиля"
    );
    Ok(())
}

fn semantic_identity(
    root: &Path,
    settings: &Settings,
    context: &TestResultContext,
    command: &[String],
) -> Result<Value> {
    let prefix = root.to_string_lossy().into_owned();
    // Canonicalize both native forms (absolute parameters and compact --chdir form)
    // so that a shorter/longer temporary root does not look like a different profile.
    let args = if command
        .first()
        .is_some_and(|arg| arg.starts_with("--chdir="))
    {
        command.to_vec()
    } else {
        zapret_core::compact_arguments(root, command)
    };
    let normalized: Vec<_> = args
        .iter()
        .map(|arg| arg.replace(&prefix, "{package}"))
        .collect();
    let mut identity_settings = settings.clone();
    // Notification preference has no effect on the action or on packet handling.
    identity_settings
        .values
        .retain(|key, _| !key.eq_ignore_ascii_case("notify"));
    Ok(
        json!({"primary":settings.get("alt"),"network":context.network_key,"inputs":context.inputs_hash,
        "settings":sha256(&serde_json::to_vec(&identity_settings)?),"command":sha256(&serde_json::to_vec(&normalized)?)}),
    )
}

fn identity(app: &App) -> Result<(TestResultContext, Value)> {
    crate::ensure_controller_current()?;
    let network = measurement_network(app)?;
    let key = network["key"]
        .as_str()
        .context("Подключение не определено")?;
    let settings = read_settings(&app.root)?;
    let status = app.platform("status", json!({}))?;
    let state = optional_json(&runtime_file(&app.root, "native-engine.json")?, 1024 * 1024)?
        .context("Сначала запустите профиль этой установки")?;
    verified_launch(&status, &state, &settings)?;
    let native = crate::controller_hash()?;
    let context =
        zapret_core::test_result_context_with_identity(&app.root, &settings, key, native)?;
    let options = zapret_core::ComposeOptions {
        native_identity: Some(native.to_owned()),
        network_key: Some(key.to_owned()),
        ..Default::default()
    };
    let active_command = zapret_core::compose(&app.root, &settings, &options)?;
    let checked = zapret_core::checked_command_line(&app.root, &active_command)?;
    ensure!(
        state["arguments"] == json!(checked),
        "Аргументы работающего профиля отличаются от текущих настроек или рейтинга"
    );
    let trial_options = zapret_core::ComposeOptions {
        persistence: false,
        ..options
    };
    let comparable = zapret_core::compose(&app.root, &settings, &trial_options)?;
    let semantic = semantic_identity(&app.root, &settings, &context, &comparable)?;
    let value = json!({"primary":settings.get("alt"),"network":context.network_key,"inputs":context.inputs_hash,
        "controller":native,"launch":state["config_hash"],"launch_inputs":state["inputs_hash"],
        "process":state["identity"],"settings":sha256(&serde_json::to_vec(&settings)?),
        "proxy_configuration":network["key_parts"]["proxy"],"profile_identity":semantic});
    Ok((context, value))
}

pub(crate) fn manual_identity(app: &App) -> Result<Value> {
    let _control = ControlGuard::acquire(&app.root, "scenario-context")?;
    identity(app).map(|(_, value)| value)
}

fn manual_file(
    root: &Path,
    action: RequiredAction,
    identity: &Value,
) -> Result<std::path::PathBuf> {
    let key = sha256(&serde_json::to_vec(&(action, identity))?);
    runtime_file(root, &format!("action-observation-{key}.json"))
}

pub(crate) fn record_manual(
    app: &App,
    started_identity: &Value,
    action: &str,
    passed: bool,
    report_run_id: &str,
) -> Result<()> {
    let action =
        <RequiredAction as ValueEnum>::from_str(action, false).map_err(anyhow::Error::msg)?;
    ensure!(
        action.manual()
            && report_run_id.len() == 32
            && report_run_id.bytes().all(|b| b.is_ascii_hexdigit()),
        "Некорректная ссылка на проверку действия"
    );
    let _control = ControlGuard::acquire(&app.root, "scenario-evidence")?;
    let (_, current) = identity(app)?;
    ensure!(
        started_identity == &current,
        "В ходе проверки изменились профиль или маршрут"
    );
    let record = json!({"schema":1,"action":action,"identity":current["profile_identity"],"observed":Utc::now().timestamp(),
        "passed":passed,"report_run_id":report_run_id});
    atomic_write(
        &manual_file(&app.root, action, &current["profile_identity"])?,
        &serde_json::to_vec(&record)?,
    )
}

fn fresh(stamp: Option<i64>, now: i64, ttl: i64) -> bool {
    stamp.is_some_and(|stamp| {
        now.checked_sub(stamp)
            .is_some_and(|age| (0..=ttl).contains(&age))
    })
}

fn manual_result(
    root: &Path,
    action: RequiredAction,
    current: Option<&Value>,
) -> Result<Option<bool>> {
    let Some(current) = current else {
        return Ok(None);
    };
    let Some(data) = optional_json(&manual_file(root, action, current)?, 16 * 1024)? else {
        return Ok(None);
    };
    let valid = data["schema"] == 1
        && data["action"] == json!(action)
        && &data["identity"] == current
        && fresh(
            data["observed"].as_i64(),
            Utc::now().timestamp(),
            MANUAL_TTL,
        );
    Ok(valid.then(|| data["passed"].as_bool()).flatten())
}

fn history_matches(report: &Value, context: &TestResultContext, current: &Value) -> bool {
    report["schema"] == 1
        && report["accepted"] == true
        && report["quality_eligible"] == true
        && report["primary"] == current["primary"]
        && report["primary_requested"] == current["primary"]
        && report["startup"]["running"] == true
        && report["startup"]["restored"] == false
        && report["startup_error"].is_null()
        && report["native_identity"] == current["controller"]
        && digest(&report["native_identity"]).is_some()
        && digest(&report["startup"]["config_hash"]).is_some()
        && digest(&report["startup"]["inputs_hash"]).is_some()
        && report["startup"]["config_hash"] == current["launch"]
        && report["startup"]["inputs_hash"] == current["launch_inputs"]
        && serde_json::from_value::<TestResultContext>(report["context"].clone())
            .is_ok_and(|saved| context.compatible(&saved))
}

fn familiar(root: &Path, context: &TestResultContext, current: &Value) -> Result<bool> {
    for name in ["test-confirmed-profile.json", "test-native-last.json"] {
        let path = runtime_file(root, name)?;
        if !path.try_exists()? {
            continue;
        }
        let age = path.metadata()?.modified()?.elapsed();
        if !age.is_ok_and(|time| time <= Duration::from_secs(SELECTION_TTL as u64)) {
            continue;
        }
        if let Some(data) = optional_json(&path, 16 * 1024 * 1024)?
            && history_matches(&data, context, current)
        {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Report-only, interrupted and failed runs must not erase an accepted configuration.
pub(super) fn remember(root: &Path, report: &Value) -> Result<()> {
    if report["accepted"] == true
        && report["quality_eligible"] == true
        && report["startup"]["running"] == true
        && report["startup"]["restored"] == false
        && report["startup_error"].is_null()
    {
        let saved = json!({"schema":1,"accepted":true,"quality_eligible":true,"context":report["context"],
            "primary":report["primary"],"primary_requested":report["primary_requested"],
            "native_identity":report["native_identity"],"startup":{"running":true,"restored":false,
            "config_hash":report["startup"]["config_hash"],"inputs_hash":report["startup"]["inputs_hash"]}});
        atomic_write(
            &runtime_file(root, "test-confirmed-profile.json")?,
            &serde_json::to_vec(&saved)?,
        )?;
    }
    Ok(())
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(super) struct Evidence {
    pub label: String,
    route: String,
    pub passed: Option<bool>,
    elapsed_ms: u64,
    observation: Value,
}

fn fetch(url: &str, max: usize, deadline: Instant) -> Result<Vec<u8>> {
    let time = deadline
        .saturating_duration_since(Instant::now())
        .as_millis()
        .min(7000) as u64;
    ensure!(time > 0, "Истёк срок проверки");
    zapret_net::fetch_via_windows(url, max, time, "*/*")
}

fn control_files(deadline: Instant) -> Vec<Evidence> {
    let controls = [
        (
            "Firefox",
            "https://detectportal.firefox.com/success.txt",
            8,
            Some(b"success\n".as_slice()),
        ),
        (
            "GitHub",
            "https://raw.githubusercontent.com/octocat/Hello-World/7fd1a60b01f91b314f59955a4e4d4e80d8edf11d/README",
            13,
            Some(b"Hello World!\n".as_slice()),
        ),
        (
            "Cloudflare",
            "https://speed.cloudflare.com/__down?bytes=32768",
            32768,
            None,
        ),
    ];
    thread::scope(|scope| {
        let jobs: Vec<_> = controls
            .into_iter()
            .map(|(label, url, size, exact)| {
                scope.spawn(move || {
                    let start = Instant::now();
                    let result = fetch(url, size + 1, deadline).map(|bytes| {
                        let passed =
                            bytes.len() == size && exact.is_none_or(|expected| expected == bytes);
                        (Some(passed), json!({"bytes":bytes.len(),"status":200}))
                    });
                    evidence(label, "WindowsSystemSettings", start, result)
                })
            })
            .collect();
        jobs.into_iter()
            .map(|job| job.join().expect("control worker"))
            .collect()
    })
}

fn evidence(
    label: &str,
    route: &str,
    started: Instant,
    result: Result<(Option<bool>, Value)>,
) -> Evidence {
    let (passed, observation) =
        result.unwrap_or_else(|error| (None, json!({"reason":format!("{error:#}")})));
    Evidence {
        label: label.to_owned(),
        route: route.to_owned(),
        passed,
        elapsed_ms: started.elapsed().as_millis() as u64,
        observation,
    }
}

/// Owned subprocesses give the browser and Telegram test a cancellable, outer wall-clock deadline.
pub(crate) fn media_worker(app: &App, action: RequiredAction, extended: bool) -> Result<Value> {
    match action {
        RequiredAction::YoutubePlayback => {
            crate::service_quality::youtube(&app.root, extended, 720)
        }
        RequiredAction::TelegramFile => app.platform("telegram-media", json!({})),
        _ => bail!("Для этого действия не требуется медиа-процесс"),
    }
}

fn run_worker(
    root: &Path,
    args: impl IntoIterator<Item = OsString>,
    deadline: Instant,
) -> Result<Value> {
    let left = deadline.saturating_duration_since(Instant::now());
    if left.is_zero() {
        return Err(Deadline.into());
    }
    let mut command: Vec<OsString> =
        vec!["--root".into(), root.as_os_str().into(), "--json".into()];
    command.extend(args);
    let mut child = OwnedChild::spawn(
        &std::env::current_exe()?,
        &command,
        &RunOptions {
            cwd: Some(root.to_owned()),
            timeout: left,
            max_output_bytes: 2 * 1024 * 1024,
            ..Default::default()
        },
    )?;
    while child.is_running()? {
        interrupt::check()?;
        if Instant::now() >= deadline {
            return Err(Deadline.into());
        }
        child.wait_for_exit(Duration::from_millis(40))?;
    }
    let out = child.finish()?;
    if out.timed_out || Instant::now() > deadline {
        return Err(Deadline.into());
    }
    ensure!(
        !out.output_truncated && out.exit_code == 0,
        "Проверка прервана, код {}. {}",
        out.exit_code,
        String::from_utf8_lossy(&out.stderr).trim()
    );
    Ok(serde_json::from_slice(&out.stdout)?)
}

fn youtube_result(report: &Value, extended: bool) -> (Option<bool>, Value) {
    let rows = report["rows"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default();
    let passed = |row: &Value| {
        row["complete"] == true && row["state"] == "OK" && row["playback"].is_object()
    };
    let settled = report["connection_state"] == "ObservedStable"
        && report["proxy_mode"] == "BrowserSystemSettings";
    let verified = if extended {
        matches!(rows,[cold,warm] if cold["cache_state"] == "ColdProfile"
            && warm["cache_state"] == "WarmProfile" && passed(cold) && passed(warm))
    } else {
        matches!(rows,[first] if passed(first))
    };
    let conclusion = if !settled || rows.is_empty() || rows.iter().any(|r| r["state"] == "UNKNOWN")
    {
        None
    } else {
        Some(verified)
    };
    let summary: Vec<_> = rows
        .iter()
        .map(|row| {
            json!({"state":row["state"],"reason":row["reason"],
        "cache":row["cache_state"],"elapsed_ms":row["elapsed_ms"],"playback":row["playback"],
        "media_cdn":row["media_cdn"]})
        })
        .collect();
    (
        conclusion,
        json!({"connection_state":report["connection_state"],"browser_route":report["proxy_mode"],"samples":summary}),
    )
}

fn observe(
    root: &Path,
    action: RequiredAction,
    current: Option<&Value>,
    extended: bool,
    deadline: Instant,
) -> Evidence {
    let start = Instant::now();
    let route = match action {
        RequiredAction::YoutubePlayback => "BrowserSystemSettings",
        RequiredAction::TelegramFile => "TelegramBridge",
        action if action.manual() => "UserApplicationSession",
        _ => "WindowsSystemSettings",
    };
    let result = (|| {
        if action.manual() {
            let state = manual_result(root, action, current)?;
            return Ok((
                state,
                json!({"source":"ManualSession","recent":state.is_some()}),
            ));
        }
        if matches!(
            action,
            RequiredAction::DiscordMedia | RequiredAction::NbaContent
        ) {
            let file = if action == RequiredAction::DiscordMedia {
                &zapret_core::DISCORD_MEDIA_FILE
            } else {
                &zapret_core::NBA_STORE_IMAGE
            };
            let bytes = fetch(file.url, file.bytes + 1, deadline)?;
            let hash = sha256(&bytes).to_ascii_lowercase();
            let ok = file.matches(Some(200), Some(bytes.len() as u64), Some(&hash));
            return Ok((
                Some(ok),
                json!({"status":200,"bytes":bytes.len(),"sha256":hash}),
            ));
        }
        let mut args: Vec<OsString> = vec![
            "profile-media-worker".into(),
            action
                .to_possible_value()
                .expect("action name")
                .get_name()
                .into(),
        ];
        if extended {
            args.push("--extended".into());
        }
        let report = run_worker(root, args, deadline)?;
        if action == RequiredAction::YoutubePlayback {
            Ok(youtube_result(&report, extended))
        } else {
            let file = &report["file"];
            let passed = match file["state"].as_str() {
                Some("ok") => Some(true),
                Some("failed") => Some(false),
                _ => None,
            };
            Ok((
                passed,
                json!({"file_state":file["state"],"reason":file["reason"]}),
            ))
        }
    })();
    evidence(action.label(), route, start, result)
}

fn actions(
    root: &Path,
    selected: &BTreeSet<RequiredAction>,
    current: Option<&Value>,
    extended: bool,
    deadline: Instant,
) -> Vec<Evidence> {
    thread::scope(|scope| {
        let jobs: Vec<_> = selected
            .iter()
            .copied()
            .map(|action| scope.spawn(move || observe(root, action, current, extended, deadline)))
            .collect();
        jobs.into_iter()
            .map(|job| job.join().expect("action worker"))
            .collect()
    })
}

fn route_label(key: &str) -> &'static str {
    match key {
        "BrowserSystemSettings" => "системные настройки браузера",
        "TelegramBridge" => "локальный мост Telegram",
        "UserApplicationSession" => "отмечено в приложении",
        _ => "настройки подключения Windows",
    }
}

fn observation_text(e: &Evidence) -> String {
    let status = match e.passed {
        Some(true) => "пройдено",
        Some(false) => "сбой",
        None => "нет подтверждения",
    };
    if e.route == "UserApplicationSession" {
        format!("{} — {status} ({})", e.label, route_label(&e.route))
    } else {
        format!(
            "{} — {status}, {} мс ({})",
            e.label,
            e.elapsed_ms,
            route_label(&e.route)
        )
    }
}

fn summarize(
    known: bool,
    unchanged: bool,
    on_time: bool,
    controls: &[Evidence],
    observed: &[Evidence],
) -> (&'static str, &'static str) {
    if !unchanged {
        (
            "ContextChanged",
            "Во время проверки изменились сеть или работающий профиль.",
        )
    } else if !on_time {
        ("Deadline", "Короткая проверка достигла лимита 30 секунд.")
    } else if controls.iter().filter(|e| e.passed == Some(true)).count() < 2 {
        (
            "ControlsUnavailable",
            "Ответили менее двух независимых контрольных сайтов.",
        )
    } else if observed.is_empty() || observed.iter().any(|e| e.passed != Some(true)) {
        (
            "ActionUnconfirmed",
            "Требуется проверка выбранных действий.",
        )
    } else if !known {
        (
            "HistoryUnavailable",
            "Свежего подтверждённого подбора для этого профиля и сети нет.",
        )
    } else {
        ("Confirmed", "Текущий профиль работает.")
    }
}

pub(super) fn restored_labels(before: &[Evidence], after: &[Evidence]) -> Vec<String> {
    after
        .iter()
        .filter(|e| {
            e.passed == Some(true)
                && before
                    .iter()
                    .any(|b| b.label == e.label && b.route == e.route && b.passed == Some(false))
        })
        .map(|e| e.label.clone())
        .collect()
}

pub(crate) fn result_lines(report: &Value, profile: &str) -> Vec<String> {
    let before: Vec<Evidence> =
        serde_json::from_value(report["working_actions"].clone()).unwrap_or_default();
    let Some(last) = report["final_actions"].as_array().and_then(|rounds| {
        rounds
            .iter()
            .rev()
            .find(|round| round["profile"] == profile)
    }) else {
        return Vec::new();
    };
    let after: Vec<Evidence> = serde_json::from_value(last["actions"].clone()).unwrap_or_default();
    let restored = restored_labels(&before, &after);
    after
        .iter()
        .map(|e| {
            let status = observation_text(e);
            if restored.contains(&e.label) {
                format!("Восстановлено. {status}")
            } else {
                status
            }
        })
        .collect()
}

pub(crate) fn check(app: &App) -> Result<Value> {
    let started = Instant::now();
    let deadline = started + SHORT_LIMIT;
    interrupt::install()?;
    let args: [OsString; 3] = [
        "check-current-worker".into(),
        "--budget-ms".into(),
        SHORT_LIMIT
            .as_millis()
            .saturating_sub(750)
            .to_string()
            .into(),
    ];
    let mut report = match run_worker(&app.root, args, deadline) {
        Ok(report) => report,
        Err(error) if error.is::<Deadline>() => {
            json!({"schema":1,"kind":"CurrentProfile","state":"Deadline","confirmed":false,
            "text":"Короткая проверка достигла лимита 30 секунд."})
        }
        Err(error) => return Err(error),
    };
    report["elapsed_ms"] = json!(started.elapsed().as_millis() as u64);
    atomic_write(
        &runtime_file(&app.root, "current-profile-last.json")?,
        &serde_json::to_vec_pretty(&report)?,
    )?;
    Ok(report)
}

pub(crate) fn check_worker(app: &App, budget_ms: u64) -> Result<Value> {
    ensure!(
        (1..=30_000).contains(&budget_ms),
        "Недопустимый срок короткой проверки"
    );
    let started = Instant::now();
    let deadline = started + Duration::from_millis(budget_ms);
    let _guard = ControlGuard::acquire(&app.root, "check-current")?;
    interrupt::install()?;
    let mut selected = required(&app.root)?;
    if selected.is_empty() {
        selected.insert(RequiredAction::DiscordMedia);
    }
    let (context, current) = match identity(app) {
        Ok(value) => value,
        Err(error) => {
            return Ok(json!({"schema":1,"kind":"CurrentProfile","confirmed":false,
            "state":"ActiveProfileUnknown","elapsed_ms":started.elapsed().as_millis() as u64,
            "text":format!("Работа текущего профиля не подтверждена. {error:#}")}));
        }
    };
    let known = familiar(&app.root, &context, &current)?;
    let (controls, observed) = thread::scope(|scope| {
        let controls = scope.spawn(|| control_files(deadline));
        let observed = actions(
            &app.root,
            &selected,
            Some(&current["profile_identity"]),
            false,
            deadline,
        );
        (controls.join().expect("control panel"), observed)
    });
    interrupt::check()?;
    let unchanged = identity(app).is_ok_and(|(_, after)| current == after);
    let in_time = Instant::now() <= deadline;
    let independent = controls.iter().filter(|e| e.passed == Some(true)).count();
    let (state, message) = summarize(known, unchanged, in_time, &controls, &observed);
    let confirmed = state == "Confirmed";
    let mut text = format!(
        "{message}\nКонтрольные сайты — {independent}/{}.\n{}",
        controls.len(),
        observed
            .iter()
            .map(observation_text)
            .collect::<Vec<_>>()
            .join("\n")
    );
    if !confirmed {
        text.push_str("\nОбычный подбор доступен в меню 3 → 1.");
    }
    let report = json!({"schema":1,"kind":"CurrentProfile","confirmed":confirmed,"state":state,"matching_history":known,
        "profile":current["primary"],"context_stable":unchanged,"elapsed_ms":started.elapsed().as_millis() as u64,
        "controls":controls,"actions":observed,"text":text});
    Ok(report)
}

pub(super) fn final_extra_ms(actions: &BTreeSet<RequiredAction>) -> u64 {
    if actions.contains(&RequiredAction::YoutubePlayback) {
        300_000
    } else if actions.contains(&RequiredAction::TelegramFile) {
        65_000
    } else if !actions.is_empty() {
        9_000
    } else {
        0
    }
}

pub(super) fn final_actions(
    context: &super::RunContext<'_>,
    selected: &BTreeSet<RequiredAction>,
    profile: FinalProfile<'_>,
    engine: &mut Option<OwnedChild>,
) -> Result<Vec<Evidence>> {
    if selected.is_empty() {
        return Ok(Vec::new());
    }
    let until = Instant::now() + Duration::from_millis(final_extra_ms(selected));
    super::engine_alive(engine)?;
    context.check_current(true)?;
    let mut active = profile.settings.clone();
    active.set("alt", profile.id)?;
    let identity = semantic_identity(
        context.snapshot.root(),
        &active,
        profile.context,
        profile.command,
    )?;
    let mut results = actions(&context.app.root, selected, Some(&identity), true, until);
    context.check_current(true)?;
    super::engine_alive(engine)?;
    if Instant::now() > until {
        for result in &mut results {
            result.passed = None;
            result.observation = json!({"reason":"Deadline"});
        }
    }
    Ok(results)
}

pub(super) struct FinalProfile<'a> {
    pub settings: &'a Settings,
    pub id: &'a str,
    pub command: &'a [String],
    pub context: &'a TestResultContext,
}

pub(super) fn action_error(checks: &[Evidence]) -> Option<String> {
    let missing: Vec<_> = checks
        .iter()
        .filter(|e| e.passed != Some(true))
        .map(observation_text)
        .collect();
    (!missing.is_empty()).then(|| {
        format!(
            "Обязательные действия требуют проверки. {}",
            missing.join(". ")
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn context() -> TestResultContext {
        TestResultContext {
            schema: 2,
            inputs_hash: "a".repeat(64),
            network_key: "b".repeat(64),
            run_id: "c".repeat(32),
        }
    }
    fn sample(label: &str, passed: Option<bool>) -> Evidence {
        Evidence {
            label: label.into(),
            route: "WindowsSystemSettings".into(),
            passed,
            elapsed_ms: 1,
            observation: Value::Null,
        }
    }

    #[test]
    fn short_success_requires_current_context_controls_actions_and_budget() {
        let controls = [
            sample("Firefox", Some(true)),
            sample("GitHub", Some(true)),
            sample("Cloudflare", None),
        ];
        let pass = [sample("NBA", Some(true))];
        let fail = [sample("NBA", Some(false))];
        let pending = [sample("NBA", None)];
        for (known, stable, timely, c, a, state) in [
            (true, true, true, &controls[..], &pass[..], "Confirmed"),
            (
                true,
                true,
                true,
                &controls[..1],
                &pass[..],
                "ControlsUnavailable",
            ),
            (
                true,
                true,
                true,
                &controls[..],
                &fail[..],
                "ActionUnconfirmed",
            ),
            (
                true,
                true,
                true,
                &controls[..],
                &pending[..],
                "ActionUnconfirmed",
            ),
            (
                false,
                true,
                true,
                &controls[..],
                &pass[..],
                "HistoryUnavailable",
            ),
            (
                true,
                false,
                true,
                &controls[..],
                &pass[..],
                "ContextChanged",
            ),
            (true, true, false, &controls[..], &pass[..], "Deadline"),
        ] {
            assert_eq!(summarize(known, stable, timely, c, a).0, state);
        }
    }

    #[test]
    fn a_different_engine_owner_or_recipe_is_ineligible() {
        let settings = Settings::default();
        let id = json!({"pid":1,"created_filetime":2,"executable":"engine.exe"});
        let status = json!({"known":true,"ownership_known":true,"running":true,"processes":[id]});
        let state = json!({"schema":1,"identity":id,"config_hash":"a".repeat(64),"inputs_hash":"b".repeat(64),
            "settings":{"alt":"31","auto":"on","game":"all","ipset":"loaded","gametcp":"1024-65535","gameudp":"1024-65535","autolist":"on"}});
        assert!(verified_launch(&status, &state, &settings).is_ok());
        let mut changed = state.clone();
        changed["identity"]["created_filetime"] = json!(3);
        assert!(verified_launch(&status, &changed, &settings).is_err());
        let mut changed = settings;
        changed.set("alt", "60").unwrap();
        assert!(verified_launch(&status, &state, &changed).is_err());
    }

    #[test]
    fn accepted_history_is_fresh_route_and_build_specific_and_report_only_preserves_it() {
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir(root.path().join("runtime")).unwrap();
        let current = json!({"primary":"31","controller":"a".repeat(64),"launch":"b".repeat(64),"launch_inputs":"c".repeat(64)});
        let context = context();
        let accepted = json!({"schema":1,"accepted":true,"quality_eligible":true,"primary":"31","primary_requested":"31",
            "native_identity":current["controller"],"context":context,"startup":{"running":true,"restored":false,
            "config_hash":current["launch"],"inputs_hash":current["launch_inputs"]}});
        remember(root.path(), &accepted).unwrap();
        remember(root.path(), &json!({"accepted":false})).unwrap();
        assert!(familiar(root.path(), &context, &current).unwrap());
        let mut changed = context.clone();
        changed.network_key = "e".repeat(64);
        assert!(!familiar(root.path(), &changed, &current).unwrap());
        let mut changed = current.clone();
        changed["launch"] = json!("f".repeat(64));
        assert!(!familiar(root.path(), &context, &changed).unwrap());
        let path = runtime_file(root.path(), "test-confirmed-profile.json").unwrap();
        std::fs::File::options()
            .write(true)
            .open(path)
            .unwrap()
            .set_modified(
                std::time::SystemTime::now() - Duration::from_secs(SELECTION_TTL as u64 + 5),
            )
            .unwrap();
        assert!(!familiar(root.path(), &context, &current).unwrap());
    }

    #[test]
    fn manual_action_identity_matches_the_equivalent_finalist_only() {
        let root = tempfile::tempdir().unwrap();
        let trial = tempfile::tempdir().unwrap();
        let settings = Settings::default();
        let context = context();
        let args = |dir: &Path| {
            vec![format!(
                "--hostlist={}",
                dir.join("lists").join("sites.txt").display()
            )]
        };
        let first =
            semantic_identity(root.path(), &settings, &context, &args(root.path())).unwrap();
        let compact = zapret_core::compact_arguments(trial.path(), &args(trial.path()));
        let equivalent = semantic_identity(trial.path(), &settings, &context, &compact).unwrap();
        assert_eq!(first, equivalent);
        let action = RequiredAction::DiscordVoice;
        let path = manual_file(root.path(), action, &first).unwrap();
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        let now = Utc::now().timestamp();
        let entry = |t| json!({"schema":1,"identity":first,"action":action,"passed":true,"observed":t,"report_run_id":"d".repeat(32)});
        for (stamp, expected) in [
            (now, Some(true)),
            (now - MANUAL_TTL - 1, None),
            (now + 1000, None),
        ] {
            atomic_write(&path, &serde_json::to_vec(&entry(stamp)).unwrap()).unwrap();
            assert_eq!(
                manual_result(root.path(), action, Some(&equivalent)).unwrap(),
                expected
            );
        }
        let mut new_command = compact;
        new_command.push("--new".into());
        let changed = semantic_identity(trial.path(), &settings, &context, &new_command).unwrap();
        assert_ne!(first, changed);
        assert!(
            manual_result(root.path(), action, Some(&changed))
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn long_youtube_evidence_requires_both_cache_states_and_the_requested_route() {
        let row = |phase| json!({"complete":true,"state":"OK","playback":{},"cache_state":phase});
        let mut report = json!({"connection_state":"ObservedStable","proxy_mode":"BrowserSystemSettings",
            "rows":[row("ColdProfile"),row("WarmProfile")]});
        assert_eq!(youtube_result(&report, true).0, Some(true));
        report["rows"][1]["cache_state"] = json!("ColdRestart");
        assert_eq!(youtube_result(&report, true).0, Some(false));
        report["proxy_mode"] = json!("Direct");
        assert_eq!(youtube_result(&report, false).0, None);
    }

    #[test]
    fn missing_manual_evidence_blocks_publication_and_is_not_a_measured_recovery() {
        let before = [sample("call", None), sample("file", Some(false))];
        let mut after = [sample("call", Some(true)), sample("file", Some(true))];
        assert!(action_error(&before).is_some());
        assert!(action_error(&after).is_none());
        assert_eq!(restored_labels(&before, &after), ["file"]);
        after[1].route = "Direct".into();
        assert!(restored_labels(&before, &after).is_empty());
    }
}
