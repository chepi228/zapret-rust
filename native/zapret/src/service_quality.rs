use crate::{App, diagnostic_report, selection::current};
use anyhow::{Context, Result, bail, ensure};
use serde_json::{Value, json};
use std::{
    io::{self, Write},
    path::Path,
    time::Instant,
};

/// Run the same watch-page and presented-frame check as the tools menu.
/// The extended sample uses a long clip and the normal browser route in a fresh profile.
pub(crate) fn youtube(root: &Path, extended: bool, height: u32) -> Result<Value> {
    let mut args = json!({
        "url": if extended { "https://www.youtube.com/watch?v=YE7VzlLtp-4" } else { "https://www.youtube.com/watch?v=jNQXAC9IVRw" },
        "modes":["BrowserPlayback"], "visits":if extended {2} else {1},
        "timeout_ms":30_000, "browser_system_proxy":true
    });
    if extended {
        ensure!(
            matches!(height, 360 | 480 | 720 | 1080),
            "Выберите 360, 480, 720 или 1080 строк."
        );
        args["playback_window_ms"] = json!(120_000);
        args["playback_height"] = json!(height);
    }
    zapret_net::diagnostics(root, "webcheck", &args)
}

fn prompt(label: &str) -> Result<String> {
    crate::interrupt::check()?;
    eprint!("{label} ");
    io::stderr().flush()?;
    let mut line = String::new();
    ensure!(
        io::stdin().read_line(&mut line)? > 0,
        "Наблюдение прервано, конец ввода."
    );
    Ok(line.trim().to_owned())
}

fn parse_metric(value: &str, maximum: f64) -> Result<Option<f64>> {
    if value.is_empty() {
        return Ok(None);
    }
    let n: f64 = value.replace(',', ".").parse().context("Ожидается число")?;
    ensure!(
        n.is_finite() && (0.0..=maximum).contains(&n),
        "Значение вне диапазона 0…{maximum}"
    );
    Ok(Some(n))
}

fn metric(label: &str, maximum: f64) -> Result<Option<f64>> {
    loop {
        match parse_metric(&prompt(label)?, maximum) {
            Ok(n) => return Ok(n),
            Err(error) => eprintln!("{error}"),
        }
    }
}

fn route(app: &App) -> Value {
    let state = match app.platform("network-context", json!({})) {
        Ok(state) => state,
        Err(_) => return json!({"known":false}),
    };
    let proxy = &state["proxy"];
    let present = |name: &str| proxy[name].as_str().is_some_and(|v| !v.trim().is_empty());
    json!({"known":state["known"],"network":state["key"],"proxy_configuration":proxy["configuration_hash"],
        "windows_proxy_requested":present("proxy"),"pac_configured":present("pac"),"auto_detect":proxy["auto_detect"]})
}

fn response(action: &str, response: &str) -> Result<(&'static str, Option<bool>)> {
    if action == "discord-voice" {
        Ok(match response {
            "1" => ("Both", Some(true)),
            "2" => ("OnlyReceive", Some(false)),
            "3" => ("OnlySend", Some(false)),
            "4" => ("None", Some(false)),
            "?" => ("Unknown", None),
            _ => bail!("Выберите 1, 2, 3, 4 или ?."),
        })
    } else {
        Ok(match response {
            "" => ("Completed", Some(true)),
            "1" => ("Failed", Some(false)),
            "?" => ("Unknown", None),
            _ => bail!("Нажмите Enter, 1 или ?."),
        })
    }
}

/// Deliberately timed outside the game. Only the user can mark an actionable City frame,
/// audible speech or the acknowledgement icon on a message through their actual client.
pub(crate) fn manual(app: &App, action: &str) -> Result<Value> {
    let instruction = match action {
        "nba-city" => "Откройте экран входа в City. Отметьте старт при выборе City.",
        "nba-match" => {
            "Начните наблюдение в матче. Сохраните адрес сервера или имя реле из статистики клиента, если они доступны."
        }
        "discord-voice" => {
            "Войдите в голосовой канал. Во время замера обменяйтесь фразами в обоих направлениях."
        }
        "telegram-message" => {
            "Начните загрузку файла в Telegram Desktop. Отметьте старт при отправке сообщения себе в Избранное."
        }
        _ => bail!("Неизвестный сценарий"),
    };
    eprintln!("{instruction}");
    let identity = current::manual_identity(app);
    let before = route(app);
    let load = loop {
        match prompt("Фоновая нагрузка: 1 — загрузка, 2 — отдача, 3 — обе, 4 — без нагрузки, Enter — неизвестно.")?.as_str() {
            "1" => break "Download", "2" => break "Upload", "3" => break "Both",
            "4" => break "Idle", "" => break "Unknown", "0" => bail!("Действие отменено"),
            _ => eprintln!("Введите номер или нажмите Enter."),
        }
    };
    ensure!(
        prompt("Enter — отметить старт в приложении, 0 — назад.")?.is_empty(),
        "Действие отменено"
    );
    let started_utc_ms = chrono::Utc::now().timestamp_millis();
    let started = Instant::now();
    let finish = match action {
        "nba-city" => {
            "Enter — как только появилось управление в City. 1 — вход не удался, ? — неизвестно."
        }
        "nba-match" => "Enter — матч работал. 1 — матч оборвался или завис, ? — неизвестно.",
        "telegram-message" => {
            "Enter — получено подтверждение сервера (галочка). 1 — сбой отправки, ? — неизвестно."
        }
        _ => {
            "1 — слышны оба участника, 2 — слышу только я, 3 — слышит только собеседник, 4 — звука нет, ? — неизвестно."
        }
    };
    let (observed, passed) = loop {
        let line = prompt(finish)?;
        match response(action, &line) {
            Ok(v) => break v,
            Err(e) => eprintln!("{e}"),
        }
    };
    let elapsed = started.elapsed().as_millis() as u64;
    let finished_utc_ms = chrono::Utc::now().timestamp_millis();
    let after = route(app);
    let connection = if before["known"] != true || after["known"] != true {
        "Unknown"
    } else if before == after {
        "ObservedStable"
    } else {
        "Changed"
    };
    let mut metrics = json!({});
    if matches!(action, "nba-match" | "discord-voice") {
        eprintln!(
            "Перепишите значения, которые показал клиент во время наблюдения. Enter пропускает поле."
        );
        let peer = prompt("Имя региона, сервера или реле (без секретов):")?;
        ensure!(
            peer.chars().count() <= 96 && !peer.chars().any(char::is_control),
            "Слишком длинная метка сервера"
        );
        metrics["server_or_relay"] = json!((!peer.is_empty()).then_some(peer));
        metrics["rtt_ms"] = json!(metric("RTT, мс:", 60_000.)?);
        metrics["jitter_ms"] = json!(metric("Джиттер, мс:", 60_000.)?);
        metrics["loss_percent"] = json!(metric("Потери, %:", 100.)?);
        if action == "discord-voice" {
            let interruptions = prompt("Число услышанных обрывов (Enter — неизвестно):")?;
            if !interruptions.is_empty() {
                metrics["audible_interruptions"] = json!(
                    interruptions
                        .parse::<u32>()
                        .context("Введите целое число обрывов")?
                );
            }
        }
    }
    let mut result = diagnostic_report::publish(
        &app.root,
        "scenario",
        json!({
            "schema":1,"kind":"ManualServiceObservation","action":action,"observation":observed,"passed":passed,
            "observation_source":"ClientUser","timing_source":"UserMarkedMonotonic","client_metrics":metrics,
            "load":load,"elapsed_ms":elapsed,"started_utc_ms":started_utc_ms,"finished_utc_ms":finished_utc_ms,
            "route_source":"UnmodifiedApplicationConfiguration","route_before":before,"route_after":after,
            "connection_state":connection, "active_context_observed":identity.is_ok(),
        }),
    )?;
    if let Some(passed) = passed {
        let verified = identity.and_then(|identity| {
            ensure!(
                connection == "ObservedStable",
                "Подключение не подтверждено в обоих замерах"
            );
            current::record_manual(
                app,
                &identity,
                action,
                passed,
                result["run_id"]
                    .as_str()
                    .context("Отсутствует идентификатор наблюдения")?,
            )
        });
        if let Err(error) = verified {
            eprintln!(
                "Наблюдение сохранено. Для подбора потребуется повторить его с подтверждённым профилем: {error}"
            );
            result["profile_evidence"] = json!({"saved":false,"reason":error.to_string()});
        } else {
            result["profile_evidence"] = json!({"saved":true});
        }
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_or_one_way_evidence_never_confirms_a_call() {
        assert_eq!(
            response("discord-voice", "1").unwrap(),
            ("Both", Some(true))
        );
        assert_eq!(response("discord-voice", "2").unwrap().1, Some(false));
        assert_eq!(response("nba-city", "?").unwrap().1, None);
        assert!(response("discord-voice", "").is_err());
    }

    #[test]
    fn missing_client_metrics_stay_unknown() {
        assert_eq!(parse_metric("", 100.).unwrap(), None);
        assert_eq!(parse_metric("0", 100.).unwrap(), Some(0.));
        assert_eq!(parse_metric("2,5", 100.).unwrap(), Some(2.5));
        for value in ["-1", "101", "inf", "NaN"] {
            assert!(parse_metric(value, 100.).is_err());
        }
    }
}
