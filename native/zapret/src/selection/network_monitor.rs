use super::{App, Journal, measurement_network, verify_measurement_network};
use anyhow::{Context, Result};
use chrono::{DateTime, Local, Utc};
use serde_json::{Value, json};
use std::{
    cell::Cell,
    fmt, fs,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};
use windows_sys::Win32::System::WindowsProgramming::{
    QueryInterruptTimePrecise, QueryUnbiasedInterruptTimePrecise,
};
use zapret_platform::NetworkEvents;

#[derive(Debug)]
struct Interrupted {
    log: PathBuf,
    suspended_ms: Option<u64>,
}

impl fmt::Display for Interrupted {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Автоподбор прерван. Отчёт {}", self.log.display())
    }
}

/// An observed path change invalidates all measurements in that run. Only a new
/// run may use the recovered connection, with a new baseline and journal.
pub(super) fn run_with_recovery(
    original: &Value,
    run: impl FnMut() -> Result<Value>,
    observe: impl FnMut() -> Result<Value>,
    pause: impl FnMut(Duration) -> Result<()>,
    announce: impl FnMut(bool) -> Result<()>,
) -> Result<Value> {
    run_with_clock(original, run, observe, pause, announce, SleepBias::measure)
}

fn run_with_clock(
    original: &Value,
    mut run: impl FnMut() -> Result<Value>,
    mut observe: impl FnMut() -> Result<Value>,
    mut pause: impl FnMut(Duration) -> Result<()>,
    mut announce: impl FnMut(bool) -> Result<()>,
    mut sleep_bias: impl FnMut() -> SleepBias,
) -> Result<Value> {
    let started = Instant::now();
    let initial_bias = sleep_bias();
    let first = match run() {
        Ok(value) => return Ok(value),
        Err(error) => error,
    };
    let Some(interrupted) = first.downcast_ref::<Interrupted>() else {
        return Err(first);
    };
    let Some(key) = original["key"].as_str().filter(|key| !key.is_empty()) else {
        return Err(first);
    };
    let mut suspended_ms = interrupted
        .suspended_ms
        .or_else(|| sleep_bias().suspended_since(initial_bias));
    let mut attempts = 0;
    let mut consecutive = 0;
    loop {
        let (limit, delay) = if suspended_ms.is_some() {
            (20, 500)
        } else {
            (6, 250)
        };
        if attempts == limit {
            break;
        }
        pause(Duration::from_millis(delay))?;
        let observed = observe();
        // The network can disappear before Windows enters standby. Discard
        // both the preceding sample and any read that straddled the transition.
        if suspended_ms.is_none()
            && let Some(milliseconds) = sleep_bias().suspended_since(initial_bias)
        {
            suspended_ms = Some(milliseconds);
            attempts = 0;
            consecutive = 0;
            continue;
        }
        attempts += 1;
        if observed.is_ok_and(|v| v["known"] == true && v["key"] == key) {
            consecutive += 1;
            if consecutive == 2 {
                announce(suspended_ms.is_some())?;
                let before_restart = started.elapsed();
                let mut report = run().with_context(|| {
                    format!("Повторный автоподбор завершился ошибкой. Первая остановка: {first:#}")
                })?;
                report["network_recovery"] = json!({"restarted":true,
                    "prior_elapsed_ms":before_restart.as_millis(),
                    "previous_report":interrupted.log.file_name().and_then(|name| name.to_str())});
                if let Some(suspended_ms) = suspended_ms {
                    report["network_recovery"]["suspended_ms"] = json!(suspended_ms);
                }
                if report["elapsed_ms"].is_number() {
                    report["elapsed_ms"] = json!(started.elapsed().as_secs_f64() * 1000.);
                }
                return Ok(report);
            }
        } else {
            consecutive = 0;
        }
    }
    Err(first)
}

/// Only include the cause, time and generated file name in a shareable report.
/// Older builds left their last interruption only in the menu log.
pub(crate) fn last_interruption(root: &Path) -> Result<Option<(DateTime<Utc>, String)>> {
    let menu = crate::runtime_file(root, "menu-errors.log")?;
    let mut last = None;
    if menu.is_file() {
        let tail = crate::maintenance::read_tail_text(&menu, 128 * 1024, 250)?;
        for line in tail.lines().rev() {
            let Some((time, "Подключение изменилось во время измерения")) =
                line.trim().split_once(' ')
            else {
                continue;
            };
            if let Ok(time) = DateTime::parse_from_rfc3339(time) {
                last = Some((
                    time.to_utc(),
                    "Изменение подключения. В этом журнале подробности не записаны.".to_owned(),
                ));
                break;
            }
        }
    }
    let dir = root.join("runtime");
    if !dir.is_dir() {
        return Ok(last);
    }
    let mut files = Vec::new();
    for item in fs::read_dir(dir)?.flatten() {
        let Ok(name) = item.file_name().into_string() else {
            continue;
        };
        let id = name
            .strip_prefix("test-native-")
            .and_then(|s| s.strip_suffix(".network.json"));
        if !id.is_some_and(|s| s.len() == 32 && s.bytes().all(|b| b.is_ascii_hexdigit())) {
            continue;
        }
        if let Ok(modified) = item.metadata().and_then(|m| m.modified()) {
            files.push((modified, name));
        }
    }
    files.sort_unstable_by(|a, b| b.cmp(a));
    for (_, name) in files.into_iter().take(8) {
        let Ok(path) = crate::runtime_file(root, &name) else {
            continue;
        };
        let Ok(bytes) = zapret_core::read_bounded(&path, 64 * 1024) else {
            continue;
        };
        let Ok(record) = serde_json::from_slice::<Value>(&bytes) else {
            continue;
        };
        let Some(time) = record["ObservedUtc"]
            .as_str()
            .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
        else {
            continue;
        };
        let time = time.to_utc();
        if record["Stage"] != "network-interrupted"
            || last.as_ref().is_some_and(|(old, _)| *old >= time)
        {
            continue;
        }
        let changes = super::NETWORK_PARTS
            .iter()
            .filter(|(key, _)| {
                record["before"][*key].is_string()
                    && record["after"][*key].is_string()
                    && record["before"][*key] != record["after"][*key]
            })
            .map(|(_, label)| *label)
            .collect::<Vec<_>>();
        let cause = if record["suspended_ms"].as_u64().is_some() {
            "Windows вышла из сна во время замера".into()
        } else if !record["after"].is_object() {
            "Windows не подтвердила состояние сети".into()
        } else if changes.is_empty() {
            "Изменилось подключение".into()
        } else {
            format!("Изменились параметры подключения: {}", changes.join(", "))
        };
        last = Some((time, format!("{cause}. Отчёт {name}.")));
    }
    Ok(last.map(|(time, reason)| {
        (
            time,
            format!(
                "{} — {reason}",
                time.with_timezone(&Local).format("%d.%m.%Y %H:%M:%S")
            ),
        )
    }))
}

#[derive(Clone, Copy)]
struct SleepBias {
    minimum: u64,
    maximum: u64,
}

impl SleepBias {
    fn measure() -> Self {
        let (mut before, mut awake, mut after) = (0, 0, 0);
        // Bound the difference because the thread can be descheduled between
        // reading the inclusive and exclusive Windows interrupt clocks.
        unsafe {
            QueryInterruptTimePrecise(&mut before);
            QueryUnbiasedInterruptTimePrecise(&mut awake);
            QueryInterruptTimePrecise(&mut after);
        }
        Self::between(before, awake, after)
    }

    fn between(before: u64, awake: u64, after: u64) -> Self {
        Self {
            minimum: before.saturating_sub(awake),
            maximum: after.saturating_sub(awake),
        }
    }

    fn suspended_since(self, initial: Self) -> Option<u64> {
        // The interrupt clocks count in 100 ns units. Allow a small margin
        // for clock sampling before treating the increase as a power transition.
        let milliseconds = self.minimum.saturating_sub(initial.maximum) / 10_000;
        (milliseconds >= 250).then_some(milliseconds)
    }
}

pub(super) struct Monitor {
    original: Value,
    initial_sleep_bias: SleepBias,
    events: Option<NetworkEvents>,
    previous: Cell<Option<(Instant, u64)>>,
    reads: Cell<u64>,
    skipped: Cell<u64>,
    duration: Cell<Duration>,
}

fn needs_read(fresh: bool, age: Duration, watched: bool, changed: bool) -> bool {
    // DNS, proxy policy and NLM changes need not emit a route notification.
    fresh || changed || age >= Duration::from_secs(if watched { 5 } else { 1 })
}

impl Monitor {
    pub(super) fn new(original: &Value) -> Self {
        Self {
            original: original.clone(),
            initial_sleep_bias: SleepBias::measure(),
            events: NetworkEvents::subscribe(),
            previous: Cell::new(None),
            reads: Cell::new(0),
            skipped: Cell::new(0),
            duration: Cell::new(Duration::ZERO),
        }
    }

    pub(super) fn generation(&self) -> Option<u64> {
        self.events.as_ref().map(NetworkEvents::generation)
    }

    pub(super) fn check_resume(&self, journal: &Path) -> Result<()> {
        self.check_sleep_bias(journal, SleepBias::measure())
    }

    fn check_sleep_bias(&self, journal: &Path, sample: SleepBias) -> Result<()> {
        if let Some(milliseconds) = sample.suspended_since(self.initial_sleep_bias) {
            return self.interrupt(
                journal,
                anyhow::anyhow!("Компьютер вышел из сна во время измерения"),
                None,
                Some(milliseconds),
            );
        }
        Ok(())
    }

    fn interrupt(
        &self,
        journal: &Path,
        error: anyhow::Error,
        after: Option<&Value>,
        suspended_ms: Option<u64>,
    ) -> Result<()> {
        let mut record = json!({"Stage":"network-interrupted","ObservedUtc":chrono::Utc::now(),"reason":format!("{error:#}"),
            "before":self.original["key_parts"],"after":after,
            "network_monitor":self.metrics(),"journal":journal.file_name().and_then(|name| name.to_str())});
        if let Some(suspended_ms) = suspended_ms {
            record["suspended_ms"] = json!(suspended_ms);
        }
        let log = journal.with_extension("network.json");
        zapret_core::atomic_write(&log, &serde_json::to_vec_pretty(&record)?).with_context(
            || {
                format!(
                    "{error:#}. Не удалось сохранить причину в {}",
                    log.display()
                )
            },
        )?;
        Journal::open(journal)
            .and_then(|mut file| file.append(&record))
            .with_context(|| format!("{error:#}. Не удалось дополнить журнал замеров"))?;
        Err(error.context(Interrupted { log, suspended_ms }))
    }

    pub(super) fn check(&self, app: &App, journal: &Path, fresh: bool) -> Result<()> {
        self.check_resume(journal)?;
        let generation = self.generation().unwrap_or(0);
        if self.previous.get().is_some_and(|(last, old)| {
            !needs_read(
                fresh,
                last.elapsed(),
                self.events.is_some(),
                old != generation,
            )
        }) {
            self.skipped.set(self.skipped.get() + 1);
            return Ok(());
        }
        let start = Instant::now();
        let current = measurement_network(app);
        self.reads.set(self.reads.get() + 1);
        self.duration.set(self.duration.get() + start.elapsed());
        self.check_resume(journal)?;
        let checked = current
            .as_ref()
            .map_err(|e| anyhow::anyhow!("{e:#}"))
            .and_then(|value| {
                let result = verify_measurement_network(
                    self.original["key"].as_str().unwrap_or(""),
                    &self.original["key_parts"],
                    value,
                );
                if result.is_err() && value["gateway_hash"] != self.original["gateway_hash"] {
                    result.context("Изменился шлюз по умолчанию")
                } else {
                    result
                }
            });
        if let Err(error) = checked {
            return self.interrupt(
                journal,
                error,
                current.as_ref().ok().map(|v| &v["key_parts"]),
                None,
            );
        }
        self.previous.set(Some((start, generation)));
        Ok(())
    }

    pub(super) fn metrics(&self) -> Value {
        json!({"notifications":self.events.is_some(),"reads":self.reads.get(),"cached_checks":self.skipped.get(),
            "read_ms":self.duration.get().as_secs_f64()*1000.})
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn interrupted() -> anyhow::Error {
        anyhow::anyhow!("sample changed").context(Interrupted {
            log: PathBuf::from("trial.network.json"),
            suspended_ms: None,
        })
    }

    #[test]
    fn transient_change_discards_the_run_and_requires_two_matching_samples() {
        let home = json!({"known":true,"key":"home"});
        let away = json!({"known":true,"key":"other"});
        let mut samples = [
            away,
            home.clone(),
            json!({"known":false,"key":"home"}),
            home.clone(),
            home.clone(),
        ]
        .into_iter();
        let mut runs = [
            Err(interrupted()),
            Ok(json!({"run_id":"fresh", "rows":[2],"elapsed_ms":30})),
        ]
        .into_iter();
        let mut pauses = 0;
        let mut restarts = 0;
        let report = run_with_recovery(
            &home,
            || runs.next().unwrap(),
            || Ok(samples.next().unwrap()),
            |delay| {
                assert_eq!(delay, Duration::from_millis(250));
                pauses += 1;
                Ok(())
            },
            |after_sleep| {
                assert!(!after_sleep);
                restarts += 1;
                Ok(())
            },
        )
        .unwrap();
        assert_eq!((pauses, restarts), (5, 1));
        assert_eq!(report["rows"], json!([2]));
        assert_eq!(
            report["network_recovery"]["previous_report"],
            "trial.network.json"
        );
    }

    #[test]
    fn persistent_change_unavailable_state_and_cancellation_never_restart() {
        let home = json!({"known":true,"key":"home"});
        for current in [
            Ok(json!({"known":true,"key":"away"})),
            Ok(json!({"known":false})),
            Err("read error"),
        ] {
            let mut reads = 0;
            let result = run_with_recovery(
                &home,
                || Err(interrupted()),
                || {
                    reads += 1;
                    current.clone().map_err(anyhow::Error::msg)
                },
                |_| Ok(()),
                |_| panic!("unstable connection must not restart"),
            );
            assert!(result.unwrap_err().is::<Interrupted>());
            assert_eq!(reads, 6);
        }
        let cancelled = run_with_recovery(
            &home,
            || Err(interrupted()),
            || panic!(),
            |_| anyhow::bail!("cancelled"),
            |_| panic!(),
        );
        assert_eq!(cancelled.unwrap_err().to_string(), "cancelled");
    }

    #[test]
    fn unrelated_errors_are_returned_and_a_second_interruption_is_terminal() {
        let home = json!({"known":true,"key":"home"});
        let original = run_with_recovery(
            &home,
            || anyhow::bail!("engine stopped"),
            || panic!(),
            |_| panic!(),
            |_| panic!(),
        );
        assert_eq!(original.unwrap_err().to_string(), "engine stopped");
        let mut runs = 0;
        let failed = run_with_recovery(
            &home,
            || {
                runs += 1;
                Err(interrupted())
            },
            || Ok(home.clone()),
            |_| Ok(()),
            |_| Ok(()),
        );
        assert!(format!("{:#}", failed.unwrap_err()).contains("Повторный автоподбор"));
        assert_eq!(runs, 2);
    }

    #[test]
    fn descheduling_does_not_look_like_sleep_and_sleep_discards_the_old_run() {
        const TICKS_PER_MS: u64 = 10_000;
        let sample = |before, awake, after| {
            SleepBias::between(
                before * TICKS_PER_MS,
                awake * TICKS_PER_MS,
                after * TICKS_PER_MS,
            )
        };
        let home = json!({"known":true,"key":"home","key_parts":{"interfaces":"PRIVATE"}});
        let mut monitor = Monitor::new(&home);
        monitor.initial_sleep_bias = sample(15_000, 10_000, 15_001);
        let temp = tempfile::tempdir().unwrap();
        let runtime = temp.path().join("runtime");
        fs::create_dir(&runtime).unwrap();
        let journal = runtime.join("test-native-00000000000000000000000000000001.jsonl");
        // Both clocks advanced while the thread waited. Uncertainty in the
        // first and last calls bounds the offset even with long descheduling.
        monitor
            .check_sleep_bias(&journal, sample(31_000, 30_000, 101_000))
            .unwrap();
        monitor
            .check_sleep_bias(&journal, sample(125_200, 120_000, 125_201))
            .unwrap();
        assert!(!journal.exists());

        let awake = sample(153_200, 120_000, 153_201);
        let mut runs = 0;
        let mut reads = 0;
        let result = run_with_recovery(
            &home,
            || {
                runs += 1;
                if runs == 1 {
                    monitor.check_sleep_bias(&journal, awake)?;
                    panic!("samples taken before sleep must not be committed");
                }
                let mut fresh = Monitor::new(&home);
                fresh.initial_sleep_bias = awake;
                fresh.check_sleep_bias(&journal, sample(164_200, 131_000, 164_201))?;
                Ok(json!({"run_id":"fresh","rows":[2]}))
            },
            || {
                reads += 1;
                Ok(if reads < 10 {
                    json!({"known":false})
                } else {
                    home.clone()
                })
            },
            |delay| {
                assert_eq!(delay, Duration::from_millis(500));
                Ok(())
            },
            |after_sleep| {
                assert!(after_sleep);
                Ok(())
            },
        )
        .unwrap();
        assert_eq!((runs, reads), (2, 11));
        assert_eq!(result["rows"], json!([2]));
        assert_eq!(result["network_recovery"]["suspended_ms"], 28_199);
        let record: Value =
            serde_json::from_slice(&fs::read(journal.with_extension("network.json")).unwrap())
                .unwrap();
        assert_eq!(record["suspended_ms"], 28_199);
        assert_eq!(record["Stage"], "network-interrupted");
        let summary = last_interruption(temp.path()).unwrap().unwrap().1;
        assert!(!summary.contains("PRIVATE"));
        assert!(summary.contains("вышла из сна"));
    }

    #[test]
    fn windows_interrupt_clock_is_available_in_the_controller() {
        let start = SleepBias::measure();
        assert!(start.maximum >= start.minimum);
    }

    #[test]
    fn network_loss_before_standby_uses_the_resume_window_and_discards_old_reads() {
        let home = json!({"known":true,"key":"home"});
        let reads = Cell::new(0);
        let mut pauses = Vec::new();
        let mut runs = 0;
        let report = run_with_clock(
            &home,
            || {
                runs += 1;
                if runs == 1 {
                    return Err(interrupted());
                }
                assert_eq!(reads.get(), 11);
                Ok(json!({"run_id":"fresh","rows":[2]}))
            },
            || {
                reads.set(reads.get() + 1);
                Ok(if matches!(reads.get(), 1 | 2 | 10 | 11) {
                    home.clone()
                } else {
                    json!({"known":false})
                })
            },
            |delay| {
                pauses.push(delay.as_millis());
                Ok(())
            },
            |after_sleep| {
                assert!(after_sleep);
                Ok(())
            },
            || {
                let bias_ms = if reads.get() < 2 { 5_000 } else { 14_097 };
                SleepBias::between(bias_ms * 10_000, 0, bias_ms * 10_000)
            },
        )
        .unwrap();
        assert_eq!(runs, 2);
        assert_eq!(pauses[..2], [250; 2]);
        assert_eq!(pauses[2..], [500; 9]);
        assert_eq!(report["network_recovery"]["suspended_ms"], 9_097);
        assert_eq!(
            report["network_recovery"]["previous_report"],
            "trial.network.json"
        );
    }

    #[test]
    fn sleep_recovery_wait_is_bounded_and_rejects_a_different_network() {
        let home = json!({"known":true,"key":"home"});
        let mut reads = 0;
        let result = run_with_recovery(
            &home,
            || {
                Err(anyhow::anyhow!("system resumed").context(Interrupted {
                    log: PathBuf::from("trial.network.json"),
                    suspended_ms: Some(15_000),
                }))
            },
            || {
                reads += 1;
                Ok(json!({"known":true,"key":"other"}))
            },
            |delay| {
                assert_eq!(delay, Duration::from_millis(500));
                Ok(())
            },
            |_| panic!("a different network must not restart the run"),
        );
        assert!(result.unwrap_err().is::<Interrupted>());
        assert_eq!(reads, 20);
    }

    #[test]
    fn interruption_summary_reads_legacy_menu_and_sanitizes_newer_evidence() {
        let temp = tempfile::tempdir().unwrap();
        let runtime = temp.path().join("runtime");
        fs::create_dir(&runtime).unwrap();
        fs::write(
            runtime.join("menu-errors.log"),
            "2026-01-01T00:00:00Z Подключение изменилось во время измерения\n",
        )
        .unwrap();
        assert!(
            last_interruption(temp.path())
                .unwrap()
                .unwrap()
                .1
                .contains("подробности не записаны")
        );
        let name = "test-native-00000000000000000000000000000001.network.json";
        let data = json!({"Stage":"network-interrupted","ObservedUtc":"2026-01-02T01:02:03Z","reason":"PRIVATE","before":{"dns":"PRIVATE"},"after":{"dns":"other"}});
        fs::write(runtime.join(name), serde_json::to_vec(&data).unwrap()).unwrap();
        fs::write(runtime.join("test-native-invalid.network.json"), b"{}").unwrap();
        let (time, reason) = last_interruption(temp.path()).unwrap().unwrap();
        assert_eq!(time.to_rfc3339(), "2026-01-02T01:02:03+00:00");
        assert!(
            reason.contains("настройки DNS")
                && reason.contains(name)
                && !reason.contains("PRIVATE")
        );
    }

    #[test]
    fn notifications_polling_and_commit_each_invalidate_the_cache() {
        let short = Duration::from_millis(50);
        assert!(!needs_read(false, short, true, false));
        assert!(needs_read(true, short, true, false));
        assert!(needs_read(false, short, true, true));
        assert!(needs_read(false, Duration::from_secs(5), true, false));
        assert!(needs_read(false, Duration::from_secs(1), false, false));
    }
}
