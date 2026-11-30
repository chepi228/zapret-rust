use super::*;

pub(super) const RETRY_PRUNING: &str = "three_dominating_profiles_and_all_gains_covered";

pub(super) fn panel(
    targets: &[Target],
    baseline: &[Row],
    active: &[Row],
    controls: &[Target],
) -> Vec<Target> {
    let mut selected = BTreeSet::new();
    let mut groups = BTreeMap::<&str, Vec<&Target>>::new();
    for target in targets {
        groups.entry(&target.group).or_default().push(target);
    }
    for (group, members) in groups {
        match group {
            "Clean" => {
                selected.extend(controls.iter().map(Target::key));
                selected.extend(
                    baseline
                        .iter()
                        .chain(active)
                        .filter(|r| {
                            r.group == "Clean"
                                && crate::selection_latency::steam_target(&r.name)
                                && (r.state != "OK" || r.flaky)
                        })
                        .map(Row::key),
                );
            }
            // The quick ranking uses service results and controls. DPI probes
            // are still measured on the baseline and every full trial.
            "DPI" => {}
            _ => {
                // Prefer actions users can notice (image, validated download, API) over a home page.
                let representative = members
                    .iter()
                    .find(|t| {
                        matches!(
                            t.name.as_str(),
                            "media_file" | "game_icon" | "thumbnail" | "store_image" | "oembed"
                        )
                    })
                    .or_else(|| members.iter().find(|t| t.expected.is_some()))
                    .unwrap_or(&members[0]);
                selected.insert(representative.key());
                selected.extend(
                    baseline
                        .iter()
                        .chain(active)
                        .filter(|r| r.group == group && (r.state != "OK" || r.flaky))
                        .map(Row::key),
                );
            }
        }
    }
    targets
        .iter()
        .filter(|t| selected.contains(&t.key()))
        .cloned()
        .collect()
}

fn control_ok(t: &Target, rows: &[Value], clean: &BTreeMap<String, f64>) -> bool {
    let field = if t.url.starts_with("http://") {
        "tcp_ms"
    } else {
        "tls_ms"
    };
    rows.iter()
        .find(|r| r["group"] == t.group && r["name"] == t.name && r["url"] == t.url)
        .is_some_and(|r| {
            crate::selection_latency::stable(r)
                && r["code"].as_str().is_some_and(|code| code.starts_with('2'))
                && r[field]
                    .as_f64()
                    .zip(clean.get(&t.name))
                    .is_some_and(|(ms, base)| ms > 0. && ms <= base + 500.)
        })
}

fn reliable_controls(
    candidates: &[Target],
    primary: &str,
    results: &BTreeMap<String, Vec<Value>>,
    clean: &BTreeMap<String, f64>,
) -> Vec<Target> {
    let Some(active) = results.get(primary) else {
        return Vec::new();
    };
    let mut controls: Vec<_> = candidates
        .iter()
        .filter(|t| control_ok(t, active, clean))
        .collect();
    controls.sort_by_cached_key(|t| {
        std::cmp::Reverse(
            results
                .values()
                .filter(|rows| control_ok(t, rows, clean))
                .count(),
        )
    });
    controls.into_iter().take(4).cloned().collect()
}

pub(super) fn finalists(
    pool: &[Strategy],
    primary: &str,
    results: &BTreeMap<String, Vec<Value>>,
    clean: &BTreeMap<String, f64>,
    controls: &[Target],
) -> Vec<Strategy> {
    let Some(active) = results.get(primary) else {
        return pool.to_vec();
    };
    if pool.iter().any(|s| !results.contains_key(&s.id)) {
        return pool.to_vec();
    }
    let healthy = |rows: &[Value]| controls.iter().all(|t| control_ok(t, rows, clean));
    if controls.len() < 2 || !healthy(active) {
        return pool.to_vec();
    }
    struct Evidence<'a> {
        strategy: &'a Strategy,
        healthy: bool,
        coverage: (usize, u64, u64),
        points: Option<f64>,
        gains: BTreeSet<String>,
    }
    let mut ranked: Vec<_> = pool
        .iter()
        .map(|strategy| {
            let rows = &results[&strategy.id];
            let points = crate::selection_latency::compare_panel(active, rows, Panel::Services)
                .and_then(|pair| pair.service_score)
                .map(|score| score.points);
            Evidence {
                strategy,
                healthy: healthy(rows),
                coverage: crate::selection_latency::availability_rank(rows),
                points,
                gains: gains::improvements(active, rows, clean, Panel::Services),
            }
        })
        .collect();
    ranked.sort_by(|a, b| {
        b.healthy
            .cmp(&a.healthy)
            .then_with(|| b.coverage.cmp(&a.coverage))
            .then_with(|| {
                b.points
                    .unwrap_or(f64::NEG_INFINITY)
                    .total_cmp(&a.points.unwrap_or(f64::NEG_INFINITY))
            })
            .then_with(|| a.strategy.id.cmp(&b.strategy.id))
    });
    if ranked.iter().filter(|r| r.healthy).count() < 2 {
        return pool.to_vec();
    }
    let mut chosen = BTreeSet::from([primary.to_owned()]);
    chosen.extend(
        ranked
            .iter()
            .filter(|r| r.healthy && r.strategy.id != primary)
            .take(3)
            .map(|r| r.strategy.id.clone()),
    );
    let mut uncovered: BTreeSet<_> = ranked
        .iter()
        .flat_map(|r| r.gains.iter().cloned())
        .collect();
    for r in ranked.iter().filter(|r| chosen.contains(&r.strategy.id)) {
        uncovered.retain(|key| !r.gains.contains(key));
    }
    // Prefer healthy representatives covering the most outstanding gains.
    // max_by_key takes the last tie, so iterate in reverse ranking order.
    while !uncovered.is_empty() {
        let best = ranked
            .iter()
            .rev()
            .map(|r| (r, r.gains.intersection(&uncovered).count()))
            .filter(|(_, count)| *count > 0)
            .max_by_key(|(r, count)| (r.healthy, *count));
        let Some((candidate, _)) = best else { break };
        chosen.insert(candidate.strategy.id.clone());
        uncovered.retain(|key| !candidate.gains.contains(key));
    }
    pool.iter()
        .filter(|s| chosen.contains(&s.id))
        .cloned()
        .collect()
}

fn screening_order(
    targets: &[Target],
    active: &[Row],
    results: &BTreeMap<String, Vec<Value>>,
    parallel: usize,
) -> Vec<Target> {
    let mut order = trial_order(targets, active, parallel);
    if order.len() <= parallel {
        return order;
    }
    // Start expensive work early. Among similar costs, prefer targets whose
    // outcome has already differed between profiles in this network session.
    let mut costs = BTreeMap::<(&str, &str, &str), (u64, bool, bool)>::new();
    for row in results.values().flatten() {
        let (Some(group), Some(name), Some(url)) = (
            row["group"].as_str(),
            row["name"].as_str(),
            row["url"].as_str(),
        ) else {
            continue;
        };
        let entry = costs.entry((group, name, url)).or_default();
        entry.0 = entry
            .0
            .max(row["total_ms"].as_f64().unwrap_or_default() as u64);
        entry.1 |= row["state"] == "OK";
        entry.2 |= row["state"] != "OK";
    }
    order.sort_by_cached_key(|t| {
        let (cost_ms, success, failure) = costs
            .get(&(t.group.as_str(), t.name.as_str(), t.url.as_str()))
            .copied()
            .unwrap_or_default();
        std::cmp::Reverse((cost_ms / 250, success && failure, cost_ms))
    });
    order
}

fn redundant_retries(
    primary: &str,
    completed: &BTreeMap<String, Vec<Value>>,
    first: &[Value],
    pending: &BTreeSet<String>,
    controls: &[Target],
    clean: &BTreeMap<String, f64>,
) -> bool {
    if controls.len() < 2 || pending.is_empty() {
        return false;
    }
    let Some(reference) = completed.get(primary) else {
        return false;
    };
    if reference.len() != first.len() {
        return false;
    }
    // Optimistic bound: every pending retry succeeds. A second attempt can
    // never count as first-try success or restore a previously failed control.
    let mut best_case = first.to_vec();
    for row in &mut best_case {
        let key = format!(
            "{}|{}|{}",
            row["group"].as_str().unwrap_or(""),
            row["name"].as_str().unwrap_or(""),
            row["url"].as_str().unwrap_or("")
        );
        if pending.contains(&key) {
            row["state"] = json!("OK");
            row["tries"] = json!(2);
            row["certificate_validated"] = json!(true);
            row["code"] = json!("200");
            row["tcp_ms"] = json!(1.);
            row["tls_ms"] = json!(1.);
        }
    }
    let upper = crate::selection_latency::availability_rank(&best_case);
    let healthy = |rows: &[Value]| controls.iter().all(|t| control_ok(t, rows, clean));
    if !healthy(reference) {
        return false;
    }
    let stronger: Vec<_> = completed
        .iter()
        .filter(|(id, rows)| {
            id.as_str() != primary
                && healthy(rows)
                && crate::selection_latency::availability_rank(rows) > upper
        })
        .map(|(_, rows)| rows)
        .collect();
    if stronger.len() < 3 {
        return false;
    }
    let possible_gains = gains::improvements(reference, &best_case, clean, Panel::Services);
    // One stronger profile must cover the entire set, to retain an equally
    // reliable representative if the shortlist adds candidates for those gains.
    possible_gains.is_empty()
        || stronger.into_iter().any(|rows| {
            let covered = gains::improvements(reference, rows, clean, Panel::Services);
            possible_gains.is_subset(&covered)
                && possible_gains.is_disjoint(&gains::improvements(
                    rows,
                    &best_case,
                    clean,
                    Panel::Services,
                ))
        })
}

#[allow(clippy::too_many_arguments)]
pub(super) fn screen(
    context: &RunContext<'_>,
    settings: &Settings,
    pool: &[Strategy],
    targets: &[Target],
    controls: &[Target],
    primary_rows: &[Row],
    controls_stable: bool,
    arguments: &TestArgs,
    metadata: &Value,
    clean: &BTreeMap<String, f64>,
) -> Result<(Vec<Strategy>, Vec<Target>, Value)> {
    let keys: BTreeSet<_> = targets.iter().map(Target::key).collect();
    let active: Vec<_> = primary_rows
        .iter()
        .filter(|r| keys.contains(&r.key()))
        .cloned()
        .collect();
    let primary = settings.get("alt");
    let mut results = BTreeMap::from([(primary.to_owned(), probe_details(&active))]);
    let mut skipped_retries = BTreeMap::new();
    let mut schedule: Vec<_> = pool
        .iter()
        .filter(|s| s.id != settings.get("alt"))
        .cloned()
        .collect();
    let mut seed = arguments
        .seed
        .unwrap_or_else(|| Utc::now().timestamp_micros() as u64)
        .max(1);
    shuffle(&mut schedule, &mut seed);
    let start = Instant::now();
    crate::selection_ui::progress(
        context.app,
        &format!(
            "Короткий отбор: {} профилей, {} общих адресов.",
            pool.len(),
            targets.len()
        ),
    )?;
    for (index, s) in schedule.iter().enumerate() {
        context.assert_current()?;
        crate::selection_ui::heading(
            context.app,
            &format!(
                "[{}/{}] Короткая проверка {}",
                index + 1,
                pool.len(),
                s.display_name()
            ),
        )?;
        let mut info = metadata.clone();
        info["Stage"] = json!("quick-screen");
        info["StrategyId"] = json!(s.id);
        let ordered = screening_order(targets, &active, &results, arguments.parallel());
        let launch_clock = Instant::now();
        let child = launch(
            context,
            settings,
            &s.id,
            false,
            engine_budget(targets.len(), arguments, false)?,
        );
        context.record_phase("quick-screen", |times| {
            times.launch_ms += launch_clock.elapsed().as_secs_f64() * 1000.
        });
        let result = run_trial(child, |engine| {
            let first = first_pass(
                context,
                &ordered,
                arguments,
                engine,
                &info,
                arguments.parallel().into(),
            )?;
            let retry_plan = retries::Plan::new(
                &first,
                clean,
                &BTreeSet::new(),
                arguments.retry_parallel() < arguments.parallel(),
            );
            if controls_stable && !retry_plan.first.is_empty() {
                let pending = retry_plan
                    .first
                    .union(&retry_plan.reserve)
                    .cloned()
                    .collect();
                if redundant_retries(
                    primary,
                    &results,
                    &probe_details(&first),
                    &pending,
                    controls,
                    clean,
                ) {
                    skipped_retries.insert(s.id.clone(), retry_plan.first.len());
                    return Ok((first, false));
                }
            }
            finish_measurement(
                context, &ordered, arguments, engine, &info, clean, first, retry_plan,
            )
        });
        if let Some((rows, _)) = context.candidate(&s.id, settings.get("alt"), result)? {
            results.insert(s.id.clone(), probe_details(&rows));
        }
    }
    let after = super::controls(context, controls, arguments, metadata, "quick-end")?;
    // A standby is eligible only when both fresh no-engine probes succeeded.
    let available: Vec<_> = controls
        .iter()
        .filter(|t| {
            let tested: Vec<_> = after.iter().filter(|r| r.key() == t.key()).collect();
            tested.len() == 2
                && tested
                    .iter()
                    .all(|r| r.healthy_control(clean.get(&t.name).copied()))
        })
        .cloned()
        .collect();
    let reliable = reliable_controls(&available, settings.get("alt"), &results, clean);
    let stable = controls_stable && reliable.len() >= 2;
    let completed: Vec<_> = pool
        .iter()
        .filter(|s| results.contains_key(&s.id))
        .cloned()
        .collect();
    let chosen = if stable {
        finalists(
            &completed,
            settings.get("alt"),
            &results,
            clean,
            &reliable[..2],
        )
    } else {
        completed
    };
    let report = json!({"targets":targets.iter().map(Target::key).collect::<Vec<_>>(),"screened":pool.len(),
        "retry_pruning":RETRY_PRUNING,
        "elapsed_ms":start.elapsed().as_secs_f64()*1000.,"controls_stable":stable,"controls":reliable.iter().map(Target::key).collect::<Vec<_>>(),"finalists":chosen.iter().map(|s|&s.id).collect::<Vec<_>>(),"skipped_retries_by_profile":skipped_retries,"details":results});
    Ok((chosen, reliable, report))
}

#[cfg(test)]
mod tests {
    use super::*;
    fn row(group: &str, name: &str, ok: bool) -> Value {
        json!({"group":group,"name":name,"url":format!("https://{name}.example/"),"state":if ok{"OK"}else{"FAIL"},
            "tries":1,"code":"200","certificate_validated":true,"tls_ms":40.})
    }
    fn controls_panel() -> Vec<Target> {
        ["a", "b"]
            .iter()
            .map(|name| Target {
                group: "Clean".into(),
                name: (*name).into(),
                url: format!("https://{name}.example/"),
                post: false,
                expected: None,
                peer: None,
            })
            .collect()
    }

    #[test]
    fn skipping_retries_needs_three_dominating_profiles_and_healthy_controls() {
        let controls = controls_panel();
        let clean = BTreeMap::from([("a".into(), 40.), ("b".into(), 40.)]);
        let mut good = vec![
            row("Clean", "a", true),
            row("Clean", "b", true),
            row("YouTube", "web", true),
        ];
        let mut failed = good.clone();
        failed[2]["state"] = json!("FAIL");
        let key = "YouTube|web|https://web.example/".to_owned();
        let retry = BTreeSet::from([key]);
        let mut finished = BTreeMap::from([
            ("p".into(), good.clone()),
            ("1".into(), good.clone()),
            ("2".into(), good.clone()),
        ]);
        assert!(!redundant_retries(
            "p", &finished, &failed, &retry, &controls, &clean
        ));
        finished.insert("3".into(), good.clone());
        assert!(redundant_retries(
            "p", &finished, &failed, &retry, &controls, &clean
        ));
        assert!(!redundant_retries(
            "p",
            &finished,
            &failed,
            &retry,
            &controls[..1],
            &clean
        ));
        good[0]["state"] = json!("FAIL");
        finished.insert("p".into(), good);
        assert!(!redundant_retries(
            "p", &finished, &failed, &retry, &controls, &clean
        ));
    }

    #[test]
    fn skipping_retries_requires_one_stronger_profile_covering_all_possible_gains() {
        let controls = controls_panel();
        let clean = BTreeMap::from([("a".into(), 40.), ("b".into(), 40.)]);
        let reference = vec![
            row("Clean", "a", true),
            row("Clean", "b", true),
            row("YouTube", "web", false),
            row("YouTube", "video", false),
            row("YouTube", "cdn", true),
            row("YouTube", "image", true),
        ];
        let mut first = reference.clone();
        first[4]["state"] = json!("FAIL");
        first[5]["state"] = json!("FAIL");
        let pending = BTreeSet::from([
            "YouTube|web|https://web.example/".to_owned(),
            "YouTube|video|https://video.example/".to_owned(),
        ]);
        let mut web = reference.clone();
        web[2]["state"] = json!("OK");
        let mut video = reference.clone();
        video[3]["state"] = json!("OK");
        let mut finished = BTreeMap::from([
            ("p".into(), reference),
            ("1".into(), web.clone()),
            ("2".into(), video),
            ("3".into(), web.clone()),
        ]);
        assert!(!redundant_retries(
            "p", &finished, &first, &pending, &controls, &clean
        ));
        web[3]["state"] = json!("OK");
        finished.insert("3".into(), web);
        assert!(redundant_retries(
            "p", &finished, &first, &pending, &controls, &clean
        ));

        // One candidate has already proved a stable first response. An
        // existing recovery on retry is weaker evidence for that action.
        first[2]["state"] = json!("OK");
        let mut still_pending = pending;
        still_pending.remove("YouTube|web|https://web.example/");
        finished.get_mut("3").unwrap()[2]["tries"] = json!(2);
        assert!(!redundant_retries(
            "p",
            &finished,
            &first,
            &still_pending,
            &controls,
            &clean
        ));
    }

    #[test]
    fn standby_controls_must_work_on_the_primary_and_survive_the_screen() {
        let controls: Vec<_> = ["a", "b", "c", "d"]
            .into_iter()
            .map(|n| Target {
                group: "Clean".into(),
                name: n.into(),
                url: format!("https://{n}.example/"),
                post: false,
                expected: None,
                peer: None,
            })
            .collect();
        let clean = controls.iter().map(|t| (t.name.clone(), 40.)).collect();
        let mut results = BTreeMap::new();
        for profile in ["primary", "1", "2"] {
            let rows = controls
                .iter()
                .map(|t| {
                    let ok = match t.name.as_str() {
                        "a" => profile == "primary",
                        "d" => profile != "primary",
                        _ => true,
                    };
                    row("Clean", &t.name, ok)
                })
                .collect();
            results.insert(profile.to_owned(), rows);
        }
        let selected = reliable_controls(&controls, "primary", &results, &clean);
        assert_eq!(
            selected.iter().map(|t| t.name.as_str()).collect::<Vec<_>>(),
            ["b", "c", "a"]
        );
    }

    #[test]
    fn retains_current_and_unique_repair_outside_three_leaders() {
        let pool: Vec<_> = (1..=6)
            .map(|i| Strategy {
                id: i.to_string(),
                ..Default::default()
            })
            .collect();
        let mut results: BTreeMap<_, _> = pool
            .iter()
            .map(|s| {
                (
                    s.id.clone(),
                    vec![
                        row("Clean", "a", true),
                        row("Clean", "b", true),
                        row("Discord", "file", s.id == "6"),
                        row("YouTube", "web", s.id != "6"),
                        row("Roblox", "icon", s.id != "6"),
                        row("CDN", "file", s.id != "6"),
                    ],
                )
            })
            .collect();
        let clean = BTreeMap::from([("a".into(), 40.), ("b".into(), 40.)]);
        let chosen = finalists(&pool, "5", &results, &clean, &controls_panel());
        assert_eq!(chosen.len(), 5);
        assert!(chosen.iter().any(|s| s.id == "5") && chosen.iter().any(|s| s.id == "6"));
        // Two lower-ranked candidates repair the same address. Keep the better one.
        results.insert("4".into(), results["6"].clone());
        let chosen = finalists(&pool, "5", &results, &clean, &controls_panel());
        assert_eq!(
            chosen.iter().map(|s| s.id.as_str()).collect::<Vec<_>>(),
            ["1", "2", "3", "4", "5"]
        );
        let mut missing = results.clone();
        let removed = missing.remove("2").unwrap();
        missing.insert("unknown".into(), removed);
        assert_eq!(
            finalists(&pool, "5", &missing, &clean, &controls_panel()),
            pool
        );
        results.get_mut("5").unwrap()[0]["state"] = json!("FAIL");
        assert_eq!(
            finalists(&pool, "5", &results, &clean, &controls_panel()),
            pool
        );
    }

    #[test]
    #[ignore = "requires ZAPRET_QUICK_REPLAY_DIR with recorded reports and first-attempt journals"]
    fn replay_quick_retries() {
        use std::io::{BufRead, BufReader};
        let dir = PathBuf::from(std::env::var_os("ZAPRET_QUICK_REPLAY_DIR").unwrap());
        let mut checked = 0;
        for entry in std::fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path();
            let name = path
                .file_stem()
                .and_then(|name| name.to_str())
                .unwrap_or("");
            if path.extension().is_none_or(|ext| ext != "json")
                || !name
                    .strip_prefix("test-native-")
                    .is_some_and(|id| id.len() == 32)
                || !path.with_extension("jsonl").is_file()
            {
                continue;
            }
            let report: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
            let quick = &report["quick_screen"];
            let Some(control_keys) = quick["controls"].as_array() else {
                continue;
            };
            if quick["controls_stable"] != true || control_keys.len() < 2 {
                continue;
            }
            let primary = report["primary"].as_str().unwrap();
            let details: BTreeMap<String, Vec<Value>> =
                serde_json::from_value(quick["details"].clone()).unwrap();
            let base: Vec<Row> = serde_json::from_value(report["base"].clone()).unwrap();
            let clean = baseline(&base);
            let as_targets = |rows: &[Value]| -> Vec<Target> {
                rows.iter()
                    .map(|row| serde_json::from_value(row.clone()).unwrap())
                    .collect()
            };
            let known = as_targets(&details[primary]);
            let starting_controls = select_controls(&known, &base);
            let controls: Vec<_> = control_keys
                .iter()
                .filter_map(|key| known.iter().find(|t| key == t.key().as_str()))
                .cloned()
                .collect();
            assert_eq!(controls.len(), control_keys.len());
            assert!(controls.iter().all(|target| {
                starting_controls
                    .iter()
                    .any(|start| start.key() == target.key())
            }));
            let pool: Vec<_> = details
                .keys()
                .map(|id| Strategy {
                    id: id.clone(),
                    ..Default::default()
                })
                .collect();
            let recorded_finalists = finalists(&pool, primary, &details, &clean, &controls[..2]);
            let mut services_only = details.clone();
            for rows in services_only.values_mut() {
                rows.retain(|row| row["group"] != "DPI");
            }
            assert_eq!(
                finalists(&pool, primary, &services_only, &clean, &controls[..2]),
                recorded_finalists,
                "{name}: screening without DPI probes changed the finalists",
            );
            let mut first = BTreeMap::<String, Vec<Row>>::new();
            let mut retries = BTreeMap::<String, (f64, f64, usize)>::new();
            let mut order = Vec::new();
            for line in
                BufReader::new(std::fs::File::open(path.with_extension("jsonl")).unwrap()).lines()
            {
                let v: Value = serde_json::from_str(&line.unwrap()).unwrap();
                if v["Stage"] != "quick-screen" {
                    continue;
                }
                let id = v["StrategyId"].as_str().unwrap().to_owned();
                if v["Attempt"] == 2 {
                    let start = v["StartedMs"].as_f64().unwrap();
                    let finish = v["ObservedMs"].as_f64().unwrap();
                    let interval = retries.entry(id).or_insert((start, finish, 0));
                    interval.0 = start.min(interval.0);
                    interval.1 = finish.max(interval.1);
                    interval.2 += 1;
                    continue;
                }
                assert_eq!(v["Attempt"], 1);
                if !first.contains_key(&id) {
                    order.push(id.clone());
                }
                first
                    .entry(id)
                    .or_default()
                    .push(serde_json::from_value(v).unwrap());
            }
            assert_eq!(order.len() + 1, pool.len());
            let mut simulated = BTreeMap::from([(primary.to_owned(), details[primary].clone())]);
            let mut saved = 0;
            let mut profiles = 0;
            let mut retry_wall_ms = 0.;
            for id in order {
                let initial = &first[&id];
                let planned = retries::Plan::new(initial, &clean, &BTreeSet::new(), true);
                let pending: BTreeSet<String> =
                    planned.first.union(&planned.reserve).cloned().collect();
                let values = probe_details(initial);
                let skip = redundant_retries(
                    primary,
                    &simulated,
                    &values,
                    &pending,
                    &starting_controls,
                    &clean,
                );
                if skip {
                    if let Some(&(start, end, count)) = retries.get(&id) {
                        saved += count;
                        retry_wall_ms += end - start;
                        profiles += 1;
                    } else {
                        assert!(quick["skipped_retries_by_profile"].get(&id).is_some());
                    }
                }
                simulated.insert(id.clone(), if skip { values } else { details[&id].clone() });
            }
            assert_eq!(
                recorded_finalists,
                finalists(&pool, primary, &simulated, &clean, &controls[..2]),
                "{name}",
            );
            let recovered = |rows: &BTreeMap<String, Vec<Value>>| -> BTreeSet<_> {
                rows.values()
                    .flat_map(|profile| {
                        gains::improvements(&details[primary], profile, &clean, Panel::Services)
                    })
                    .collect()
            };
            assert_eq!(recovered(&details), recovered(&simulated), "{name}");
            println!(
                "{name}: {} profiles, {profiles} redundant retry batches ({saved} recorded requests, {retry_wall_ms:.0} ms of measured retry windows)",
                pool.len()
            );
            checked += 1;
        }
        assert!(checked > 0, "No compatible reports in {}", dir.display());
    }

    #[test]
    #[ignore = "developer replay with ZAPRET_REPLAY_REPORT, ZAPRET_REPLAY_ROOT and ZAPRET_REPLAY_PRIMARY"]
    fn replay_recorded_selection() {
        let root = PathBuf::from(std::env::var_os("ZAPRET_REPLAY_ROOT").unwrap());
        let primary = std::env::var("ZAPRET_REPLAY_PRIMARY").unwrap();
        let report: Value = serde_json::from_slice(
            &std::fs::read(std::env::var_os("ZAPRET_REPLAY_REPORT").unwrap()).unwrap(),
        )
        .unwrap();
        let full: BTreeMap<String, Vec<Value>> =
            serde_json::from_value(report["details"].clone()).unwrap();
        let base: Vec<Row> = serde_json::from_value(report["base"].clone()).unwrap();
        let live: BTreeSet<_> = base.iter().map(Row::key).collect();
        let targets: Vec<_> = read_targets_with_suite(&root, &root.join("tools/dpi-suite.json"))
            .unwrap()
            .into_iter()
            .filter(|t| live.contains(&t.key()))
            .collect();
        assert_eq!(targets.len(), base.len());
        let pool: Vec<_> = list_strategies(&root)
            .unwrap()
            .into_iter()
            .filter(|s| full.contains_key(&s.id))
            .collect();
        let clean = baseline(&base);
        let active: Vec<_> = base
            .iter()
            .map(|r| {
                let d = full[&primary]
                    .iter()
                    .find(|d| d["group"] == r.group && d["name"] == r.name && d["url"] == r.url)
                    .unwrap();
                Row {
                    state: d["state"].as_str().unwrap().into(),
                    flaky: d["flaky"] == true,
                    ..r.clone()
                }
            })
            .collect();
        let controls = select_controls(&targets, &base);
        let short = panel(&targets, &base, &active, &controls);
        let masked = pool
            .iter()
            .map(|s| {
                (
                    s.id.clone(),
                    full[&s.id]
                        .iter()
                        .filter(|d| {
                            short.iter().any(|t| {
                                d["group"] == t.group && d["name"] == t.name && d["url"] == t.url
                            })
                        })
                        .cloned()
                        .collect(),
                )
            })
            .collect();
        let full_controls = reliable_controls(&controls, &primary, &masked, &clean);
        let picked = finalists(
            &pool,
            &primary,
            &masked,
            &clean,
            &full_controls[..full_controls.len().min(2)],
        );
        let repairs_for = |strategies: &[Strategy]| -> BTreeSet<_> {
            strategies
                .iter()
                .flat_map(|s| {
                    gains::improvements(&full[&primary], &full[&s.id], &clean, Panel::Services)
                })
                .collect()
        };
        let repairs = repairs_for(&pool);
        let retained = repairs_for(&picked);
        let cold = crate::selection_learning::Cache::new("replay")
            .plan(&pool, &primary, false, &BTreeMap::new(), 0, &[])
            .strategies;
        let cold_rows = cold
            .iter()
            .map(|s| (s.id.clone(), masked[&s.id].clone()))
            .collect();
        let cold_controls = reliable_controls(&controls, &primary, &cold_rows, &clean);
        let cold_finalists = finalists(
            &cold,
            &primary,
            &cold_rows,
            &clean,
            &cold_controls[..cold_controls.len().min(2)],
        );
        let cold_repairs = repairs_for(&cold_finalists);
        let best = report["best"]["id"].as_str().unwrap();
        let screening = gains::improvements(&full[&primary], &full[best], &clean, Panel::Services);
        let working = gains::improvements(
            report["working_reference"].as_array().unwrap(),
            report["final_details"].as_array().unwrap(),
            &clean,
            Panel::Services,
        );
        println!(
            "{}",
            json!({"profiles":pool.len(),"full_targets":targets.len(),"short_targets":short.len(),
            "full_finalists":picked.iter().map(|s|&s.id).collect::<Vec<_>>(),"historical_winner":best,
            "possible_repairs":repairs.len(),"missed_repairs":repairs.difference(&retained).collect::<Vec<_>>(),
            "cold_profiles":cold.len(),"cold_finalists":cold_finalists.iter().map(|s|&s.id).collect::<Vec<_>>(),
            "cold_missed_repairs":repairs.difference(&cold_repairs).collect::<Vec<_>>(),
            "screening_advantages":screening,"forward_advantages":working})
        );
    }
}
