use super::{Row, Target, TestArgs, hostname};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::{IpAddr, SocketAddr},
};

pub(super) const FAILURE_LIMIT: usize = 16;

fn healthy_controls(first: &[Row], baseline: Option<&BTreeMap<String, f64>>) -> bool {
    first
        .iter()
        .filter(|row| row.group == "Clean" && row.tries == 1 && !row.flaky)
        .filter(|row| match baseline {
            Some(clean) => clean
                .get(&row.name)
                .is_some_and(|&limit| row.healthy_control(Some(limit))),
            None => row.healthy_control(None),
        })
        .filter_map(|row| hostname(&row.url))
        .collect::<BTreeSet<_>>()
        .len()
        >= 2
}

pub(super) fn timeout_for_batch(
    arguments: &TestArgs,
    stage: &str,
    plan: &Plan,
    first: &[Row],
    baseline: Option<&BTreeMap<String, f64>>,
) -> u64 {
    if matches!(stage, "main" | "quick-screen") && plan.sampled.is_empty() {
        return arguments
            .quick_retry_timeout_ms()
            .filter(|_| healthy_controls(first, baseline))
            .unwrap_or(arguments.timeout_ms);
    }
    arguments.timeout_ms
}

pub(super) fn parallel_for_batch(
    requests: &[Target],
    first: &[Row],
    clean: &BTreeMap<String, f64>,
    ordinary: usize,
    cap: usize,
) -> usize {
    if requests.len() <= ordinary {
        return ordinary;
    }
    if !healthy_controls(first, Some(clean)) {
        return ordinary;
    }

    let evidence: BTreeMap<_, _> = first.iter().map(|row| (row.key(), row)).collect();
    let mut by_host = BTreeMap::<String, usize>::new();
    let mut by_ip = BTreeMap::<IpAddr, usize>::new();
    let mut unknown_ips = 0;
    let mut timed_out = 0;
    for target in requests {
        let (Some(host), Some(&row)) = (hostname(&target.url), evidence.get(&target.key())) else {
            return ordinary;
        };
        let host_count = by_host.entry(host).or_default();
        *host_count += 1;
        if *host_count > ordinary {
            return ordinary;
        }
        // Count the pinned or observed peer even when multiple URLs use different names.
        let ip = target.peer.map(|peer| peer.ip()).or_else(|| {
            let endpoint = row.raw["remote_address"].as_str()?;
            endpoint
                .parse::<SocketAddr>()
                .map(|peer| peer.ip())
                .or_else(|_| endpoint.parse())
                .ok()
        });
        if let Some(ip) = ip {
            let peer_count = by_ip.entry(ip.to_canonical()).or_default();
            *peer_count += 1;
            if *peer_count > ordinary {
                return ordinary;
            }
        } else {
            unknown_ips += 1;
        }
        timed_out += usize::from(
            row.termination == "Timeout" && matches!(row.state.as_str(), "FAIL" | "FREEZE"),
        );
    }
    if timed_out < requests.len().div_ceil(2) {
        return ordinary;
    }
    // Only use the full width when every request reached its deadline and
    // even all unknown peers sharing the busiest known address fit the limit.
    let busiest_ip = by_ip.values().copied().max().unwrap_or(0);
    let limit = if timed_out == requests.len() && busiest_ip + unknown_ips <= ordinary {
        cap
    } else {
        cap.min(ordinary.saturating_mul(2))
    };
    limit.min(requests.len())
}

#[derive(Default)]
pub(super) struct Plan {
    pub first: BTreeSet<String>,
    pub sampled: BTreeSet<String>,
    pub reserve: BTreeSet<String>,
}

impl Plan {
    pub(super) fn new(
        rows: &[Row],
        clean: &BTreeMap<String, f64>,
        hopeless: &BTreeSet<String>,
        can_reduce_parallelism: bool,
    ) -> Self {
        let mut plan = Self::default();
        let mut failures = Vec::new();
        for row in rows {
            let failed = matches!(row.state.as_str(), "FAIL" | "FREEZE");
            if row.group == "Clean" {
                if row.dns_failure()
                    || failed
                    || clean
                        .get(&row.name)
                        .is_some_and(|base| row.state == "OK" && !row.healthy_control(Some(*base)))
                {
                    plan.first.insert(row.key());
                }
            } else if !hopeless.contains(&row.key()) {
                if row.dns_failure() {
                    plan.first.insert(row.key());
                } else if failed {
                    failures.push(row);
                }
            }
        }
        if failures.len() <= FAILURE_LIMIT {
            plan.first.extend(failures.into_iter().map(Row::key));
            return plan;
        }
        if !can_reduce_parallelism {
            return plan;
        }
        // An error page, an invalid file or a certificate rejection cannot confirm
        // congestion. Choose different services AND hosts, independent of worker order.
        failures.retain(|r| {
            r.state == "FAIL" && matches!(r.termination.as_str(), "Timeout" | "TcpFailure")
        });
        failures.sort_by_cached_key(|r| (r.group == "DPI", r.key()));
        let mut groups = BTreeSet::new();
        let mut hosts = BTreeSet::new();
        for row in failures {
            let key = row.key();
            if plan.sampled.len() < 4
                && !groups.contains(&row.group)
                && hostname(&row.url).is_some_and(|host| hosts.insert(host))
            {
                groups.insert(row.group.clone());
                plan.sampled.insert(key.clone());
                plan.first.insert(key);
            } else {
                plan.reserve.insert(key);
            }
        }
        plan
    }

    pub(super) fn expand(&self, observations: &[Row]) -> bool {
        !self.reserve.is_empty()
            && observations
                .iter()
                .filter(|r| {
                    r.state == "OK" && r.code.starts_with('2') && self.sampled.contains(&r.key())
                })
                .map(Row::key)
                .collect::<BTreeSet<_>>()
                .len()
                >= 2
    }
}
