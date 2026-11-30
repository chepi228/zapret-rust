//! Summarize YouTube media requests observed by Chromium in one navigation.
use serde::Serialize;
use serde_json::Value;
use std::collections::BTreeMap;
use url::Url;

const MAX_REQUESTS: usize = 256;

#[derive(Clone, Debug, Default)]
struct Request {
    status: Option<u16>,
    failed: bool,
    cancelled: bool,
}

#[derive(Clone, Debug, Serialize)]
pub(super) struct Summary {
    requests: usize,
    http_statuses: BTreeMap<u16, usize>,
    failed_before_response: usize,
    cancelled: usize,
    limit_reached: bool,
}

pub(super) struct Observer {
    loader: String,
    requests: BTreeMap<String, Request>,
    limit_reached: bool,
}

impl Observer {
    pub(super) fn for_target(target: &str, loader: &str) -> Option<Self> {
        let url = Url::parse(target).ok()?;
        (url.scheme() == "https"
            && url.path() == "/watch"
            && url
                .host_str()
                .is_some_and(|h| h == "youtube.com" || h.ends_with(".youtube.com")))
        .then(|| Self {
            loader: loader.into(),
            requests: BTreeMap::new(),
            limit_reached: false,
        })
    }

    pub(super) fn observe(&mut self, event: &Value) {
        let data = &event["params"];
        let Some(id) = data["requestId"].as_str().filter(|id| id.len() <= 128) else {
            return;
        };
        match event["method"].as_str() {
            Some("Network.requestWillBeSent") if data["loaderId"] == self.loader => {
                let request = &data["request"];
                if matches!(request["method"].as_str(), Some("GET" | "POST"))
                    && is_media(request["url"].as_str())
                {
                    if self.requests.len() < MAX_REQUESTS || self.requests.contains_key(id) {
                        self.requests.insert(id.into(), Request::default());
                    } else {
                        self.limit_reached = true;
                    }
                } else {
                    // Chromium reuses a request ID for its redirects. Count the
                    // terminal observation only when it still addresses video media.
                    self.requests.remove(id);
                }
            }
            Some("Network.responseReceived")
                if data["loaderId"] == self.loader || data["loaderId"] == "" =>
            {
                if let Some(row) = self.requests.get_mut(id) {
                    let response = &data["response"];
                    if is_media(response["url"].as_str()) {
                        row.status = response["status"]
                            .as_f64()
                            .filter(|status| {
                                (100.0..=599.0).contains(status) && status.fract() == 0.
                            })
                            .map(|status| status as u16);
                    }
                }
            }
            Some("Network.loadingFailed") => {
                if let Some(row) = self.requests.get_mut(id) {
                    row.cancelled = data["canceled"] == true;
                    row.failed = !row.cancelled;
                }
            }
            _ => {}
        }
    }

    pub(super) fn summary(self) -> Option<Summary> {
        if self.requests.is_empty() {
            return None;
        }
        let mut statuses = BTreeMap::new();
        let mut failed_before_response = 0;
        let mut cancelled = 0;
        for row in self.requests.values() {
            if let Some(status) = row.status {
                *statuses.entry(status).or_insert(0) += 1;
            } else if row.failed {
                failed_before_response += 1;
            }
            cancelled += usize::from(row.cancelled);
        }
        Some(Summary {
            requests: self.requests.len(),
            http_statuses: statuses,
            failed_before_response,
            cancelled,
            limit_reached: self.limit_reached,
        })
    }
}

fn is_media(url: Option<&str>) -> bool {
    url.and_then(|url| Url::parse(url).ok()).is_some_and(|url| {
        url.scheme() == "https"
            && url.path() == "/videoplayback"
            && url
                .host_str()
                .is_some_and(|host| host == "googlevideo.com" || host.ends_with(".googlevideo.com"))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, to_value};

    #[test]
    fn reports_unique_media_results_without_exporting_signed_addresses() {
        let mut observer =
            Observer::for_target("https://www.youtube.com/watch?v=fixture", "visit").unwrap();
        let media = "https://r1.googlevideo.com/videoplayback?signature=private-fixture-token";
        let start = |id, loader, url, method| {
            json!({"method":"Network.requestWillBeSent",
            "params":{"requestId":id,"loaderId":loader,"request":{"url":url,"method":method}}})
        };
        let answer = |id, status| {
            json!({"method":"Network.responseReceived",
            "params":{"requestId":id,"loaderId":"visit","response":{"url":media,"status":status}}})
        };
        let fail = |id, cancelled| {
            json!({"method":"Network.loadingFailed",
            "params":{"requestId":id,"canceled":cancelled}})
        };
        for event in [
            start("denied", "visit", media, "GET"),
            answer("denied", 403),
            answer("denied", 403),
            start("ok", "visit", media, "GET"),
            answer("ok", 206),
            start("stream", "visit", media, "POST"),
            json!({"method":"Network.responseReceived",
                "params":{"requestId":"stream","loaderId":"","response":{"url":media,"status":200.0}}}),
            start("other-visit", "previous", media, "GET"),
            answer("other-visit", 401),
            start("preflight", "visit", media, "OPTIONS"),
            answer("preflight", 403),
            start(
                "lookalike",
                "visit",
                "https://googlevideo.com.example/videoplayback",
                "GET",
            ),
            answer("lookalike", 403),
            start(
                "probe",
                "visit",
                "https://r1.googlevideo.com/generate_204",
                "GET",
            ),
            answer("probe", 403),
            start("failed", "visit", media, "GET"),
            fail("failed", false),
            start("cancelled", "visit", media, "GET"),
            fail("cancelled", true),
            start("redirected", "visit", media, "GET"),
            start(
                "redirected",
                "visit",
                "https://example.test/redirect",
                "GET",
            ),
        ] {
            observer.observe(&event);
        }
        let summary = to_value(observer.summary().unwrap()).unwrap();
        assert_eq!(
            summary,
            json!({"requests":5,"http_statuses":{"403":1,"206":1,"200":1},
            "failed_before_response":1,"cancelled":1,"limit_reached":false})
        );
        assert!(Observer::for_target("https://localhost/watch?v=fixture", "visit").is_none());
    }
}
