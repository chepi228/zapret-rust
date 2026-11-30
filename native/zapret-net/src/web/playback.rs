use super::{Cdp, CdpError};
use anyhow::{Result, ensure};
use serde::Serialize;
use tokio::time::{Duration, Instant, sleep_until};
use url::Url;

mod browser;
use browser::{Media, Reader};

const REQUIRED_MS: u64 = 5000;
const REQUIRED_FRAMES: u64 = 10;
const POLL_INTERVAL: Duration = Duration::from_millis(200);
const RESUME_DELAY: Duration = Duration::from_secs(1);

fn enough_playback(played_ms: u64, frames: u64, observed_ms: u64, window_ms: u64) -> bool {
    played_ms >= REQUIRED_MS.max(window_ms) && frames >= REQUIRED_FRAMES && observed_ms >= window_ms
}

#[derive(Debug, Clone, Copy, Default)]
pub(super) struct Options {
    pub(super) window_ms: u64,
    pub(super) height: Option<u32>,
    pub(super) system_proxy: bool,
}

#[derive(Clone, Debug, Serialize)]
pub(super) struct Sample {
    pub(super) reason: String,
    played_ms: u64,
    presented_frames: u64,
    stalls: u64,
    stalled_ms: u64,
    first_frame_ms: Option<u64>,
    observed_window_ms: u64,
    requested_window_ms: u64,
    requested_height: Option<u32>,
    last_height: Option<u32>,
    paused_at_end: Option<bool>,
    resume_attempted: bool,
    document_url: String,
}

impl Sample {
    pub(super) fn confirmed(&self) -> bool {
        self.reason == "PlaybackObserved"
            && enough_playback(
                self.played_ms,
                self.presented_frames,
                self.observed_window_ms,
                self.requested_window_ms,
            )
            && self
                .requested_height
                .is_none_or(|h| Some(h) == self.last_height)
    }
}

#[derive(Default)]
struct Progress {
    previous: Option<(Instant, f64, u64)>,
    played_ms: f64,
    frames: u64,
    stalls: u64,
    stalled_since: Option<Instant>,
    stalled: Duration,
    window_start: Option<Instant>,
}

impl Progress {
    fn observe(&mut self, now: Instant, media: &Media, frames: u64) {
        let position = media.current_time * 1000.0;
        if let Some((then, last_position, last_frames)) = self.previous {
            let elapsed_ms = now.duration_since(then).as_secs_f64() * 1000.0;
            let delta = position - last_position;
            if delta < -1.0
                || delta > elapsed_ms * media.playback_rate.max(1.0) + 350.0
                || frames < last_frames
            {
                *self = Self::default();
            } else {
                if frames > last_frames {
                    self.played_ms += delta.max(0.0);
                }
                self.frames += frames - last_frames;
                if (delta < 10.0 || frames == last_frames) && !media.paused && !media.ended {
                    let since = *self.stalled_since.get_or_insert(then);
                    let threshold = since + Duration::from_secs(1);
                    if then < threshold && now >= threshold {
                        self.stalls += 1;
                        self.stalled += now - since;
                    } else if then >= threshold {
                        self.stalled += now - then;
                    }
                } else {
                    self.stalled_since = None;
                }
            }
        }
        self.previous = Some((now, position, frames));
        if frames > 0 {
            self.window_start.get_or_insert(now);
        }
    }

    fn window_ms(&self) -> u64 {
        self.window_start
            .zip(self.previous)
            .map_or(0, |(start, (end, _, _))| (end - start).as_millis() as u64)
    }
}

struct Observation {
    origin: Instant,
    options: Options,
    first_frame_ms: Option<u64>,
    last_height: Option<u32>,
    document: Option<i64>,
    url: String,
    video: Option<(i64, String)>,
    play_promise: Option<String>,
    height_requested: bool,
    paused_since: Option<Instant>,
    paused_at_end: Option<bool>,
    resume_attempted: bool,
    progress: Progress,
}

impl Observation {
    fn new(origin: Instant, options: Options) -> Self {
        Self {
            origin,
            options,
            first_frame_ms: None,
            last_height: None,
            document: None,
            url: String::new(),
            video: None,
            play_promise: None,
            height_requested: false,
            paused_since: None,
            paused_at_end: None,
            resume_attempted: false,
            progress: Progress::default(),
        }
    }

    fn clear_video(&mut self) {
        self.video = None;
        self.play_promise = None;
        self.height_requested = false;
        self.paused_since = None;
        self.paused_at_end = None;
        self.progress = Progress::default();
        self.first_frame_ms = None;
        self.last_height = None;
    }

    fn select_video(&mut self, node: i64, source: &str) -> bool {
        if self
            .video
            .as_ref()
            .is_some_and(|(id, src)| *id == node && src == source)
        {
            return false;
        }
        self.clear_video();
        self.video = Some((node, source.to_owned()));
        true
    }

    fn sample(self, reason: &str) -> Sample {
        Sample {
            reason: reason.into(),
            played_ms: self.progress.played_ms as u64,
            presented_frames: self.progress.frames,
            stalls: self.progress.stalls,
            stalled_ms: self.progress.stalled.as_millis() as u64,
            first_frame_ms: self.first_frame_ms,
            observed_window_ms: self.progress.window_ms(),
            requested_window_ms: self.options.window_ms,
            requested_height: self.options.height,
            last_height: self.last_height,
            paused_at_end: self.paused_at_end,
            resume_attempted: self.resume_attempted,
            document_url: self.url,
        }
    }

    fn observe(&mut self, now: Instant, media: &Media, frames: u64) -> Poll {
        self.last_height = Some(media.video_height);
        if frames > 0 {
            self.first_frame_ms
                .get_or_insert_with(|| (now - self.origin).as_millis() as u64);
        }
        if self.options.height.is_some_and(|h| h != media.video_height) {
            return if self.progress.window_start.is_some() {
                Poll::Finish("QualityChanged")
            } else if media.ended {
                Poll::Finish("QualityUnconfirmed")
            } else {
                Poll::Continue
            };
        }
        self.progress.observe(now, media, frames);
        if enough_playback(
            self.progress.played_ms as u64,
            self.progress.frames,
            self.progress.window_ms(),
            self.options.window_ms,
        ) {
            Poll::Finish("PlaybackObserved")
        } else if media.ended {
            Poll::Finish("PlaybackUnconfirmed")
        } else {
            Poll::Continue
        }
    }

    fn resume_due(&mut self, now: Instant, media: &Media) -> bool {
        self.paused_at_end = Some(media.paused);
        if !media.paused || media.ended || media.seeking {
            self.paused_since = None;
            return false;
        }
        let since = *self.paused_since.get_or_insert(now);
        if self.resume_attempted
            || self.play_promise.is_some()
            || self.first_frame_ms.is_none()
            || now.duration_since(since) < RESUME_DELAY
        {
            return false;
        }
        self.resume_attempted = true;
        true
    }
}

#[cfg(test)]
impl Default for Observation {
    fn default() -> Self {
        Self::new(Instant::now(), Options::default())
    }
}

fn youtube_host(url: &Url) -> bool {
    url.host_str()
        .is_some_and(|h| h == "youtube.com" || h.ends_with(".youtube.com"))
}

fn watch_id(url: &Url) -> Option<String> {
    url.query_pairs()
        .find(|(key, _)| key == "v")
        .map(|(_, id)| id.into_owned())
}

fn watch_issue(url: &Url, expected: &str) -> Option<&'static str> {
    if matches!(
        url.host_str(),
        Some("consent.youtube.com" | "consent.google.com" | "accounts.google.com")
    ) {
        return Some("InteractionRequired");
    }
    if url.scheme() != "https"
        || !youtube_host(url)
        || url.path() != "/watch"
        || watch_id(url).as_deref() != Some(expected)
    {
        return Some("UnexpectedVideo");
    }
    None
}

fn changed_document(error: &anyhow::Error) -> bool {
    error.downcast_ref::<CdpError>().is_some_and(|e| {
        e.code == -32000
            && matches!(
                e.message.as_str(),
                "Inspected target navigated or closed"
                    | "Execution context was destroyed."
                    | "Cannot find context with specified id"
                    | "Cannot find object with given id"
                    | "Could not find node with given id"
                    | "No node with given id found"
                    | "Node with given id does not belong to the document"
            )
    })
}

enum Poll {
    Continue,
    Finish(&'static str),
}

async fn poll(
    reader: &mut Reader<'_>,
    state: &mut Observation,
    expected: Option<&str>,
) -> Result<Poll> {
    let document = reader.document().await?;
    let url = Url::parse(&document.url)?;
    state.url = format!("{}{}", url.origin().ascii_serialization(), url.path());
    if state.document != Some(document.backend_node_id) {
        state.clear_video();
        state.document = Some(document.backend_node_id);
        reader.forget_world();
    }

    let (selector, player) = if let Some(id) = expected {
        if let Some(reason) = watch_issue(&url, id) {
            state.clear_video();
            return Ok(Poll::Finish(reason));
        }
        let player = reader.youtube_player(document.node_id).await?;
        if let Some(reason) = player.issue() {
            state.clear_video();
            return Ok(Poll::Finish(reason));
        }
        if !player.shows(id) {
            state.clear_video();
            return Ok(Poll::Continue);
        }
        ("#movie_player video.html5-main-video", player.object)
    } else {
        ("video", None)
    };

    let Some((node, video)) = reader.video(document.node_id, selector).await? else {
        state.clear_video();
        return Ok(Poll::Continue);
    };
    let media = reader.media(&video).await?;
    if state.select_video(node, &media.current_src) {
        state.play_promise = reader
            .start(&video, player.as_deref().filter(|_| media.paused))
            .await?;
    }
    if !state.height_requested
        && media.video_height > 0
        && let (Some(player), Some(height)) = (player.as_deref(), state.options.height)
    {
        state.height_requested = true;
        if height != media.video_height {
            reader.request_height(player, height).await?;
        }
    }
    if let Some(promise) = &state.play_promise {
        match reader.play_status(promise).await? {
            browser::PlayStatus::Blocked => return Ok(Poll::Finish("InteractionRequired")),
            browser::PlayStatus::Settled => state.play_promise = None,
            browser::PlayStatus::Pending => {}
        }
    }
    if media.error.is_some() {
        return Ok(Poll::Finish("MediaError"));
    }
    if state.resume_due(Instant::now(), &media) {
        state.play_promise = reader.start(&video, player.as_deref()).await?;
    }
    if media.seeking || media.video_width == 0 || media.current_src.is_empty() {
        state.progress = Progress::default();
        return Ok(Poll::Continue);
    }

    if let Some(frames) = reader.presented_frames(&video).await? {
        return Ok(state.observe(Instant::now(), &media, frames));
    }
    state.progress = Progress::default();
    Ok(Poll::Continue)
}

pub(super) async fn measure(
    cdp: &mut Cdp,
    target: &str,
    frame: &str,
    origin: Instant,
    deadline: Instant,
    options: Options,
) -> Result<Sample> {
    let target = Url::parse(target)?;
    let expected = if youtube_host(&target) {
        let id = watch_id(&target);
        ensure!(
            target.path() == "/watch"
                && id.as_deref().is_some_and(|v| v.len() == 11
                    && v.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))),
            "expected a YouTube watch URL with a video ID"
        );
        id
    } else {
        None
    };
    let mut state = Observation::new(origin, options);
    let mut reader = Reader::new(cdp, frame, deadline);
    let until = deadline - Duration::from_millis(350);
    let result = loop {
        let outcome = poll(&mut reader, &mut state, expected.as_deref()).await;
        reader.release_poll().await?;
        match outcome {
            Ok(Poll::Finish(reason)) => break Ok(state.sample(reason)),
            Ok(Poll::Continue) => {}
            Err(error) if changed_document(&error) => {
                state.clear_video();
                state.document = None;
                reader.forget_world();
            }
            Err(error) => break Err(error),
        }
        if Instant::now() >= until {
            let reason = if options.height.is_some()
                && state.first_frame_ms.is_some()
                && state.progress.window_start.is_none()
            {
                "QualityUnconfirmed"
            } else if state.first_frame_ms.is_some() && state.paused_at_end == Some(true) {
                "PlayerPaused"
            } else if state.video.is_some() {
                "PlaybackUnconfirmed"
            } else {
                "NoVideo"
            };
            break Ok(state.sample(reason));
        }
        sleep_until(until.min(Instant::now() + POLL_INTERVAL)).await;
    };
    reader.release_start().await?;
    result
}

#[cfg(test)]
mod tests;
