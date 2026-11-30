use super::*;

fn media(position_ms: u64) -> Media {
    Media {
        current_time: position_ms as f64 / 1000.0,
        current_src: "clip.webm".into(),
        playback_rate: 1.0,
        video_width: 320,
        video_height: 180,
        paused: false,
        ended: false,
        seeking: false,
        error: None,
    }
}

#[test]
fn clock_and_new_frames_must_both_advance() {
    let start = Instant::now();
    for (media_ms, new_frames, confirmed) in [
        (5000, 10, true),
        (5000, 0, false),
        (4900, 100, false),
        (0, 100, false),
    ] {
        let mut state = Observation::default();
        state.progress.observe(start, &media(0), 50);
        state.progress.observe(
            start + Duration::from_secs(5),
            &media(media_ms),
            50 + new_frames,
        );
        assert_eq!(state.sample("PlaybackObserved").confirmed(), confirmed);
    }
}

#[test]
fn one_stall_per_interval_only_while_playing() {
    let start = Instant::now();
    let mut progress = Progress::default();
    for (elapsed, position, paused) in [
        (0, 0, false),
        (4000, 4000, false),
        (4400, 4000, false),
        (5000, 4000, false),
        (6000, 4000, false),
        (6300, 4300, false),
        (7500, 4300, true),
        (8000, 4800, false),
        (9200, 4800, false),
    ] {
        let mut video = media(position);
        video.paused = paused;
        progress.observe(
            start + Duration::from_millis(elapsed),
            &video,
            position / 40,
        );
    }
    assert_eq!(progress.stalls, 2);
    assert_eq!(progress.stalled, Duration::from_millis(3200));
    assert_eq!(progress.played_ms, 4800.0);
}

#[test]
fn extended_samples_require_a_full_observation_at_one_resolution() {
    let t = Instant::now();
    let options = Options {
        window_ms: 120_000,
        height: Some(720),
        system_proxy: true,
    };
    let mut state = Observation::new(t, options);
    let mut video = media(0);
    video.video_height = 360;
    assert!(matches!(
        state.observe(t + POLL_INTERVAL, &video, 1),
        Poll::Continue
    ));
    video.video_height = 720;
    state.observe(t + Duration::from_secs(1), &video, 2);
    video.current_time = 119.;
    assert!(matches!(
        state.observe(t + Duration::from_secs(120), &video, 1802),
        Poll::Continue
    ));
    video.current_time = 120.;
    assert!(matches!(
        state.observe(t + Duration::from_secs(121), &video, 1817),
        Poll::Finish("PlaybackObserved")
    ));
    let report = state.sample("PlaybackObserved");
    assert!(report.confirmed());
    assert_eq!(report.first_frame_ms, Some(200));
    assert_eq!(report.observed_window_ms, 120_000);
    let mut state = Observation::new(t, options);
    state.observe(t, &video, 5);
    video.video_height = 480;
    assert!(matches!(
        state.observe(t + POLL_INTERVAL, &video, 8),
        Poll::Finish("QualityChanged")
    ));
    assert!(!state.sample("QualityChanged").confirmed());
}

#[test]
fn extended_observation_retries_a_persistent_pause_once() {
    let now = Instant::now();
    let mut state = Observation::new(
        now,
        Options {
            window_ms: 120_000,
            height: Some(720),
            system_proxy: true,
        },
    );
    let mut video = media(0);
    video.video_height = 720;
    state.observe(now, &video, 1);
    video.paused = true;
    assert!(!state.resume_due(now, &video));
    assert!(!state.resume_due(now + Duration::from_millis(200), &video));
    assert!(state.resume_due(now + RESUME_DELAY, &video));
    assert!(!state.resume_due(now + RESUME_DELAY * 2, &video));
    assert!(!state.sample("PlayerPaused").confirmed());
}

#[test]
fn time_spent_on_pause_or_waiting_for_frames_cannot_confirm_extended_playback() {
    let start = Instant::now();
    for (paused, clock_keeps_running) in [(false, false), (true, false), (false, true)] {
        let mut state = Observation::new(
            start,
            Options {
                window_ms: 120_000,
                height: Some(720),
                system_proxy: true,
            },
        );
        let mut video = media(0);
        video.video_height = 720;
        state.observe(start, &video, 1);
        video.current_time = 5.;
        state.observe(start + Duration::from_secs(5), &video, 121);
        video.paused = paused;
        if clock_keeps_running {
            video.current_time = 120.;
        }
        let end = start + Duration::from_secs(120);
        assert!(matches!(state.observe(end, &video, 121), Poll::Continue));
        assert_eq!(state.progress.window_ms(), 120_000);
        assert!(!state.sample("PlaybackObserved").confirmed());
    }
}

#[test]
fn seek_and_decoder_reset_start_new_intervals() {
    let start = Instant::now();
    for (position, frames) in [(9000, 105), (200, 105), (4200, 3)] {
        let mut progress = Progress::default();
        progress.observe(start, &media(0), 0);
        progress.observe(start + Duration::from_secs(4), &media(4000), 100);
        progress.observe(
            start + POLL_INTERVAL + Duration::from_secs(4),
            &media(position),
            frames,
        );
        assert_eq!(progress.played_ms, 0.0);
        assert_eq!(progress.frames, 0);
    }
}

#[test]
fn clock_progress_respects_the_requested_playback_rate() {
    let now = Instant::now();
    let mut progress = Progress::default();
    progress.observe(now, &media(0), 0);
    let mut fast = media(5000);
    fast.playback_rate = 2.0;
    progress.observe(now + Duration::from_millis(2500), &fast, 30);
    assert_eq!(progress.played_ms, 5000.0);
    assert_eq!(progress.frames, 30);
}

#[test]
fn replacing_an_element_source_or_document_discards_earlier_evidence() {
    let start = Instant::now();
    let mut state = Observation::default();
    for (node, source) in [(1, "first"), (1, "second"), (2, "second")] {
        assert!(state.select_video(node, source));
        assert_eq!(state.progress.frames, 0);
        assert_eq!(state.progress.played_ms, 0.0);
        state.progress.observe(start, &media(0), 100);
        state
            .progress
            .observe(start + Duration::from_secs(3), &media(3000), 190);
        assert!(!state.select_video(node, source));
        assert_eq!(state.progress.frames, 90);
    }
    state.clear_video();
    assert_eq!(state.sample("NoVideo").presented_frames, 0);
}

#[test]
fn youtube_requires_the_requested_content_and_excludes_ads() {
    let player = |status: &str, id: &str, classes: &str| browser::Player {
        status: Some(status.into()),
        video_id: Some(id.into()),
        classes: classes.into(),
        object: None,
    };
    assert!(player("OK", "wanted", "html5-video-player").shows("wanted"));
    assert!(!player("OK", "other", "").shows("wanted"));
    for class in ["ad-showing", "ad-interrupting"] {
        assert!(!player("OK", "wanted", &format!("player {class} active")).shows("wanted"));
    }
    assert_eq!(
        player("AGE_CHECK_REQUIRED", "", "").issue(),
        Some("InteractionRequired")
    );
    assert_eq!(
        player("OK", "wanted", "ytp-error").issue(),
        Some("PlayerUnavailable")
    );
    assert_eq!(
        player("UNPLAYABLE", "", "").issue(),
        Some("PlayerUnavailable")
    );
    let issue = |url: &str| watch_issue(&Url::parse(url).unwrap(), "wanted");
    assert_eq!(issue("https://www.youtube.com/watch?v=wanted"), None);
    assert_eq!(
        issue("https://www.youtube.com/watch?v=other"),
        Some("UnexpectedVideo")
    );
    assert_eq!(
        issue("https://youtube.com.example/watch?v=wanted"),
        Some("UnexpectedVideo")
    );
    assert_eq!(
        issue("https://consent.google.com/m"),
        Some("InteractionRequired")
    );
}
