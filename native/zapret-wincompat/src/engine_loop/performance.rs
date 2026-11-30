//! Optional ETW counters. Disabled capture batches use the original dispatch loop.
use std::time::{Duration, Instant};

#[cfg(windows)]
use windows_sys::{
    Win32::System::{
        Diagnostics::Etw::{
            EVENT_DATA_DESCRIPTOR, EVENT_DESCRIPTOR, EventProviderEnabled, EventRegister,
            EventUnregister, EventWrite, EventWriteString,
        },
        Performance::{QueryPerformanceCounter, QueryPerformanceFrequency},
    },
    core::GUID,
};

#[cfg(windows)]
const PROVIDER: GUID = GUID::from_u128(0xb2d8734f_0080_45b9_bbe3_085cedc51810);
const LEVEL: u8 = 4;
#[cfg(windows)]
const VERBOSE_LEVEL: u8 = 5;
const SUMMARY_KEYWORD: u64 = 1;
const TIMING_KEYWORD: u64 = 2;
const PACKET_EVENT: EVENT_DESCRIPTOR = EVENT_DESCRIPTOR {
    Id: 1,
    Version: 1,
    Channel: 0,
    Level: VERBOSE_LEVEL,
    Opcode: 0,
    Task: 0,
    Keyword: TIMING_KEYWORD,
};
const SAMPLE_STRIDE: u64 = 32;
const VERBOSE_SAMPLE_STRIDE: u64 = 4;

// Keep microsecond-scale resolution for the fast path and millisecond
// resolution for the tail. The last bin flags values beyond one second.
const DETAIL_LIMIT_US: u64 = 10_000;
const DETAIL_STEP_US: u64 = 10;
const TAIL_LIMIT_US: u64 = 1_000_000;
const TAIL_STEP_US: u64 = 1_000;
const DETAIL_BINS: usize = (DETAIL_LIMIT_US / DETAIL_STEP_US) as usize + 1;
const OVERFLOW_BIN: usize =
    DETAIL_BINS + ((TAIL_LIMIT_US - DETAIL_LIMIT_US) / TAIL_STEP_US) as usize;

struct Times {
    values: Box<[u64]>,
    samples: u64,
    max_us: u64,
    over_10ms: u64,
}

impl Default for Times {
    fn default() -> Self {
        Self {
            values: vec![0; OVERFLOW_BIN + 1].into_boxed_slice(),
            samples: 0,
            max_us: 0,
            over_10ms: 0,
        }
    }
}

impl Times {
    fn add(&mut self, us: u64) {
        let bin = if us <= DETAIL_LIMIT_US {
            us.div_ceil(DETAIL_STEP_US) as usize
        } else if us <= TAIL_LIMIT_US {
            DETAIL_BINS - 1 + (us - DETAIL_LIMIT_US).div_ceil(TAIL_STEP_US) as usize
        } else {
            OVERFLOW_BIN
        };
        self.values[bin] += 1;
        self.samples += 1;
        self.max_us = self.max_us.max(us);
        self.over_10ms += u64::from(us > DETAIL_LIMIT_US);
    }

    fn quantile(&self, percent: u64) -> Option<u64> {
        if self.samples == 0 {
            return None;
        }
        let rank = (u128::from(self.samples) * u128::from(percent)).div_ceil(100) as u64;
        let mut sum = 0;
        for (idx, count) in self.values.iter().enumerate() {
            sum += count;
            if sum >= rank {
                return if idx < DETAIL_BINS {
                    Some(idx as u64 * DETAIL_STEP_US)
                } else if idx < OVERFLOW_BIN {
                    Some(DETAIL_LIMIT_US + (idx - (DETAIL_BINS - 1)) as u64 * TAIL_STEP_US)
                } else {
                    None
                };
            }
        }
        None
    }
}

#[derive(Default)]
struct Latencies {
    total: Times,
    receive: Times,
    dispatch: Times,
    send: Times,
}

#[derive(Default)]
pub(crate) struct ReceiveTiming {
    entered: i64,
    pub(crate) submitted: i64,
    pub(crate) submit_returned: i64,
    pub(crate) notified: i64,
    pub(crate) last_repoll_started: i64,
    pub(crate) last_repoll_ended: i64,
    pub(crate) pending: bool,
    pub(crate) timeouts: u32,
}

#[derive(Default)]
pub(super) struct ReturnTiming {
    pub(super) capture: i64,
    pub(super) process_start: i64,
    pub(super) process_end: i64,
    pub(super) send_start: i64,
    pub(super) send_end: i64,
    pub(super) index: u32,
}

#[repr(C)]
struct PacketTiming {
    capture: i64,
    entered: i64,
    submitted: i64,
    submit_returned: i64,
    notified: i64,
    last_repoll_started: i64,
    last_repoll_ended: i64,
    received: i64,
    prepared: i64,
    process_start: i64,
    process_end: i64,
    send_start: i64,
    send_end: i64,
    previous_batch_finished: i64,
    frequency: i64,
    attempt: u64,
    batch_count: u32,
    index: u32,
    pending: u32,
    timeouts: u32,
}

// ETW event 1, version 1 uses this fixed-width layout with no padding.
const _: () = assert!(size_of::<PacketTiming>() == 144);

pub(super) struct Trace {
    handle: i64,
    frequency: i64,
    received_at: i64,
    prepared_at: i64,
    previous_batch_finished: i64,
    batch_count: u32,
    receive_timing: ReceiveTiming,
    detailed: bool,
    timing_written: u64,
    timing_write_errors: u64,
    sample_stride: u64,
    last: Instant,
    captured: u64,
    attempts: u64,
    pub(super) passed: u64,
    pub(super) modified: u64,
    pub(super) dropped: u64,
    pub(super) send_errors: u64,
    pub(super) invalid: u64,
    latencies: Option<Latencies>,
}

pub(crate) fn counter() -> i64 {
    #[cfg(windows)]
    {
        let mut tick = 0;
        unsafe {
            QueryPerformanceCounter(&mut tick);
        }
        tick
    }
    #[cfg(not(windows))]
    {
        0
    }
}

impl Trace {
    pub(super) fn register() -> Self {
        #[cfg(windows)]
        let (handle, frequency) = {
            let mut handle = 0;
            let mut frequency = 0;
            unsafe {
                QueryPerformanceFrequency(&mut frequency);
                EventRegister(&PROVIDER, None, std::ptr::null(), &mut handle);
            }
            (handle, frequency)
        };
        #[cfg(not(windows))]
        let (handle, frequency) = (0, 0);
        Self {
            handle,
            frequency,
            received_at: 0,
            prepared_at: 0,
            previous_batch_finished: 0,
            batch_count: 0,
            receive_timing: ReceiveTiming::default(),
            detailed: false,
            timing_written: 0,
            timing_write_errors: 0,
            sample_stride: SAMPLE_STRIDE,
            last: Instant::now(),
            captured: 0,
            attempts: 0,
            passed: 0,
            modified: 0,
            dropped: 0,
            send_errors: 0,
            invalid: 0,
            latencies: None,
        }
    }

    pub(super) fn before_receive(&mut self) -> *mut ReceiveTiming {
        let enabled = self.handle != 0
            && unsafe {
                EventProviderEnabled(self.handle, LEVEL, SUMMARY_KEYWORD | TIMING_KEYWORD)
            };
        if !enabled {
            self.latencies = None;
            self.detailed = false;
            return std::ptr::null_mut();
        }
        if self.latencies.is_none() {
            let verbose = unsafe {
                EventProviderEnabled(self.handle, VERBOSE_LEVEL, SUMMARY_KEYWORD | TIMING_KEYWORD)
            };
            // Keep a uniform stride until the active observation ends.
            self.sample_stride = if verbose {
                VERBOSE_SAMPLE_STRIDE
            } else {
                SAMPLE_STRIDE
            };
            self.captured = 0;
            self.attempts = 0;
            self.passed = 0;
            self.modified = 0;
            self.dropped = 0;
            self.send_errors = 0;
            self.invalid = 0;
            self.timing_written = 0;
            self.timing_write_errors = 0;
            self.latencies = Some(Latencies::default());
        }
        let detailed = unsafe { EventProviderEnabled(self.handle, VERBOSE_LEVEL, TIMING_KEYWORD) };
        if !detailed || !self.detailed {
            self.previous_batch_finished = 0;
        }
        self.detailed = detailed;
        if !detailed {
            return std::ptr::null_mut();
        }
        self.receive_timing = ReceiveTiming {
            entered: counter(),
            ..Default::default()
        };
        &raw mut self.receive_timing
    }

    pub(super) fn received(&mut self) -> bool {
        if self.latencies.is_none() {
            return false;
        }
        self.received_at = counter();
        true
    }

    pub(super) fn prepared(&mut self) {
        if self.detailed {
            self.prepared_at = counter();
        }
    }

    pub(super) fn batch(&mut self, count: u32) {
        self.captured += u64::from(count);
        self.batch_count = count;
    }

    pub(super) fn sample_process(&self) -> bool {
        self.detailed && self.attempts % self.sample_stride == 0
    }

    pub(super) fn sample_next_return(&mut self) -> bool {
        let sample = self.attempts % self.sample_stride == 0;
        self.attempts += 1;
        sample
    }

    pub(super) fn timing(&mut self, timing: ReturnTiming) {
        let ReturnTiming {
            capture,
            send_start: start,
            send_end: end,
            ..
        } = timing;
        if self.frequency <= 0 || capture <= 0 || start < capture || end < start {
            return;
        }
        let Some(latencies) = &mut self.latencies else {
            return;
        };
        let micros = |ticks: i64| {
            u64::try_from(i128::from(ticks) * 1_000_000 / i128::from(self.frequency))
                .unwrap_or(u64::MAX)
        };
        latencies.total.add(micros(end - capture));
        latencies.send.add(micros(end - start));
        if (capture..=start).contains(&self.received_at) {
            latencies.receive.add(micros(self.received_at - capture));
            latencies.dispatch.add(micros(start - self.received_at));
        }
        if self.detailed {
            self.write_timing(timing);
        }
    }

    fn write_timing(&mut self, timing: ReturnTiming) {
        let r = &self.receive_timing;
        let stages = [
            r.entered,
            r.submitted,
            r.submit_returned,
            r.notified,
            self.received_at,
            self.prepared_at,
            timing.process_start,
            timing.process_end,
            timing.send_start,
        ];
        if r.entered <= 0
            || timing.capture > self.received_at
            || timing.index >= self.batch_count
            || !stages.windows(2).all(|pair| pair[0] <= pair[1])
        {
            return;
        }
        let packet = PacketTiming {
            capture: timing.capture,
            entered: r.entered,
            submitted: r.submitted,
            submit_returned: r.submit_returned,
            notified: r.notified,
            last_repoll_started: r.last_repoll_started,
            last_repoll_ended: r.last_repoll_ended,
            received: self.received_at,
            prepared: self.prepared_at,
            process_start: timing.process_start,
            process_end: timing.process_end,
            send_start: timing.send_start,
            send_end: timing.send_end,
            previous_batch_finished: self.previous_batch_finished,
            frequency: self.frequency,
            attempt: self.attempts,
            batch_count: self.batch_count,
            index: timing.index,
            pending: u32::from(r.pending),
            timeouts: r.timeouts,
        };
        let data = EVENT_DATA_DESCRIPTOR {
            Ptr: (&raw const packet) as u64,
            Size: size_of::<PacketTiming>() as u32,
            Anonymous: Default::default(),
        };
        let status = unsafe { EventWrite(self.handle, &PACKET_EVENT, 1, &data) };
        self.timing_written += u64::from(status == 0);
        self.timing_write_errors += u64::from(status != 0);
    }

    pub(super) fn publish(&mut self) {
        if self.detailed {
            self.previous_batch_finished = counter();
        }
        if self.last.elapsed() < Duration::from_secs(1) {
            return;
        }
        self.last = Instant::now();
        self.snapshot();
    }

    fn snapshot(&self) {
        #[cfg(windows)]
        {
            let Some(Latencies {
                total,
                receive,
                dispatch,
                send,
            }) = &self.latencies
            else {
                return;
            };
            let percentile = |times: &Times, p| {
                times
                    .quantile(p)
                    .map_or_else(|| "null".to_owned(), |v| v.to_string())
            };
            let text = format!(
                concat!(
                    r#"{{"schema":1,"captured":{},"pass_returned":{},"modified_returned":{},"#,
                    r#""dropped":{},"invalid":{},"send_errors":{},"return_attempts":{},"#,
                    r#""sample_stride":{},"samples":{},"phase_samples":{},"histogram_limit_us":{},"#,
                    r#""capture_to_return_p50_us":{},"capture_to_return_p95_us":{},"#,
                    r#""capture_to_return_p99_us":{},"capture_to_return_max_us":{},"capture_over_10ms":{},"#,
                    r#""capture_to_receive_p99_us":{},"capture_to_receive_max_us":{},"capture_to_receive_over_10ms":{},"#,
                    r#""receive_to_send_p99_us":{},"receive_to_send_max_us":{},"receive_to_send_over_10ms":{},"#,
                    r#""send_p99_us":{},"send_max_us":{},"send_over_10ms":{},"#,
                    r#""timing_written":{},"timing_write_errors":{}}}"#
                ),
                self.captured,
                self.passed,
                self.modified,
                self.dropped,
                self.invalid,
                self.send_errors,
                self.attempts,
                self.sample_stride,
                total.samples,
                receive.samples,
                TAIL_LIMIT_US,
                percentile(total, 50),
                percentile(total, 95),
                percentile(total, 99),
                total.max_us,
                total.over_10ms,
                percentile(receive, 99),
                receive.max_us,
                receive.over_10ms,
                percentile(dispatch, 99),
                dispatch.max_us,
                dispatch.over_10ms,
                percentile(send, 99),
                send.max_us,
                send.over_10ms,
                self.timing_written,
                self.timing_write_errors,
            );
            let wide: Vec<u16> = text.encode_utf16().chain(Some(0)).collect();
            unsafe {
                EventWriteString(self.handle, LEVEL, SUMMARY_KEYWORD, wide.as_ptr());
            }
        }
    }
}

impl Drop for Trace {
    fn drop(&mut self) {
        #[cfg(windows)]
        if self.handle != 0 {
            self.snapshot();
            unsafe {
                EventUnregister(self.handle);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn samples_use_driver_qpc_and_successful_send_interval() {
        let mut trace = Trace::register();
        trace.frequency = 1_000_000;
        trace.latencies = Some(Latencies::default());
        trace.received_at = 110;
        let timing = |capture, send_start, send_end| ReturnTiming {
            capture,
            send_start,
            send_end,
            ..Default::default()
        };
        trace.timing(timing(100, 130, 146));
        trace.timing(timing(100, 120, 119));
        trace.timing(timing(0, 130, 146));
        let latencies = trace.latencies.as_ref().unwrap();
        assert_eq!(latencies.total.samples, 1);
        assert_eq!(latencies.total.quantile(99), Some(50));
        assert_eq!(latencies.receive.quantile(99), Some(10));
        assert_eq!(latencies.dispatch.quantile(99), Some(20));
        assert_eq!(latencies.send.quantile(99), Some(20));

        trace.received_at = 0;
        trace.timing(timing(10_000, 29_999, 30_000));
        let latencies = trace.latencies.as_ref().unwrap();
        assert_eq!(latencies.total.samples, 2);
        assert_eq!(latencies.receive.samples, 1);
        assert_eq!(latencies.dispatch.samples, 1);
        assert_eq!(latencies.total.quantile(99), Some(20_000));
        assert_eq!(latencies.total.max_us, 20_000);
        assert_eq!(latencies.total.over_10ms, 1);

        assert_eq!((0..65).filter(|_| trace.sample_next_return()).count(), 3);
        trace.attempts = 0;
        trace.sample_stride = VERBOSE_SAMPLE_STRIDE;
        trace.detailed = true;
        assert!(trace.sample_process());
        assert!(trace.sample_next_return());
        assert!(!trace.sample_process());
        trace.attempts = 0;
        assert_eq!((0..65).filter(|_| trace.sample_next_return()).count(), 17);
    }

    #[test]
    fn latency_histogram_preserves_the_fine_bins_and_reports_the_tail() {
        let mut times = Times::default();
        assert_eq!(times.quantile(99), None);
        for (us, upper) in [
            (0, Some(0)),
            (9_991, Some(10_000)),
            (10_000, Some(10_000)),
            (10_001, Some(11_000)),
            (11_001, Some(12_000)),
            (999_999, Some(1_000_000)),
            (1_000_000, Some(1_000_000)),
            (1_000_001, None),
            (u64::MAX, None),
        ] {
            times.add(us);
            assert_eq!(times.quantile(100), upper, "{us} us");
        }
        assert_eq!(times.quantile(50), Some(12_000));
        assert_eq!(times.over_10ms, 6);
        assert_eq!(times.max_us, u64::MAX);
    }
}
