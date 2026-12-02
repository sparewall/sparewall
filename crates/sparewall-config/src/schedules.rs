//! Schedules (#331): when a schedule is on, and when it next changes, in
//! the document's time zone, daylight saving time included.

use jiff::civil::{Date, Time};
use jiff::tz::TimeZone;
use jiff::{Timestamp, ToSpan};

use crate::model::{Span, Weekday};

/// How many scheduled rules may drop or reject: each marks the
/// connections it would catch with one bit of their conntrack mark, the
/// mark's bits 8 to 23. The top byte is QoS's (#329: the DSCP and a set
/// flag), and the low byte is left free.
pub const MAX_CUTTING: usize = 16;

/// A schedule's name: up to 32 lower-case letters, digits and `-`,
/// starting with a letter, as a device's.
pub fn name_ok(name: &str) -> bool {
    crate::devices::name_ok(name)
}

/// A span's `from` or `to`: `HH:MM`, 24-hour.
pub fn clock(s: &str) -> Option<Time> {
    let (h, m) = s.split_once(':')?;
    if h.len() != 2 || m.len() != 2 || !(h.bytes().chain(m.bytes())).all(|b| b.is_ascii_digit()) {
        return None;
    }
    Time::new(h.parse().ok()?, m.parse().ok()?, 0, 0).ok()
}

/// The document's time zone: `timezone`, or UTC.
pub fn zone(name: Option<&str>) -> Result<TimeZone, String> {
    match name {
        None => Ok(TimeZone::UTC),
        Some(n) => jiff::tz::db().get(n).map_err(|_| {
            format!(
                "{n:?} is not a time zone this system knows (an IANA name, such as America/Chicago)"
            )
        }),
    }
}

fn weekday(d: Weekday) -> jiff::civil::Weekday {
    use jiff::civil::Weekday as W;
    match d {
        Weekday::Mon => W::Monday,
        Weekday::Tue => W::Tuesday,
        Weekday::Wed => W::Wednesday,
        Weekday::Thu => W::Thursday,
        Weekday::Fri => W::Friday,
        Weekday::Sat => W::Saturday,
        Weekday::Sun => W::Sunday,
    }
}

/// Whether a schedule is on, and when that next changes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct State {
    pub on: bool,
    /// The next start or end. None only for a schedule with no span
    /// (which validation refuses).
    pub next: Option<Timestamp>,
}

/// A local time on a date, in `tz`. One that a clock change skips is
/// moved forward by the gap (02:30 becomes 03:30), and one it repeats
/// is the first (jiff's "compatible" choice, as RFC 5545 has it).
fn at(tz: &TimeZone, date: Date, time: Time) -> Option<Timestamp> {
    tz.to_ambiguous_zoned_datetime(date.to_datetime(time))
        .compatible()
        .ok()
        .map(|z| z.timestamp())
}

/// The times each span is on, for the days around `now`: from the day
/// before (a span past midnight that started then) to more than a week
/// after (each listed day comes round again), merged where they overlap
/// or meet, in order.
fn intervals(spans: &[Span], tz: &TimeZone, now: Timestamp) -> Vec<(Timestamp, Timestamp)> {
    let today = now.to_zoned_datetime(tz.clone()).date();
    let mut all = Vec::new();
    for offset in -1..=8_i64 {
        let Ok(date) = today.checked_add(offset.days()) else {
            continue;
        };
        for s in spans {
            let (Some(from), Some(to)) = (clock(&s.from), clock(&s.to)) else {
                continue;
            };
            if !s.days.iter().any(|d| weekday(*d) == date.weekday()) {
                continue;
            }
            let end_date = if to > from {
                date
            } else {
                match date.checked_add(1.day()) {
                    Ok(d) => d,
                    Err(_) => continue,
                }
            };
            if let (Some(a), Some(b)) = (at(tz, date, from), at(tz, end_date, to)) {
                // Never empty, as a skipped time moves by the gap, but
                // an empty one would never be on.
                if a < b {
                    all.push((a, b));
                }
            }
        }
    }
    all.sort();
    let mut merged: Vec<(Timestamp, Timestamp)> = Vec::new();
    for (a, b) in all {
        match merged.last_mut() {
            Some(last) if a <= last.1 => last.1 = last.1.max(b),
            _ => merged.push((a, b)),
        }
    }
    merged
}

/// Whether the schedule `spans` is on at `now`, in `tz`, and when it
/// next changes.
pub fn state(spans: &[Span], tz: &TimeZone, now: Timestamp) -> State {
    for (a, b) in intervals(spans, tz, now) {
        if now < a {
            return State {
                on: false,
                next: Some(a),
            };
        }
        if now < b {
            return State {
                on: true,
                next: Some(b),
            };
        }
    }
    State {
        on: false,
        next: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn span(days: &[Weekday], from: &str, to: &str) -> Span {
        Span {
            days: days.to_vec(),
            from: from.into(),
            to: to.into(),
        }
    }

    fn tz(name: &str) -> TimeZone {
        zone(Some(name)).unwrap()
    }

    /// A local time in `zone`, as an instant.
    fn t(zone: &str, s: &str) -> Timestamp {
        s.parse::<jiff::civil::DateTime>()
            .unwrap()
            .to_zoned_datetime(tz(zone))
            .unwrap()
            .timestamp()
    }

    /// An instant with an explicit offset, for times a clock change
    /// makes ambiguous.
    fn ts(s: &str) -> Timestamp {
        s.parse().unwrap()
    }

    use Weekday::*;

    fn bedtime() -> Vec<Span> {
        vec![
            span(&[Sun, Mon, Tue, Wed, Thu], "21:30", "07:00"),
            span(&[Fri, Sat], "23:00", "08:00"),
        ]
    }

    #[test]
    fn clock_times() {
        assert_eq!(clock("07:05"), Some(Time::constant(7, 5, 0, 0)));
        assert_eq!(clock("00:00"), Some(Time::constant(0, 0, 0, 0)));
        assert_eq!(clock("23:59"), Some(Time::constant(23, 59, 0, 0)));
        for bad in [
            "7:05", "24:00", "12:60", "12:5", "12-30", "", "ab:cd", "+1:00", "12:30:00",
        ] {
            assert_eq!(clock(bad), None, "{bad}");
        }
    }

    #[test]
    fn zones() {
        assert_eq!(zone(None).unwrap(), TimeZone::UTC);
        assert!(zone(Some("America/Chicago")).is_ok());
        assert!(zone(Some("Mars/Olympus_Mons")).is_err());
    }

    #[test]
    fn past_midnight() {
        let z = "America/Chicago";
        let s = bedtime();
        // Monday 2026-12-07, 22:00: on since 21:30, until Tuesday 07:00.
        assert_eq!(
            state(&s, &tz(z), t(z, "2026-12-07T22:00")),
            State {
                on: true,
                next: Some(t(z, "2026-12-08T07:00"))
            }
        );
        // Tuesday, 06:59: still on, from Monday's span.
        assert!(state(&s, &tz(z), t(z, "2026-12-08T06:59")).on);
        // Tuesday 07:00: off, until 21:30.
        assert_eq!(
            state(&s, &tz(z), t(z, "2026-12-08T07:00")),
            State {
                on: false,
                next: Some(t(z, "2026-12-08T21:30"))
            }
        );
        // Friday 22:00: Friday's span starts at 23:00.
        assert_eq!(
            state(&s, &tz(z), t(z, "2026-12-11T22:00")),
            State {
                on: false,
                next: Some(t(z, "2026-12-11T23:00"))
            }
        );
    }

    #[test]
    fn a_weeks_end() {
        let z = "Europe/London";
        // Saturday night into Sunday, and Sunday into Monday.
        let s = vec![
            span(&[Sat], "22:00", "02:00"),
            span(&[Sun], "20:00", "06:00"),
        ];
        // Sunday 2026-12-13 01:00: on from Saturday.
        assert_eq!(
            state(&s, &tz(z), t(z, "2026-12-13T01:00")),
            State {
                on: true,
                next: Some(t(z, "2026-12-13T02:00"))
            }
        );
        // Monday 05:00: on from Sunday.
        assert!(state(&s, &tz(z), t(z, "2026-12-14T05:00")).on);
        // Monday 06:00: off until Saturday 22:00, the next week.
        assert_eq!(
            state(&s, &tz(z), t(z, "2026-12-14T06:00")),
            State {
                on: false,
                next: Some(t(z, "2026-12-19T22:00"))
            }
        );
    }

    #[test]
    fn spans_that_meet_are_one() {
        let z = "UTC";
        let s = vec![
            span(&[Mon], "20:00", "00:00"),
            span(&[Tue], "00:00", "06:00"),
        ];
        // On from Monday 20:00 to Tuesday 06:00, without a break.
        assert_eq!(
            state(&s, &tz(z), t(z, "2026-12-07T23:00")),
            State {
                on: true,
                next: Some(t(z, "2026-12-08T06:00"))
            }
        );
    }

    #[test]
    fn spring_forward() {
        // Chicago: 2026-03-08 02:00 CST becomes 03:00 CDT.
        let z = "America/Chicago";
        let s = bedtime();
        // Saturday 21:30 CST to Sunday 08:00 CDT: an hour less than on
        // the wall clock, ending at the wall clock's 08:00.
        assert_eq!(
            state(&s, &tz(z), t(z, "2026-03-07T23:30")),
            State {
                on: true,
                next: Some(ts("2026-03-08T08:00-05:00"))
            }
        );
        // A span from a time the clock skips starts after the gap.
        let gap = vec![span(&[Sun], "02:30", "04:00")];
        assert_eq!(
            state(&gap, &tz(z), t(z, "2026-03-08T01:00")),
            State {
                on: false,
                next: Some(ts("2026-03-08T03:30-05:00"))
            }
        );
        // One wholly inside the gap moves past it, by the gap's hour.
        let inside = vec![span(&[Sun], "02:10", "02:50")];
        assert_eq!(
            state(&inside, &tz(z), ts("2026-03-08T03:20-05:00")),
            State {
                on: true,
                next: Some(ts("2026-03-08T03:50-05:00"))
            }
        );
        // London: 2026-03-29 01:00 GMT becomes 02:00 BST.
        let z = "Europe/London";
        let s = vec![span(&[Sat], "22:00", "07:00")];
        assert_eq!(
            state(&s, &tz(z), t(z, "2026-03-28T23:00")),
            State {
                on: true,
                next: Some(ts("2026-03-29T07:00+01:00"))
            }
        );
    }

    #[test]
    fn fall_back() {
        // Chicago: 2026-11-01 02:00 CDT becomes 01:00 CST; 01:00 to 02:00
        // comes twice.
        let z = "America/Chicago";
        let s = vec![span(&[Sun], "01:30", "01:45")];
        // The first 01:30 (CDT) is the one.
        assert_eq!(
            state(&s, &tz(z), t(z, "2026-11-01T00:30")),
            State {
                on: false,
                next: Some(ts("2026-11-01T01:30-05:00"))
            }
        );
        // Saturday 23:00 CDT to Sunday 07:00 CST: an hour more.
        let s = vec![span(&[Sat], "23:00", "07:00")];
        assert_eq!(
            state(&s, &tz(z), ts("2026-11-01T01:15-06:00")),
            State {
                on: true,
                next: Some(ts("2026-11-01T07:00-06:00"))
            }
        );
        // London: 2026-10-25 02:00 BST becomes 01:00 GMT.
        let z = "Europe/London";
        let s = vec![span(&[Sat], "22:00", "07:00")];
        assert_eq!(
            state(&s, &tz(z), t(z, "2026-10-24T23:00")),
            State {
                on: true,
                next: Some(ts("2026-10-25T07:00+00:00"))
            }
        );
    }
}
