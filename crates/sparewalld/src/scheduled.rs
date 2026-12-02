//! Schedules (#331): at each start and end, open or shut the scheduled
//! rules' gates ([`Coordinator::apply_schedules`]), and say in health
//! whether each schedule is on, and whether the clock it follows is
//! synchronised. An apply sets the gates itself, as it loads the table;
//! this loop keeps them right afterwards.

use std::collections::BTreeMap;
use std::time::Duration;

use serde_json::Value;
use sparewall_config::schedules::State;
use sparewall_core::hostop::HostOp;
use sparewall_core::{Check, Coordinator, Level};
use tokio::sync::broadcast;

use crate::service::{Core, with_core_raw};

const CHECK: &str = "schedules";
/// The longest wait between looks, so a clock that steps (NTP's first
/// sync, a suspended VM) is caught within it.
const ROUND: Duration = Duration::from_secs(60);

/// Each schedule in use, as health says it: on until, or off until, its
/// next change, in the document's zone.
fn describe(states: &BTreeMap<String, State>, tz: &jiff::tz::TimeZone) -> String {
    states
        .iter()
        .map(|(name, s)| {
            let when = s
                .next
                .map(|t| {
                    t.to_zoned_datetime(tz.clone())
                        .strftime("%a %H:%M")
                        .to_string()
                })
                .unwrap_or_else(|| "?".into());
            format!("{name} {} until {when}", if s.on { "on" } else { "off" })
        })
        .collect::<Vec<_>>()
        .join("; ")
}

/// Health for the schedules in use: degraded while their rules couldn't
/// be set, or while the clock they follow isn't synchronised.
pub fn assess(
    states: &BTreeMap<String, State>,
    tz: &jiff::tz::TimeZone,
    set: Result<(), String>,
    synced: Result<bool, String>,
) -> Vec<Check> {
    if states.is_empty() {
        return vec![];
    }
    let now = describe(states, tz);
    let check = match (set, synced) {
        (Err(e), _) => Check::new(
            CHECK,
            Level::Degraded,
            format!("cannot set the scheduled rules: {e}"),
        ),
        (Ok(()), Ok(true)) => Check::new(CHECK, Level::Ok, now),
        (Ok(()), Ok(false)) => Check::new(
            CHECK,
            Level::Degraded,
            format!("the clock isn't synchronised, and the schedules follow it: {now}"),
        ),
        (Ok(()), Err(e)) => Check::new(
            CHECK,
            Level::Degraded,
            format!("cannot tell whether the clock is synchronised ({e}): {now}"),
        ),
    };
    vec![check]
}

pub async fn schedules_loop(core: Core, events: broadcast::Sender<Value>) {
    let mut rx = events.subscribe();
    loop {
        let now = jiff::Timestamp::now();
        let r = with_core_raw(&core, &events, move |c| {
            let set = c.apply_schedules(now).map_err(|e| e.to_string());
            let doc = c.live_document()?;
            Ok((set, doc))
        })
        .await;
        let (set, doc) = match r {
            Ok((set, doc)) => (set, doc),
            Err(e) => (Err(e.to_string()), None),
        };
        let (states, tz) = match &doc {
            Some(d) => (
                Coordinator::<Box<dyn sparewall_core::System>>::schedule_states(d, now),
                sparewall_config::schedules::zone(d.timezone.as_deref())
                    .unwrap_or(jiff::tz::TimeZone::UTC),
            ),
            None => (BTreeMap::new(), jiff::tz::TimeZone::UTC),
        };
        let synced = if states.is_empty() {
            Ok(true)
        } else {
            match tokio::task::spawn_blocking(|| {
                crate::upgrade::host_run(&HostOp::ClockSynchronized)
            })
            .await
            {
                Ok(Ok(out)) => Ok(out.trim() == "yes"),
                Ok(Err(e)) => Err(e),
                Err(e) => Err(e.to_string()),
            }
        };
        let next = set.as_ref().ok().copied().flatten();
        let checks = assess(&states, &tz, set.map(|_| ()), synced);
        let _ = with_core_raw(&core, &events, move |c| {
            c.set_named_checks(CHECK, checks);
            Ok(())
        })
        .await;
        // Until just after the next change, at most a round; sooner on an
        // apply or a rollback, to say what the new document's are.
        let wait = next
            .and_then(|t| {
                let d = t.duration_since(jiff::Timestamp::now());
                Duration::try_from(d).ok()
            })
            .map(|d| d + Duration::from_millis(200))
            .unwrap_or(ROUND)
            .min(ROUND);
        let _ = tokio::time::timeout(wait, async {
            loop {
                match rx.recv().await {
                    Ok(v)
                        if ["applied", "rolled-back"]
                            .contains(&v["type"].as_str().unwrap_or_default()) =>
                    {
                        break;
                    }
                    Err(broadcast::error::RecvError::Closed) => std::future::pending::<()>().await,
                    _ => {}
                }
            }
        })
        .await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn st(on: bool, next: &str) -> State {
        State {
            on,
            next: Some(next.parse().unwrap()),
        }
    }

    #[test]
    fn health_says_what_is_on_and_whether_the_clock_is_synchronised() {
        let tz = jiff::tz::db().get("America/Chicago").unwrap();
        let states = BTreeMap::from([
            ("bedtime".to_string(), st(true, "2026-12-08T13:00:00Z")),
            ("homework".to_string(), st(false, "2026-12-08T22:00:00Z")),
        ]);
        let c = assess(&states, &tz, Ok(()), Ok(true));
        assert_eq!(c[0].level, Level::Ok);
        assert_eq!(
            c[0].message,
            "bedtime on until Tue 07:00; homework off until Tue 16:00"
        );
        let c = assess(&states, &tz, Ok(()), Ok(false));
        assert_eq!(c[0].level, Level::Degraded);
        assert!(c[0].message.starts_with("the clock isn't synchronised"));
        let c = assess(&states, &tz, Err("nft: no such chain".into()), Ok(true));
        assert_eq!(c[0].level, Level::Degraded);
        assert!(c[0].message.contains("no such chain"));
        // No schedule in use: no check.
        assert!(assess(&BTreeMap::new(), &tz, Ok(()), Ok(false)).is_empty());
    }
}
