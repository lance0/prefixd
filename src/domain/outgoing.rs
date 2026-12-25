//! Which addresses sent attacks, from stored reports (ADR 050).
use futures_util::{Stream, TryStreamExt};
use jiff::{SignedDuration, Timestamp, tz::Offset};
use serde::Serialize;
use sqlx::FromRow;
use std::cmp::Reverse;
use std::collections::{BTreeSet, HashMap};
use utoipa::ToSchema;

/// A report at most this long after the one before belongs to the same attack.
const SAME_ATTACK: SignedDuration = SignedDuration::from_hours(1);
const MAX_ATTACKS: usize = 10_000;

/// A stored report of an attack that the address sent. It leaves out the raw
/// detector text, which names the attacked addresses.
#[derive(FromRow)]
pub(crate) struct SentReport {
    /// The canonical spelling that every report is stored with.
    pub victim_ip: String,
    pub customer_id: Option<String>,
    #[sqlx(try_from = "jiff_sqlx::Timestamp")]
    pub ingested_at: Timestamp,
    pub vector: String,
    pub source: String,
    pub ban_admission_pop: Option<String>,
    pub sent_bps: i64,
    pub sent_pps: i64,
}

/// Reports of one address and customer without a gap of more than an hour.
#[derive(Clone, Debug, Default, PartialEq, Serialize, ToSchema)]
pub struct SentAttack {
    /// When prefixd stored the first and the last of its reports.
    pub first_at: Timestamp,
    pub last_at: Timestamp,
    /// Every attack vector that a report named.
    pub kinds: BTreeSet<String>,
    /// Each the highest of any single report, so not always of the same one.
    pub max_bps: i64,
    pub max_pps: i64,
    pub reports: usize,
    pub sources: BTreeSet<String>,
    pub pops: BTreeSet<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, ToSchema)]
pub struct AttackSender {
    /// A host, or a network in CIDR form if the detector reported a whole one.
    pub address: String,
    /// The customer at the time of the reports. Null when none was recorded.
    pub customer_id: Option<String>,
    /// From the current inventory. Null when it no longer has that ID.
    pub customer_name: Option<String>,
    pub attack_count: usize,
    /// UTC dates on which an attack started.
    pub day_count: usize,
    pub max_bps: i64,
    pub max_pps: i64,
    pub first_at: Timestamp,
    pub last_at: Timestamp,
    /// Newest first.
    pub attacks: Vec<SentAttack>,
}

#[derive(Clone, Debug, PartialEq, Serialize, ToSchema)]
pub struct AttackSenders {
    /// False when the period has more than 10,000 attacks. Only the newest
    /// 10,000 are then counted: an entry can show too few, or be missing.
    pub complete: bool,
    /// Most days first, then most attacks, then the latest report.
    pub senders: Vec<AttackSender>,
}

/// Group reports that come newest first. Both stores use this, so they agree,
/// and it keeps attacks in memory, not reports.
pub(crate) async fn attack_senders<E>(
    reports: impl Stream<Item = Result<SentReport, E>>,
) -> Result<AttackSenders, E> {
    let mut reports = std::pin::pin!(reports);
    let mut found: HashMap<_, Vec<SentAttack>> = HashMap::new();
    let (mut count, mut complete) = (0, true);
    let mut last_counted = Timestamp::MAX;
    while let Some(report) = reports.try_next().await? {
        let at = report.ingested_at;
        let attacks = found
            .entry((report.victim_ip, report.customer_id))
            .or_default();
        if attacks
            .last()
            .is_none_or(|later| later.first_at.duration_since(at) > SAME_ATTACK)
        {
            if count == MAX_ATTACKS {
                complete = false;
                // A counted attack can still have older reports, until all of
                // them have been silent for too long.
                if last_counted.duration_since(at) > SAME_ATTACK {
                    break;
                }
                continue;
            }
            count += 1;
            attacks.push(SentAttack {
                last_at: at,
                ..Default::default()
            });
        }
        last_counted = at;
        if let Some(attack) = attacks.last_mut() {
            attack.first_at = at;
            attack.kinds.insert(report.vector);
            attack.max_bps = attack.max_bps.max(report.sent_bps);
            attack.max_pps = attack.max_pps.max(report.sent_pps);
            attack.reports += 1;
            attack.sources.insert(report.source);
            attack.pops.extend(report.ban_admission_pop);
        }
    }
    let day = |attack: &SentAttack| Offset::UTC.to_datetime(attack.first_at).date();
    let mut senders: Vec<_> = found
        .into_iter()
        .filter_map(|((address, customer_id), attacks)| {
            // An address whose attacks are all over the limit has none here.
            let (newest, oldest) = (attacks.first()?, attacks.last()?);
            Some(AttackSender {
                address,
                customer_id,
                customer_name: None,
                attack_count: attacks.len(),
                day_count: attacks.iter().map(day).collect::<BTreeSet<_>>().len(),
                max_bps: attacks.iter().map(|attack| attack.max_bps).max()?,
                max_pps: attacks.iter().map(|attack| attack.max_pps).max()?,
                first_at: oldest.first_at,
                last_at: newest.last_at,
                attacks,
            })
        })
        .collect();
    senders.sort_by(|a, b| {
        let rank = |s: &AttackSender| Reverse((s.day_count, s.attack_count, s.last_at));
        (rank(a), &a.address, &a.customer_id).cmp(&(rank(b), &b.address, &b.customer_id))
    });
    Ok(AttackSenders { complete, senders })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn over_the_limit_reading_stops_once_no_counted_attack_can_grow() {
        let start = Timestamp::UNIX_EPOCH + SignedDuration::from_hours(100);
        let report = |address: usize, at| {
            Ok(SentReport {
                victim_ip: address.to_string(),
                customer_id: None,
                ingested_at: at,
                vector: "udp_flood".into(),
                source: "test".into(),
                ban_admission_pop: None,
                sent_bps: 1,
                sent_pps: 1,
            })
        };
        let last = start - SAME_ATTACK;
        let past = last - SAME_ATTACK - SignedDuration::from_nanos(1);
        let reports = (0..MAX_ATTACKS)
            .map(|address| report(address, start))
            .chain([
                report(MAX_ATTACKS, start),
                report(0, last),
                report(MAX_ATTACKS, last - SAME_ATTACK),
                report(MAX_ATTACKS, past),
                Err("read on"),
            ]);
        let found = attack_senders(futures_util::stream::iter(reports)).await;
        let found = found.unwrap();
        assert!(!found.complete);
        assert_eq!(found.senders.len(), MAX_ATTACKS);
        let grown = found.senders.iter().find(|s| s.address == "0").unwrap();
        assert_eq!((grown.first_at, grown.attacks[0].reports), (last, 2));
    }
}
