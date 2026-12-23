//! Reported attack rates over time, for charts. What detectors said, not what
//! routers measured.
use super::AttackVector;
use jiff::{SignedDuration, Timestamp};
use serde::Serialize;
use sqlx::FromRow;
use std::cmp::Reverse;
use utoipa::ToSchema;

pub(crate) const RATE_STEPS: usize = 60;
/// How long a report counts when nothing newer comes. Many detectors report once.
const HOLD_SECONDS: i64 = 900;
/// Attacks listed by name. The rest are added up in `other`.
const NAMED: usize = 8;

/// The highest rates one source reported for one victim and vector in one step.
#[derive(Clone, Debug, FromRow)]
pub struct StepRates {
    pub source: String,
    pub victim_ip: String,
    pub vector: AttackVector,
    /// Start of the step.
    #[sqlx(try_from = "jiff_sqlx::Timestamp")]
    pub step: Timestamp,
    pub bps: Option<i64>,
    pub pps: Option<i64>,
    /// The newest report with a rate. `None` when the step has only unbans.
    #[sqlx(try_from = "crate::time::NullableColumn")]
    pub reported_at: Option<Timestamp>,
    #[sqlx(try_from = "crate::time::NullableColumn")]
    pub unban_at: Option<Timestamp>,
}

/// One value per step. Null means that no report counts there, which is not zero.
#[derive(Clone, Debug, PartialEq, Serialize, ToSchema)]
pub struct RateSteps {
    pub bps: Vec<Option<i64>>,
    pub pps: Vec<Option<i64>>,
}

/// One attack: a victim and a vector, whatever the number of sources.
#[derive(Clone, Debug, PartialEq, Serialize, ToSchema)]
pub struct AttackSeries {
    pub victim_ip: String,
    /// The name in the report with the highest `bps` shown, or the highest `pps`
    /// if there is no `bps`. UDP floods and amplification of one victim are one
    /// attack.
    pub vector: AttackVector,
    /// The newest report with a rate. Later values repeat an earlier report.
    pub last_report_at: Timestamp,
    #[serde(flatten)]
    pub rates: RateSteps,
    #[serde(skip)]
    peak: [Option<i64>; 2],
}

/// The attacks that are not listed by name, added up.
#[derive(Clone, Debug, PartialEq, Serialize, ToSchema)]
pub struct OtherAttacks {
    pub series: usize,
    #[serde(flatten)]
    pub rates: RateSteps,
}

#[derive(Clone, Debug, PartialEq, Serialize, ToSchema)]
pub struct AttackRates {
    /// The controller that answered. Events of every POP in its database count.
    pub pop: String,
    pub generated_at: Timestamp,
    pub start: Timestamp,
    /// End of the last step, which is still running at `generated_at`.
    pub end: Timestamp,
    pub window_seconds: i64,
    pub step_seconds: i64,
    pub hold_seconds: i64,
    /// At most 8, the highest `bps` first, then the highest `pps`.
    pub series: Vec<AttackSeries>,
    pub other: Option<OtherAttacks>,
    pub total: RateSteps,
    pub series_count: usize,
    pub has_more: bool,
}

impl StepRates {
    fn rates(&self) -> [Option<i64>; 2] {
        [self.bps, self.pps]
    }
}

impl AttackSeries {
    fn rank(&self) -> (Reverse<[Option<i64>; 2]>, &str, &str) {
        (Reverse(self.peak), &self.victim_ip, self.vector.as_str())
    }
}

impl RateSteps {
    fn empty() -> Self {
        let none = vec![None; RATE_STEPS];
        Self {
            bps: none.clone(),
            pps: none,
        }
    }

    fn add(&mut self, attack: &Self) {
        for (sum, more) in [(&mut self.bps, &attack.bps), (&mut self.pps, &attack.pps)] {
            for (sum, more) in sum.iter_mut().zip(more) {
                *sum = match (*sum, *more) {
                    (Some(a), Some(b)) => Some(a.saturating_add(b)),
                    (a, b) => a.or(b),
                };
            }
        }
    }
}

/// The steps of one answer, aligned to the clock.
#[derive(Clone, Copy, Debug)]
pub(crate) struct RateWindow {
    pub now: Timestamp,
    pub step: SignedDuration,
    start: Timestamp,
    hold: i32,
}

impl RateWindow {
    pub fn new(now: Timestamp, seconds: i64) -> Self {
        let step = seconds / RATE_STEPS as i64;
        let into_step = SignedDuration::from_secs(now.as_second().rem_euclid(step))
            + SignedDuration::from_nanos(now.subsec_nanosecond().into());
        Self {
            now,
            step: SignedDuration::from_secs(step),
            start: now - into_step - SignedDuration::from_secs(seconds - step),
            hold: (HOLD_SECONDS / step) as i32,
        }
    }

    /// The first step whose reports can still count at `start`.
    pub fn first(&self) -> Timestamp {
        self.start - self.step * (self.hold - 1)
    }

    /// Everything the answer says beyond the stored rows.
    pub fn fold(&self, pop: String, mut rows: Vec<StepRates>) -> AttackRates {
        use AttackVector::*;
        rows.sort_unstable_by(|a, b| {
            (&a.victim_ip, &a.source, a.step).cmp(&(&b.victim_ip, &b.source, b.step))
        });
        let (mut series, mut series_count) = (Vec::<AttackSeries>::new(), 0);
        let (mut total, mut rest) = (RateSteps::empty(), RateSteps::empty());
        for victim in rows.chunk_by(|a, b| a.victim_ip == b.victim_ip) {
            for vector in [UdpFlood, SynFlood, AckFlood, IcmpFlood, Unknown] {
                let Some(attack) = self.attack(victim, vector) else {
                    continue;
                };
                series_count += 1;
                total.add(&attack.rates);
                let place = series.partition_point(|named| named.rank() < attack.rank());
                series.insert(place, attack);
                if series.len() > NAMED {
                    rest.add(&series.pop().expect("just inserted").rates);
                }
            }
        }
        let has_more = series_count > NAMED;
        AttackRates {
            pop,
            generated_at: self.now,
            start: self.start,
            end: self.start + self.step * RATE_STEPS as i32,
            window_seconds: self.step.as_secs() * RATE_STEPS as i64,
            step_seconds: self.step.as_secs(),
            hold_seconds: HOLD_SECONDS,
            other: has_more.then(|| OtherAttacks {
                series: series_count - NAMED,
                rates: rest,
            }),
            series,
            total,
            series_count,
            has_more,
        }
    }

    /// One attack on the victim of `rows`, which are in order of source and step.
    /// `None` when it has no value in the window.
    fn attack(&self, rows: &[StepRates], vector: AttackVector) -> Option<AttackSeries> {
        // An `unknown` unban ends every vector, but `unknown` is its own attack.
        let ours =
            |row: &&StepRates| row.vector.unban_selects(vector) && vector.unban_selects(row.vector);
        let last_report_at = (rows.iter().filter(ours))
            .filter_map(|r| r.reported_at)
            .max()?;
        let mut shown = [[None; RATE_STEPS]; 2];
        let mut highest = None;
        for mut rest in rows.chunk_by(|a, b| a.source == b.source) {
            // Per metric, the report that counts and its step.
            let mut held: [Option<(i32, &StepRates)>; 2] = [None; 2];
            for step in 1 - self.hold..RATE_STEPS as i32 {
                let at = self.start + self.step * step;
                let (now, later) = rest.split_at(rest.partition_point(|row| row.step <= at));
                rest = later;
                let ended = (now.iter().filter(|row| row.vector.unban_selects(vector)))
                    .filter_map(|row| row.unban_at)
                    .max();
                if ended.is_some() {
                    held = [None; 2];
                }
                for (metric, held) in held.iter_mut().enumerate() {
                    let highest_now = (now.iter().filter(ours))
                        .filter(|row| row.rates()[metric].is_some())
                        .max_by_key(|row| (row.rates()[metric], row.reported_at));
                    *held = highest_now
                        .map(|row| (step, row))
                        .or(held.filter(|(since, _)| step - since < self.hold));
                    if let (Some((_, row)), Ok(step)) = (*held, usize::try_from(step)) {
                        shown[metric][step] = shown[metric][step].max(row.rates()[metric]);
                        // Only the shown metric ranks: the other may have ended.
                        let mut rate = [None; 2];
                        rate[metric] = row.rates()[metric];
                        let name = row.vector.as_str();
                        highest = highest.max(Some((rate, row.reported_at, name)));
                    }
                }
                // The step keeps its report, but an unban after it ends the rest.
                if ended > now.iter().filter(ours).filter_map(|r| r.reported_at).max() {
                    held = [None; 2];
                }
            }
        }
        let (_, _, name) = highest?;
        let [bps, pps] = shown.map(Vec::from);
        Some(AttackSeries {
            victim_ip: rows[0].victim_ip.clone(),
            vector: name.parse().ok()?,
            last_report_at,
            peak: [&bps, &pps].map(|values| values.iter().copied().max().flatten()),
            rates: RateSteps { bps, pps },
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use AttackVector::*;

    const G: i64 = 1_000_000_000;
    const M: i64 = 1_000_000;
    const V4: &str = "198.51.100.10";
    const V6: &str = "2001:db8::10";
    /// An hour in steps of a minute, so a report counts for 15 steps.
    const HOUR: i64 = 3_600;

    fn at(seconds: i64) -> Timestamp {
        jiff::Timestamp::from_second(1_800_000_000 + seconds).unwrap()
    }

    /// Reports of `source` in one step, the last one ten seconds into it.
    fn ban(
        source: &str,
        victim: &str,
        vector: AttackVector,
        step: i64,
        rates: [i64; 2],
    ) -> StepRates {
        let rate = |value: i64| (value >= 0).then_some(value);
        StepRates {
            source: source.into(),
            victim_ip: victim.into(),
            vector,
            step: at(step * 60),
            bps: rate(rates[0]),
            pps: rate(rates[1]),
            reported_at: Some(at(step * 60 + 10)),
            unban_at: None,
        }
    }

    fn unban(
        source: &str,
        victim: &str,
        vector: AttackVector,
        step: i64,
        second: i64,
    ) -> StepRates {
        StepRates {
            reported_at: None,
            unban_at: Some(at(step * 60 + second)),
            ..ban(source, victim, vector, step, [-1, -1])
        }
    }

    fn fold(rows: Vec<StepRates>) -> AttackRates {
        RateWindow::new(at(59 * 60 + 30), HOUR).fold("pop-a".into(), rows)
    }

    /// Where the values change: the step and the new value.
    fn changes(values: &[Option<i64>]) -> Vec<(usize, Option<i64>)> {
        assert_eq!(values.len(), RATE_STEPS);
        let mut changes = vec![(0, values[0])];
        for (step, value) in values.iter().enumerate() {
            if *value != changes[changes.len() - 1].1 {
                changes.push((step, *value));
            }
        }
        changes
    }

    #[test]
    fn two_detectors_a_gap_and_an_unban_of_unknown() {
        let answer = fold(vec![
            ban("a", V4, UdpFlood, 5, [8 * G, M]),
            ban("b", V4, UdpAmplification, 5, [6 * G, -1]),
            ban("c", V6, SynFlood, 5, [2 * G, -1]),
            ban("a", V4, UdpFlood, 7, [5 * G, M / 2]),
            unban("b", V4, Unknown, 8, 0),
            ban("b", V4, UdpFlood, 25, [7 * G, -1]),
        ]);
        let names: Vec<_> = (answer.series.iter())
            .map(|s| (s.victim_ip.as_str(), s.vector, s.last_report_at))
            .collect();
        assert_eq!(
            names,
            [
                (V4, UdpFlood, at(25 * 60 + 10)),
                (V6, SynFlood, at(5 * 60 + 10))
            ]
        );
        assert_eq!(
            changes(&answer.series[0].rates.bps),
            [
                (0, None),
                (5, Some(8 * G)),
                (7, Some(6 * G)),
                (8, Some(5 * G)),
                (22, None),
                (25, Some(7 * G)),
                (40, None)
            ]
        );
        assert_eq!(
            changes(&answer.series[0].rates.pps),
            [(0, None), (5, Some(M)), (7, Some(M / 2)), (22, None)]
        );
        assert_eq!(
            changes(&answer.series[1].rates.bps),
            [(0, None), (5, Some(2 * G)), (20, None)]
        );
        assert_eq!(changes(&answer.series[1].rates.pps), [(0, None)]);
        assert_eq!(
            changes(&answer.total.bps),
            [
                (0, None),
                (5, Some(10 * G)),
                (7, Some(8 * G)),
                (8, Some(7 * G)),
                (20, Some(5 * G)),
                (22, None),
                (25, Some(7 * G)),
                (40, None)
            ]
        );
        assert_eq!(answer.total.pps, answer.series[0].rates.pps);
        assert_eq!((answer.series_count, answer.has_more), (2, false));
        assert_eq!(answer.other, None);
        assert_eq!((answer.start, answer.end), (at(0), at(HOUR)));
        assert_eq!((answer.window_seconds, answer.step_seconds), (HOUR, 60));
    }

    /// Each case is one victim, so only these reports and unbans count.
    #[test]
    fn a_report_counts_until_the_next_one_an_unban_or_15_minutes() {
        let ban = |vector, step, rates| ban("a", V4, vector, step, rates);
        let unban = |vector, step, second| unban("a", V4, vector, step, second);
        let none = vec![(0, None)];
        type Steps = Vec<(usize, Option<i64>)>;
        let cases: Vec<(&str, Vec<StepRates>, Steps, Steps)> = vec![
            (
                "zero is a rate",
                vec![ban(SynFlood, 3, [0, -1])],
                vec![(0, None), (3, Some(0)), (18, None)],
                none.clone(),
            ),
            (
                "only packets",
                vec![ban(SynFlood, 3, [-1, 7])],
                none.clone(),
                vec![(0, None), (3, Some(7)), (18, None)],
            ),
            (
                "a report without packets keeps the last ones",
                vec![ban(SynFlood, 3, [9, 7]), ban(SynFlood, 5, [8, -1])],
                vec![(0, None), (3, Some(9)), (5, Some(8)), (20, None)],
                vec![(0, None), (3, Some(7)), (18, None)],
            ),
            (
                "the first step that still counts",
                vec![ban(SynFlood, -14, [9, -1])],
                vec![(0, Some(9)), (1, None)],
                none.clone(),
            ),
            (
                "the last step",
                vec![ban(SynFlood, 59, [9, -1])],
                vec![(0, None), (59, Some(9))],
                none.clone(),
            ),
            (
                "an unban after the report leaves only its step",
                vec![ban(SynFlood, 3, [9, 7]), unban(SynFlood, 3, 50)],
                vec![(0, None), (3, Some(9)), (4, None)],
                vec![(0, None), (3, Some(7)), (4, None)],
            ),
            (
                "a report after the unban counts on, without older packets",
                vec![
                    ban(SynFlood, 3, [9, 7]),
                    ban(SynFlood, 5, [8, -1]),
                    unban(SynFlood, 5, 5),
                ],
                vec![(0, None), (3, Some(9)), (5, Some(8)), (20, None)],
                vec![(0, None), (3, Some(7)), (5, None)],
            ),
            (
                "either UDP name ends the other",
                vec![ban(UdpAmplification, 3, [9, -1]), unban(UdpFlood, 6, 0)],
                vec![(0, None), (3, Some(9)), (6, None)],
                none.clone(),
            ),
            (
                "another vector ends nothing",
                vec![ban(UdpFlood, 3, [9, -1]), unban(SynFlood, 6, 0)],
                vec![(0, None), (3, Some(9)), (18, None)],
                none,
            ),
        ];
        for (name, rows, bps, pps) in cases {
            let answer = fold(rows);
            assert_eq!(answer.series.len(), 1, "{name}");
            assert_eq!(changes(&answer.series[0].rates.bps), bps, "{name}");
            assert_eq!(changes(&answer.series[0].rates.pps), pps, "{name}");
            assert_eq!(answer.total, answer.series[0].rates, "{name}");
        }
        let ended = fold(vec![ban(SynFlood, -5, [9, 9]), unban(Unknown, -2, 0)]);
        assert_eq!((ended.series_count, ended.series.len()), (0, 0));
        assert_eq!(changes(&ended.total.bps), [(0, None)]);
    }

    #[test]
    fn unknown_is_its_own_attack_and_ends_every_one_of_its_source() {
        let answer = fold(vec![
            ban("a", V4, Unknown, 3, [1, -1]),
            ban("a", V4, SynFlood, 3, [2, -1]),
            ban("a", V4, UdpFlood, 3, [4, -1]),
            ban("b", V4, UdpFlood, 3, [3, -1]),
            unban("a", V4, Unknown, 6, 0),
        ]);
        assert_eq!(answer.series_count, 3);
        assert_eq!(
            changes(&answer.total.bps),
            [(0, None), (3, Some(7)), (6, Some(3)), (18, None)]
        );
    }

    #[test]
    fn the_highest_report_gives_the_name_and_the_newest_wins_a_tie() {
        let name = |rows| {
            let answer = fold(rows);
            assert_eq!(answer.series.len(), 1);
            answer.series[0].vector
        };
        let [flood, amplification] = [UdpFlood, UdpAmplification]
            .map(|vector| move |source, step, bps| ban(source, V4, vector, step, [bps, -1]));
        assert_eq!(
            name(vec![flood("a", 3, 5), amplification("b", 2, 9)]),
            UdpAmplification
        );
        assert_eq!(
            name(vec![flood("a", 3, 9), amplification("b", 4, 5)]),
            UdpFlood
        );
        assert_eq!(
            name(vec![flood("a", 3, 9), amplification("b", 4, 9)]),
            UdpAmplification
        );
        assert_eq!(
            name(vec![flood("a", 4, 9), amplification("a", 3, 9)]),
            UdpFlood
        );
        // The higher one ended before the window, so it is not shown.
        let gone = vec![
            flood("a", 3, 5),
            amplification("a", -9, 9),
            unban("a", V4, UdpFlood, -8, 0),
        ];
        assert_eq!(name(gone), UdpFlood);
        // Two names in one step: the step has one highest value.
        let both = fold(vec![flood("a", 3, 5), amplification("a", 3, 9)]);
        assert_eq!(
            changes(&both.total.bps),
            [(0, None), (3, Some(9)), (18, None)]
        );
        assert_eq!(both.series[0].vector, UdpAmplification);
    }

    #[test]
    fn a_rate_that_is_not_shown_does_not_give_the_name() {
        let answer = fold(vec![
            ban("a", V4, UdpFlood, -14, [9, 7]),
            ban("a", V4, UdpAmplification, -13, [8, -1]),
        ]);
        assert_eq!(changes(&answer.total.bps), [(0, Some(8)), (2, None)]);
        assert_eq!(changes(&answer.total.pps), [(0, Some(7)), (1, None)]);
        assert_eq!(answer.series[0].vector, UdpAmplification);
    }

    /// The flood's rates come from two reports: 9 with 1 and 1 with 9.
    #[test]
    fn packets_do_not_break_a_tie_in_bits() {
        let newer = StepRates {
            reported_at: Some(at(3 * 60 + 20)),
            ..ban("a", V4, UdpAmplification, 3, [9, 5])
        };
        let answer = fold(vec![ban("a", V4, UdpFlood, 3, [9, 9]), newer]);
        assert_eq!(answer.series[0].vector, UdpAmplification);
    }

    #[test]
    fn named_and_other_attacks_add_up_to_the_total() {
        let mut rows: Vec<_> = (1..=11)
            .map(|n| ban("a", &format!("192.0.2.{n}"), SynFlood, n, [n * G, n * M]))
            .collect();
        // Missing bps ranks last, whatever its pps.
        rows.push(ban("a", V6, SynFlood, 4, [-1, 99 * M]));
        let answer = fold(rows);
        let victims: Vec<_> = answer.series.iter().map(|s| s.victim_ip.as_str()).collect();
        assert_eq!(
            victims,
            [11, 10, 9, 8, 7, 6, 5, 4].map(|n| format!("192.0.2.{n}"))
        );
        let other = answer.other.unwrap();
        assert_eq!(
            (answer.series_count, answer.has_more, other.series),
            (12, true, 4)
        );
        assert_eq!(other.rates.pps[4], Some(105 * M), "1 + 2 + 3 + 99");
        assert_eq!(
            other.rates.bps[17],
            Some(3 * G),
            "only 192.0.2.3 still counts"
        );
        assert_eq!(other.rates.bps[18], None);
        let mut sum = other.rates;
        for series in &answer.series {
            sum.add(&series.rates);
        }
        assert_eq!(sum, answer.total);
        assert_eq!(answer.total.bps[11], Some(66 * G));
        let eight = fold(
            (1..=8)
                .map(|n| ban("a", &format!("192.0.2.{n}"), SynFlood, 1, [G, M]))
                .collect(),
        );
        assert_eq!(
            (eight.series.len(), eight.has_more, eight.other),
            (8, false, None)
        );
        assert_eq!(
            eight.series[0].victim_ip, "192.0.2.1",
            "equal rates by address"
        );
    }

    #[test]
    fn steps_follow_the_clock() {
        for (seconds, step) in [(900, 15), (1_800, 30), (HOUR, 60)] {
            for (now, last) in [
                (at(0), 0),
                (at(step) - SignedDuration::from_micros(1), 0),
                (at(step), step),
            ] {
                let window = RateWindow::new(now, seconds);
                let answer = window.fold(String::new(), vec![]);
                assert_eq!(answer.end, at(last + step), "{seconds} {now}");
                assert_eq!(
                    answer.end - answer.start,
                    SignedDuration::from_secs(seconds)
                );
                assert_eq!(
                    answer.start - window.first(),
                    SignedDuration::from_secs(900 - step)
                );
                assert_eq!(answer.hold_seconds, 900);
            }
        }
    }
}
