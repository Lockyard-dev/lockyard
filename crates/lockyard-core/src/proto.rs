// Copyright 2026 The Lockyard Authors. Licensed under the Apache License, Version 2.0.

//! Records of the coordination protocol, shared by both backends.
//!
//! Read side: unknown fields are ignored and everything but an id may be absent, so a newer server
//! cannot make a client report a failure for a write that already happened. `session` and `from_session`
//! on the wire are `agent` and `from` in output, the names local mode has always printed.

use crate::zones::Conflict;
use crate::{Error, Result, ZonePath};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;
use std::fmt;

/// Reads a JSON null as an empty list: the server stores absent labels as null.
fn null_is_empty<'de, T: Deserialize<'de>, D: Deserializer<'de>>(
    reader: D,
) -> std::result::Result<Vec<T>, D::Error> {
    Ok(Option::<Vec<T>>::deserialize(reader)?.unwrap_or_default())
}

/// Days from 1970-01-01 to a civil date.
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let of_era = year.rem_euclid(400);
    let shifted = (month + 9) % 12;
    let of_year = (153 * shifted + 2) / 5 + day - 1;
    let of_cycle = of_era * 365 + of_era / 4 - of_era / 100 + of_year;
    era * 146_097 + of_cycle - 719_468
}

/// Milliseconds since the epoch as the UTC text the server stores.
pub fn rfc3339(millis: i64) -> String {
    let days = millis.div_euclid(86_400_000);
    let rest = millis.rem_euclid(86_400_000);
    let shifted = days + 719_468;
    let era = shifted.div_euclid(146_097);
    let of_era = shifted.rem_euclid(146_097);
    let of_cycle = (of_era - of_era / 1460 + of_era / 36_524 - of_era / 146_096) / 365;
    let of_year = of_era - (365 * of_cycle + of_cycle / 4 - of_cycle / 100);
    let shifted_month = (5 * of_year + 2) / 153;
    let day = of_year - (153 * shifted_month + 2) / 5 + 1;
    let month = if shifted_month < 10 {
        shifted_month + 3
    } else {
        shifted_month - 9
    };
    let year = of_cycle + era * 400 + i64::from(month <= 2);
    let (hour, minute) = (rest / 3_600_000, rest / 60_000 % 60);
    let (second, milli) = (rest / 1000 % 60, rest % 1000);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{milli:03}Z")
}

/// Reads RFC 3339 text as milliseconds since the epoch.
pub fn parse_rfc3339(text: &str) -> Option<i64> {
    parse_rfc3339_fraction(text, 3)
}

/// Reads RFC 3339 text as 100ns ticks since the Unix epoch.
pub fn parse_rfc3339_ticks(text: &str) -> Option<i64> {
    parse_rfc3339_fraction(text, 7)
}

fn parse_rfc3339_fraction(text: &str, precision: usize) -> Option<i64> {
    let digits = |from: usize, to: usize| text.get(from..to)?.parse::<i64>().ok();
    let bytes = text.as_bytes();
    if bytes.get(4) != Some(&b'-') || bytes.get(7) != Some(&b'-') || bytes.get(13) != Some(&b':') {
        return None;
    }
    let days = days_from_civil(digits(0, 4)?, digits(5, 7)?, digits(8, 10)?);
    let seconds = digits(11, 13)? * 3600 + digits(14, 16)? * 60 + digits(17, 19)?;
    let tail = text.get(19..)?;
    let zone_at = tail.find(['Z', 'z', '+', '-'])?;
    let (fraction, zone) = tail.split_at(zone_at);
    let fraction = match fraction.strip_prefix('.') {
        Some(found) => format!("{found:0<precision$}")
            .get(..precision)?
            .parse::<i64>()
            .ok()?,
        None => 0,
    };
    let offset = match zone.as_bytes().first()? {
        b'Z' | b'z' => 0,
        sign => {
            let minutes =
                zone.get(1..3)?.parse::<i64>().ok()? * 60 + zone.get(4..6)?.parse::<i64>().ok()?;
            if *sign == b'-' { -minutes } else { minutes }
        }
    };
    Some((days * 86_400 + seconds - offset * 60) * 10_i64.pow(precision as u32) + fraction)
}

/// A moment as the server spells it. Local mode uses milliseconds since the epoch, and the protocol
/// leaves the format open, so numbers and text both read. Clients show it and never compare it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Stamp {
    Millis(i64),
    Text(String),
}

impl Default for Stamp {
    fn default() -> Self {
        Self::Millis(0)
    }
}

impl Stamp {
    /// The spelling the server accepts: it reads timestamps as text only.
    pub fn on_the_wire(&self) -> Self {
        match self {
            Self::Millis(value) => Self::Text(rfc3339(*value)),
            Self::Text(text) => Self::Text(text.clone()),
        }
    }
}

impl fmt::Display for Stamp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Millis(value) => write!(f, "{value}"),
            Self::Text(text) => f.write_str(text),
        }
    }
}

fn is_false(value: &bool) -> bool {
    !*value
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ClaimMode {
    #[default]
    Exclusive,
    Shared,
}

impl fmt::Display for ClaimMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Exclusive => "exclusive",
            Self::Shared => "shared",
        })
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Purpose {
    #[default]
    Work,
    Deploy,
}

/// A lease on paths.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Claim {
    pub id: i64,
    #[serde(default)]
    pub session: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor: Option<String>,
    #[serde(default)]
    pub note: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub zone: Option<String>,
    #[serde(default)]
    pub paths: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub excluded_paths: Vec<String>,
    /// Compatibility JSON supplied by the server for contended paths and holders.
    #[serde(
        default,
        deserialize_with = "null_is_empty",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub conflicts: Vec<Value>,
    #[serde(default)]
    pub mode: ClaimMode,
    #[serde(default)]
    pub purpose: Purpose,
    #[serde(default, skip_serializing_if = "is_false")]
    pub lazy: bool,
    #[serde(default)]
    pub fence: i64,
    #[serde(default)]
    pub created_at: Stamp,
    #[serde(default)]
    pub expires_at: Stamp,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hold_until: Option<Stamp>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idle_release_at: Option<Stamp>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub held: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hold_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hold_until_ref: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub return_to: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_activity_at: Option<Stamp>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_write_at: Option<Stamp>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub meta: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<i64>,
    /// False when the holder is unavailable: such a claim stops blocking and may be taken by anyone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub holder_available: Option<bool>,
    /// Server-selected repository path policy, independent of the client operating system.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub case_insensitive_paths: Option<bool>,
    /// Dirty paths of other sessions inside this claim.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub foreign_dirty_paths: Vec<DirtyPath>,
}

impl Claim {
    /// Legacy claims use the D-3124 case-insensitive default.
    pub fn folds_path_case(&self) -> bool {
        self.case_insensitive_paths.unwrap_or(true)
    }

    /// A zone check sees overlapping held paths unless an exclusion covers the checked path.
    pub fn covers(&self, path: &ZonePath) -> bool {
        self.covers_with_case(path, self.folds_path_case())
    }

    /// Applies the same coverage check with an explicit policy.
    pub fn covers_with_case(&self, path: &ZonePath, fold_case: bool) -> bool {
        self.paths
            .iter()
            .any(|held| ZonePath::stored(held.clone()).overlaps_with_case(path, fold_case))
            && !self
                .excluded_paths
                .iter()
                .any(|gap| ZonePath::stored(gap.clone()).contains_with_case(path, fold_case))
    }

    /// The whole requested zone lies within a held path and is clear of exclusion holes.
    pub fn fully_covers_with_case(&self, path: &ZonePath, fold_case: bool) -> bool {
        self.paths
            .iter()
            .any(|held| ZonePath::stored(held.clone()).contains_with_case(path, fold_case))
            && !self
                .excluded_paths
                .iter()
                .any(|gap| ZonePath::stored(gap.clone()).overlaps_with_case(path, fold_case))
    }

    /// A partial grant remains usable, but its exclusions must be visible to the caller.
    pub fn excluded_paths_warning(&self) -> Option<String> {
        if self.excluded_paths.is_empty() {
            return None;
        }
        let mut warning = format!("Заявка Z-{} создана с исключениями:", self.id);
        for path in &self.excluded_paths {
            warning.push_str(&format!("\n- {path}"));
            let excluded = crate::paths::ZonePath::stored(path.clone());
            for conflict in &self.conflicts {
                let matches = ["path", "held_path"]
                    .iter()
                    .filter_map(|key| conflict[*key].as_str())
                    .chain(
                        conflict["paths"]
                            .as_array()
                            .into_iter()
                            .flatten()
                            .filter_map(Value::as_str),
                    )
                    .any(|held| {
                        crate::paths::ZonePath::stored(held.into())
                            .overlaps_with_case(&excluded, self.folds_path_case())
                    });
                if matches
                    && let Some(holder) = conflict["session"]
                        .as_str()
                        .or_else(|| conflict["agent"].as_str())
                        .or_else(|| conflict["holder"].as_str())
                        .filter(|holder| !holder.is_empty())
                {
                    warning.push_str(&format!(" (держатель: {holder})"));
                }
            }
        }
        warning.push_str("\nЭти пути не твои — подожди или напиши держателю.");
        Some(warning)
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct ClaimRequest {
    pub paths: Vec<String>,
    pub note: String,
    pub ttl_minutes: i64,
    /// None delegates the default to a capable server; legacy transports send exclusive.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mode: Option<ClaimMode>,
    pub purpose: Purpose,
    pub lazy: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub zone: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub zones: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub queue_wait_seconds: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub meta: Option<Value>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct RenewRequest {
    pub ttl_minutes: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hold_reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hold_until: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fence: Option<i64>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct ReleaseRequest {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    #[serde(skip_serializing_if = "is_false")]
    pub leave_dirty: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fence: Option<i64>,
}

/// Filter of the claim list.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ClaimQuery {
    pub session: Option<String>,
    pub path: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CheckStatus {
    Free,
    Own,
    Held,
    /// Only from the agent process: the view was stale and the server did not answer in time.
    Unknown,
}

/// What a check found for one path.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PathCheck {
    pub path: String,
    pub status: CheckStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub holder: Option<Conflict>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<ClaimMode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auto_grantable: Option<bool>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct QueueRequest {
    pub paths: Vec<String>,
    pub note: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mode: Option<ClaimMode>,
    pub purpose: Purpose,
    pub ttl_minutes: i64,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub zones: Vec<String>,
}

/// A long wait for paths.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct QueueEntry {
    pub id: i64,
    #[serde(default)]
    pub session: String,
    #[serde(default)]
    pub paths: Vec<String>,
    #[serde(default)]
    pub note: String,
    #[serde(default)]
    pub mode: ClaimMode,
    #[serde(default)]
    pub purpose: Purpose,
    #[serde(
        default,
        deserialize_with = "null_is_empty",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub zones: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub position: Option<i64>,
    /// The paths were free, so the entry turned into a claim at once.
    #[serde(default, skip_serializing_if = "is_false")]
    pub granted: bool,
    #[serde(default)]
    pub created_at: Stamp,
    #[serde(default)]
    pub expires_at: Stamp,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct AccessRequest {
    pub paths: Vec<String>,
    pub text: String,
    pub urgent: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub need_by: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct AccessAnswer {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reply: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub eta: Option<String>,
}

/// A request to a holder.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AccessRecord {
    pub id: i64,
    #[serde(default, alias = "session", alias = "requester")]
    pub from: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub holder: Option<String>,
    #[serde(default)]
    pub paths: Vec<String>,
    #[serde(default)]
    pub text: String,
    #[serde(default)]
    pub urgent: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub need_by: Option<Stamp>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reply: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub eta: Option<Stamp>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        rename = "created_at",
        alias = "at"
    )]
    pub created_at: Option<Stamp>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<Stamp>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub granted: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claim: Option<Claim>,
}

/// One path whose changes are not committed, and who owns them.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct DirtyPath {
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_session: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task_id: Option<crate::task_id::TaskId>,
}

/// A claim taken away from its session.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LostClaim {
    #[serde(alias = "id")]
    pub claim_id: i64,
    #[serde(default)]
    pub session: String,
    #[serde(default)]
    pub paths: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lost_at: Option<Stamp>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct ActivityRequest {
    pub write: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub paths: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fence: Option<i64>,
}

/// One message.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Message {
    #[serde(default, skip_serializing_if = "is_false")]
    pub urgent: bool,
    #[serde(default)]
    pub id: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thread_id: Option<i64>,
    #[serde(default, alias = "in_reply_to")]
    pub reply_to: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    #[serde(default, alias = "from_session")]
    pub from: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from_client: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from_alias: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
    #[serde(default)]
    pub to: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub zone: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub re: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub needs: Option<String>,
    #[serde(default)]
    pub body: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<Stamp>,
    #[serde(default)]
    pub created_at: Stamp,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replied_at: Option<Stamp>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub deduplicated: bool,
    /// The agent process holds this message in its outbox: the server has not seen it yet.
    #[serde(default, skip_serializing_if = "is_false")]
    pub queued: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct SendRequest {
    #[serde(skip_serializing_if = "is_false")]
    pub urgent: bool,
    pub to: String,
    pub body: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub from_client: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub needs: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub zone: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub re: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ttl_minutes: Option<i64>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct InboxQuery {
    pub all: bool,
    pub limit: usize,
}

/// A page of mail. Unread mail past the server's limit is folded into `skipped`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct InboxPage {
    #[serde(default)]
    pub messages: Vec<Message>,
    #[serde(default)]
    pub skipped: i64,
}

/// Unseen mail across sessions.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Undelivered {
    #[serde(alias = "message_id")]
    pub id: i64,
    #[serde(default, alias = "addressee")]
    pub to: String,
    #[serde(default)]
    pub age_seconds: i64,
}

/// One board value.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BoardEntry {
    pub key: String,
    #[serde(default)]
    pub value: Value,
    #[serde(default)]
    pub zone: Option<String>,
    #[serde(default)]
    pub session: String,
    #[serde(default)]
    pub created_at: Stamp,
    #[serde(default)]
    pub expires_at: Option<Stamp>,
    #[serde(default)]
    pub updated_at: Stamp,
}

impl BoardEntry {
    /// The value for a person to read.
    pub fn text(&self) -> String {
        match &self.value {
            Value::String(text) => text.clone(),
            other => other.to_string(),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct BoardWrite {
    pub key: String,
    pub value: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub zone: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ttl_minutes: Option<i64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum WorkStatus {
    Offered,
    Claimed,
    Review,
    Accepted,
    Failed,
    Expired,
    Cancelled,
}

/// A task offer between agents.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WorkTask {
    pub id: crate::task_id::BusTaskId,
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub to: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub re: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub zone: Option<String>,
    #[serde(default)]
    pub accept: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub brief: Option<String>,
    pub status: WorkStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lease_until: Option<Stamp>,
    #[serde(default)]
    pub assignee: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub report: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub commits: Vec<String>,
    #[serde(default)]
    pub version: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lead: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub executor: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slot_token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// A declined task ends as `cancelled` and carries this moment.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub declined_at: Option<Stamp>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct WorkOffer {
    pub title: String,
    pub to: String,
    pub accept: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub re: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub zone: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub brief: Option<String>,
}

/// A step of the work task state machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WorkAction {
    Claim,
    Beat,
    Done,
    Accept,
    Reject,
    Fail,
    Cancel,
    Handoff,
    Take,
    Decline,
}

impl WorkAction {
    /// Last segment of the route.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Claim => "claim",
            Self::Beat => "beat",
            Self::Done => "done",
            Self::Accept => "accept",
            Self::Reject => "reject",
            Self::Fail => "fail",
            Self::Cancel => "cancel",
            Self::Handoff => "handoff",
            Self::Take => "take",
            Self::Decline => "decline",
        }
    }
}

/// Fields a work task step can carry. `version` travels in the query string, not in this body.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct WorkStep {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub to: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub report: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub commits: Vec<String>,
    #[serde(skip)]
    pub version: Option<i64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionState {
    Working,
    Idle,
    Ended,
    ApiFailure,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct SessionActivity {
    #[serde(default)]
    pub tool_running: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_started_at: Option<Stamp>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<SessionState>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub meta: Option<Value>,
}

/// One heartbeat.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct PresenceBeat {
    pub client: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dnd_until: Option<Stamp>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub activity: Option<SessionActivity>,
}

/// One live session.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Presence {
    pub session: String,
    #[serde(default)]
    pub client: String,
    /// Display name published by the session; the client remains its actual tool type.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alias: Option<String>,
    #[serde(default)]
    pub role: Option<String>,
    #[serde(default)]
    pub version: Option<String>,
    #[serde(default)]
    pub cwd: Option<String>,
    #[serde(default)]
    pub last_seen: Stamp,
    #[serde(default)]
    pub dnd_until: Option<Stamp>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub activity: Option<SessionActivity>,
}

/// Someone seen in this project.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentSeen {
    pub id: String,
    #[serde(default)]
    pub first_seen: Stamp,
    #[serde(default)]
    pub last_seen: Stamp,
}

/// The two event streams. `seq` counts per stream.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Stream {
    #[default]
    Coordination,
    Registry,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EventQuery {
    pub stream: Stream,
    pub after: i64,
    pub wait_seconds: u64,
    pub session: Option<String>,
    pub types: Vec<String>,
}

/// One event. Its fields may sit under `payload` or beside `seq`, so [`Event::field`] looks in both.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Event {
    pub seq: i64,
    /// `op` on the registry stream, `type` on the coordination stream.
    #[serde(rename = "type", alias = "op", default)]
    pub kind: String,
    #[serde(default, skip_serializing_if = "Value::is_null")]
    pub payload: Value,
    #[serde(flatten)]
    pub rest: serde_json::Map<String, Value>,
}

impl Event {
    /// A named field of the event.
    pub fn field(&self, key: &str) -> Option<&Value> {
        self.payload.get(key).or_else(|| self.rest.get(key))
    }
}

/// A page of events.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct EventPage {
    #[serde(default)]
    pub events: Vec<Event>,
}

impl EventPage {
    /// The sequence to continue after.
    pub fn last_seq(&self, after: i64) -> i64 {
        self.events
            .iter()
            .map(|event| event.seq)
            .fold(after, i64::max)
    }
}

/// A new service token.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct TokenRequest {
    pub name: String,
    pub role: String,
    pub expires_at: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Freeze {
    pub on: bool,
    pub reason: String,
}

/// Expands zone names and groups of a catalog into paths, keeping first-seen order.
///
/// The server stores the catalog as an opaque document. This client reads `zones.<name>` as a list of
/// paths or as an object with `paths`, and `groups.<name>` as a list of zone names.
pub fn expand_zones(catalog: &Value, names: &[String]) -> Result<Vec<String>> {
    let mut paths = Vec::new();
    for name in names {
        let members: Vec<String> = match catalog
            .pointer(&pointer("groups", name))
            .and_then(Value::as_array)
        {
            Some(list) => list
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect(),
            None => vec![name.clone()],
        };
        for member in &members {
            let entry = catalog
                .pointer(&pointer("zones", member))
                .ok_or_else(|| Error::NotFound(format!("zone {member:?} is not in the catalog")))?;
            let list = entry
                .get("paths")
                .unwrap_or(entry)
                .as_array()
                .ok_or_else(|| {
                    Error::Protocol(format!("catalog entry for zone {member:?} has no paths"))
                })?;
            for path in list.iter().filter_map(Value::as_str) {
                let path = crate::paths::nfc_path(path);
                if !paths.contains(&path) {
                    paths.push(path);
                }
            }
        }
    }
    Ok(paths)
}

fn pointer(section: &str, name: &str) -> String {
    format!("/{section}/{}", name.replace('~', "~0").replace('/', "~1"))
}

/// Recipient syntax that must be resolved by the workspace server, not presence aliases.
pub fn is_mail_address(to: &str) -> bool {
    matches!(
        to,
        "*" | "all" | "все" | "everyone" | "@claude" | "@cursor" | "@codex"
    ) || to.starts_with("@zone:")
        || to.starts_with("@path:")
}

pub fn mail_address(to: &str, push: bool) -> crate::Result<String> {
    if push {
        return Ok(to.to_string());
    }
    match to {
        "all" | "все" | "everyone" => Ok("*".into()),
        "@claude" | "@cursor" | "@codex" => Err(crate::Error::Invalid(
            "сервер не поддерживает этот адрес: требуется mail_push_v1".into(),
        )),
        value if value.starts_with("@zone:") || value.starts_with("@path:") => Err(
            crate::Error::Invalid("сервер не поддерживает группы: требуется mail_push_v1".into()),
        ),
        _ => Ok(to.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn survey_r4_requests_distinguish_server_default_from_explicit_modes() {
        for mode in [None, Some(ClaimMode::Shared), Some(ClaimMode::Exclusive)] {
            let claim = ClaimRequest {
                mode,
                ..ClaimRequest::default()
            };
            let queue = QueueRequest {
                mode,
                ..QueueRequest::default()
            };
            for wire in [
                serde_json::to_value(claim).unwrap(),
                serde_json::to_value(queue).unwrap(),
            ] {
                assert_eq!(wire.get("mode"), mode.map(|mode| json!(mode)).as_ref());
            }
        }
    }

    #[test]
    fn survey_r4_granted_requests_and_mail_preserve_additive_response_fields() {
        let request: AccessRecord = serde_json::from_value(json!({"id":4,"granted":true,"claim":{
            "id":7,"mode":"shared","held":false,"idle_release_at":1234
        }}))
        .unwrap();
        let output = serde_json::to_value(request).unwrap();
        assert_eq!(output["granted"], true);
        assert_eq!(output["claim"]["mode"], "shared");
        assert_eq!(output["claim"]["held"], false);
        assert_eq!(output["claim"]["idle_release_at"], 1234);
        let mail: Message =
            serde_json::from_value(json!({"id":1,"replied_at":"2026-11-15T12:00:00Z"})).unwrap();
        assert_eq!(
            serde_json::to_value(mail).unwrap()["replied_at"],
            "2026-11-15T12:00:00Z"
        );
    }

    #[test]
    fn a_board_entry_preserves_server_author_and_creation_time() {
        let server = json!({
            "key": "freeze", "value": {"reason": "release"}, "zone": "core",
            "session": "release-lead", "created_at": "2026-11-12T08:00:00+00:00",
            "updated_at": "2026-11-12T08:30:00+00:00", "expires_at": "2026-11-12T09:00:00+00:00"
        });
        let entry: BoardEntry = serde_json::from_value(server.clone()).unwrap();
        assert_eq!(serde_json::to_value(entry).unwrap(), server);
    }

    #[test]
    fn a_legacy_board_entry_defaults_missing_author_and_creation_time() {
        let entry: BoardEntry = serde_json::from_value(json!({"key": "notice"})).unwrap();
        let wire = serde_json::to_value(entry).unwrap();
        assert_eq!(wire["session"], "");
        assert_eq!(wire["created_at"], 0);
    }

    #[test]
    fn a_claim_keeps_canonical_session_names_in_the_domain() {
        let claim: Claim = serde_json::from_value(json!({
            "id": 7, "session": "s", "paths": ["src"], "mode": "shared", "purpose": "deploy", "lazy": true,
            "fence": 3, "created_at": "2026-11-02T10:00:00Z", "expires_at": 1000, "excluded_paths": ["src/x"],
            "return_to": "r", "hold_until_ref": 4, "meta": {"k": 1}, "future_field": true
        }))
        .unwrap();
        assert_eq!(claim.session, "s");
        assert_eq!(claim.mode, ClaimMode::Shared);
        assert_eq!(claim.created_at, Stamp::Text("2026-11-02T10:00:00Z".into()));
        assert_eq!(claim.expires_at, Stamp::Millis(1000));
        let printed = serde_json::to_value(&claim).unwrap();
        assert_eq!(printed["session"], "s");
        let again: Claim = serde_json::from_value(printed).unwrap();
        assert_eq!(again, claim);
    }

    #[test]
    fn idle_release_at_is_optional_and_preserves_the_servers_timestamp() {
        let legacy: Claim = serde_json::from_value(json!({"id": 7})).unwrap();
        assert!(legacy.idle_release_at.is_none());
        assert!(
            serde_json::to_value(legacy)
                .unwrap()
                .get("idle_release_at")
                .is_none()
        );
        for stamp in [json!(1234), json!("2026-11-11T21:00:00Z")] {
            let claim: Claim =
                serde_json::from_value(json!({"id": 7, "idle_release_at": stamp})).unwrap();
            assert_eq!(
                serde_json::to_value(claim).unwrap()["idle_release_at"],
                stamp
            );
        }
    }

    #[test]
    fn a_message_reads_wire_aliases() {
        let message: Message = serde_json::from_value(json!({
            "id": 1, "from_session": "a", "to": "*", "in_reply_to": 9, "needs": "ack", "body": "x"
        }))
        .unwrap();
        assert_eq!((message.from.as_str(), message.reply_to), ("a", Some(9)));
    }

    #[test]
    fn presence_preserves_optional_display_alias_without_replacing_client() {
        let presence: Presence = serde_json::from_value(json!({
            "session": "session-one", "client": "codex", "alias": "codex-real-bus-name"
        }))
        .unwrap();
        let wire = serde_json::to_value(&presence).unwrap();
        assert_eq!(wire["client"], "codex");
        assert_eq!(wire["alias"], "codex-real-bus-name");
        let legacy: Presence =
            serde_json::from_value(json!({"session": "legacy", "client": "codex"})).unwrap();
        assert!(serde_json::to_value(legacy).unwrap().get("alias").is_none());
    }

    #[test]
    fn an_event_finds_fields_under_payload_and_beside_it() {
        let nested: Event = serde_json::from_value(
            json!({"seq": 1, "type": "bus.message", "payload": {"to": "a"}}),
        )
        .unwrap();
        let flat: Event =
            serde_json::from_value(json!({"seq": 2, "type": "bus.message", "to": "b"})).unwrap();
        assert_eq!(nested.field("to"), Some(&json!("a")));
        assert_eq!(flat.field("to"), Some(&json!("b")));
        let page = EventPage {
            events: vec![nested, flat],
        };
        assert_eq!(page.last_seq(0), 2);
        assert_eq!(EventPage::default().last_seq(5), 5);
    }

    #[test]
    fn zones_and_groups_expand_to_paths() {
        let catalog = json!({
            "zones": {"api": ["src/api", "docs"], "web": {"paths": ["web", "docs"]}},
            "groups": {"all": ["api", "web"]}
        });
        assert_eq!(
            expand_zones(&catalog, &["all".into()]).unwrap(),
            ["src/api", "docs", "web"]
        );
        assert!(matches!(
            expand_zones(&catalog, &["nope".into()]),
            Err(Error::NotFound(_))
        ));
    }

    #[test]
    fn catalogs_deduplicate_nfc_and_use_d145_only_with_a_case_policy() {
        let catalog = json!({
            "version": 1, "zones": {"a": ["cafe\u{301}", "ſ"], "b": ["café", "s"]},
            "groups": {"all": ["a", "b"]}
        });
        let names = ["all".into()];
        let typed = crate::catalog::ZoneCatalogV1::from_json(&catalog.to_string()).unwrap();
        assert_eq!(expand_zones(&catalog, &names).unwrap(), ["café", "ſ", "s"]);
        assert_eq!(typed.expand(&names).unwrap(), ["café", "ſ", "s"]);
        assert_eq!(typed.expand_with_case(&names, true).unwrap(), ["café", "ſ"]);
    }

    #[test]
    fn work_steps_keep_the_version_out_of_the_body() {
        let step = WorkStep {
            version: Some(3),
            report: Some("r".into()),
            ..WorkStep::default()
        };
        assert_eq!(serde_json::to_value(&step).unwrap(), json!({"report": "r"}));
    }

    #[test]
    fn utc_text_and_milliseconds_convert_both_ways() {
        assert_eq!(rfc3339(0), "1970-01-01T00:00:00.000Z");
        assert_eq!(rfc3339(1_793_620_800_123), "2026-11-02T12:00:00.123Z");
        for millis in [0, 951_782_400_000, 1_793_620_800_123, 4_107_542_399_999] {
            assert_eq!(parse_rfc3339(&rfc3339(millis)), Some(millis));
        }
        assert_eq!(
            parse_rfc3339("2026-11-02T14:30:00.1234567+02:30"),
            Some(1_793_620_800_123)
        );
        assert_eq!(parse_rfc3339("yesterday"), None);
        assert_eq!(
            Stamp::Millis(0).on_the_wire(),
            Stamp::Text("1970-01-01T00:00:00.000Z".into())
        );
    }

    #[test]
    fn excluded_path_warnings_match_holders_by_repository_case_policy() {
        let mut claim: Claim = serde_json::from_value(json!({
            "id": 1,
            "excluded_paths": ["src/straße", "src/café"],
            "conflicts": [
                {"held_path": "src/STRASSE/file.rs", "session": "folded"},
                {"paths": ["src/cafe\u{301}"], "holder": "normalized"},
                {"path": "src/straße-sibling", "agent": "unrelated"}
            ],
            "case_insensitive_paths": true
        }))
        .unwrap();
        let warning = claim.excluded_paths_warning().unwrap();
        assert!(
            warning.contains("src/straße (держатель: folded)"),
            "{warning}"
        );
        assert!(
            warning.contains("src/café (держатель: normalized)"),
            "{warning}"
        );
        assert!(!warning.contains("unrelated"), "{warning}");

        claim.case_insensitive_paths = Some(false);
        let warning = claim.excluded_paths_warning().unwrap();
        assert!(!warning.contains("folded"), "{warning}");
        assert!(
            warning.contains("src/café (держатель: normalized)"),
            "{warning}"
        );
    }

    #[test]
    fn a_queue_entry_reads_a_null_zone_list() {
        let entry: QueueEntry =
            serde_json::from_value(json!({"id": 1, "session": "s", "zones": null})).unwrap();
        assert!(entry.zones.is_empty());
    }

    #[test]
    fn a_registry_event_names_its_operation() {
        let event: Event = serde_json::from_value(json!({"seq": 1, "op": "created"})).unwrap();
        assert_eq!(event.kind, "created");
    }

    #[test]
    fn offered_is_the_status_spelling() {
        let task: WorkTask =
            serde_json::from_value(json!({"id": "BT-1", "status": "offered"})).unwrap();
        assert_eq!(task.status, WorkStatus::Offered);
        assert_eq!(serde_json::to_value(task).unwrap()["status"], "offered");
    }
}
