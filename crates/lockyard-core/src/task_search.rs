// Copyright 2026 The Lockyard Authors. Licensed under the Apache License, Version 2.0.

//! Task text search over a local copy. Decrypted fields stay in memory.

use crate::task_id::TaskId;
use crate::tasks::Task;
use crate::{Error, Result};
use rusqlite::{Connection, params};
use serde::{Deserialize, Serialize};

pub const DEFAULT_LIMIT: i64 = 50;
pub const MAX_LIMIT: i64 = 200;
const CURSOR_PREFIX: &str = "local-task-search-v2:";
const LEGACY_CURSOR_PREFIX: &str = "local-task-search-v1:";
const SNIPPET_CHARS: usize = 200;
const MATCH_START: char = '\x01';
const MATCH_END: char = '\x02';

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaskSearch {
    pub q: String,
    pub status: Option<String>,
    pub prefix: Option<String>,
    pub area: Option<String>,
    pub priority: Option<String>,
    pub author: Option<String>,
    pub actor: Option<String>,
    pub kind: Option<String>,
    pub limit: i64,
    pub cursor: Option<String>,
}

impl TaskSearch {
    pub fn validate(&self) -> Result<()> {
        let phrase = self.q.trim();
        if phrase.is_empty() || phrase.contains('\0') || phrase.encode_utf16().count() > 200 {
            return Err(Error::Invalid(
                "q must be a nonempty search phrase of up to 200 UTF-16 units without NUL".into(),
            ));
        }
        if !(1..=MAX_LIMIT).contains(&self.limit) {
            return Err(Error::Invalid(format!("limit must be 1 to {MAX_LIMIT}")));
        }
        if let Some(status) = self.status.as_deref()
            && crate::tasks::Status::parse(status).is_none()
            && !matches!(status, "intake" | "ready" | "active" | "blocked" | "done")
        {
            return Err(Error::Invalid(format!("unknown task status {status:?}")));
        }
        if let Some(priority) = &self.priority
            && !matches!(
                priority.to_ascii_uppercase().as_str(),
                "P0" | "P1" | "P2" | "P3"
            )
        {
            return Err(Error::Invalid(format!(
                "unknown task priority {priority:?}"
            )));
        }
        Ok(())
    }

    pub fn uses_local_cursor(&self) -> bool {
        self.cursor.as_deref().is_some_and(|cursor| {
            cursor.starts_with(CURSOR_PREFIX) || cursor.starts_with(LEGACY_CURSOR_PREFIX)
        })
    }

    pub fn validate_local_cursor(&self) -> Result<()> {
        self.cursor
            .as_deref()
            .map(parse_cursor)
            .transpose()
            .map(|_| ())
    }

    pub fn author_filter(&self) -> Option<&str> {
        self.author
            .as_deref()
            .filter(|author| !author.trim().is_empty())
    }

    pub fn includes(&self, task: &Task, raw_author: &str) -> bool {
        let status_matches = self
            .status
            .as_deref()
            .map_or(!task.status.is_final(), |wanted| {
                task.status.as_str() == wanted || task.raw_status.as_deref() == Some(wanted)
            });
        status_matches
            && self
                .prefix
                .as_deref()
                .is_none_or(|prefix| task.id.starts_with(&prefix.trim().to_ascii_uppercase()))
            && self.priority.as_deref().is_none_or(|wanted| {
                task.priority
                    .as_deref()
                    .is_some_and(|priority| priority.eq_ignore_ascii_case(wanted))
            })
            && self
                .author_filter()
                .is_none_or(|author| task.author == author || raw_author == author)
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct TaskSearchHit {
    pub id: TaskId,
    pub status: String,
    pub priority: Option<String>,
    pub title: String,
    pub snippet: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct TaskSearchPage {
    pub tasks: Vec<TaskSearchHit>,
    pub cursor: Option<String>,
}

pub struct TaskSearchIndex {
    db: Connection,
}

impl TaskSearchIndex {
    pub fn new() -> Result<Self> {
        let db = Connection::open_in_memory()?;
        db.execute_batch(
            "PRAGMA temp_store = MEMORY;
             PRAGMA max_page_count = 65536;
             CREATE TABLE task_records (
                 id TEXT NOT NULL, status TEXT NOT NULL, priority TEXT, title TEXT NOT NULL,
                 updated_at INTEGER NOT NULL
             );
             CREATE VIRTUAL TABLE task_text USING fts5(
                 normalized, original UNINDEXED, task_row UNINDEXED,
                 tokenize = 'unicode61 remove_diacritics 0'
             );
             BEGIN;",
        )?;
        Ok(Self { db })
    }

    pub fn insert(
        &self,
        task: &Task,
        updated_at: i64,
        evidence: impl IntoIterator<Item = impl AsRef<str>>,
    ) -> Result<()> {
        self.db
            .prepare_cached("INSERT INTO task_records VALUES (?1, ?2, ?3, ?4, ?5)")?
            .execute(params![
                task.id.as_str(),
                task.status.as_str(),
                task.priority,
                task.title,
                updated_at
            ])?;
        let task_row = self.db.last_insert_rowid();
        let content = [
            task.title.as_str(),
            task.body.as_str(),
            task.stage.as_deref().unwrap_or(task.status.as_str()),
            task.acceptance.as_deref().unwrap_or_default(),
        ];
        let mut insert = self
            .db
            .prepare_cached("INSERT INTO task_text VALUES (?1, ?2, ?3)")?;
        let mut insert_field = |field: &str| -> Result<()> {
            if !field.is_empty() {
                insert.execute(params![normalize(field), field, task_row])?;
            }
            Ok(())
        };
        for field in content {
            insert_field(field)?;
        }
        for value in evidence {
            insert_field(value.as_ref())?;
        }
        Ok(())
    }

    pub fn finish(self) -> Result<Self> {
        self.db.execute_batch("COMMIT;")?;
        Ok(self)
    }

    pub fn page(&self, query: &TaskSearch) -> Result<TaskSearchPage> {
        let after = query.cursor.as_deref().map(parse_cursor).transpose()?;
        let mut statement = self.db.prepare(
            "WITH hits AS (
                SELECT task_row, min(rowid) AS matched_field
                FROM task_text WHERE task_text MATCH ?1 GROUP BY task_row
             )
             SELECT id, status, priority, updated_at, title, matched_field
             FROM hits JOIN task_records ON task_records.rowid = hits.task_row
             WHERE (?2 IS NULL OR (updated_at, id) < (?2, ?3))
             ORDER BY updated_at DESC, id DESC LIMIT ?4",
        )?;
        let mut match_field = self.db.prepare(
            "SELECT original, highlight(task_text, 0, ?3, ?4)
             FROM task_text WHERE task_text MATCH ?1 AND rowid = ?2",
        )?;
        // FTS5 quotes tokenize literal phrases without accepting operators from user input.
        let phrase = format!("\"{}\"", normalize(query.q.trim()).replace('"', "\"\""));
        let mut rows = statement.query(params![
            phrase,
            after.as_ref().map(|(updated_at, _)| *updated_at),
            after.as_ref().map(|(_, id)| id.as_str()),
            query.limit + 1,
        ])?;
        let mut tasks = Vec::new();
        let mut boundary = None;
        while let Some(row) = rows.next()? {
            if tasks.len() == query.limit as usize {
                return Ok(TaskSearchPage {
                    tasks,
                    cursor: boundary,
                });
            }
            let id = TaskId::parse(&row.get::<_, String>(0)?)?;
            let updated_at: i64 = row.get(3)?;
            let (original, highlighted): (String, String) = match_field.query_row(
                params![
                    phrase,
                    row.get::<_, i64>(5)?,
                    MATCH_START.to_string(),
                    MATCH_END.to_string()
                ],
                |field| Ok((field.get(0)?, field.get(1)?)),
            )?;
            let snippet = highlighted
                .split_once(MATCH_START)
                .and_then(|(before, after)| Some((before, after.split_once(MATCH_END)?.0)))
                .map_or_else(String::new, |(before, matched)| {
                    snippet_around(&original, before.chars().count(), matched.chars().count())
                });
            boundary = Some(format!("{CURSOR_PREFIX}{updated_at}:{id}"));
            tasks.push(TaskSearchHit {
                id,
                status: row.get(1)?,
                priority: row.get(2)?,
                title: row.get(4)?,
                snippet,
            });
        }
        Ok(TaskSearchPage {
            tasks,
            cursor: None,
        })
    }
}

fn parse_cursor(cursor: &str) -> Result<(i64, TaskId)> {
    let parse = |tail: &str, scale: i64| {
        tail.split_once(':').and_then(|(at, id)| {
            Some((
                at.parse::<i64>().ok()?.checked_mul(scale)?,
                TaskId::parse(id).ok()?,
            ))
        })
    };
    cursor
        .strip_prefix(CURSOR_PREFIX)
        .and_then(|tail| parse(tail, 1))
        .or_else(|| {
            cursor
                .strip_prefix(LEGACY_CURSOR_PREFIX)
                .and_then(|tail| parse(tail, 10_000))
        })
        .ok_or_else(|| Error::Invalid("invalid local task search cursor".into()))
}

fn normalize(text: &str) -> String {
    text.chars()
        .map(|ch| match ch {
            'ё' => 'е',
            'Ё' => 'Е',
            '\0' | MATCH_START | MATCH_END => ' ',
            _ => ch,
        })
        .collect()
}

fn snippet_around(field: &str, start: usize, length: usize) -> String {
    let total = field.chars().count();
    if total <= SNIPPET_CHARS {
        return field.into();
    }
    let window = SNIPPET_CHARS - 2;
    let start = (start + length.min(window) / 2)
        .saturating_sub(window / 2)
        .min(total - window);
    let mut snippet = String::new();
    if start > 0 {
        snippet.push('…');
    }
    snippet.extend(field.chars().skip(start).take(window));
    if start + window < total {
        snippet.push('…');
    }
    snippet
}
