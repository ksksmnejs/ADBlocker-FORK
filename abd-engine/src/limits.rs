// Copyright (C) 2026 Mercury Li
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License version 3 as
// published by the Free Software Foundation.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with this program. If not, see <https://www.gnu.org/licenses/>.

//! How many connections are carried at a time, in all and for one app.
//!
//! Every connection holds descriptors and a task for as long as an app or
//! a server cares to keep it. Without a bound, one of either could
//! use up the descriptors of the daemon, which would then accept nothing
//! with its rules in place: every filtered app would lose its network.

#![allow(unsafe_code, reason = "getrlimit and setrlimit")]

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::sync::Notify;

/// The most connections carried at a time, descriptors allowing.
const MAX: usize = 4096;
/// How long a connection waits for a place before it is reset, so that a
/// burst of new connections from a starting app is absorbed rather than
/// refused at once. TPROXY has already accepted them. A slow candidate can
/// take over a second to answer, and a starting app opens many at once:
/// a short wait still resets the ones that would have been carried.
/// This is the *only* wait bound: the outer dispatch queue has no deadline.
pub const SLOT_WAIT: Duration = Duration::from_millis(2500);
/// The descriptors one connection may hold: its two sockets, and the two
/// pipes between them when it is handed on (`relay.rs`).
const EACH: usize = 6;
/// Descriptors kept for everything that is not a connection: the
/// listeners, the lists being read, the log, the tools of the rules.
const SPARE: usize = 128;

/// The most levels below a downloaded list. A deeper include fails its update.
pub(crate) const MAX_INCLUDE_DEPTH: usize = 3;
/// The most included resources one update may resolve. More fail the update.
pub(crate) const MAX_INCLUDES: usize = 32;
/// The most bytes in a list after inserting includes. More fail the update.
pub(crate) const MAX_EXPANDED_LIST: usize = crate::list_files::MAX_REMOTE_LIST;

/// The most app identities remembered for having shown a page.
pub(crate) const MAX_APPS_WITH_PAGES: usize = 4096;

/// Distinct wildcard and regex app entries kept in one list generation.
pub(crate) const MAX_APP_PATTERNS: usize = 128;
/// The longest quoted app expression, before compiling it.
pub(crate) const MAX_APP_EXPRESSION: usize = 4 << 10;
/// The heap limit for each app expression's compiled NFA and lazy DFA cache.
pub(crate) const MAX_APP_REGEX: usize = 64 << 10;
/// Packages whose pattern matches are remembered in one list generation.
pub(crate) const MAX_APP_PATTERN_PACKAGES: usize = 4096;

/// Address rules kept per list generation. Later rules over the limit are skipped.
pub(crate) const MAX_ADDRESS_RULES: usize = 4096;
/// Address expression source bytes. Longer expressions are invalid.
pub(crate) const MAX_ADDRESS_EXPRESSION: usize = MAX_APP_EXPRESSION;
/// Heap for an individual address expression. Larger expressions are invalid.
pub(crate) const MAX_ADDRESS_REGEX: usize = MAX_APP_REGEX;
/// Compiled address set heap. Later expressions that would exceed it are skipped.
pub(crate) const MAX_ADDRESS_REGEX_SET: usize = 32 << 20;

/// The longest JavaScript rule body, in bytes. Longer bodies are skipped.
pub(crate) const MAX_JS_RULE: usize = 16 << 10;
/// Distinct JavaScript bodies kept in one generation. Rules needing another are skipped.
pub(crate) const MAX_JS_SCRIPTS: usize = 4096;
/// Bytes of distinct JavaScript bodies kept in one generation. Rules that would exceed it are skipped.
pub(crate) const MAX_JS_TABLE_BYTES: usize = 4 << 20;

/// The most response rules kept from a generation of lists. The compiled
/// expressions share `MAX_RESPONSE_REGEX_BYTES` and each NFA fits `MAX_RESPONSE_REGEX`.
pub(crate) const MAX_RESPONSE_RULES: usize = 1024;
/// The combined compiled expression heap allowed in one generation.
pub(crate) const MAX_RESPONSE_REGEX_BYTES: usize = 32 << 20;
/// The largest response rule retained or compiled.
pub(crate) const MAX_RESPONSE_RULE: usize = 8 << 10;
/// Longest URL accepted by a request transformation, before and after editing.
pub(crate) const MAX_TRANSFORM_URL: usize = 8 << 10;
/// The longest `$jsonprune` expression, unescaped. A rule with a longer
/// one is invalid.
pub(crate) const MAX_JSON_PATH: usize = 4 << 10;
/// The most paths nested in the filters of one expression. A rule with
/// more is invalid.
pub(crate) const MAX_JSON_PATH_NESTING: usize = 8;
/// How deep below the root a document is walked. What lies deeper is left
/// as it is.
pub(crate) const MAX_JSON_DEPTH: usize = 64;
/// The most items one expression may visit in one document. Past it the
/// response is passed on unchanged.
pub(crate) const MAX_JSON_VISITS: usize = 250_000;
/// The most heap used by one response NFA. Counted Unicode repetitions
/// expand into UTF-8 transitions for each repetition.
pub(crate) const MAX_RESPONSE_REGEX: usize = 512 << 10;
/// Scratch required by the fallback engines before scanning a body.
/// Large state sets can outgrow the lazy DFA and make fallback take too long.
pub(crate) const MAX_REGEX_FALLBACK_SCRATCH: usize = 128 << 10;
pub(crate) const MAX_REGEX_FALLBACK_REPEAT: usize = 4096;
/// Maximum lazy-DFA workspace for an individual trusted response expression.
pub(crate) const MAX_RESPONSE_REGEX_CACHE: usize = 2 << 20;
/// Source size, selector depth, and generation limits for HTML filtering.
pub(crate) const MAX_HTML_RULE: usize = 32 << 10;
pub(crate) const MAX_HTML_CHAIN: usize = 32;
pub(crate) const MAX_HTML_CONDITIONS: usize = 32;
pub(crate) const MAX_HTML_RULES: usize = 4096;
pub(crate) const MAX_HTML_REGEXES: usize = 512;
pub(crate) const MAX_HTML_REGEX: usize = 64 << 10;
pub(crate) const MAX_HTML_REGEX_BYTES: usize = 8 << 20;
pub(crate) const MAX_HTML_RULES_PER_PAGE: usize = 128;
/// A deeper subtree is skipped. Exhausting either work limit abandons the rewrite.
pub(crate) const MAX_HTML_DEPTH: usize = 128;
pub(crate) const MAX_HTML_ELEMENTS: usize = 100_000;
pub(crate) const MAX_HTML_DECODED: usize = MAX_REWRITE_BODY;
/// The most data and time spent draining a withheld response for connection reuse.
pub(crate) const MAX_BLOCKED_DRAIN: usize = 256 << 10;
pub(crate) const BLOCKED_DRAIN_WAIT: std::time::Duration = std::time::Duration::from_millis(500);
/// The largest original response that can be rewritten on a phone.
pub(crate) const MAX_REWRITE_BODY: usize = 2 << 20;
/// Maximum concurrent response decompressions held in memory at once.
pub(crate) const MAX_DECODERS: usize = MAX_REWRITES;
/// Maximum stacked Content-Encoding layers decoded on a response.
pub(crate) const MAX_CONTENT_ENCODINGS: usize = 2;
/// The most lines in a playlist that can be edited, including its header.
pub(crate) const MAX_PLAYLIST_LINES: usize = 32_768;
/// The most bytes a replacement may produce.
pub(crate) const MAX_REWRITE_RESULT: usize = 2 * MAX_REWRITE_BODY;
/// The most time an upstream body can be held for rewriting.
pub(crate) const REWRITE_WAIT: std::time::Duration = std::time::Duration::from_secs(10);
/// The time allowed for a body to wait for replacement work.
pub(crate) const REWRITE_WORK: std::time::Duration = std::time::Duration::from_secs(1);
/// The most responses held for rewriting, and the most blocking jobs alive.
pub(crate) const MAX_REWRITES: usize = 4;

/// One connection waiting for a place, kept oldest-first in `waiting`.
///
/// A place is *handed to* one waiter, not announced to everyone:
/// `Notify::notify_waiters()` wakes the whole queue at once and lets them
/// race, so an old connection can lose its place to a newer one and still
/// be reset when its deadline arrives. That is the "retry once" symptom.
struct Waiter {
    uid: u32,
    /// The place handed over by `Slot::drop`, taken by the waiting task.
    slot: Mutex<Option<Slot>>,
    /// Woken once, for this waiter alone.
    granted: Notify,
    /// Set when the wait ran out and the waiter left the queue.
    gone: AtomicBool,
}

pub struct Limits {
    max: usize,
    /// For one app: no more than half, so that no app can leave the
    /// others without any.
    max_each: usize,
    /// The connections carried, by UID. Their sum is at most `max`.
    carried: Mutex<(usize, HashMap<u32, usize>)>,
    /// Waiting connections in arrival order.
    waiting: Mutex<VecDeque<Arc<Waiter>>>,
}

/// A place among the connections carried, given back when dropped.
pub struct Slot {
    limits: Arc<Limits>,
    uid: u32,
}

impl Limits {
    /// For a process that may have `descriptors` open.
    pub fn new(descriptors: u64) -> Arc<Self> {
        let room = usize::try_from(descriptors).unwrap_or(usize::MAX);
        let max = (room.saturating_sub(SPARE) / EACH).clamp(1, MAX);
        Self::with_capacity(max)
    }

    /// A separately bounded pool for a class of work that must not exhaust
    /// the transport's connection slots.
    pub fn with_capacity(max: usize) -> Arc<Self> {
        let max = max.clamp(1, MAX);
        Arc::new(Self {
            max,
            max_each: max.div_ceil(2),
            carried: Mutex::default(),
            waiting: Mutex::default(),
        })
    }

    pub fn capacity(&self) -> usize {
        self.max
    }

    /// The one admission point. A place for a connection of `uid`, waiting
    /// in a fair queue while a burst from an app that just started drains.
    /// `None` only when this wait bound runs out - the caller then resets.
    pub async fn take_waiting(self: &Arc<Self>, uid: u32) -> Option<Slot> {
        if let Some(slot) = self.take(uid) {
            return Some(slot);
        }
        let waiter = Arc::new(Waiter {
            uid,
            slot: Mutex::new(None),
            granted: Notify::new(),
            gone: AtomicBool::new(false),
        });
        self.waiting.lock().unwrap().push_back(Arc::clone(&waiter));
        // A place freed between take() and registering has nobody to wake.
        self.hand_over_free_places();

        let deadline = tokio::time::Instant::now() + SLOT_WAIT;
        loop {
            // Enabled before the check: a grant arriving between the check
            // and the wait must not leave this connection until the deadline.
            let granted = waiter.granted.notified();
            tokio::pin!(granted);
            let _ = granted.as_mut().enable();
            if let Some(slot) = waiter.slot.lock().unwrap().take() {
                return Some(slot);
            }
            if tokio::time::timeout_at(deadline, granted).await.is_err() {
                waiter.gone.store(true, Relaxed);
                self.waiting.lock().unwrap().retain(|w| !Arc::ptr_eq(w, &waiter));
                // A place may have been handed over just as the wait ran out.
                if let Some(slot) = waiter.slot.lock().unwrap().take() {
                    return Some(slot);
                }
                diag_refused();
                return None;
            }
        }
    }

    /// Give free places to the oldest eligible waiters, in order.
    /// Lock order is always `carried` then `waiting`, everywhere.
    fn hand_over_free_places(self: &Arc<Self>) {
        let mut carried = self.carried.lock().unwrap();
        let mut waiting = self.waiting.lock().unwrap();
        let mut skipped: Vec<Arc<Waiter>> = Vec::new();
        while carried.0 < self.max {
            let Some(waiter) = waiting.pop_front() else { break };
            if waiter.gone.load(Relaxed) {
                continue;
            }
            let (all, each) = &mut *carried;
            let own = each.entry(waiter.uid).or_insert(0);
            if *own >= self.max_each {
                skipped.push(waiter);
                continue;
            }
            *all += 1;
            *own += 1;
            *waiter.slot.lock().unwrap() = Some(Slot {
                limits: Arc::clone(self),
                uid: waiter.uid,
            });
            waiter.granted.notify_one();
        }
        // Keep skipped waiters at the front, in their original order.
        for w in skipped.into_iter().rev() {
            waiting.push_front(w);
        }
    }

    /// A place for a connection of `uid`, if there is one.
    pub fn take(self: &Arc<Self>, uid: u32) -> Option<Slot> {
        let mut carried = self.carried.lock().unwrap();
        let (all, each) = &mut *carried;
        let own = each.entry(uid).or_insert(0);
        if *all >= self.max || *own >= self.max_each {
            if *own == 0 {
                each.remove(&uid);
            }
            return None;
        }
        *all += 1;
        *own += 1;
        Some(Slot {
            limits: self.clone(),
            uid,
        })
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        {
            let mut carried = self.limits.carried.lock().unwrap();
            let (all, each) = &mut *carried;
            *all -= 1;
            if let Some(own) = each.get_mut(&self.uid) {
                *own -= 1;
                // No entry is kept for an app with no connection: the table
                // is as large as the apps that have one.
                if *own == 0 {
                    each.remove(&self.uid);
                }
            }
        }
        // One place became free: hand it to the oldest waiter rather than
        // waking the whole queue to race for it.
        self.limits.hand_over_free_places();
    }
}

/// Tells why a connection was refused, without naming an app or a host.
/// One line every 32 refusals keeps a burst observable without flooding
/// the log; the running total makes the lines add up.
fn diag_refused() {
    use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
    static REFUSED: AtomicU64 = AtomicU64::new(0);
    let n = REFUSED.fetch_add(1, Relaxed) + 1;
    if n == 1 || n % 32 == 0 {
        eprintln!(
            "diag   refused={n} reason=admission_queue_timeout slot_wait_ms={}",
            SLOT_WAIT.as_millis()
        );
    }
}

/// Lets the process open as many descriptors as the system allows it at
/// most, and returns how many that is.
pub fn raise_descriptors() -> u64 {
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `limit` is a valid rlimit for both calls to read or write.
    unsafe {
        if libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) != 0 {
            return 1024;
        }
        let wanted = libc::rlimit {
            rlim_cur: limit.rlim_max,
            rlim_max: limit.rlim_max,
        };
        if libc::setrlimit(libc::RLIMIT_NOFILE, &wanted) == 0 {
            return wanted.rlim_cur;
        }
    }
    limit.rlim_cur
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn carries_no_more_than_the_descriptors_allow() {
        let limits = Limits::new((SPARE + 4 * EACH) as u64);
        let slots: Vec<_> = (0..10).filter_map(|uid| limits.take(10000 + uid)).collect();
        assert_eq!(slots.len(), 4);
        drop(slots);
        assert!(limits.take(10000).is_some());
    }

    #[test]
    fn one_app_cannot_take_every_place() {
        let limits = Limits::new((SPARE + 8 * EACH) as u64);
        let greedy: Vec<_> = (0..8).filter_map(|_| limits.take(10001)).collect();
        assert_eq!(greedy.len(), 4);
        // Another app still has room.
        assert!(limits.take(10002).is_some());
    }

    #[test]
    fn a_place_given_back_can_be_taken_again_and_leaves_nothing_behind() {
        let limits = Limits::new(1 << 20);
        for _ in 0..3 {
            let slot = limits.take(10001).unwrap();
            drop(slot);
        }
        let carried = limits.carried.lock().unwrap();
        assert_eq!(carried.0, 0);
        assert!(carried.1.is_empty());
    }

    #[test]
    fn is_of_some_use_however_few_descriptors_there_are() {
        assert!(Limits::new(0).take(10001).is_some());
    }

    #[tokio::test]
    async fn a_waiting_connection_takes_a_place_that_is_given_back() {
        let limits = Limits::new((SPARE + EACH) as u64);
        let slot = limits.take(10001).unwrap();
        let waiting = Arc::clone(&limits);
        let task = tokio::spawn(async move { waiting.take_waiting(10002).await });
        // Let the waiting connection register its notification.
        tokio::time::sleep(Duration::from_millis(20)).await;
        drop(slot);
        assert!(task.await.unwrap().is_some());
    }

    #[tokio::test]
    async fn a_wait_that_runs_out_gives_no_place() {
        let limits = Limits::new((SPARE + EACH) as u64);
        let _slot = limits.take(10001).unwrap();
        assert!(limits.take_waiting(10002).await.is_none());
    }

    #[tokio::test]
    async fn waiting_connections_are_served_in_arrival_order() {
        let limits = Limits::new((SPARE + EACH) as u64);
        let slot = limits.take(10001).unwrap();
        let a = Arc::clone(&limits);
        let first = tokio::spawn(async move { a.take_waiting(10002).await });
        tokio::time::sleep(Duration::from_millis(20)).await;
        let b = Arc::clone(&limits);
        let second = tokio::spawn(async move { b.take_waiting(10003).await });
        tokio::time::sleep(Duration::from_millis(20)).await;
        // One place only: the oldest waiter must receive it, not the newer one.
        drop(slot);
        let first_slot = first.await.unwrap();
        assert!(first_slot.is_some());
        drop(first_slot);
        assert!(second.await.unwrap().is_some());
    }

    #[test]
    fn raising_the_descriptors_returns_what_the_process_now_has() {
        assert!(raise_descriptors() >= 64);
    }
}
