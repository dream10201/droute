use crate::dns::{self, Query};
use bytes::{Bytes, BytesMut};
use domain::base::{Message, Rtype, iana::Rcode, message::Section};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
    time::{Duration, Instant},
};

// Estimated per-entry cost of both tree indexes, shared key and allocation overhead.
const ENTRY_OVERHEAD: usize = 256;

struct Entry {
    answer: Box<[u8]>,
    stored: Instant,
    expires: Instant,
}

pub struct Cache {
    entries: BTreeMap<Arc<[u8]>, Entry>,
    expiry: BTreeSet<(Instant, Arc<[u8]>)>,
    used: usize,
    limit: usize,
}

impl Cache {
    pub fn new(limit: usize) -> Self {
        Self {
            entries: BTreeMap::new(),
            expiry: BTreeSet::new(),
            used: 0,
            limit,
        }
    }

    pub fn get(&self, query: &Query, now: Instant) -> Option<Bytes> {
        let entry = self.entries.get(&query.data[2..])?;
        if now >= entry.expires {
            return None;
        }
        let mut answer = BytesMut::from(entry.answer.as_ref());
        dns::set_id(&mut answer, query.id);
        let age = now.duration_since(entry.stored).as_secs() as u32;
        if age != 0 {
            dns::subtract_age(&mut answer, age).ok()?;
        }
        Some(answer.freeze())
    }

    pub fn insert(&mut self, query: &Query, answer: &[u8], now: Instant) {
        let key = &query.data[2..];
        let size = ENTRY_OVERHEAD + key.len() + answer.len();
        if size > self.limit {
            return;
        }
        let Some(ttl) = cache_ttl(answer) else {
            return;
        };
        if let Some((key, old)) = self.entries.remove_entry(key) {
            self.used -= ENTRY_OVERHEAD + key.len() + old.answer.len();
            self.expiry.remove(&(old.expires, key));
        }
        while self.used > self.limit - size {
            let (_, key) = self.expiry.pop_first().unwrap();
            let old = self.entries.remove(&key).unwrap();
            self.used -= ENTRY_OVERHEAD + key.len() + old.answer.len();
        }
        let key: Arc<[u8]> = key.into();
        let expires = now + ttl;
        self.expiry.insert((expires, key.clone()));
        self.entries.insert(
            key,
            Entry {
                answer: answer.into(),
                stored: now,
                expires,
            },
        );
        self.used += size;
    }
}

fn cache_ttl(answer: &[u8]) -> Option<Duration> {
    let msg = Message::from_slice(answer).ok()?;
    if msg.header().tc()
        || msg.header().rcode() != Rcode::NOERROR
        || msg.header_counts().ancount() == 0
    {
        return None;
    }
    let mut ttl = u32::MAX;
    for record in msg {
        let (record, section) = record.ok()?;
        let seconds = record.ttl().as_secs();
        match record.rtype() {
            Rtype::OPT
                if section == Section::Additional
                    && record.rdlen() == 0
                    && seconds <= u16::MAX.into() =>
            {
                continue;
            }
            Rtype::OPT | Rtype::TKEY | Rtype::TSIG | Rtype::SIG => return None,
            _ if seconds == 0 || seconds > i32::MAX as u32 => return None,
            _ => ttl = ttl.min(seconds),
        }
    }
    Some(Duration::from_secs(ttl.into()))
}
