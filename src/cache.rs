use crate::dns::{self, Query, Ttls};
use bytes::{Bytes, BytesMut};
use domain::base::{Header, iana::Rcode};
use std::{
    collections::{BTreeSet, HashMap},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::sync::broadcast;

const ENTRY_OVERHEAD: usize = 256;

struct Entry {
    answer: Box<[u8]>,
    ttls: Ttls,
    stored: Instant,
    expires: Instant,
    truncate_at: Option<usize>,
}

impl Entry {
    fn size(&self, key: &[u8]) -> usize {
        ENTRY_OVERHEAD + key.len() + self.answer.len() + self.ttls.size()
    }
}

pub struct Cache {
    entries: HashMap<Arc<[u8]>, Entry>,
    expiry: BTreeSet<(Instant, Arc<[u8]>)>,
    pending: HashMap<Arc<[u8]>, Option<broadcast::Sender<Bytes>>>,
    used: usize,
    limit: usize,
}

impl Cache {
    pub fn new(limit: usize) -> Self {
        Self {
            entries: HashMap::new(),
            expiry: BTreeSet::new(),
            pending: HashMap::new(),
            used: 0,
            limit,
        }
    }

    pub fn get(&self, data: &[u8], udp: bool, now: Instant) -> Option<Bytes> {
        let entry = self.entries.get(data.get(2..)?)?;
        if now >= entry.expires {
            return None;
        }
        let id = Header::for_message_slice(data).id();
        if udp && let Some(end) = entry.truncate_at {
            return Some(dns::reply(&data[..end], id, Rcode::NOERROR, true));
        }
        let mut answer = BytesMut::from(entry.answer.as_ref());
        dns::set_id(&mut answer, id);
        let age = now.duration_since(entry.stored).as_secs() as u32;
        if age != 0 {
            entry.ttls.subtract(&mut answer, age);
        }
        Some(answer.freeze())
    }

    pub fn insert(&mut self, query: &Query, answer: &[u8], now: Instant) {
        let key = &query.data[2..];
        let Ok(ttls) = Ttls::read(answer) else {
            return;
        };
        if ttls.cache_ttl == 0 {
            return;
        }
        let expires = now + Duration::from_secs(ttls.cache_ttl.into());
        let entry = Entry {
            answer: answer.into(),
            ttls,
            stored: now,
            expires,
            truncate_at: (answer.len() > query.udp_limit).then_some(query.question_end),
        };
        let size = entry.size(key);
        if size > self.limit {
            return;
        }
        if let Some((key, old)) = self.entries.remove_entry(key) {
            self.used -= old.size(&key);
            self.expiry.remove(&(old.expires, key));
        }
        while self.used > self.limit - size {
            let (_, key) = self.expiry.pop_first().unwrap();
            let old = self.entries.remove(&key).unwrap();
            self.used -= old.size(&key);
        }
        let key = self
            .pending
            .get_key_value(key)
            .map_or_else(|| Arc::from(key), |(key, _)| key.clone());
        self.expiry.insert((expires, key.clone()));
        self.entries.insert(key, entry);
        self.used += size;
    }
}

pub struct Pending<'a> {
    cache: &'a Mutex<Cache>,
    key: Arc<[u8]>,
}

impl<'a> Pending<'a> {
    pub async fn acquire(cache: &'a Mutex<Cache>, query: &Query) -> Result<Self, Bytes> {
        let key = &query.data[2..];
        loop {
            let mut receiver = {
                let mut state = cache.lock().unwrap();
                if let Some(slot) = state.pending.get_mut(key) {
                    slot.get_or_insert_with(|| broadcast::Sender::new(1))
                        .subscribe()
                } else {
                    if let Some(hit) = state.get(&query.data, false, Instant::now()) {
                        return Err(hit);
                    }
                    let key: Arc<[u8]> = key.into();
                    state.pending.insert(key.clone(), None);
                    return Ok(Self { cache, key });
                }
            };
            if let Ok(answer) = receiver.recv().await {
                let mut data = BytesMut::from(answer);
                dns::set_id(&mut data, query.id);
                return Err(data.freeze());
            }
        }
    }

    pub fn publish(&self, query: &Query, answer: &Bytes) {
        let mut state = self.cache.lock().unwrap();
        state.insert(query, answer, Instant::now());
        if let Some(sender) = &state.pending[&self.key] {
            let _ = sender.send(answer.clone());
        }
    }
}

impl Drop for Pending<'_> {
    fn drop(&mut self) {
        self.cache.lock().unwrap().pending.remove(&self.key);
    }
}
