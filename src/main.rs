mod cache;
mod config;
mod dns;
mod h3;
mod http;
mod net;
mod upstream;

#[cfg(test)]
mod tests;

use anyhow::{Context, Result, bail, ensure};
use bytes::{Bytes, BytesMut};
use cache::Cache;
use config::{Config, Endpoint, LoadBalance, Protocol};
use dns::Query;
use domain::base::{Header, iana::Rcode};
use futures_util::{SinkExt, StreamExt, stream::FuturesUnordered};
use std::{
    env, fs,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::{
    net::{TcpListener, TcpStream, UdpSocket},
    sync::Semaphore,
    task::JoinSet,
    time::{sleep, timeout},
};
use upstream::Upstream;

struct Server {
    upstreams: Vec<Upstream>,
    load_balance: LoadBalance,
    cursor: AtomicUsize,
    timeout: Duration,
    cache: Option<Mutex<Cache>>,
    queries: Arc<Semaphore>,
    clients: Arc<Semaphore>,
}

impl Server {
    fn new(
        upstreams: Vec<config::Upstream>,
        load_balance: LoadBalance,
        timeout_ms: u32,
        limit: u16,
        cache_max_mib: usize,
    ) -> Result<Self> {
        let limit = usize::from(limit);
        ensure!(limit > 0 && timeout_ms > 0, "limits must be positive");
        ensure!(!upstreams.is_empty(), "upstream required");
        let cache_bytes = cache_max_mib
            .checked_mul(1024 * 1024)
            .context("cache_max_mib too large")?;
        Ok(Self {
            upstreams: upstreams
                .into_iter()
                .enumerate()
                .map(|(i, up)| Upstream::new(up).with_context(|| format!("upstream {}", i + 1)))
                .collect::<Result<_>>()?,
            load_balance,
            cursor: AtomicUsize::new(0),
            timeout: Duration::from_millis(timeout_ms.into()),
            cache: (cache_bytes > 0).then(|| Mutex::new(Cache::new(cache_bytes))),
            queries: Arc::new(Semaphore::new(limit)),
            clients: Arc::new(Semaphore::new(limit)),
        })
    }

    fn upstream_order(&self) -> impl Iterator<Item = usize> {
        let count = self.upstreams.len();
        let start = match self.load_balance {
            _ if count == 1 => 0,
            LoadBalance::Failover => 0,
            LoadBalance::RoundRobin => self.cursor.fetch_add(1, Ordering::Relaxed) % count,
            LoadBalance::Random => rand::random_range(0..count),
        };
        (start..count).chain(0..start)
    }

    async fn resolve(&self, data: BytesMut, udp: bool) -> Option<Bytes> {
        let mut request = match Query::parse(data) {
            Ok(query) => query,
            Err(response) => return response,
        };
        let answer = self.lookup(&mut request).await;
        if udp && answer.len() > request.udp_limit {
            return Some(request.reply(Header::for_message_slice(&answer).rcode(), true));
        }
        Some(answer)
    }

    async fn lookup(&self, request: &mut Query) -> Bytes {
        let cache = self.cache.as_ref().filter(|_| request.cacheable);
        if let Some(cache) = cache
            && let Some(answer) = cache.lock().unwrap().get(request, Instant::now())
        {
            return answer;
        }
        for index in self.upstream_order() {
            if let Some(answer) = self.upstreams[index]
                .query(request, self.timeout, index)
                .await
            {
                if let Some(cache) = cache {
                    cache
                        .lock()
                        .unwrap()
                        .insert(request, &answer, Instant::now());
                }
                return answer.freeze();
            }
        }
        request.reply(Rcode::SERVFAIL, false)
    }

    async fn udp(self: Arc<Self>, socket: UdpSocket) -> Result<()> {
        let socket = Arc::new(socket);
        let mut buffer = vec![0; u16::MAX.into()];
        loop {
            let (len, peer) = socket.recv_from(&mut buffer).await?;
            if len < 12 {
                continue;
            }
            let Ok(permit) = self.queries.clone().try_acquire_owned() else {
                continue;
            };
            let server = self.clone();
            let socket = socket.clone();
            let query = BytesMut::from(&buffer[..len]);
            tokio::spawn(async move {
                let _permit = permit;
                if let Some(answer) = server.resolve(query, true).await {
                    let _ = socket.send_to(&answer, peer).await;
                }
            });
        }
    }

    async fn tcp(self: Arc<Self>, listener: TcpListener) -> Result<()> {
        loop {
            match listener.accept().await {
                Ok((socket, _)) => {
                    let permit = self.clients.clone().acquire_owned().await?;
                    let server = self.clone();
                    tokio::spawn(async move {
                        let _permit = permit;
                        let _ = server.client(socket).await;
                    });
                }
                Err(err) => {
                    eprintln!("accept: {err}");
                    sleep(Duration::from_secs(1)).await;
                }
            }
        }
    }

    async fn client(&self, socket: TcpStream) -> Result<()> {
        socket.set_nodelay(true)?;
        let mut stream = dns::framed(socket);
        let mut pending = FuturesUnordered::new();
        let mut eof = false;
        let idle = Duration::from_secs(30);
        while !eof || !pending.is_empty() {
            tokio::select! {
                frame = timeout(idle, stream.next()), if !eof && pending.len() < 16 => {
                    if let Some(frame) = frame? {
                        let data = frame?;
                        ensure!(data.len() >= 12, "short DNS frame");
                        pending.push(async move {
                            match self.queries.try_acquire() {
                                Ok(_permit) => self.resolve(data, false).await,
                                Err(_) => match Query::parse(data) {
                                    Ok(q) => Some(q.reply(Rcode::SERVFAIL, false)),
                                    Err(response) => response,
                                }
                            }
                        });
                    } else {
                        eof = true;
                    }
                }
                answer = pending.next(), if !pending.is_empty() => {
                    if let Some(Some(answer)) = answer {
                        timeout(idle, stream.send(answer)).await??;
                    }
                }
            }
        }
        Ok(())
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    let mut args = env::args_os().skip(1);
    let path = args.next().unwrap_or_else(|| "droute.toml".into());
    if path == "--help" || path == "-h" {
        println!("Usage: droute [droute.toml]");
        return Ok(());
    }
    ensure!(args.next().is_none(), "usage: droute [droute.toml]");
    let raw = fs::read_to_string(&path).with_context(|| format!("read {path:?}"))?;
    let cfg: Config =
        toml::from_str(&raw).map_err(|e| anyhow::anyhow!("invalid config: {}", e.message()))?;
    ensure!(!cfg.listen.is_empty(), "listener required");
    let server = Arc::new(Server::new(
        cfg.upstream,
        cfg.load_balance,
        cfg.timeout_ms.unwrap_or(3000),
        cfg.max_inflight.unwrap_or(512),
        cfg.cache_max_mib,
    )?);
    let mut listeners = JoinSet::new();
    for url in cfg.listen {
        let endpoint = Endpoint::parse(&url)?;
        match endpoint.protocol {
            Protocol::Udp => {
                listeners.spawn(server.clone().udp(UdpSocket::bind(endpoint.address).await?))
            }
            Protocol::Tcp => listeners.spawn(
                server
                    .clone()
                    .tcp(TcpListener::bind(endpoint.address).await?),
            ),
            _ => bail!("listener must use udp or tcp"),
        };
        eprintln!("listening on {url}");
    }
    listeners.join_next().await.unwrap()?
}
