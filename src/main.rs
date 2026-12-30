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
use cache::{Cache, Pending};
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
    sync::{OwnedSemaphorePermit, Semaphore},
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

    fn prepare(
        &self,
        data: impl AsRef<[u8]> + Into<BytesMut>,
        udp: bool,
    ) -> Result<(Query, OwnedSemaphorePermit), Option<Bytes>> {
        if data.as_ref().len() < 12 {
            return Err(None);
        }
        if let Some(cache) = &self.cache
            && let Some(hit) = cache
                .lock()
                .unwrap()
                .get(data.as_ref(), udp, Instant::now())
        {
            return Err(Some(hit));
        }
        let permit = self.queries.clone().try_acquire_owned();
        if udp && permit.is_err() {
            return Err(None);
        }
        let query = Query::parse(data.into())?;
        let permit = permit.map_err(|_| Some(query.reply(Rcode::SERVFAIL, false)))?;
        Ok((query, permit))
    }

    async fn resolve(&self, data: BytesMut, udp: bool) -> Option<Bytes> {
        let (query, _permit) = match self.prepare(data, udp) {
            Ok(request) => request,
            Err(answer) => return answer,
        };
        Some(self.answer(query, udp).await)
    }

    async fn answer(&self, mut request: Query, udp: bool) -> Bytes {
        let answer = self.lookup(&mut request).await;
        if udp && answer.len() > request.udp_limit {
            return request.reply(Header::for_message_slice(&answer).rcode(), true);
        }
        answer
    }

    async fn lookup(&self, request: &mut Query) -> Bytes {
        let Some(cache) = self.cache.as_ref().filter(|_| request.cacheable) else {
            return self.forward(request).await;
        };
        let pending = match Pending::acquire(cache, request).await {
            Ok(pending) => pending,
            Err(answer) => return answer,
        };
        let answer = self.forward(request).await;
        pending.publish(request, &answer);
        answer
    }

    async fn forward(&self, request: &mut Query) -> Bytes {
        for index in self.upstream_order() {
            if let Some(answer) = self.upstreams[index]
                .query(request, self.timeout, index)
                .await
            {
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
            match self.prepare(&buffer[..len], true) {
                Ok((query, permit)) => {
                    let server = self.clone();
                    let socket = socket.clone();
                    tokio::spawn(async move {
                        let _permit = permit;
                        let answer = server.answer(query, true).await;
                        let _ = socket.send_to(&answer, peer).await;
                    });
                }
                Err(Some(answer)) => {
                    let _ = socket.send_to(&answer, peer).await;
                }
                Err(None) => {}
            }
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
                        pending.push(self.resolve(data, false));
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
