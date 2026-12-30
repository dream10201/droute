use crate::{
    config::{self, Endpoint, Protocol},
    dns::{self, Query, Stream},
    h3::H3,
    http::{self, Https},
    net::{Datagram, Route},
};
use anyhow::{Context, Result};
use bytes::{Buf, Bytes, BytesMut};
use domain::base::Header;
use futures_util::{SinkExt, StreamExt};
use std::{
    sync::Mutex,
    time::{Duration, Instant},
};
use tokio::time::timeout;

pub struct Upstream {
    transport: Transport,
    last_error: Mutex<Option<Instant>>,
}

enum Transport {
    Plain(Plain),
    Https(Box<Https>),
    H3(Box<H3>),
}

impl Upstream {
    pub fn new(cfg: config::Upstream) -> Result<Self> {
        let endpoint = Endpoint::parse(&cfg.url)?;
        if let Some(proxy) = &cfg.socks5 {
            proxy.validate()?;
        }
        let route = Route {
            address: endpoint.address,
            proxy: cfg.socks5.map(Into::into),
        };
        let transport = match endpoint.protocol {
            Protocol::Udp | Protocol::Tcp => Transport::Plain(Plain {
                route,
                udp: (endpoint.protocol == Protocol::Udp).then(Pool::default),
                tcp: Pool::default(),
            }),
            Protocol::Https => {
                Transport::Https(Box::new(Https::new(route, endpoint.uri, http::tls())))
            }
            Protocol::H3 => Transport::H3(Box::new(H3::new(route, endpoint.uri, http::tls())?)),
        };
        Ok(Self {
            transport,
            last_error: Mutex::new(None),
        })
    }

    pub async fn query(
        &self,
        request: &mut Query,
        deadline: Duration,
        index: usize,
    ) -> Option<BytesMut> {
        let id = if matches!(self.transport, Transport::Plain(_)) {
            rand::random()
        } else {
            0
        };
        let mut data: BytesMut = std::mem::take(&mut request.data).into();
        dns::set_id(&mut data, id);
        request.data = BytesMut::freeze(data);
        let result = timeout(deadline, self.exchange(&request.data)).await;
        let error = match result {
            Ok(Ok(mut answer)) => {
                dns::set_id(&mut answer, request.id);
                return Some(answer);
            }
            Ok(Err(err)) => err,
            Err(err) => err.into(),
        };
        let mut last = self.last_error.lock().unwrap();
        if last.is_none_or(|t| t.elapsed() >= Duration::from_secs(10)) {
            eprintln!("upstream {}: {error:#}", index + 1);
            *last = Some(Instant::now());
        }
        None
    }

    async fn exchange(&self, query: &Bytes) -> Result<BytesMut> {
        let answer = match &self.transport {
            Transport::Plain(plain) => return plain.query(query).await,
            Transport::Https(client) => client.query(query.clone()).await?,
            Transport::H3(client) => client.query(query.clone()).await?,
        };
        dns::validate(query, &answer)?;
        Ok(answer)
    }
}

struct Pool<T>(Mutex<Vec<(Instant, T)>>);

impl<T> Default for Pool<T> {
    fn default() -> Self {
        Self(Mutex::default())
    }
}

impl<T> Pool<T> {
    fn take(&self) -> Option<T> {
        let mut idle = self.0.lock().unwrap();
        let now = Instant::now();
        let expired =
            idle.partition_point(|(when, _)| now.duration_since(*when) >= Duration::from_secs(15));
        idle.drain(..expired);
        idle.pop().map(|(_, item)| item)
    }

    fn put(&self, item: T) {
        let mut idle = self.0.lock().unwrap();
        if idle.len() < 16 {
            idle.push((Instant::now(), item));
        }
    }
}

struct Plain {
    route: Route,
    udp: Option<Pool<Datagram>>,
    tcp: Pool<Stream>,
}

impl Plain {
    async fn query(&self, query: &Bytes) -> Result<BytesMut> {
        if let Some(pool) = &self.udp {
            let socket = match self.route.proxy.as_ref().and_then(|_| pool.take()) {
                Some(socket) if socket.check_control().is_ok() => socket,
                _ => self.route.udp().await?,
            };
            let answer = udp_query(&socket, query).await?;
            if self.route.proxy.is_some() {
                pool.put(socket);
            }
            if !Header::for_message_slice(&answer).tc() {
                dns::validate_records(&answer)?;
                return Ok(answer);
            }
        }
        if let Some(mut tcp) = self.tcp.take()
            && let Ok(answer) = tcp_query(&mut tcp, query).await
        {
            self.tcp.put(tcp);
            return Ok(answer);
        }
        let mut tcp = dns::framed(self.route.tcp().await?);
        let answer = tcp_query(&mut tcp, query).await?;
        self.tcp.put(tcp);
        Ok(answer)
    }
}

async fn udp_query(socket: &Datagram, query: &[u8]) -> Result<BytesMut> {
    socket.socket.send(&socket.wrap(query)).await?;
    socket.socket.readable().await?;
    let mut data = BytesMut::with_capacity(u16::MAX.into());
    loop {
        data.clear();
        socket.socket.recv_buf(&mut data).await?;
        if let Some(answer) = data.strip_prefix(socket.header.as_slice())
            && dns::matches(query, answer)
        {
            data.advance(socket.header.len());
            return Ok(data);
        }
    }
}

async fn tcp_query(tcp: &mut Stream, query: &Bytes) -> Result<BytesMut> {
    tcp.send(query.clone()).await?;
    let answer = tcp.next().await.context("upstream closed DNS stream")??;
    dns::validate(query, &answer)?;
    Ok(answer)
}
