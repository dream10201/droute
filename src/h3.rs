use crate::{
    http::{self, Answer},
    net::{Datagram, Route, wildcard},
};
use anyhow::Result;
use bytes::{Bytes, BytesMut};
use h3::client::SendRequest;
use quinn::{
    AsyncUdpSocket, Endpoint, TokioRuntime, UdpPoller,
    crypto::rustls::QuicClientConfig,
    udp::{RecvMeta, Transmit},
};
use std::{
    io::{self, IoSliceMut},
    net::SocketAddr,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, ready},
};
use tokio::{io::ReadBuf, sync::Mutex};

struct Session {
    connection: quinn::Connection,
    sender: SendRequest<h3_quinn::OpenStreams, Bytes>,
}

pub struct H3 {
    route: Route,
    uri: ::http::Uri,
    config: quinn::ClientConfig,
    session: Mutex<Option<Arc<Session>>>,
}

impl H3 {
    pub fn new(route: Route, uri: ::http::Uri, mut tls: rustls::ClientConfig) -> Result<Self> {
        tls.alpn_protocols = vec![b"h3".to_vec()];
        let config = quinn::ClientConfig::new(Arc::new(QuicClientConfig::try_from(tls)?));
        Ok(Self {
            route,
            uri,
            config,
            session: Mutex::new(None),
        })
    }

    async fn session(&self, failed: Option<&Arc<Session>>) -> Result<Arc<Session>> {
        let mut current = self.session.lock().await;
        if let Some(session) = &*current
            && session.connection.close_reason().is_none()
            && failed.is_none_or(|old| !Arc::ptr_eq(old, session))
        {
            return Ok(session.clone());
        }
        *current = None;
        let addr = self.route.address;
        let endpoint = if self.route.proxy.is_some() {
            Endpoint::new_with_abstract_socket(
                Default::default(),
                None,
                Arc::new(self.route.udp().await?),
                Arc::new(TokioRuntime),
            )?
        } else {
            Endpoint::client(wildcard(addr))?
        };
        let connection = endpoint
            .connect_with(self.config.clone(), addr, &addr.ip().to_string())?
            .await?;
        let (mut driver, sender) = h3::client::builder()
            .max_field_section_size(16384)
            .build(h3_quinn::Connection::new(connection.clone()))
            .await?;
        tokio::spawn(async move { driver.wait_idle().await });
        let session = Arc::new(Session { connection, sender });
        *current = Some(session.clone());
        Ok(session)
    }

    pub async fn query(&self, query: Bytes) -> Result<BytesMut> {
        let session = self.session(None).await?;
        let request = http::request(&self.uri, query.len())?;
        let mut stream = match session.sender.clone().send_request(request.clone()).await {
            Ok(stream) => stream,
            Err(_) => {
                let session = self.session(Some(&session)).await?;
                session.sender.clone().send_request(request).await?
            }
        };
        stream.send_data(query).await?;
        stream.finish().await?;
        let mut answer = Answer::new(&stream.recv_response().await?)?;
        while let Some(data) = stream.recv_data().await? {
            answer.append(data)?;
        }
        answer.finish()
    }
}

#[derive(Debug)]
struct Poller(Arc<Datagram>);

impl UdpPoller for Poller {
    fn poll_writable(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.0.socket.poll_send_ready(cx)
    }
}

impl AsyncUdpSocket for Datagram {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(Poller(self))
    }

    fn try_send(&self, tx: &Transmit<'_>) -> io::Result<()> {
        self.check_control()?;
        self.socket.try_send(&self.wrap(tx.contents))?;
        Ok(())
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let mut packet = [0; 1500];
        let mut buf = ReadBuf::new(&mut packet);
        loop {
            ready!(self.socket.poll_recv(cx, &mut buf))?;
            if let Some(data) = buf.filled().strip_prefix(self.header.as_slice()) {
                let len = data.len();
                if len == 0 || len > bufs[0].len() {
                    buf.clear();
                    continue;
                }
                bufs[0][..len].copy_from_slice(data);
                meta[0] = RecvMeta {
                    addr: self.target,
                    len,
                    stride: len,
                    ..Default::default()
                };
                return Poll::Ready(Ok(1));
            }
            buf.clear();
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(wildcard(self.target))
    }
}
