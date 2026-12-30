use crate::net::Route;
use anyhow::{Result, ensure};
use bytes::{Buf, BufMut, Bytes, BytesMut};
use http::{HeaderValue, Request, Response, Uri, header};
use http_body_util::{BodyExt, Full};
use hyper_rustls::{HttpsConnector, HttpsConnectorBuilder};
use hyper_util::{
    client::legacy::Client,
    rt::{TokioExecutor, TokioIo, TokioTimer},
};
use rustls::{ClientConfig, RootCertStore};
use std::{
    pin::Pin,
    sync::{Arc, LazyLock},
    task::{Context, Poll},
    time::Duration,
};
use tokio::net::TcpStream;
use tower_service::Service;

const MIME: &str = "application/dns-message";

#[allow(deprecated)]
pub fn tls() -> ClientConfig {
    static ROOTS: LazyLock<Arc<RootCertStore>> = LazyLock::new(|| {
        Arc::new(RootCertStore::from_iter(
            webpki_roots::TLS_SERVER_ROOTS.iter().cloned(),
        ))
    });
    ClientConfig::builder_with_provider(rustls::crypto::ring::default_provider().into())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(ROOTS.clone())
        .with_no_client_auth()
}

impl Service<Uri> for Route {
    type Response = TokioIo<TcpStream>;
    type Error = anyhow::Error;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response>> + Send>>;

    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, _: Uri) -> Self::Future {
        let route = self.clone();
        Box::pin(async move { Ok(TokioIo::new(route.tcp().await?)) })
    }
}

pub struct Https {
    uri: Uri,
    client: Client<HttpsConnector<Route>, Full<Bytes>>,
}

impl Https {
    pub fn new(route: Route, uri: Uri, tls: ClientConfig) -> Self {
        let connector = HttpsConnectorBuilder::new()
            .with_tls_config(tls)
            .https_only()
            .enable_http1()
            .enable_http2()
            .wrap_connector(route);
        let client = Client::builder(TokioExecutor::new())
            .pool_timer(TokioTimer::new())
            .pool_idle_timeout(Duration::from_secs(30))
            .pool_max_idle_per_host(8)
            .build(connector);
        Self { uri, client }
    }

    pub async fn query(&self, query: Bytes) -> Result<BytesMut> {
        let request = request(&self.uri, query.len())?.map(|_| Full::new(query));
        let mut response = self.client.request(request).await?;
        let mut answer = Answer::new(&response)?;
        while let Some(frame) = response.frame().await {
            if let Ok(data) = frame?.into_data() {
                answer.append(data)?;
            }
        }
        answer.finish()
    }
}

pub fn request(uri: &Uri, len: usize) -> Result<Request<()>> {
    Ok(Request::post(uri.clone())
        .header(header::ACCEPT, HeaderValue::from_static(MIME))
        .header(header::CONTENT_TYPE, HeaderValue::from_static(MIME))
        .header(header::CONTENT_LENGTH, len)
        .body(())?)
}

pub struct Answer {
    data: BytesMut,
    length: Option<usize>,
    age: u32,
}

impl Answer {
    pub fn new<T>(response: &Response<T>) -> Result<Self> {
        ensure!(response.status().is_success(), "HTTP {}", response.status());
        let headers = response.headers();
        let content_type = headers
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.split(';').next())
            .unwrap_or_default();
        ensure!(
            content_type.trim().eq_ignore_ascii_case(MIME),
            "unexpected DNS media type"
        );
        let length = headers
            .get(header::CONTENT_LENGTH)
            .map(|v| v.to_str()?.parse().map_err(anyhow::Error::from))
            .transpose()?;
        ensure!(
            length.is_none_or(|n| (12..=65535).contains(&n)),
            "invalid DNS body length"
        );
        let age = match headers.get(header::AGE) {
            Some(value) => {
                let age = value.to_str()?;
                ensure!(
                    !age.is_empty() && age.bytes().all(|b| b.is_ascii_digit()),
                    "invalid HTTP Age"
                );
                age.parse().unwrap_or(u32::MAX)
            }
            None => 0,
        };
        Ok(Self {
            data: BytesMut::new(),
            length,
            age,
        })
    }

    pub fn append(&mut self, data: impl Buf) -> Result<()> {
        ensure!(
            data.remaining() <= self.length.unwrap_or(65535) - self.data.len(),
            "DNS body too large"
        );
        self.data.put(data);
        Ok(())
    }

    pub fn finish(mut self) -> Result<BytesMut> {
        ensure!(
            self.data.len() >= 12 && self.length.is_none_or(|n| n == self.data.len()),
            "incomplete DNS body"
        );
        if self.age != 0 {
            crate::dns::subtract_age(&mut self.data, self.age)?;
        }
        Ok(self.data)
    }
}
