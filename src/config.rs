use anyhow::{Context, Result, bail, ensure};
use http::Uri;
use serde::Deserialize;
use std::net::{IpAddr, SocketAddr};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub listen: Vec<String>,
    pub upstream: Vec<Upstream>,
    #[serde(default)]
    pub load_balance: LoadBalance,
    pub timeout_ms: Option<u32>,
    pub max_inflight: Option<u16>,
    #[serde(default)]
    pub cache_max_mib: usize,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LoadBalance {
    #[default]
    Failover,
    RoundRobin,
    Random,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Upstream {
    pub url: String,
    pub socks5: Option<Proxy>,
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Proxy {
    pub address: SocketAddr,
    pub username: Option<String>,
    pub password: Option<String>,
}

impl Proxy {
    pub fn validate(&self) -> Result<()> {
        ensure!(self.address.port() != 0, "invalid SOCKS5 port");
        match (&self.username, &self.password) {
            (None, None) => Ok(()),
            (Some(user), Some(pass))
                if (1..=255).contains(&user.len()) && (1..=255).contains(&pass.len()) =>
            {
                Ok(())
            }
            _ => bail!("SOCKS5 username and password must both be 1–255 bytes"),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Protocol {
    Udp,
    Tcp,
    Https,
    H3,
}

pub struct Endpoint {
    pub protocol: Protocol,
    pub address: SocketAddr,
    pub uri: Uri,
}

impl Endpoint {
    pub fn parse(url: &str) -> Result<Self> {
        ensure!(
            !url.contains(['#', '@']),
            "unexpected fragment or user info"
        );
        let (scheme, rest) = url.split_once("://").context("missing protocol")?;
        let (protocol, port) = match scheme {
            "udp" => (Protocol::Udp, 53),
            "tcp" => (Protocol::Tcp, 53),
            "https" => (Protocol::Https, 443),
            "h3" => (Protocol::H3, 443),
            _ => bail!("unsupported protocol {scheme}"),
        };
        let uri: Uri = format!("https://{rest}").parse()?;
        let authority = uri.authority().context("missing IP address")?;
        let host = authority.host();
        let ip: IpAddr = host
            .trim_matches(['[', ']'])
            .parse()
            .context("expected an IP address")?;
        let port = match &authority.as_str()[host.len()..] {
            "" => port,
            suffix => suffix
                .strip_prefix(':')
                .context("invalid address")?
                .parse()?,
        };
        ensure!(port != 0, "invalid port");
        if matches!(protocol, Protocol::Udp | Protocol::Tcp) {
            ensure!(
                uri.path() == "/" && uri.query().is_none(),
                "unexpected DNS path"
            );
        }
        Ok(Self {
            protocol,
            address: SocketAddr::new(ip, port),
            uri,
        })
    }
}
