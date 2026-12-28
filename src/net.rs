use crate::config::Proxy;
use anyhow::{Result, bail, ensure};
use fast_socks5::{
    AuthenticationMethod, Socks5Command, client::Socks5Stream, new_udp_header,
    util::target_addr::TargetAddr,
};
use std::{io, net::SocketAddr, sync::Arc};
use tokio::net::{TcpStream, UdpSocket};

pub fn wildcard(addr: SocketAddr) -> SocketAddr {
    if addr.is_ipv4() {
        ([0; 4], 0).into()
    } else {
        ([0; 8], 0).into()
    }
}

#[derive(Clone)]
pub struct Route {
    pub address: SocketAddr,
    pub proxy: Option<Arc<Proxy>>,
}

impl Proxy {
    async fn request(
        &self,
        command: Socks5Command,
        target: SocketAddr,
    ) -> Result<(TcpStream, TargetAddr)> {
        let mut tcp = TcpStream::connect(self.address).await?;
        tcp.set_nodelay(true)?;
        let auth = self
            .username
            .as_ref()
            .zip(self.password.as_ref())
            .map(|(user, pass)| AuthenticationMethod::Password {
                username: user.clone(),
                password: pass.clone(),
            });
        let mut socks = Socks5Stream::use_stream(&mut tcp, auth, Default::default()).await?;
        let bound = socks.request(command, TargetAddr::Ip(target)).await?;
        Ok((tcp, bound))
    }
}

impl Route {
    pub async fn tcp(&self) -> Result<TcpStream> {
        if let Some(proxy) = &self.proxy {
            return Ok(proxy
                .request(Socks5Command::TCPConnect, self.address)
                .await?
                .0);
        }
        let tcp = TcpStream::connect(self.address).await?;
        tcp.set_nodelay(true)?;
        Ok(tcp)
    }

    pub async fn udp(&self) -> Result<Datagram> {
        let (peer, control, header) = if let Some(proxy) = &self.proxy {
            let (tcp, relay) = proxy
                .request(Socks5Command::UDPAssociate, wildcard(proxy.address))
                .await?;
            let TargetAddr::Ip(mut relay) = relay else {
                bail!("expected an IP address for SOCKS5 UDP relay")
            };
            if relay.ip().is_unspecified() {
                relay.set_ip(proxy.address.ip());
            }
            ensure!(relay.port() != 0, "invalid SOCKS5 UDP relay port");
            (relay, Some(tcp), new_udp_header(self.address)?)
        } else {
            (self.address, None, Vec::new())
        };
        let socket = UdpSocket::bind(wildcard(peer)).await?;
        socket.connect(peer).await?;
        Ok(Datagram {
            socket,
            control,
            header,
            target: self.address,
        })
    }
}

#[derive(Debug)]
pub struct Datagram {
    pub socket: UdpSocket,
    pub control: Option<TcpStream>,
    pub header: Vec<u8>,
    pub target: SocketAddr,
}

impl Datagram {
    pub fn wrap<'a>(&self, payload: &'a [u8]) -> std::borrow::Cow<'a, [u8]> {
        if self.header.is_empty() {
            payload.into()
        } else {
            [self.header.as_slice(), payload].concat().into()
        }
    }

    pub fn check_control(&self) -> io::Result<()> {
        if let Some(tcp) = &self.control {
            match tcp.try_read(&mut [0]) {
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                _ => return Err(io::ErrorKind::ConnectionAborted.into()),
            }
        }
        Ok(())
    }
}
