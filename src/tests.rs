use super::*;
use ::http::{Request, Response};
use bytes::{BufMut, BytesMut};
use config::{Proxy, Upstream as ConfigUpstream};
use domain::base::Message;
use fast_socks5::{
    Socks5Command,
    server::{Socks5ServerProtocol, run_tcp_proxy, run_udp_proxy},
};
use http_body_util::{BodyExt, Full};
use hyper_util::rt::{TokioExecutor, TokioIo};
use net::Route;
use std::{convert::Infallible, net::SocketAddr};

const LOCAL: &str = "127.0.0.1:0";
const WAIT: Duration = Duration::from_secs(4);
const QUERY: &[u8] = b"\x12\x34\x01\x00\x00\x01\0\0\0\0\0\0\x04test\0\0\x01\0\x01";
const A: &[u8] = b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04\xc0\x00\x02\x01";

fn response(data: &[u8], count: u16) -> Bytes {
    let mut msg = BytesMut::from(data);
    msg[2] |= 0x80;
    msg[6..8].copy_from_slice(&count.to_be_bytes());
    for _ in 0..count {
        msg.extend_from_slice(A);
    }
    msg.freeze()
}

fn config(url: String) -> ConfigUpstream {
    ConfigUpstream { url, socks5: None }
}

#[test]
fn config_and_addresses() -> Result<()> {
    let sample: Config = toml::from_str(include_str!("../droute.example.toml"))?;
    for listen in sample.listen {
        Endpoint::parse(&listen)?;
    }
    Endpoint::parse(&sample.upstream[0].url)?;
    assert_eq!(Endpoint::parse("udp://[::1]")?.address, "[::1]:53".parse()?);
    assert_eq!(Endpoint::parse("tcp://10.0.0.1:5353")?.address.port(), 5353);
    assert_eq!(
        Endpoint::parse("h3://[::1]:443/path?a=b")?.uri,
        "https://[::1]:443/path?a=b"
    );
    for bad in [
        "https://resolver.test/",
        "udp://host",
        "tcp://1.2.3.4:0",
        "https://1.2.3.4:65536/",
        "udp://1.1.1.1/path",
        "http://1.1.1.1/",
        "h3://user@1.1.1.1/",
    ] {
        assert!(Endpoint::parse(bad).is_err(), "{bad}");
    }
    Ok(())
}

#[test]
fn server_config_and_upstream_order() -> Result<()> {
    let base = r#"
        listen = ["udp://127.0.0.1"]
        upstream = [{ url = "udp://127.0.0.1" }, { url = "tcp://127.0.0.2" }, { url = "udp://127.0.0.3" }]
    "#;
    let server = |setting: &str| -> Result<Server> {
        let cfg: Config = toml::from_str(&format!("{base}{setting}"))?;
        Server::new(cfg.upstream, cfg.load_balance, 1000, 8, cfg.cache_max_mib)
    };
    let default = server("")?;
    assert!(default.cache.is_none());
    assert!(server("cache_max_mib = 0")?.cache.is_none());
    assert!(server("cache_max_mib = 16")?.cache.is_some());
    assert!(server("cache_max_mib = -1").is_err());
    assert!(server(&format!("cache_max_mib = {}", i64::MAX)).is_err());
    let round_robin = server(r#"load_balance = "round_robin""#)?;
    let random = server(r#"load_balance = "random""#)?;
    assert!(server(r#"load_balance = "invalid""#).is_err());
    for expected in [[0, 1, 2], [1, 2, 0], [2, 0, 1], [0, 1, 2]] {
        assert!(default.upstream_order().eq([0, 1, 2]));
        assert!(round_robin.upstream_order().eq(expected));
        let mut order: Vec<_> = random.upstream_order().collect();
        order.sort_unstable();
        assert_eq!(order, [0, 1, 2]);
    }
    Ok(())
}

#[tokio::test]
async fn cache_shares_full_answers_and_preserves_round_robin() -> Result<()> {
    let mut upstreams = Vec::new();
    for count in [40, 1] {
        let udp = UdpSocket::bind(LOCAL).await?;
        upstreams.push(config(format!("udp://{}", udp.local_addr()?)));
        tokio::spawn(async move {
            let mut buf = [0; 512];
            let (len, peer) = udp.recv_from(&mut buf).await.unwrap();
            udp.send_to(&response(&buf[..len], count), peer)
                .await
                .unwrap();
        });
    }
    let server = Server::new(upstreams, LoadBalance::RoundRobin, 1000, 8, 1)?;
    let truncated = server.resolve(QUERY.into(), true).await.unwrap();
    assert!(Header::for_message_slice(&truncated).tc());
    let mut next = BytesMut::from(QUERY);
    dns::set_id(&mut next, 0x4321);
    assert_eq!(
        server.resolve(next.clone(), false).await.unwrap(),
        response(&next, 40)
    );
    assert_eq!(server.resolve(QUERY.into(), true).await.unwrap(), truncated);
    next[3] |= 0x10;
    assert_eq!(
        server.resolve(next.clone(), true).await.unwrap(),
        response(&next, 1)
    );
    Ok(())
}

#[test]
fn cache_ages_records_and_expires_at_shortest_ttl() -> Result<()> {
    let opt = b"\x00\x00\x29\x04\xd0\x00\x00\x80\x00\x00\x00";
    let mut packet = BytesMut::from(QUERY);
    packet[11] = 1;
    packet.extend_from_slice(opt);
    let query = Query::parse(packet.clone()).unwrap();
    assert!(query.cacheable);
    let mut answer = BytesMut::from(response(QUERY, 1));
    answer[9] = 1;
    answer[11] = 1;
    answer.extend_from_slice(A);
    answer[QUERY.len() + A.len() + 9] = 5;
    answer.extend_from_slice(opt);

    let now = Instant::now();
    let mut cache = Cache::new(1024);
    cache.insert(&query, &answer, now);
    for age in [2, 4] {
        let hit = cache.get(&query, now + Duration::from_secs(age)).unwrap();
        let msg = Message::from_slice(&hit)?;
        assert_eq!(
            msg.answer()?.next().unwrap()?.ttl().as_secs(),
            60 - age as u32
        );
        assert_eq!(
            msg.authority()?.next().unwrap()?.ttl().as_secs(),
            5 - age as u32
        );
        assert!(hit.ends_with(opt));
    }
    assert!(cache.get(&query, now + Duration::from_secs(5)).is_none());
    packet[QUERY.len() + 7] = 0;
    assert!(cache.get(&Query::parse(packet).unwrap(), now).is_none());
    Ok(())
}

#[test]
fn cache_skips_errors_truncation_zero_ttl_and_edns_options() {
    let now = Instant::now();
    let query = Query::parse(QUERY.into()).unwrap();
    let mut cache = Cache::new(1024);
    cache.insert(&query, &response(QUERY, 0), now);
    assert!(cache.get(&query, now).is_none());
    for (offset, value) in [(2, 0x83), (3, 2), (3, 3), (QUERY.len() + 9, 0)] {
        let mut answer = BytesMut::from(response(QUERY, 1));
        answer[offset] = value;
        cache.insert(&query, &answer, now);
        assert!(cache.get(&query, now).is_none());
    }
    let mut packet = BytesMut::from(QUERY);
    packet[11] = 1;
    packet.extend_from_slice(b"\0\0\x29\x04\xd0\0\0\0\0\0\x04\0\x0c\0\0");
    assert!(!Query::parse(packet).unwrap().cacheable);
}

#[test]
fn cache_evicts_by_expiry_within_byte_limit() -> Result<()> {
    let now = Instant::now();
    let mut cache = Cache::new(2048);
    let [first, second, third] = b"abc".map(|name| {
        let mut data = BytesMut::from(QUERY);
        data[13] = name;
        Query::parse(data).unwrap()
    });
    let mut short = BytesMut::from(response(&second.data, 40));
    dns::subtract_age(&mut short, 50)?;
    cache.insert(&first, &response(&first.data, 40), now);
    cache.insert(&second, &short, now);
    cache.insert(&third, &response(&third.data, 1), now);
    assert!(cache.get(&second, now).is_none());
    assert!(cache.get(&first, now).is_some());
    cache.insert(&first, &response(&first.data, 1), now);
    cache.insert(&second, &short, now);
    cache.insert(&first, &response(&first.data, 128), now);
    for query in [&first, &second, &third] {
        assert!(cache.get(query, now).is_some());
    }
    Ok(())
}

#[tokio::test]
async fn round_robin_wraps_on_failure_without_skipping_a_turn() -> Result<()> {
    let mut upstreams = Vec::new();
    for count in [1, 2] {
        let udp = UdpSocket::bind(LOCAL).await?;
        upstreams.push(config(format!("udp://{}", udp.local_addr()?)));
        tokio::spawn(async move {
            let mut buf = [0; 512];
            while let Ok((len, peer)) = udp.recv_from(&mut buf).await {
                udp.send_to(&response(&buf[..len], count), peer)
                    .await
                    .unwrap();
            }
        });
    }
    let failed = TcpListener::bind(LOCAL).await?;
    upstreams.push(config(format!("tcp://{}", failed.local_addr()?)));
    let failure = tokio::spawn(async move { drop(failed.accept().await.unwrap()) });
    let server = Server::new(upstreams, LoadBalance::RoundRobin, 1000, 8, 0)?;
    assert!(server.resolve(BytesMut::new(), true).await.is_none());
    for (i, count) in [1, 2, 1, 1, 2].into_iter().enumerate() {
        let answer = server.resolve(QUERY.into(), i % 2 == 0).await.unwrap();
        assert_eq!(answer, response(QUERY, count));
    }
    timeout(WAIT, failure).await??;
    Ok(())
}

#[test]
fn invalid_packets() {
    for size in 0..12 {
        assert!(matches!(Query::parse(QUERY[..size].into()), Err(None)));
    }
    assert!(matches!(Query::parse(response(QUERY, 1).into()), Err(None)));
    for bad in [
        &QUERY[..15],
        &[&QUERY[..12], b"\xc0\x0c\0\x01\0\x01"].concat(),
    ] {
        let reply = Query::parse(bad.into()).err().flatten().unwrap();
        assert_eq!(Header::for_message_slice(&reply).rcode(), Rcode::FORMERR);
    }
    let mut packet = BytesMut::from(QUERY);
    packet[2] = 0x28;
    let reply = Query::parse(packet).err().flatten().unwrap();
    assert_eq!(Header::for_message_slice(&reply).rcode(), Rcode::NOTIMP);
    assert!(dns::validate(QUERY, &response(QUERY, 1)[..QUERY.len() + 5]).is_err());
}

#[test]
fn edns_and_http_cache_age() -> Result<()> {
    let mut packet = BytesMut::from(QUERY);
    packet[11] = 1;
    packet.extend_from_slice(b"\x00\x00\x29\x04\xd0\x00\x00\x80\x00\x00\x00");
    assert_eq!(Query::parse(packet.clone()).ok().unwrap().udp_limit, 1232);
    let mut data = BytesMut::from(response(QUERY, 1));
    data[11] = 1;
    data.extend_from_slice(&packet[QUERY.len()..]);
    dns::subtract_age(&mut data, 100)?;
    let msg = Message::from_slice(&data)?;
    assert_eq!(msg.answer()?.next().unwrap()?.ttl().as_secs(), 0);
    assert_eq!(&data[QUERY.len() + A.len()..], &packet[QUERY.len()..]);
    let redirect = Response::builder().status(302).body(())?;
    assert!(http::Answer::new(&redirect).is_err());
    assert!(http::Answer::new(&Response::new(())).is_err());
    Ok(())
}

async fn proxy() -> Result<(Proxy, Arc<AtomicUsize>)> {
    let listener = TcpListener::bind(LOCAL).await?;
    let address = listener.local_addr()?;
    let count = Arc::new(AtomicUsize::new(0));
    let seen = count.clone();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let seen = seen.clone();
            tokio::spawn(async move {
                let (proto, _) = Socks5ServerProtocol::accept_password_auth(tcp, |u, p| {
                    u == "user" && p == "pass"
                })
                .await
                .unwrap();
                let (proto, cmd, addr) = proto.read_command().await.unwrap();
                seen.fetch_add(1, Ordering::SeqCst);
                let ip = address.ip();
                match cmd {
                    Socks5Command::TCPConnect => {
                        let _ = run_tcp_proxy(proto, &addr, WAIT, true).await;
                    }
                    Socks5Command::UDPAssociate => {
                        let _ = run_udp_proxy(proto, &addr, Some(ip), ip, Some(ip)).await;
                    }
                    _ => panic!(),
                }
            });
        }
    });
    Ok((
        Proxy {
            address,
            username: Some("user".into()),
            password: Some("pass".into()),
        },
        count,
    ))
}

#[tokio::test]
async fn udp_truncation_retries_tcp_through_proxy() -> Result<()> {
    let tcp = TcpListener::bind(LOCAL).await?;
    let address = tcp.local_addr()?;
    let udp = UdpSocket::bind(address).await?;
    let (socks, count) = proxy().await?;
    let mut up = config(format!("udp://{address}"));
    up.socks5 = Some(socks);
    let server = Server::new(vec![up], LoadBalance::default(), 2000, 8, 0)?;
    tokio::spawn(async move {
        let mut buf = [0; 512];
        let (len, peer) = udp.recv_from(&mut buf).await.unwrap();
        buf[2] |= 0x82;
        udp.send_to(&buf[..len], peer).await.unwrap();
        let mut stream = dns::framed(tcp.accept().await.unwrap().0);
        let frame = stream.next().await.unwrap().unwrap();
        stream.send(response(&frame, 1)).await.unwrap();
    });
    assert_eq!(
        server.resolve(QUERY.into(), true).await.unwrap(),
        response(QUERY, 1)
    );
    assert_eq!(count.load(Ordering::SeqCst), 2);
    Ok(())
}

#[tokio::test]
async fn invalid_udp_answers_and_tcp_pipeline() -> Result<()> {
    let udp = UdpSocket::bind(LOCAL).await?;
    let up = config(format!("udp://{}", udp.local_addr()?));
    let server = Arc::new(Server::new(vec![up], LoadBalance::default(), 2000, 8, 0)?);
    let listener = TcpListener::bind(LOCAL).await?;
    let mut stream = dns::framed(TcpStream::connect(listener.local_addr()?).await?);
    tokio::spawn(server.tcp(listener));
    let mut second = BytesMut::from(QUERY);
    second[0] += 1;
    second[13] = b'n';
    stream.send(Bytes::from_static(QUERY)).await?;
    stream.send(second.clone().freeze()).await?;
    let mut requests = Vec::new();
    for _ in 0..2 {
        let mut buf = [0; 512];
        let (len, peer) = timeout(WAIT, udp.recv_from(&mut buf)).await??;
        requests.push((buf[..len].to_vec(), peer));
    }
    for (query, peer) in requests.iter().rev() {
        let mut wrong = BytesMut::from(response(query, 1));
        wrong[0] ^= 1;
        udp.send_to(&wrong, peer).await?;
        wrong[0] ^= 1;
        wrong[13] = b'x';
        udp.send_to(&wrong, peer).await?;
        udp.send_to(&response(query, 2), peer).await?;
    }
    let mut answers = vec![response(QUERY, 2), response(&second, 2)];
    for _ in 0..2 {
        let answer = timeout(WAIT, stream.next()).await?.unwrap()?;
        answers.remove(answers.iter().position(|a| *a == answer).unwrap());
    }
    Ok(())
}

#[tokio::test]
async fn udp_listener_and_tcp_pool() -> Result<()> {
    let tcp = TcpListener::bind(LOCAL).await?;
    let server = Arc::new(Server::new(
        vec![config(format!("tcp://{}", tcp.local_addr()?))],
        LoadBalance::default(),
        2000,
        4,
        0,
    )?);
    let socket = UdpSocket::bind(LOCAL).await?;
    let client = UdpSocket::bind(LOCAL).await?;
    client.connect(socket.local_addr()?).await?;
    tokio::spawn(server.udp(socket));
    tokio::spawn(async move {
        let mut stream = dns::framed(tcp.accept().await.unwrap().0);
        for n in [1, 40] {
            let frame = stream.next().await.unwrap().unwrap();
            stream.send(response(&frame, n)).await.unwrap();
        }
    });
    let mut buf = [0; 2048];
    client.send(QUERY).await?;
    let len = timeout(WAIT, client.recv(&mut buf)).await??;
    assert_eq!(&buf[..len], response(QUERY, 1));
    client.send(QUERY).await?;
    let len = timeout(WAIT, client.recv(&mut buf)).await??;
    let msg = Message::from_slice(&buf[..len])?;
    assert!(msg.header().tc());
    assert_eq!(len, QUERY.len());
    Ok(())
}

#[tokio::test]
async fn proxy_failure_never_dials_directly() -> Result<()> {
    let dest = UdpSocket::bind(LOCAL).await?;
    let mut up = config(format!("udp://{}", dest.local_addr()?));
    let proxy = TcpListener::bind(LOCAL).await?;
    up.socks5 = Some(Proxy {
        address: proxy.local_addr()?,
        username: None,
        password: None,
    });
    let server = Server::new(vec![up], LoadBalance::default(), 40, 1, 0)?;
    let answer = server.resolve(QUERY.into(), true).await.unwrap();
    assert_eq!(Header::for_message_slice(&answer).rcode(), Rcode::SERVFAIL);
    assert!(dest.try_recv(&mut [0; 64]).is_err());
    Ok(())
}

#[allow(deprecated)]
fn tls_pair(alpn: &[u8]) -> Result<(rustls::ServerConfig, rustls::ClientConfig)> {
    let key = rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()])?;
    let cert = key.cert.der().clone();
    let private = rustls::pki_types::PrivatePkcs8KeyDer::from(key.signing_key.serialize_der());
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut server = rustls::ServerConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(vec![cert.clone()], private.into())?;
    server.alpn_protocols = vec![alpn.to_vec()];
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert)?;
    let client = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok((server, client))
}

fn check_http<T>(req: &Request<T>) {
    assert_eq!(req.method(), "POST");
    assert_eq!(req.uri().path(), "/dns-query");
    assert_eq!(req.headers()["content-type"], "application/dns-message");
    assert_eq!(req.headers()["accept"], "application/dns-message");
}

async fn check_encrypted(addr: SocketAddr, client: rustls::ClientConfig, h3: bool) -> Result<()> {
    let (proxy, count) = proxy().await?;
    let route = Route {
        address: addr,
        proxy: Some(Arc::new(proxy)),
    };
    let uri = format!("https://{addr}/dns-query").parse()?;
    let mut query = BytesMut::from(QUERY);
    dns::set_id(&mut query, 0);
    let query = query.freeze();
    let expected = response(&query, 1);
    if h3 {
        let client = h3::H3::new(route, uri, client)?;
        for _ in 0..2 {
            assert_eq!(timeout(WAIT, client.query(query.clone())).await??, expected);
        }
    } else {
        let client = http::Https::new(route, uri, client);
        for _ in 0..2 {
            assert_eq!(timeout(WAIT, client.query(query.clone())).await??, expected);
        }
    }
    assert_eq!(count.load(Ordering::SeqCst), 1);
    Ok(())
}

#[tokio::test]
async fn https_via_socks5() -> Result<()> {
    let (server, client) = tls_pair(b"h2")?;
    let listener = TcpListener::bind(LOCAL).await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let tls = tokio_rustls::TlsAcceptor::from(Arc::new(server))
            .accept(tcp)
            .await
            .unwrap();
        let service =
            hyper::service::service_fn(|req: Request<hyper::body::Incoming>| async move {
                check_http(&req);
                let body = req.into_body().collect().await.unwrap().to_bytes();
                Ok::<_, Infallible>(
                    Response::builder()
                        .header("content-type", "application/dns-message")
                        .body(Full::new(response(&body, 1)))
                        .unwrap(),
                )
            });
        let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
            .serve_connection(TokioIo::new(tls), service)
            .await;
    });
    check_encrypted(addr, client, false).await
}

#[tokio::test]
async fn http3_via_socks5() -> Result<()> {
    let (server, client) = tls_pair(b"h3")?;
    let config = quinn::crypto::rustls::QuicServerConfig::try_from(server)?;
    let endpoint = quinn::Endpoint::server(
        quinn::ServerConfig::with_crypto(Arc::new(config)),
        LOCAL.parse()?,
    )?;
    let addr = endpoint.local_addr()?;
    tokio::spawn(async move {
        let conn = endpoint.accept().await.unwrap().await.unwrap();
        let mut h3 = ::h3::server::Connection::new(h3_quinn::Connection::new(conn))
            .await
            .unwrap();
        while let Ok(Some(incoming)) = h3.accept().await {
            let (req, mut stream) = incoming.resolve_request().await.unwrap();
            check_http(&req);
            let mut body = BytesMut::new();
            while let Some(data) = stream.recv_data().await.unwrap() {
                body.put(data);
            }
            let resp = Response::builder()
                .header("content-type", "application/dns-message")
                .body(())
                .unwrap();
            stream.send_response(resp).await.unwrap();
            stream.send_data(response(&body, 1)).await.unwrap();
            stream.finish().await.unwrap();
        }
    });
    check_encrypted(addr, client, true).await
}
