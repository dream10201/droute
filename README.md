# droute

Rust DNS 转发器。支持 UDP、TCP、DoH 和 HTTP/3 上游，可为每个上游单独配置 SOCKS5。

## 配置

默认读取 `droute.toml`，也可通过 `droute /path/to/droute.toml` 指定。完整示例见 [droute.example.toml](droute.example.toml)。

```toml
listen = ["udp://127.0.0.1:53", "tcp://127.0.0.1:53"]
timeout_ms = 3000
max_inflight = 512
cache_max_mib = 32
load_balance = "round_robin"

[[upstream]]
url = "h3://1.1.1.1/dns-query"
socks5 = { address = "127.0.0.1:1080" }

[[upstream]]
url = "https://1.1.1.1/dns-query"
socks5 = { address = "127.0.0.1:1080" }
```

- `listen` 可只保留一种协议，也可设置多个监听地址。IPv6 地址用方括号包围。
- `timeout_ms` 为单个上游的超时时间。`max_inflight` 分别限制等待上游响应的查询数和 TCP 客户端连接数。查询达到上限时仍可命中缓存，未命中的 UDP 查询丢弃，TCP 查询返回 `SERVFAIL`。
- `cache_max_mib` 设置所有监听地址和协议共享的 DNS 缓存上限，单位为 MiB。省略或设为 `0` 时关闭。预算包含查询键、响应、每个 TTL 字段的 2 字节偏移量和每条按 256 字节估算的管理开销，不限制进程总内存。空间不足时优先淘汰最早过期的条目。
- 仅缓存有答案且未截断的成功响应，跳过带 EDNS 选项的报文。命中时返回剩余 TTL，任一资源记录到期后整条失效。
- 启用缓存后，除事务 ID 外报文完全相同的可缓存查询共享结果。并发未命中时只执行一次上游查询流程，缓存命中不触发上游轮询。
- `load_balance` 放在第一个 `[[upstream]]` 之前。`failover`（默认）始终优先第一项，`round_robin` 按查询轮询，`random` 等概率随机选择首选上游。所有监听地址和协议共享轮询顺序。
- 超时、传输失败或响应无效时按配置顺序尝试下一项，到末尾后从头继续。每个上游最多尝试一次，全部失败返回 `SERVFAIL`。有效 DNS 响应直接返回。
- 省略 `socks5` 的上游使用直连。认证字段为 `username` 和 `password`，需同时设置。UDP 和 HTTP/3 要求代理支持 UDP ASSOCIATE。
- 监听、上游和代理只接受 IP 地址。加密上游按 IP 校验证书，路径按配置原样请求。

| 上游 | 地址示例 | 默认端口 |
| --- | --- | --- |
| UDP，截断时通过同一路径重试 TCP | `udp://1.1.1.1` | 53 |
| TCP | `tcp://[2606:4700:4700::1111]` | 53 |
| DoH，HTTP/2 或 HTTP/1.1 | `https://1.1.1.1/dns-query` | 443 |
| DoH，HTTP/3 over QUIC | `h3://1.1.1.1/dns-query` | 443 |

## 容器

Linux amd64。镜像内置 [示例配置](droute.example.toml)，同时监听容器内的 UDP 和 TCP 53。自定义配置挂载到 `/droute.toml`，需允许容器用户 65532 读取。

```sh
docker run -d --name droute --read-only --cap-drop ALL \
  --sysctl net.ipv4.ip_unprivileged_port_start=53 \
  -p 127.0.0.1:53:53/udp -p 127.0.0.1:53:53/tcp \
  ghcr.io/dream10201/droute:latest
```

[GitHub Actions](https://github.com/dream10201/droute/actions/workflows/container.yml) 同时提供容器归档 `droute-linux-amd64.tar.gz`。

## 本地构建

```sh
cargo test --locked
cargo build --release --locked
```
