# STC SaltShaker 🧂

**S**end & **A**ccept **L**ayer **T**ransport **S**ocket - Safe Quick Security Connections

一个基于 UDP 的安全传输协议库，专注于速度与安全。核心定位是给应用层提供极简的收发接口，同时内置完整的加密、多路复用与拥塞控制逻辑。

## 特性

- **-1-RTT 极速握手**：开局直接携带会话票据，比传统 0-RTT 更进一步，几乎零额外往返即可建立连接。
- **端点指纹绑定**：基于硬件特征码生成 `EndpointFingerprint`，支持连接迁移场景下的端点身份校验。
- **内置 128-bit Salt**：每个数据包自动附加随机数，增强抗重放与抗分析能力。
- **多路复用逻辑流**：单条 UDP 连接上支持多条逻辑流并发收发。
- **分层架构**：L0（物理发送/拥塞）→ L1（握手/会话）→ L2（多路复用）→ L3（应用 API），职责清晰。

## 分层架构

| 层 | 模块 | 职责 |
| --- | --- | --- |
| L3 | `src/l3/` | 面向 APP 的极简 API：`stc_send` / `stc_accept_cb` / `stc_connect` |
| L2 | `src/l2/` | 逻辑流多路复用（`StreamMux`） |
| L1 | `src/l1/` | 握手与会话管理（`HandshakeManager`）、-1-RTT 票据恢复 |
| L0 | `src/l0/` | 物理发送、拥塞控制（`PhysicalSender`） |
| 加密 | `src/crypto/` | X25519 密钥交换 + ChaCha20-Poly1305 加密（HKDF/HMAC 派生） |
| 公共 | `src/common/` | 帧编解码、端点指纹、会话票据、配置与错误类型 |

## 快速开始

### 添加到依赖

```toml
[dependencies]
stc-saltshaker = "0.1"
tokio = { version = "1", features = ["full"] }
```

### 运行示例

仓库提供了最基本的客户端 / 服务端示例：

```bash
# 终端 1：启动服务端（监听 0.0.0.0:9949）
cargo run --example basic_server

# 终端 2：连接并发送数据
cargo run --example basic_client
```

## 使用方式

### 服务端（接受连接）

使用回调方式处理新连接，回调在独立任务中执行，不阻塞后续连接接受：

```rust
use stc_saltshaker::l3::api::{stc_accept_cb, StcConfig};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let config = StcConfig {
        bind_addr: "0.0.0.0:9949".parse()?,
        ..StcConfig::default()
    };

    stc_accept_cb(config, |conn| {
        println!("New connection from {} (conn_id={})", conn.peer_addr, conn.conn_id);
    }).await?;

    Ok(())
}
```

### 客户端（连接并发数据）

```rust
use stc_saltshaker::{stc_send, StcConfig};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let config = StcConfig::default();
    let server_addr: std::net::SocketAddr = "127.0.0.1:9949".parse()?;

    // 建立连接（内部完成握手，若带票据则走 -1-RTT）
    let conn = stc_saltshaker::l3::api::stc_connect(config, server_addr).await?;

    // 打开一条逻辑流并发送数据
    let stream = conn.open_stream()?;
    stc_send(&conn, stream.id, b"Hello, STC SaltShaker!".to_vec()).await?;

    conn.close().await?;
    Ok(())
}
```

## 配置

`StcConfig` 提供常用调优项，均有合理默认值：

| 字段 | 默认值 | 说明 |
| --- | --- | --- |
| `bind_addr` | `0.0.0.0:0` | 本地绑定地址（服务端需指定端口） |
| `max_streams` | `1024` | 单连接最大逻辑流数 |
| `handshake_timeout` | `5s` | 握手超时 |
| `ticket_lifetime` | `24h` | 会话票据有效期 |
| `idle_timeout` | `30s` | 空闲连接超时 |
| `initial_mtu` | `1400` | 初始 MTU |

## 安全说明

> ⚠️ 本项目处于早期探索阶段，用于演示协议层设计与快速试跑。**请勿用于生产环境**——端点指纹为简化实现（基于主机名 + PID + 时间戳哈希），尚未经过安全审计，密钥管理与会话回放防护仍需完善。

## 测试

```bash
cargo test
```

## License

本项目基于仓库内的 [LICENSE](LICENSE) 许可发布。