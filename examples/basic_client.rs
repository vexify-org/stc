//! STC 基础客户端示例
//!
//! 用法: cargo run --example basic_client

use stc_saltshaker::{stc_send, StcConfig};
use std::net::SocketAddr;
use tracing_subscriber;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // 初始化日志
    tracing_subscriber::fmt()
        .with_env_filter("stc_saltshaker=debug")
        .init();

    println!("🧂 STC SaltShaker Client 🧂");

    // 配置
    let config = StcConfig::default();

    // 连接服务器
    let server_addr: SocketAddr = "127.0.0.1:9949".parse()?;
    let conn = stc_saltshaker::l3::api::stc_connect(config, server_addr).await?;

    println!("Connected! conn_id={}", conn.conn_id);

    // 打开一个流
    let stream = conn.open_stream()?;
    println!("Opened stream {}", stream.id);

    // 发送数据
    let message = b"Bro, this is STC SaltShaker!".to_vec();
    stc_send(&conn, stream.id, message).await?;
    println!("Data sent on stream {}", stream.id);

    // 关闭
    conn.close().await?;
    println!("Connection closed.");

    Ok(())
}
