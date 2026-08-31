//! STC 基础服务端示例
//!
//! 用法: cargo run --example basic_server

use stc_saltshaker::l3::api::{stc_accept_cb, StcConfig};
use tracing_subscriber;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter("stc_saltshaker=debug")
        .init();

    println!("🧂 STC SaltShaker Server 🧂");

    let config = StcConfig {
        bind_addr: "0.0.0.0:9949".parse()?,
        ..StcConfig::default()
    };

    // 启动接受循环
    stc_accept_cb(config, |conn| {
        println!("New connection from {} (conn_id={})", conn.peer_addr, conn.conn_id);
    }).await?;

    Ok(())
}
