//! 会话票据缓存（支持 -1-RTT 恢复）

use crate::common::types::{ConnectionId, EndpointFingerprint, SessionTicket};
use parking_lot::RwLock;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

/// 会话票据缓存
///
/// 线程安全的票据存储，支持过期清理
#[derive(Clone, Debug)]
pub struct SessionCache {
    inner: Arc<RwLock<SessionCacheInner>>,
    ticket_lifetime: Duration,
}

#[derive(Debug)]
struct SessionCacheInner {
    /// server_name -> tickets
    tickets: HashMap<String, Vec<SessionTicket>>,
    /// conn_id -> ticket (快速查找)
    by_conn_id: HashMap<ConnectionId, SessionTicket>,
}

impl SessionCache {
    pub fn new(lifetime: Duration) -> Self {
        Self {
            inner: Arc::new(RwLock::new(SessionCacheInner {
                tickets: HashMap::new(),
                by_conn_id: HashMap::new(),
            })),
            ticket_lifetime: lifetime,
        }
    }

    /// 存储新票据
    pub fn store(&self, server_name: &str, ticket: SessionTicket) {
        let mut inner = self.inner.write();
        inner.by_conn_id.insert(ticket.conn_id, ticket.clone());
        inner
            .tickets
            .entry(server_name.to_string())
            .or_default()
            .push(ticket);
    }

    /// 获取指定 server 的最新有效票据
    pub fn get(&self, server_name: &str) -> Option<SessionTicket> {
        let inner = self.inner.read();
        inner
            .tickets
            .get(server_name)?
            .iter()
            .filter(|t| !t.is_expired())
            .last()
            .cloned()
    }

    /// 通过连接 ID 查找票据
    pub fn get_by_conn_id(&self, conn_id: ConnectionId) -> Option<SessionTicket> {
        let inner = self.inner.read();
        inner.by_conn_id.get(&conn_id).filter(|t| !t.is_expired()).cloned()
    }

    /// 清理过期票据
    pub fn cleanup(&self) {
        let mut inner = self.inner.write();
        for tickets in inner.tickets.values_mut() {
            tickets.retain(|t| !t.is_expired());
        }
        inner.by_conn_id.retain(|_, t| !t.is_expired());
    }

    /// 获取票据数量
    pub fn len(&self) -> usize {
        let inner = self.inner.read();
        inner.by_conn_id.len()
    }
}
