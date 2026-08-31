//! 流多路复用器

use crate::common::types::{ConnectionId, StreamId};
use crate::common::{StcError, StcResult};
use crate::l2::stream::StreamHandle;
use parking_lot::RwLock;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use tracing::{debug, info};

/// 流多路复用器
///
/// 在单个连接 ID 上管理多个逻辑流
pub struct StreamMux {
    conn_id: ConnectionId,
    streams: Arc<RwLock<HashMap<StreamId, StreamHandle>>>,
    next_stream_id: AtomicU32,
    max_streams: usize,
}

impl StreamMux {
    pub fn new(conn_id: ConnectionId, max_streams: usize) -> Self {
        Self {
            conn_id,
            streams: Arc::new(RwLock::new(HashMap::new())),
            next_stream_id: AtomicU32::new(1),
            max_streams,
        }
    }

    /// 创建新流
    pub fn open_stream(&self) -> StcResult<StreamHandle> {
        let streams = self.streams.read();
        if streams.len() >= self.max_streams {
            return Err(StcError::StreamNotFound(0)); // 复用错误
        }
        drop(streams);

        let id = self.next_stream_id.fetch_add(1, Ordering::Relaxed);
        let stream = StreamHandle::new(id);

        info!(conn_id = self.conn_id, stream_id = id, "New stream opened");
        self.streams.write().insert(id, stream.clone());
        Ok(stream)
    }

    /// 获取指定流
    pub fn get_stream(&self, stream_id: StreamId) -> Option<StreamHandle> {
        self.streams.read().get(&stream_id).cloned()
    }

    /// 注册对端发起的流
    pub fn register_stream(&self, stream_id: StreamId) -> StcResult<StreamHandle> {
        let mut streams = self.streams.write();
        if streams.contains_key(&stream_id) {
            return streams.get(&stream_id).cloned().ok_or(StcError::StreamNotFound(stream_id));
        }
        let stream = StreamHandle::new(stream_id);
        streams.insert(stream_id, stream.clone());
        Ok(stream)
    }

    /// 将数据路由到目标流
    pub fn deliver_to_stream(&self, stream_id: StreamId, data: Vec<u8>) -> StcResult<()> {
        let streams = self.streams.read();
        let stream = streams.get(&stream_id).ok_or(StcError::StreamNotFound(stream_id))?;
        let _ = stream.tx.send(data);
        Ok(())
    }

    /// 关闭指定流
    pub fn close_stream(&self, stream_id: StreamId) {
        let mut streams = self.streams.write();
        if let Some(stream) = streams.remove(&stream_id) {
            stream.close();
            debug!(stream_id, "Stream closed");
        }
    }

    /// 关闭所有流
    pub fn close_all(&self) {
        let mut streams = self.streams.write();
        for (_, stream) in streams.drain() {
            stream.close();
        }
        debug!(conn_id = self.conn_id, "All streams closed");
    }

    /// 活跃流数量
    pub fn active_count(&self) -> usize {
        self.streams.read().len()
    }
}
