//! SSH 连接缓存管理：按配置复用连接、空闲回收、断开清理。

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::Mutex;

use super::client::{ConnectError, Connection};
use super::config::ConnectConfig;

#[derive(Clone, Debug)]
pub struct ManagerOptions {
    pub known_hosts_path: PathBuf,
    pub operation_timeout: Duration,
    pub idle_timeout: Duration,
}

impl Default for ManagerOptions {
    fn default() -> Self {
        Self {
            known_hosts_path: super::known_hosts::default_path(),
            operation_timeout: Duration::from_secs(30),
            idle_timeout: Duration::from_secs(12 * 60 * 60),
        }
    }
}

pub struct Manager {
    opts: ManagerOptions,
    connections: Mutex<HashMap<String, Arc<Connection>>>,
}

impl Manager {
    pub fn new(opts: ManagerOptions) -> Self {
        Self {
            opts,
            connections: Mutex::new(HashMap::new()),
        }
    }

    pub fn options(&self) -> &ManagerOptions {
        &self.opts
    }

    pub fn known_hosts_path(&self) -> &PathBuf {
        &self.opts.known_hosts_path
    }

    /// 获取或建立连接。相同配置（含密码摘要）会复用现有连接。
    pub async fn connect(&self, cfg: &ConnectConfig) -> Result<Arc<Connection>, ConnectError> {
        cfg.validate().map_err(ConnectError::Message)?;
        let key = cfg.cache_key(&self.opts.known_hosts_path.to_string_lossy());

        let existing = { self.connections.lock().await.get(&key).cloned() };
        if let Some(existing) = existing {
            if existing.is_alive().await {
                existing.touch();
                return Ok(existing);
            }
            self.connections.lock().await.remove(&key);
        }

        let conn = super::client::connect(
            cfg,
            &self.opts.known_hosts_path,
            self.opts.operation_timeout,
        )
        .await?;
        self.connections.lock().await.insert(key, conn.clone());
        Ok(conn)
    }

    /// 按连接 ID 断开并移除缓存。
    pub async fn disconnect(&self, conn_id: &str) {
        let removed = {
            let mut map = self.connections.lock().await;
            let key = map
                .iter()
                .find(|(_, conn)| conn.id == conn_id)
                .map(|(key, _)| key.clone());
            key.and_then(|key| map.remove(&key))
        };
        if let Some(conn) = removed {
            conn.disconnect().await;
        }
    }

    pub async fn disconnect_all(&self) {
        let conns: Vec<_> = self
            .connections
            .lock()
            .await
            .drain()
            .map(|(_, c)| c)
            .collect();
        for conn in conns {
            conn.disconnect().await;
        }
    }

    /// 按连接参数查已缓存且仍存活的连接（用于启动台卡片状态与指标）。
    pub async fn cached(&self, cfg: &ConnectConfig) -> Option<Arc<Connection>> {
        let key = cfg.cache_key(&self.opts.known_hosts_path.to_string_lossy());
        let conn = ({
            let map = self.connections.lock().await;
            map.get(&key).cloned()
        })?;
        if conn.is_alive().await {
            conn.touch();
            Some(conn)
        } else {
            None
        }
    }

    pub async fn get(&self, conn_id: &str) -> Option<Arc<Connection>> {
        self.connections
            .lock()
            .await
            .values()
            .find(|conn| conn.id == conn_id)
            .cloned()
    }

    /// 回收已关闭或空闲超时的连接，返回回收数量。
    pub async fn reap_idle(&self) -> usize {
        let idle_timeout = self.opts.idle_timeout;
        let mut closed = Vec::new();
        {
            let mut map = self.connections.lock().await;
            map.retain(|_, conn| {
                if conn.idle_for() > idle_timeout {
                    closed.push(conn.clone());
                    false
                } else {
                    true
                }
            });
        }
        let mut count = closed.len();
        for conn in closed {
            conn.disconnect().await;
        }
        // 清理底层已经断开的连接（不额外发送断开消息）。
        let mut map = self.connections.lock().await;
        let mut dead = Vec::new();
        for (key, conn) in map.iter() {
            if conn.handle.lock().await.is_closed() {
                dead.push(key.clone());
            }
        }
        for key in dead {
            map.remove(&key);
            count += 1;
        }
        count
    }
}

impl Connection {
    pub async fn is_alive(&self) -> bool {
        !self.handle.lock().await.is_closed()
    }
}
