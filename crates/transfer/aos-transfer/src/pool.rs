//! Per-domain connection pool manager.
//!
//! Manages concurrent connections per host and globally using
//! Tokio semaphores. Each acquired permit is a RAII guard that
//! releases the semaphore slot on drop.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Result, anyhow};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

/// Configuration for the connection pool.
#[derive(Debug, Clone)]
pub struct PoolConfig {
    /// Maximum concurrent connections per host.
    pub max_connections_per_host: usize,
    /// Maximum total concurrent connections across all hosts.
    pub max_total_connections: usize,
    /// How long idle connections are kept alive.
    pub idle_timeout: Duration,
    /// Timeout for establishing new connections.
    pub connect_timeout: Duration,
}

impl Default for PoolConfig {
    fn default() -> Self {
        Self {
            max_connections_per_host: 8,
            max_total_connections: 64,
            idle_timeout: Duration::from_secs(90),
            connect_timeout: Duration::from_secs(10),
        }
    }
}

/// A RAII permit that represents an active connection slot.
///
/// When dropped, the connection slot is released back to both the
/// per-host and global semaphores.
pub struct PoolPermit {
    _host_permit: OwnedSemaphorePermit,
    _global_permit: OwnedSemaphorePermit,
}

/// Connection pool manager.
///
/// Controls concurrency by limiting the number of simultaneous
/// connections per host and globally. Uses Tokio semaphores for
/// async-friendly blocking.
pub struct ConnectionPool {
    config: PoolConfig,
    global_semaphore: Arc<Semaphore>,
    host_semaphores: Mutex<BTreeMap<String, Arc<Semaphore>>>,
}

impl ConnectionPool {
    /// Create a new connection pool with the given configuration.
    pub fn new(config: PoolConfig) -> Self {
        Self {
            global_semaphore: Arc::new(Semaphore::new(config.max_total_connections)),
            host_semaphores: Mutex::new(BTreeMap::new()),
            config,
        }
    }

    /// Acquire a permit to connect to a host.
    ///
    /// This will block (async) if the per-host or global connection
    /// limit has been reached. The returned [`PoolPermit`] releases
    /// the slot when dropped. The global permit is always acquired
    /// before the per-host permit so that all callers take locks in a
    /// consistent order.
    ///
    /// # Errors
    ///
    /// Returns an error if the global or per-host semaphore has been closed.
    pub async fn acquire(&self, host: &str) -> Result<PoolPermit> {
        // Get or create the per-host semaphore.
        let host_sem = {
            let mut sems = self
                .host_semaphores
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            sems.entry(host.to_string())
                .or_insert_with(|| Arc::new(Semaphore::new(self.config.max_connections_per_host)))
                .clone()
        };

        // Acquire both permits (global first to prevent deadlock with
        // consistent ordering).
        let global_permit = self
            .global_semaphore
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| anyhow!("global connection pool semaphore closed"))?;

        let host_permit = host_sem
            .acquire_owned()
            .await
            .map_err(|_| anyhow!("per-host connection pool semaphore closed"))?;

        Ok(PoolPermit {
            _host_permit: host_permit,
            _global_permit: global_permit,
        })
    }

    /// Get the pool configuration.
    pub fn config(&self) -> &PoolConfig {
        &self.config
    }
}

impl std::fmt::Debug for ConnectionPool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConnectionPool")
            .field("config", &self.config)
            .field(
                "available_global_permits",
                &self.global_semaphore.available_permits(),
            )
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_acquire_and_release() {
        let pool = ConnectionPool::new(PoolConfig::default());
        let max_total = pool.config().max_total_connections;

        assert_eq!(pool.global_semaphore.available_permits(), max_total);

        {
            let _permit = pool.acquire("example.com").await.expect("acquire permit");
            assert_eq!(pool.global_semaphore.available_permits(), max_total - 1);
        }

        assert_eq!(pool.global_semaphore.available_permits(), max_total);
    }

    #[tokio::test]
    async fn test_per_host_limits() {
        let config = PoolConfig {
            max_connections_per_host: 2,
            max_total_connections: 10,
            ..Default::default()
        };
        let pool = Arc::new(ConnectionPool::new(config));

        let _p1 = pool.acquire("a.com").await.expect("acquire a1");
        let _p2 = pool.acquire("a.com").await.expect("acquire a2");

        // Third acquire for same host would block. Instead, verify
        // we can acquire for a different host.
        let _p3 = pool.acquire("b.com").await.expect("acquire b1");

        assert_eq!(pool.global_semaphore.available_permits(), 7);
    }

    #[tokio::test]
    async fn test_multiple_hosts() {
        let pool = ConnectionPool::new(PoolConfig::default());
        let max_total = pool.config().max_total_connections;

        let _p1 = pool.acquire("host1.com").await.expect("acquire host1");
        let _p2 = pool.acquire("host2.com").await.expect("acquire host2");
        let _p3 = pool.acquire("host3.com").await.expect("acquire host3");

        assert_eq!(pool.global_semaphore.available_permits(), max_total - 3);
    }

    #[tokio::test]
    async fn test_closed_semaphore_returns_error() {
        let pool = ConnectionPool::new(PoolConfig::default());
        pool.global_semaphore.close();

        let err = pool
            .acquire("example.com")
            .await
            .err()
            .expect("closed semaphore must return error");
        assert!(err.to_string().contains("semaphore closed"));
    }

    #[test]
    fn test_default_config() {
        let config = PoolConfig::default();
        assert_eq!(config.max_connections_per_host, 8);
        assert_eq!(config.max_total_connections, 64);
        assert_eq!(config.idle_timeout, Duration::from_secs(90));
        assert_eq!(config.connect_timeout, Duration::from_secs(10));
    }
}
