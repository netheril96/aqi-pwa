//! Server listener binding (TCP + Unix domain socket safety) and graceful shutdown signals.

use std::io;
use std::net::SocketAddr;
use std::path::PathBuf;

use thiserror::Error;
use tokio::sync::watch;

/// Timeout when probing an existing Unix domain socket for an active listener.
#[cfg(unix)]
pub const UNIX_SOCKET_PROBE_TIMEOUT: std::time::Duration = std::time::Duration::from_millis(500);

/// Errors returned while binding server listeners.
#[derive(Debug, Error)]
pub enum ServerError {
    /// Filesystem I/O failure during Unix socket preparation or binding.
    #[error("I/O error at '{}': {source}", path.display())]
    Io {
        /// Filesystem path involved in the error.
        path: PathBuf,
        /// Underlying OS I/O error.
        #[source]
        source: io::Error,
    },
    /// Target Unix socket path already exists and is not a Unix domain socket.
    #[error("refusing to bind '{}': existing path is not a Unix socket", path.display())]
    NotASocket {
        /// Existing non-socket path.
        path: PathBuf,
    },
    /// Another process is actively listening on the target Unix domain socket.
    #[error("refusing to bind '{}': Unix socket already has an active listener", path.display())]
    SocketInUse {
        /// Active Unix socket path.
        path: PathBuf,
    },
    /// Probing an existing Unix socket failed unexpectedly (refusing to unlink blindly).
    #[error("refusing to unlink '{}': socket liveness probe failed ({reason})", path.display())]
    SocketProbeFailed {
        /// Existing Unix socket path.
        path: PathBuf,
        /// Diagnostic failure reason.
        reason: String,
    },
    /// Failed to bind TCP socket address.
    #[error("failed to bind TCP address {addr}: {source}")]
    TcpBind {
        /// Target TCP socket address.
        addr: SocketAddr,
        /// Underlying OS I/O error.
        #[source]
        source: io::Error,
    },
    /// Unix domain sockets are unsupported on this target platform.
    #[error("Unix domain socket listening is only supported on Unix platforms")]
    UnsupportedPlatform,
}

/// RAII guard that removes a bound Unix domain socket on drop only if its `(dev, ino)` still matches.
#[cfg(unix)]
#[derive(Debug)]
pub struct UnixSocketGuard {
    path: PathBuf,
    dev: u64,
    ino: u64,
}

#[cfg(unix)]
impl Drop for UnixSocketGuard {
    fn drop(&mut self) {
        use std::os::unix::fs::{FileTypeExt, MetadataExt};

        if let Ok(meta) = std::fs::symlink_metadata(&self.path)
            && meta.file_type().is_socket()
            && meta.dev() == self.dev
            && meta.ino() == self.ino
        {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

/// Safely prepare, bind, and chmod a Unix domain socket, returning its listener and RAII cleanup guard.
///
/// Refuses to unlink non-socket paths (regular files, symlinks, directories) or actively listening
/// sockets. Only unlinks an existing socket when a liveness connect probe returns `ConnectionRefused`.
#[cfg(unix)]
pub async fn bind_unix_socket(
    path: &std::path::Path,
    mode: u32,
) -> Result<(tokio::net::UnixListener, UnixSocketGuard), ServerError> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};

    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent).map_err(|source| ServerError::Io {
            path: parent.to_path_buf(),
            source,
        })?;
    }

    match std::fs::symlink_metadata(path) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(source) => {
            return Err(ServerError::Io {
                path: path.to_path_buf(),
                source,
            });
        }
        Ok(meta) => {
            if !meta.file_type().is_socket() {
                return Err(ServerError::NotASocket {
                    path: path.to_path_buf(),
                });
            }
            match tokio::time::timeout(
                UNIX_SOCKET_PROBE_TIMEOUT,
                tokio::net::UnixStream::connect(path),
            )
            .await
            {
                Ok(Ok(_stream)) => {
                    return Err(ServerError::SocketInUse {
                        path: path.to_path_buf(),
                    });
                }
                Ok(Err(err)) if err.kind() == io::ErrorKind::ConnectionRefused => {
                    std::fs::remove_file(path).map_err(|source| ServerError::Io {
                        path: path.to_path_buf(),
                        source,
                    })?;
                }
                Ok(Err(err)) => {
                    return Err(ServerError::SocketProbeFailed {
                        path: path.to_path_buf(),
                        reason: err.to_string(),
                    });
                }
                Err(_) => {
                    return Err(ServerError::SocketProbeFailed {
                        path: path.to_path_buf(),
                        reason: "connect probe timed out".to_owned(),
                    });
                }
            }
        }
    }

    let listener = tokio::net::UnixListener::bind(path).map_err(|source| ServerError::Io {
        path: path.to_path_buf(),
        source,
    })?;

    let bound_meta = std::fs::symlink_metadata(path).map_err(|source| ServerError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let guard = UnixSocketGuard {
        path: path.to_path_buf(),
        dev: bound_meta.dev(),
        ino: bound_meta.ino(),
    };

    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).map_err(|source| {
        ServerError::Io {
            path: path.to_path_buf(),
            source,
        }
    })?;

    Ok((listener, guard))
}

/// Installed OS termination signal listeners ready to await graceful shutdown.
#[derive(Debug)]
pub struct ShutdownSignals {
    #[cfg(unix)]
    sigint: tokio::signal::unix::Signal,
    #[cfg(unix)]
    sigterm: tokio::signal::unix::Signal,
}

impl ShutdownSignals {
    /// Synchronously register OS termination signal handlers (`SIGINT` and Unix `SIGTERM`).
    pub fn install() -> Result<Self, io::Error> {
        #[cfg(unix)]
        {
            use tokio::signal::unix::{SignalKind, signal};
            let sigint = signal(SignalKind::interrupt())?;
            let sigterm = signal(SignalKind::terminate())?;
            Ok(Self { sigint, sigterm })
        }
        #[cfg(not(unix))]
        {
            Ok(Self {})
        }
    }

    /// Wait until any installed termination signal fires.
    pub async fn wait(self) {
        #[cfg(unix)]
        {
            let mut sigint = self.sigint;
            let mut sigterm = self.sigterm;
            tokio::select! {
                _ = sigint.recv() => {},
                _ = sigterm.recv() => {},
            }
        }
        #[cfg(not(unix))]
        {
            match tokio::signal::ctrl_c().await {
                Ok(()) => {}
                Err(err) => {
                    tracing::error!(error = %err, "failed to listen for Ctrl+C");
                    std::future::pending::<()>().await;
                }
            }
        }
    }
}

/// Wait until a `watch::Receiver<bool>` observes `true` or the sender is dropped.
pub async fn wait_for_shutdown(rx: &mut watch::Receiver<bool>) {
    loop {
        if *rx.borrow_and_update() {
            return;
        }
        if rx.changed().await.is_err() {
            return;
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use std::os::unix::fs::MetadataExt;
    use std::os::unix::net::UnixListener as StdUnixListener;

    use tempfile::TempDir;

    use super::*;

    #[tokio::test]
    async fn unix_socket_guard_does_not_unlink_replacement_inode() {
        let tmp = TempDir::new().expect("tempdir");
        let sock_path = tmp.path().join("aqi.sock");

        let (listener1, guard1) = bind_unix_socket(&sock_path, 0o660)
            .await
            .expect("bind first");
        let ino1 = std::fs::symlink_metadata(&sock_path).expect("meta1").ino();

        // Simulate external replacement at the same path with a new socket inode.
        drop(listener1);
        std::fs::remove_file(&sock_path).expect("remove first");
        let _replacement = StdUnixListener::bind(&sock_path).expect("bind replacement");
        let ino2 = std::fs::symlink_metadata(&sock_path).expect("meta2").ino();
        assert_ne!(ino1, ino2);

        // Dropping guard1 must NOT remove the replacement socket because (dev, ino) differs!
        drop(guard1);
        assert!(sock_path.exists());
        assert_eq!(
            std::fs::symlink_metadata(&sock_path)
                .expect("meta after drop")
                .ino(),
            ino2
        );
    }

    #[tokio::test]
    async fn bind_unix_socket_refuses_non_sockets_and_active_listeners() {
        let tmp = TempDir::new().expect("tempdir");

        // Regular file refused and untouched.
        let file_path = tmp.path().join("regular.sock");
        std::fs::write(&file_path, b"keep-me").expect("write");
        assert!(matches!(
            bind_unix_socket(&file_path, 0o660).await,
            Err(ServerError::NotASocket { .. })
        ));
        assert_eq!(std::fs::read(&file_path).expect("read"), b"keep-me");

        // Symlink refused and untouched.
        let link_path = tmp.path().join("link.sock");
        std::os::unix::fs::symlink(&file_path, &link_path).expect("symlink");
        assert!(matches!(
            bind_unix_socket(&link_path, 0o660).await,
            Err(ServerError::NotASocket { .. })
        ));
        assert!(
            std::fs::symlink_metadata(&link_path)
                .expect("link meta")
                .file_type()
                .is_symlink()
        );

        // Dangling symlink refused and untouched.
        let dangling_path = tmp.path().join("dangling.sock");
        std::os::unix::fs::symlink(tmp.path().join("nonexistent-target"), &dangling_path)
            .expect("dangling symlink");
        assert!(matches!(
            bind_unix_socket(&dangling_path, 0o660).await,
            Err(ServerError::NotASocket { .. })
        ));
        assert!(
            std::fs::symlink_metadata(&dangling_path)
                .expect("dangling meta")
                .file_type()
                .is_symlink()
        );

        // Directory refused and untouched.
        let dir_path = tmp.path().join("dir.sock");
        std::fs::create_dir(&dir_path).expect("mkdir");
        assert!(matches!(
            bind_unix_socket(&dir_path, 0o660).await,
            Err(ServerError::NotASocket { .. })
        ));
        assert!(
            std::fs::symlink_metadata(&dir_path)
                .expect("dir meta")
                .file_type()
                .is_dir()
        );

        // Active listener refused.
        let active_path = tmp.path().join("active.sock");
        let (_listener, _guard) = bind_unix_socket(&active_path, 0o660)
            .await
            .expect("bind active");
        assert!(matches!(
            bind_unix_socket(&active_path, 0o660).await,
            Err(ServerError::SocketInUse { .. })
        ));
    }
}
