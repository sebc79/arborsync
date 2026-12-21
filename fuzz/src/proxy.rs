use std::io::{self, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::os::fd::AsRawFd;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use crate::types::HarnessError;

/// Per-slave TCP forwarding proxy supporting live connection drop/refusal
/// (`NetDrop`) and transparent upstream re-targeting after `KillMaster` or
/// `IndexReset(Master)`.
pub(crate) struct TcpProxy {
    local_addr: SocketAddr,
    state: Arc<ProxyState>,
    accept_thread: Option<JoinHandle<()>>,
}

struct ProxyState {
    upstream: Mutex<Option<SocketAddr>>,
    dropping: AtomicBool,
    shutdown: AtomicBool,
    active: Mutex<Vec<TcpStream>>,
}

impl ProxyState {
    fn drop_all_active(&self) {
        let streams: Vec<TcpStream> = {
            let mut guard = self.active.lock().unwrap_or_else(|e| e.into_inner());
            std::mem::take(&mut *guard)
        };
        for stream in streams {
            reset_stream(&stream);
        }
    }

    fn register(&self, a: &TcpStream, b: &TcpStream) {
        let mut guard = self.active.lock().unwrap_or_else(|e| e.into_inner());
        if let Ok(c) = a.try_clone() {
            guard.push(c);
        }
        if let Ok(c) = b.try_clone() {
            guard.push(c);
        }
    }

    fn prune_closed(&self) {
        // Keep the active list bounded by dropping streams whose peer already disconnected.
        let mut guard = self.active.lock().unwrap_or_else(|e| e.into_inner());
        if guard.len() > 16 {
            guard.retain(|s| s.peer_addr().is_ok());
        }
    }
}

impl TcpProxy {
    pub(crate) fn start(upstream: Option<SocketAddr>) -> Result<Self, HarnessError> {
        let listener = TcpListener::bind("127.0.0.1:0")
            .map_err(|err| HarnessError::Io(format!("tcp proxy bind: {err}")))?;
        let local_addr = listener
            .local_addr()
            .map_err(|err| HarnessError::Io(format!("tcp proxy local_addr: {err}")))?;
        listener
            .set_nonblocking(true)
            .map_err(|err| HarnessError::Io(format!("tcp proxy nonblocking: {err}")))?;

        let state = Arc::new(ProxyState {
            upstream: Mutex::new(upstream),
            dropping: AtomicBool::new(false),
            shutdown: AtomicBool::new(false),
            active: Mutex::new(Vec::new()),
        });

        let thread_state = Arc::clone(&state);
        let accept_thread = thread::spawn(move || accept_loop(listener, thread_state));

        Ok(Self {
            local_addr,
            state,
            accept_thread: Some(accept_thread),
        })
    }

    pub(crate) fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub(crate) fn set_upstream(&self, addr: Option<SocketAddr>) {
        let changed = {
            let mut guard = self.state.upstream.lock().unwrap_or_else(|e| e.into_inner());
            let prev = *guard;
            *guard = addr;
            prev != addr
        };
        if changed || addr.is_none() {
            self.state.drop_all_active();
        }
    }

    pub(crate) fn set_dropping(&self, dropping: bool) {
        self.state.dropping.store(dropping, Ordering::SeqCst);
        if dropping {
            self.state.drop_all_active();
        }
    }
}

impl Drop for TcpProxy {
    fn drop(&mut self) {
        self.state.shutdown.store(true, Ordering::SeqCst);
        self.state.drop_all_active();
        if let Some(handle) = self.accept_thread.take() {
            let _ = handle.join();
        }
    }
}

fn accept_loop(listener: TcpListener, state: Arc<ProxyState>) {
    while !state.shutdown.load(Ordering::SeqCst) {
        match listener.accept() {
            Ok((client, _)) => {
                if state.shutdown.load(Ordering::SeqCst) || state.dropping.load(Ordering::SeqCst) {
                    reset_stream(&client);
                    continue;
                }
                let upstream = *state.upstream.lock().unwrap_or_else(|e| e.into_inner());
                let Some(target) = upstream else {
                    reset_stream(&client);
                    continue;
                };
                let _ = client.set_nonblocking(false);
                let _ = client.set_nodelay(true);
                let st = Arc::clone(&state);
                thread::spawn(move || bridge_connection(client, target, st));
            }
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(10));
            }
            Err(_) => {
                if state.shutdown.load(Ordering::SeqCst) {
                    break;
                }
                thread::sleep(Duration::from_millis(25));
            }
        }
    }
}

fn bridge_connection(client: TcpStream, target: SocketAddr, state: Arc<ProxyState>) {
    let Ok(server) = TcpStream::connect_timeout(&target, Duration::from_secs(5)) else {
        reset_stream(&client);
        return;
    };
    let _ = server.set_nodelay(true);
    if state.dropping.load(Ordering::SeqCst) || state.shutdown.load(Ordering::SeqCst) {
        reset_stream(&client);
        reset_stream(&server);
        return;
    }
    state.prune_closed();
    state.register(&client, &server);

    let (Ok(c_read), Ok(s_write)) = (client.try_clone(), server.try_clone()) else {
        reset_stream(&client);
        reset_stream(&server);
        return;
    };
    let (Ok(s_read), Ok(c_write)) = (server.try_clone(), client.try_clone()) else {
        reset_stream(&client);
        reset_stream(&server);
        return;
    };

    let t1 = thread::spawn(move || pump(c_read, s_write));
    let t2 = thread::spawn(move || pump(s_read, c_write));
    let _ = t1.join();
    let _ = t2.join();
    let _ = client.shutdown(Shutdown::Both);
    let _ = server.shutdown(Shutdown::Both);
}

fn pump(mut src: TcpStream, mut dst: TcpStream) {
    let mut buf = [0u8; 16 * 1024];
    loop {
        match src.read(&mut buf) {
            Ok(0) => {
                let _ = dst.shutdown(Shutdown::Write);
                break;
            }
            Ok(n) => {
                if dst.write_all(&buf[..n]).is_err() {
                    let _ = src.shutdown(Shutdown::Both);
                    let _ = dst.shutdown(Shutdown::Both);
                    break;
                }
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => {
                let _ = src.shutdown(Shutdown::Both);
                let _ = dst.shutdown(Shutdown::Both);
                break;
            }
        }
    }
}

fn reset_stream(stream: &TcpStream) {
    // Force an immediate TCP RST so peers detect the dropped link without waiting for FIN/keepalive.
    let linger = libc::linger {
        l_onoff: 1,
        l_linger: 0,
    };
    unsafe {
        libc::setsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_LINGER,
            (&linger as *const libc::linger).cast(),
            std::mem::size_of::<libc::linger>() as libc::socklen_t,
        );
    }
    let _ = stream.shutdown(Shutdown::Both);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proxy_forwards_drops_active_refuses_new_and_resumes() {
        let echo_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let echo_addr = echo_listener.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_t = Arc::clone(&stop);
        echo_listener.set_nonblocking(true).unwrap();
        let echo_thread = thread::spawn(move || {
            while !stop_t.load(Ordering::SeqCst) {
                if let Ok((mut s, _)) = echo_listener.accept() {
                    let _ = s.set_nonblocking(false);
                    thread::spawn(move || {
                        let mut b = [0u8; 64];
                        while let Ok(n) = s.read(&mut b) {
                            if n == 0 || s.write_all(&b[..n]).is_err() {
                                break;
                            }
                        }
                    });
                } else {
                    thread::sleep(Duration::from_millis(10));
                }
            }
        });

        let proxy = TcpProxy::start(Some(echo_addr)).unwrap();
        let mut conn = TcpStream::connect(proxy.local_addr()).unwrap();
        conn.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        conn.write_all(b"ping").unwrap();
        let mut out = [0u8; 4];
        conn.read_exact(&mut out).unwrap();
        assert_eq!(&out, b"ping");

        // Dropping closes active connections and refuses new ones.
        proxy.set_dropping(true);
        let mut probe = [0u8; 4];
        let active_res = conn.read(&mut probe);
        assert!(
            matches!(active_res, Ok(0) | Err(_)),
            "active connection must close on drop, got {active_res:?}"
        );

        let refused = TcpStream::connect(proxy.local_addr()).and_then(|mut s| {
            s.set_read_timeout(Some(Duration::from_secs(2)))?;
            let _ = s.write_all(b"hi");
            let mut b = [0u8; 2];
            s.read_exact(&mut b)
        });
        assert!(refused.is_err(), "new connection must fail while dropping");

        // Resuming restores forwarding cleanly.
        proxy.set_dropping(false);
        let mut conn2 = TcpStream::connect(proxy.local_addr()).unwrap();
        conn2.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        conn2.write_all(b"pong").unwrap();
        conn2.read_exact(&mut out).unwrap();
        assert_eq!(&out, b"pong");

        drop(proxy);
        stop.store(true, Ordering::SeqCst);
        let _ = echo_thread.join();
    }
}
