//! A line-oriented client connection that can start plain and switch to TLS.

use crate::secret::Redactor;
use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::sync::Arc;

const MAX_LINE: usize = 64 * 1024;

enum Stream {
    Plain(TcpStream),
    Tls(Box<rustls::StreamOwned<rustls::ClientConnection, TcpStream>>),
    Gone,
}

/// Why a TLS handshake failed.
pub(crate) enum TlsFailure {
    Rustls(rustls::Error),
    Io(io::Error),
}

pub(crate) struct Conn {
    stream: Stream,
    buf: Vec<u8>,
    /// Redacted transcript, `C: ...` / `S: ...`.
    pub transcript: Vec<String>,
    pub redactor: Redactor,
    /// SMTP mode: refuse to ever write DATA/BDAT.
    pub smtp_guard: bool,
}

impl Conn {
    pub fn plain(tcp: TcpStream, redactor: Redactor) -> Self {
        Self {
            stream: Stream::Plain(tcp),
            buf: Vec::new(),
            transcript: Vec::new(),
            redactor,
            smtp_guard: false,
        }
    }

    /// True if the server already sent bytes we have not consumed. Before a
    /// STARTTLS handshake this means a command-injection attempt.
    pub fn has_buffered(&self) -> bool {
        !self.buf.is_empty()
    }

    /// Upgrade to TLS and finish the handshake.
    pub fn start_tls(
        &mut self,
        cfg: Arc<rustls::ClientConfig>,
        name: rustls::pki_types::ServerName<'static>,
    ) -> Result<(), TlsFailure> {
        let Stream::Plain(mut tcp) = std::mem::replace(&mut self.stream, Stream::Gone) else {
            return Err(TlsFailure::Io(io::Error::other("already using TLS")));
        };
        let mut conn = rustls::ClientConnection::new(cfg, name).map_err(TlsFailure::Rustls)?;
        while conn.is_handshaking() {
            match conn.complete_io(&mut tcp) {
                Ok(_) => {}
                Err(e) => {
                    // rustls reports certificate problems as InvalidData
                    // wrapping its own error.
                    if let Some(inner) = e.get_ref().and_then(|i| i.downcast_ref::<rustls::Error>())
                    {
                        return Err(TlsFailure::Rustls(inner.clone()));
                    }
                    return Err(TlsFailure::Io(e));
                }
            }
        }
        self.stream = Stream::Tls(Box::new(rustls::StreamOwned::new(conn, tcp)));
        Ok(())
    }

    fn read_some(&mut self) -> io::Result<usize> {
        let mut tmp = [0u8; 4096];
        let n = match &mut self.stream {
            Stream::Plain(s) => s.read(&mut tmp)?,
            Stream::Tls(s) => match s.read(&mut tmp) {
                Ok(n) => n,
                // A peer that closes without close_notify: treat as EOF.
                Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => 0,
                Err(e) => return Err(e),
            },
            Stream::Gone => return Err(io::Error::other("connection closed")),
        };
        self.buf.extend_from_slice(&tmp[..n]);
        Ok(n)
    }

    /// Read one line without its CRLF.
    pub fn read_line(&mut self) -> io::Result<String> {
        loop {
            if let Some(pos) = self.buf.windows(2).position(|w| w == b"\r\n") {
                let line: Vec<u8> = self.buf.drain(..pos + 2).take(pos).collect();
                let s = String::from_utf8_lossy(&line).into_owned();
                let shown = self.redactor.redact(&s);
                self.transcript.push(format!("S: {shown}"));
                return Ok(s);
            }
            if self.buf.len() > MAX_LINE {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "line too long"));
            }
            if self.read_some()? == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "the server closed the connection",
                ));
            }
        }
    }

    /// Write one line (CRLF added). `shown` replaces the line in the
    /// transcript (for authentication lines).
    pub fn write_line(&mut self, line: &str, shown: Option<&str>) -> io::Result<()> {
        if self.smtp_guard {
            let verb = line
                .split_whitespace()
                .next()
                .unwrap_or("")
                .to_ascii_uppercase();
            if verb == "DATA" || verb == "BDAT" {
                return Err(io::Error::other(
                    "refusing to send message data from a probe",
                ));
            }
        }
        if line.contains('\r') || line.contains('\n') {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "line break inside a command",
            ));
        }
        let entry = match shown {
            Some(s) => format!("C: {s}"),
            None => format!("C: {}", self.redactor.redact(line)),
        };
        self.transcript.push(entry);
        let mut data = line.as_bytes().to_vec();
        data.extend_from_slice(b"\r\n");
        match &mut self.stream {
            Stream::Plain(s) => {
                s.write_all(&data)?;
                s.flush()
            }
            Stream::Tls(s) => {
                s.write_all(&data)?;
                s.flush()
            }
            Stream::Gone => Err(io::Error::other("connection closed")),
        }
    }

    /// Best-effort TLS close_notify.
    pub fn close(&mut self) {
        if let Stream::Tls(s) = &mut self.stream {
            s.conn.send_close_notify();
            let _ = s.conn.complete_io(&mut s.sock);
        }
        self.stream = Stream::Gone;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn smtp_guard_refuses_data_and_bdat() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let c = TcpStream::connect(l.local_addr().unwrap()).unwrap();
        let (mut srv, _) = l.accept().unwrap();
        let mut conn = Conn::plain(c, Redactor::new());
        conn.smtp_guard = true;
        for bad in ["DATA", "data", "BDAT 10 LAST", "  DATA"] {
            assert!(conn.write_line(bad, None).is_err(), "{bad}");
        }
        assert!(
            conn.write_line("RSET\r\nDATA", None).is_err(),
            "no smuggled line breaks"
        );
        conn.write_line("NOOP", None).unwrap();
        drop(conn);
        let mut got = String::new();
        srv.read_to_string(&mut got).unwrap();
        assert_eq!(
            got, "NOOP\r\n",
            "only the harmless command reached the server"
        );
    }
}
