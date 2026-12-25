//! An in-memory stream for the network targets. It plays back fixed bytes as the peer's answer,
//! in pieces of a fixed size, and swallows what the code under test writes. There is no socket.
//!
//! The answer starts only after the code under test has written its first bytes (the request or
//! the greeting), as a real peer would. An HTTP client that reads an answer before it sent a
//! request stops with an error, so without this wait no input would ever reach the code that
//! reads the body.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, Waker};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

pub struct Canned {
    data: Vec<u8>,
    pos: usize,
    chunk: usize,
    written: bool,
    waiting: Option<Waker>,
}

impl Canned {
    /// `chunk` is the most bytes one read returns. At least 1.
    pub fn new(data: Vec<u8>, chunk: usize) -> Self {
        Self {
            data,
            pos: 0,
            chunk: chunk.max(1),
            written: false,
            waiting: None,
        }
    }
}

impl AsyncRead for Canned {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.written {
            self.waiting = Some(cx.waker().clone());
            return Poll::Pending;
        }
        let left = &self.data[self.pos..];
        let n = left.len().min(buf.remaining()).min(self.chunk);
        buf.put_slice(&left[..n]);
        self.pos += n;
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Canned {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if !buf.is_empty() {
            self.written = true;
            if let Some(w) = self.waiting.take() {
                w.wake();
            }
        }
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

/// A runtime for one target. Built once per process, not per input.
pub fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .expect("tokio runtime")
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use super::*;
    use onion_researcher_net::client::{Limits, Method, Outcome, Request1, fetch_over};

    /// If the stream answered before the request, the client would stop with an error and no
    /// fuzz input would reach the body code. This test fails then.
    #[test]
    fn a_plain_answer_reaches_the_client_as_a_page() {
        let wire = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 5\r\n\r\nhello";
        let req = Request1 {
            method: Method::Get,
            host: "example.onion",
            port: 80,
            default_port: 80,
            path_and_query: "/",
        };
        for chunk in [1, 7, 4096] {
            let out = runtime()
                .block_on(fetch_over(Canned::new(wire.to_vec(), chunk), &req, Limits::default()))
                .expect("a plain answer is read");
            match out {
                Outcome::Page(p) => assert_eq!(p.body, b"hello", "chunk {chunk}"),
                _ => panic!("not a page"),
            }
        }
    }
}
