//! The places where a session passes through code of ours and not through the `rmcp` handler:
//! the lines read from stdin, and the messages between the transport and the service. Plan 17,
//! controls MCP-10 and MCP-11.
//!
//! * [`LineGuard`] reads lines. It turns a list request whose `cursor` is not a string into one
//!   with an empty string cursor. `rmcp` drops such a value without a word, and the list handlers
//!   refuse every cursor, so the request is then an invalid-params error. The JSON Schema of
//!   `PaginatedRequestParams` says `cursor` is a string (so `null` is invalid too). It also
//!   writes every JSON line again from the value it read, so a repeated key cannot show one
//!   value to the guard and another to `rmcp`. It drops two things `rmcp` must not see: a
//!   `null` in an optional field of `tools/call` (`rmcp` refuses it, this server reads it as
//!   left out) and the progress token (the server sends no progress, and `rmcp` keeps state for
//!   it). The transport is built with [`MAX_LINE_BYTES`] as its line limit.
//! * [`FixedErrors`] fixes three error texts that `rmcp` writes itself: the echo of the version
//!   of the client in `-32022` is cut to 32 characters of digits and dashes, every `-32601` has
//!   one fixed message and no data, so a method name never comes back, and a `tools/call` of
//!   the wrong shape is [`BAD_TOOL_CALL`] with no data, so no value comes back. It also drops
//!   the error `rmcp` makes up for a reply over the line limit, so such a line is ignored.

use std::collections::VecDeque;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use rmcp::RoleServer;
use rmcp::model::{ClientJsonRpcMessage, ErrorCode, JsonRpcMessage, ServerJsonRpcMessage};
use rmcp::transport::Transport;
use serde_json::Value;
use tokio::io::{AsyncRead, ReadBuf};

/// The only text of a `-32601` answer.
pub const METHOD_NOT_FOUND: &str = "method not found";
/// The text of a `tools/call` that has the wrong shape.
pub const BAD_TOOL_CALL: &str = "a tool call takes a name and an arguments object";
/// The text `rmcp` gives that error, with the parser text (which repeats values) in `data`.
const RMCP_BAD_TOOL_CALL: &str = "invalid parameters for tools/call";
/// The `data` keys of the error `rmcp` puts in place of a reply over the line limit: a random
/// number of the process (its value cannot be read from outside `rmcp`) and the limit.
const RMCP_OVERSIZED_MARKER: &str = "io.modelcontextprotocol/oversizedMessage";
const RMCP_OVERSIZED_LIMIT: &str = "maxLineLength";
/// The members of the `tools/call` params that may be left out. `null` means left out.
const OPTIONAL_CALL_PARAMS: [&str; 3] = ["arguments", "inputResponses", "requestState"];
/// `rmcp` skips one of these at the start of a line, so the guard does too.
const UTF8_BOM: &[u8] = b"\xef\xbb\xbf";
/// The most characters of the version string of the client that an unsupported-version error
/// repeats.
pub const MAX_REQUESTED: usize = 32;

/// The list methods whose handlers refuse every cursor.
const LIST_METHODS: [&str; 4] = [
    "tools/list",
    "prompts/list",
    "resources/list",
    "resources/templates/list",
];

/// The most bytes of one line, its newline (and a carriage return before it) included. The
/// largest legal request is under 3 KiB (a URL is at most 512 bytes), so 256 KiB leaves room
/// for anything a client may add. The limit is the one of the transport: a longer line is dropped without being read into memory, the
/// session goes on, and the client gets `-32600` with the fixed text `Invalid request` when the
/// start of the line shows its id. Parsing a line of 15 MiB with many small values took over a
/// gigabyte of memory, and the container has 512 MiB.
pub const MAX_LINE_BYTES: usize = 256 * 1024;

/// What one line becomes. A line that is not JSON comes back byte for byte. A JSON line is
/// written again from the value that was read, so the guard and `rmcp` read the same value even
/// when the line repeats a key (the last one wins, as in `serde_json`). A list request whose
/// `cursor` is not a string gets an empty cursor on the way. A `null` optional member of a
/// `tools/call` and any progress token are left out.
fn guard_line(line: &[u8]) -> Vec<u8> {
    let body = line.strip_suffix(b"\n").unwrap_or(line);
    let body = body.strip_suffix(b"\r").unwrap_or(body);
    let body = body.strip_prefix(UTF8_BOM).unwrap_or(body);
    let Ok(mut v) = serde_json::from_slice::<Value>(body) else {
        return line.to_vec();
    };
    let listed = v
        .get("method")
        .and_then(Value::as_str)
        .is_some_and(|m| LIST_METHODS.contains(&m));
    if listed
        && let Some(cursor) = v
            .get_mut("params")
            .and_then(Value::as_object_mut)
            .and_then(|p| p.get_mut("cursor"))
            .filter(|c| !c.is_string())
    {
        *cursor = Value::String(String::new());
    }
    let call = v.get("method").and_then(Value::as_str) == Some("tools/call");
    if let Some(params) = v.get_mut("params").and_then(Value::as_object_mut) {
        if call {
            params.retain(|k, m| !(m.is_null() && OPTIONAL_CALL_PARAMS.contains(&k.as_str())));
        }
        if let Some(meta) = params.get_mut("_meta").and_then(Value::as_object_mut) {
            meta.remove("progressToken");
        }
    }
    match serde_json::to_vec(&v) {
        Ok(mut out) => {
            // The line had no newline only at the end of the input.
            if line.ends_with(b"\n") {
                out.push(b'\n');
            }
            out
        }
        Err(_) => line.to_vec(),
    }
}

/// Reads lines of `R` and passes each through [`guard_line`]. A line longer than [`MAX_LINE_BYTES`]
/// is passed on unread, and the transport drops it.
pub struct LineGuard<R> {
    inner: R,
    partial: Vec<u8>,
    ready: VecDeque<u8>,
    oversized: bool,
    eof: bool,
}

impl<R> LineGuard<R> {
    pub fn new(inner: R) -> Self {
        Self {
            inner,
            partial: Vec::new(),
            ready: VecDeque::new(),
            oversized: false,
            eof: false,
        }
    }

    fn take(&mut self, bytes: &[u8]) {
        for &b in bytes {
            if self.oversized {
                self.ready.push_back(b);
                self.oversized = b != b'\n';
                continue;
            }
            self.partial.push(b);
            // The line end counts, so a line over the limit is passed on as it came, and the
            // transport (which counts the same way) drops it.
            if self.partial.len() > MAX_LINE_BYTES {
                self.oversized = b != b'\n';
                self.ready.extend(std::mem::take(&mut self.partial));
            } else if b == b'\n' {
                let line = std::mem::take(&mut self.partial);
                self.ready.extend(guard_line(&line));
            }
        }
    }
}

impl<R: AsyncRead + Unpin> AsyncRead for LineGuard<R> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        loop {
            if !this.ready.is_empty() {
                let n = buf.remaining().min(this.ready.len());
                let chunk: Vec<u8> = this.ready.drain(..n).collect();
                buf.put_slice(&chunk);
                return Poll::Ready(Ok(()));
            }
            if this.eof {
                return Poll::Ready(Ok(()));
            }
            let mut raw = [0u8; 8192];
            let mut read = ReadBuf::new(&mut raw);
            match Pin::new(&mut this.inner).poll_read(cx, &mut read) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {}
            }
            let got = read.filled().to_vec();
            if got.is_empty() {
                // The last line may have no newline.
                this.eof = true;
                let line = std::mem::take(&mut this.partial);
                this.ready.extend(guard_line(&line));
            } else {
                this.take(&got);
            }
        }
    }
}

/// The digits and dashes of `sent`, at most [`MAX_REQUESTED`] of them.
fn cap_requested(sent: &str) -> String {
    sent.chars()
        .filter(|c| c.is_ascii_digit() || *c == '-')
        .take(MAX_REQUESTED)
        .collect()
}

/// Applies the fixed error texts to one message that is about to be written.
fn fix_message(item: &mut ServerJsonRpcMessage) {
    let JsonRpcMessage::Error(e) = item else {
        return;
    };
    if e.error.code == ErrorCode::METHOD_NOT_FOUND {
        e.error.message = METHOD_NOT_FOUND.into();
        e.error.data = None;
    } else if e.error.code == ErrorCode::INVALID_PARAMS && e.error.message == RMCP_BAD_TOOL_CALL {
        e.error.message = BAD_TOOL_CALL.into();
        e.error.data = None;
    } else if e.error.code == ErrorCode::UNSUPPORTED_PROTOCOL_VERSION
        && let Some(requested) = e.error.data.as_mut().and_then(|d| d.get_mut("requested"))
    {
        let sent = requested.as_str().unwrap_or_default().to_owned();
        *requested = Value::String(cap_requested(&sent));
    }
}

/// The text of that error, as `rmcp` builds it for our limit.
fn oversized_reply_text() -> String {
    format!(
        "Incoming response exceeded the maximum line length ({MAX_LINE_BYTES} bytes); \
         raise it with AsyncRwTransport::with_max_line_length \
         (or TokioChildProcessBuilder::max_line_length for a child process)"
    )
}

/// True for the error `rmcp` hands to the service in place of a reply over the line limit. A
/// line over the limit that is not a request is ignored: before `initialize` this error would
/// end the session. Every part must be as `rmcp` builds it, so that any other error reply of a
/// client is read. A client that sends this exact shape is ignored too.
fn is_oversized_reply(item: &ClientJsonRpcMessage) -> bool {
    let JsonRpcMessage::Error(e) = item else {
        return false;
    };
    let Some(data) = e.error.data.as_ref().and_then(Value::as_object) else {
        return false;
    };
    e.id.is_some()
        && e.error.code == ErrorCode::INTERNAL_ERROR
        && e.error.message == oversized_reply_text()
        && data.len() == 2
        && data.get(RMCP_OVERSIZED_MARKER).is_some_and(Value::is_u64)
        && data.get(RMCP_OVERSIZED_LIMIT).and_then(Value::as_u64) == Some(MAX_LINE_BYTES as u64)
}

/// A transport that writes through [`fix_message`] and reads past [`is_oversized_reply`].
pub struct FixedErrors<T>(pub T);

impl<T: Transport<RoleServer>> Transport<RoleServer> for FixedErrors<T> {
    type Error = T::Error;

    fn send(
        &mut self,
        mut item: ServerJsonRpcMessage,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send + 'static {
        fix_message(&mut item);
        self.0.send(item)
    }

    async fn receive(&mut self) -> Option<ClientJsonRpcMessage> {
        // Cancel safe: the only message lost between two reads is one to drop.
        loop {
            let item = self.0.receive().await?;
            if !is_oversized_reply(&item) {
                return Some(item);
            }
        }
    }

    fn close(&mut self) -> impl Future<Output = Result<(), Self::Error>> + Send {
        self.0.close()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use tokio::io::AsyncReadExt;

    fn run<F: Future>(f: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap()
            .block_on(f)
    }

    /// The text that comes out of a guard fed with `input`.
    fn through(input: &[u8]) -> Vec<u8> {
        run(async {
            let mut out = Vec::new();
            LineGuard::new(input).read_to_end(&mut out).await.unwrap();
            out
        })
    }

    fn line(v: &Value) -> Vec<u8> {
        let mut b = serde_json::to_vec(v).unwrap();
        b.push(b'\n');
        b
    }

    #[test]
    fn a_list_request_with_a_cursor_that_is_not_a_string_gets_an_empty_cursor() {
        for method in LIST_METHODS {
            for cursor in [
                json!(5),
                json!(true),
                json!(["x"]),
                json!({"a": 1}),
                json!(null),
            ] {
                let sent = line(
                    &json!({"jsonrpc":"2.0","id":1,"method":method,"params":{"cursor":cursor}}),
                );
                let got: Value = serde_json::from_slice(&through(&sent)).unwrap();
                assert_eq!(got["params"]["cursor"], "", "{method} {cursor}");
                assert_eq!(got["method"], method);
                assert_eq!(got["id"], 1);
            }
        }
    }

    #[test]
    fn a_null_optional_member_of_a_call_and_a_progress_token_are_left_out() {
        let sent = line(
            &json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{
            "name":"onion_status","arguments":null,"inputResponses":null,"requestState":null,
            "_meta":{"progressToken":"t","k":1}}}),
        );
        let want = json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{
            "name":"onion_status","_meta":{"k":1}}});
        let mut with_bom = UTF8_BOM.to_vec();
        with_bom.extend(&sent);
        for input in [sent, with_bom] {
            let got: Value = serde_json::from_slice(&through(&input)).unwrap();
            assert_eq!(got, want);
        }
        let token = line(&json!({"id":1,"method":"ping","params":{"_meta":{"progressToken":7}}}));
        let got: Value = serde_json::from_slice(&through(&token)).unwrap();
        assert_eq!(got["params"], json!({"_meta":{}}));
    }

    /// Known-false: a `null` that is not an optional member of a call stays.
    #[test]
    fn other_nulls_stay() {
        for v in [
            json!({"id":1,"method":"tools/call","params":{"name":null,"arguments":{"url":null}}}),
            json!({"id":1,"method":"prompts/get","params":{"arguments":null}}),
            json!({"id":1,"method":"tools/call","params":null}),
            json!({"id":1,"result":{"arguments":null,"_meta":{"progressToken":1}}}),
        ] {
            let got: Value = serde_json::from_slice(&through(&line(&v))).unwrap();
            assert_eq!(got, v);
        }
    }

    /// Known-false inputs. Text that is not JSON comes out byte for byte. JSON that is not a list
    /// request with a bad cursor comes out as the same value.
    #[test]
    fn everything_else_passes_unchanged() {
        let json_cases: Vec<Vec<u8>> = vec![
            line(&json!({"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"cursor":"abc"}})),
            line(&json!({"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}})),
            line(&json!({"jsonrpc":"2.0","id":1,"method":"tools/list"})),
            line(&json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"cursor":5}})),
            line(&json!({"jsonrpc":"2.0","id":1,"method":"tools/list","params":[5]})),
            line(&json!({"jsonrpc":"2.0","id":1,"method":["tools/list"],"params":{"cursor":5}})),
            line(&json!({"jsonrpc":"2.0","id":1,"result":{"cursor":5}})),
            line(
                &json!({"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"x":{"cursor":5}}}),
            ),
            b"[1,2]\n".to_vec(),
        ];
        for c in json_cases {
            let got = through(&c);
            let a: Value = serde_json::from_slice(&got).unwrap();
            let b: Value = serde_json::from_slice(&c).unwrap();
            assert_eq!(a, b, "{}", String::from_utf8_lossy(&c));
        }
        let text_cases: Vec<&[u8]> = vec![
            b"not json\n",
            b"\n",
            b"{\"method\":\"tools/list\",\"params\":{\"cursor\":5}",
            b"\xff\xfe\n",
        ];
        for c in text_cases {
            assert_eq!(through(c), c, "{}", String::from_utf8_lossy(c));
        }
    }

    /// The guard and `rmcp` must read one value. A line is written again from the last value of
    /// each key, so a repeated key is never read two ways.
    #[test]
    fn a_repeated_key_is_written_once_with_the_value_the_guard_judged() {
        let rows: [(&str, &str, &str); 5] = [
            (
                r#"{"id":1,"method":"tools/list","params":{"cursor":5,"cursor":"a"}}"#,
                "cursor",
                "a",
            ),
            (
                r#"{"id":1,"method":"tools/list","params":{"cursor":"a","cursor":5}}"#,
                "cursor",
                "",
            ),
            (
                r#"{"id":1,"method":"tools/list","params":{"cursor":null,"cursor":7,"cursor":true}}"#,
                "cursor",
                "",
            ),
            (
                r#"{"id":1,"method":"ping","method":"tools/list","params":{"cursor":5}}"#,
                "cursor",
                "",
            ),
            (
                r#"{"id":1,"method":"tools/list","method":"ping","params":{"cursor":5}}"#,
                "method",
                "ping",
            ),
        ];
        for (input, key, want) in rows {
            let got = String::from_utf8(through(format!("{input}\n").as_bytes())).unwrap();
            assert_eq!(got.matches(&format!("\"{key}\"")).count(), 1, "{got}");
            let v: Value = serde_json::from_str(&got).unwrap();
            let found = if key == "cursor" {
                &v["params"]["cursor"]
            } else {
                &v["method"]
            };
            assert_eq!(found, want, "{input}");
        }
    }

    #[test]
    fn many_lines_a_missing_final_newline_and_crlf_are_read_whole() {
        let mut input = Vec::new();
        input.extend(line(
            &json!({"id":1,"method":"tools/list","params":{"cursor":1}}),
        ));
        input.extend(b"{\"id\":2,\"method\":\"ping\"}\r\n");
        input.extend(b"{\"id\":3,\"method\":\"prompts/list\",\"params\":{\"cursor\":null}}");
        let got = through(&input);
        let lines: Vec<Value> = got
            .split(|b| *b == b'\n')
            .filter(|l| !l.is_empty())
            .map(|l| serde_json::from_slice(l.strip_suffix(b"\r").unwrap_or(l)).unwrap())
            .collect();
        assert_eq!(lines.len(), 3);
        assert_eq!(lines[0]["params"]["cursor"], "");
        assert_eq!(lines[1]["method"], "ping");
        assert_eq!(lines[2]["params"]["cursor"], "");
    }

    #[test]
    fn a_line_over_the_limit_passes_on_unread() {
        let mut big = br#"{"id":1,"method":"tools/list","params":{"pad":""#.to_vec();
        big.extend(vec![b'x'; MAX_LINE_BYTES]);
        big.extend(br#"","cursor":5}}"#);
        big.push(b'\n');
        let mut input = big.clone();
        input.extend(line(
            &json!({"id":2,"method":"tools/list","params":{"cursor":5}}),
        ));
        let got = through(&input);
        assert_eq!(&got[..big.len()], &big[..]);
        let rest: Value = serde_json::from_slice(&got[big.len()..]).unwrap();
        assert_eq!(rest["params"]["cursor"], "");
    }

    fn error(code: ErrorCode, message: &'static str, data: Option<Value>) -> ServerJsonRpcMessage {
        JsonRpcMessage::error(
            rmcp::model::ErrorData::new(code, message, data),
            Some(rmcp::model::RequestId::Number(1)),
        )
    }

    fn fixed(mut m: ServerJsonRpcMessage) -> rmcp::model::ErrorData {
        fix_message(&mut m);
        match m {
            JsonRpcMessage::Error(e) => e.error,
            _ => panic!("not an error"),
        }
    }

    #[test]
    fn a_method_not_found_has_one_text_and_no_data() {
        for text in [
            "resources/subscribe",
            "logging/setLevel",
            "x/AKIAEXAMPLEMARKER",
            "",
        ] {
            let e = fixed(error(
                ErrorCode::METHOD_NOT_FOUND,
                Box::leak(text.to_owned().into_boxed_str()),
                Some(json!({"method": text})),
            ));
            assert_eq!(e.message, METHOD_NOT_FOUND);
            assert!(e.data.is_none());
        }
    }

    #[test]
    fn the_echoed_version_is_cut_to_digits_and_dashes() {
        let rows = [
            ("2025-11-25", "2025-11-25"),
            ("1900-01-01", "1900-01-01"),
            ("2099-01-01\u{7}<x>AKIA-77", "2099-01-01-77"),
            ("abc", ""),
            ("", ""),
        ];
        for (sent, want) in rows {
            let e = fixed(error(
                ErrorCode::UNSUPPORTED_PROTOCOL_VERSION,
                "Unsupported protocol version",
                Some(json!({"requested": sent, "supported": ["2026-07-28"]})),
            ));
            let data = e.data.unwrap();
            assert_eq!(data["requested"], want, "{sent:?}");
            assert_eq!(data["supported"], json!(["2026-07-28"]));
        }
        let long = "9".repeat(100_000);
        let e = fixed(error(
            ErrorCode::UNSUPPORTED_PROTOCOL_VERSION,
            "Unsupported protocol version",
            Some(json!({"requested": long, "supported": []})),
        ));
        assert_eq!(
            e.data.unwrap()["requested"].as_str().unwrap().len(),
            MAX_REQUESTED
        );
    }

    #[test]
    fn a_tool_call_of_the_wrong_shape_has_one_text_and_no_data() {
        let e = fixed(error(
            ErrorCode::INVALID_PARAMS,
            RMCP_BAD_TOOL_CALL,
            Some(json!({"detail": "invalid type: string \"AKIAEXAMPLEMARKER\""})),
        ));
        assert_eq!(e.message, BAD_TOOL_CALL);
        assert!(e.data.is_none());
    }

    #[test]
    fn only_the_made_up_error_for_a_long_reply_is_dropped() {
        let message = |v: Value| -> ClientJsonRpcMessage { serde_json::from_value(v).unwrap() };
        let made_up = json!({"jsonrpc":"2.0","id":1,"error":{"code":-32603,
            "message":oversized_reply_text(),
            "data":{RMCP_OVERSIZED_MARKER: 7, RMCP_OVERSIZED_LIMIT: MAX_LINE_BYTES}}});
        assert!(is_oversized_reply(&message(made_up.clone())));
        // Each row is the real shape with one part changed or removed.
        let changes: [(&str, Option<Value>); 10] = [
            ("/id", None),
            ("/error/code", Some(json!(-32000))),
            ("/error/message", Some(json!("x"))),
            ("/error/data", None),
            ("/error/data/maxLineLength", None),
            ("/error/data/maxLineLength", Some(json!(MAX_LINE_BYTES + 1))),
            ("/error/data/maxLineLength", Some(json!("262144"))),
            (
                "/error/data/io.modelcontextprotocol~1oversizedMessage",
                None,
            ),
            (
                "/error/data/io.modelcontextprotocol~1oversizedMessage",
                Some(json!("7")),
            ),
            ("/error/data/more", Some(json!(1))),
        ];
        for (path, value) in changes {
            let mut v = made_up.clone();
            let (parent, key) = path.rsplit_once('/').unwrap();
            let key = key.replace("~1", "/");
            let parent = v.pointer_mut(parent).unwrap().as_object_mut().unwrap();
            match value {
                Some(value) => {
                    parent.insert(key, value);
                }
                None => assert!(parent.remove(&key).is_some(), "{path}"),
            }
            assert!(!is_oversized_reply(&message(v)), "{path}");
        }
        for v in [
            json!({"jsonrpc":"2.0","id":1,"result":{}}),
            json!({"jsonrpc":"2.0","id":1,"method":"ping"}),
        ] {
            assert!(!is_oversized_reply(&message(v)));
        }
    }

    /// Known-false: other errors and other kinds of message are not touched.
    #[test]
    fn other_errors_are_left_alone() {
        let e = fixed(error(
            ErrorCode::INVALID_PARAMS,
            "unknown cursor",
            Some(json!({"requested": "x/y"})),
        ));
        assert_eq!(e.message, "unknown cursor");
        assert_eq!(e.data.unwrap()["requested"], "x/y");
    }

    /// The guard counts the line end, as the transport does. A line of exactly the limit is read
    /// by the guard. One byte more passes on as it came, also when it ends in `\r\n`.
    #[test]
    fn the_guard_counts_the_line_end_like_the_transport() {
        for end in ["\n", "\r\n"] {
            for (size, read) in [(MAX_LINE_BYTES, true), (MAX_LINE_BYTES + 1, false)] {
                let head = r#"{"id":1,"method":"tools/list","params":{"cursor":5,"x":""#;
                let tail = r#""}}"#;
                let pad = size - end.len() - head.len() - tail.len();
                let input = format!("{head}{}{tail}{end}", "a".repeat(pad));
                let got = through(input.as_bytes());
                if read {
                    assert!(
                        String::from_utf8_lossy(&got).contains(r#""cursor":"""#),
                        "{end:?}"
                    );
                } else {
                    assert_eq!(got, input.as_bytes(), "{end:?}");
                }
            }
        }
    }
}
