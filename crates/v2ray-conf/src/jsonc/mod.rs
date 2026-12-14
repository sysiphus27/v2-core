use serde::de::DeserializeOwned;
use std::collections::VecDeque;
use std::io::{self, BufReader, Read};
use v2ray_common::{V2Error, V2Result};

/// 10-state JSONC comment-stripping state machine matching Go `infra/conf/json/reader.go`,
/// with the `StateMultilineCommentStar` newline transition bug fixed (`/* *\n/ */`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum JsoncState {
    Content = 0,
    Escape = 1,
    DoubleQuote = 2,
    DoubleQuoteEscape = 3,
    SingleQuote = 4,
    SingleQuoteEscape = 5,
    Comment = 6,
    Slash = 7,
    MultilineComment = 8,
    MultilineCommentStar = 9,
}

/// Line-preserving streaming JSONC reader that strips `//`, `#`, and `/* ... */` comments
/// outside single/double quotes while preserving `\n` inside block comments so downstream
/// `serde_json` line numbers remain exact.
pub struct JsoncReader<R: Read> {
    inner: BufReader<R>,
    state: JsoncState,
    pending: VecDeque<u8>,
}

impl<R: Read> JsoncReader<R> {
    pub fn new(reader: R) -> Self {
        Self {
            inner: BufReader::new(reader),
            state: JsoncState::Content,
            pending: VecDeque::with_capacity(4),
        }
    }

    #[inline]
    pub fn state(&self) -> JsoncState {
        self.state
    }

    fn read_byte(&mut self) -> io::Result<Option<u8>> {
        let mut byte = [0u8; 1];
        loop {
            match self.inner.read(&mut byte) {
                Ok(0) => return Ok(None),
                Ok(_) => return Ok(Some(byte[0])),
                Err(ref e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
    }
}

impl<R: Read> Read for JsoncReader<R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }

        let mut written = 0usize;
        while written < out.len() {
            if let Some(b) = self.pending.pop_front() {
                out[written] = b;
                written += 1;
                continue;
            }

            let x = match self.read_byte()? {
                Some(b) => b,
                None => return Ok(written),
            };

            match self.state {
                JsoncState::Content => match x {
                    b'"' => {
                        self.state = JsoncState::DoubleQuote;
                        out[written] = x;
                        written += 1;
                    }
                    b'\'' => {
                        self.state = JsoncState::SingleQuote;
                        out[written] = x;
                        written += 1;
                    }
                    b'\\' => {
                        self.state = JsoncState::Escape;
                        out[written] = x;
                        written += 1;
                    }
                    b'#' => {
                        self.state = JsoncState::Comment;
                    }
                    b'/' => {
                        self.state = JsoncState::Slash;
                    }
                    _ => {
                        out[written] = x;
                        written += 1;
                    }
                },
                JsoncState::Escape => {
                    out[written] = x;
                    written += 1;
                    self.state = JsoncState::Content;
                }
                JsoncState::DoubleQuote => match x {
                    b'"' => {
                        self.state = JsoncState::Content;
                        out[written] = x;
                        written += 1;
                    }
                    b'\\' => {
                        self.state = JsoncState::DoubleQuoteEscape;
                        out[written] = x;
                        written += 1;
                    }
                    _ => {
                        out[written] = x;
                        written += 1;
                    }
                },
                JsoncState::DoubleQuoteEscape => {
                    out[written] = x;
                    written += 1;
                    self.state = JsoncState::DoubleQuote;
                }
                JsoncState::SingleQuote => match x {
                    b'\'' => {
                        self.state = JsoncState::Content;
                        out[written] = x;
                        written += 1;
                    }
                    b'\\' => {
                        self.state = JsoncState::SingleQuoteEscape;
                        out[written] = x;
                        written += 1;
                    }
                    _ => {
                        out[written] = x;
                        written += 1;
                    }
                },
                JsoncState::SingleQuoteEscape => {
                    out[written] = x;
                    written += 1;
                    self.state = JsoncState::SingleQuote;
                }
                JsoncState::Comment => {
                    if x == b'\n' {
                        self.state = JsoncState::Content;
                        out[written] = x;
                        written += 1;
                    }
                }
                JsoncState::Slash => match x {
                    b'/' => {
                        self.state = JsoncState::Comment;
                    }
                    b'*' => {
                        self.state = JsoncState::MultilineComment;
                    }
                    _ => {
                        self.state = JsoncState::Content;
                        self.pending.push_back(x);
                        out[written] = b'/';
                        written += 1;
                    }
                },
                JsoncState::MultilineComment => match x {
                    b'*' => {
                        self.state = JsoncState::MultilineCommentStar;
                    }
                    b'\n' => {
                        out[written] = x;
                        written += 1;
                    }
                    _ => {}
                },
                JsoncState::MultilineCommentStar => match x {
                    b'/' => {
                        self.state = JsoncState::Content;
                    }
                    b'*' => {
                        // Stay in MultilineCommentStar (e.g. `/***/`)
                    }
                    b'\n' => {
                        // Bugfix for Go `infra/conf/json/reader.go:139`:
                        // transition back to `MultilineComment` so `/* *\n/ */` is not prematurely terminated.
                        self.state = JsoncState::MultilineComment;
                        out[written] = x;
                        written += 1;
                    }
                    _ => {
                        self.state = JsoncState::MultilineComment;
                    }
                },
            }
        }

        Ok(written)
    }
}

/// Strip JSONC comments (`//`, `#`, `/* ... */`) from raw bytes while preserving line numbers.
pub fn strip_jsonc(raw: &[u8]) -> V2Result<Vec<u8>> {
    let mut reader = JsoncReader::new(raw);
    let mut out = Vec::with_capacity(raw.len());
    reader.read_to_end(&mut out)?;
    Ok(out)
}

/// Strip JSONC comments and deserialize into `T` with exact line/column error reporting.
pub fn decode_jsonc<T: DeserializeOwned>(raw: &[u8]) -> V2Result<T> {
    let stripped = strip_jsonc(raw)?;
    serde_json::from_slice(&stripped).map_err(|e| {
        V2Error::config(format!(
            "JSON parse error at line {}, column {}: {}",
            e.line(),
            e.column(),
            e
        ))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_official_go_reader_vectors() {
        let cases = [
            (
                "\ncontent #comment 1\n#comment 2\ncontent 2",
                "\ncontent \n\ncontent 2",
            ),
            ("content", "content"),
            (" ", " "),
            ("con/*abcd*/tent", "content"),
            (
                "\ntext // adlkhdf /*\n//comment adfkj\ntext 2*/",
                "\ntext \n\ntext 2*",
            ),
            (r#""//"content"#, r#""//"content"#),
            (r#"abcd'//'abcd"#, r#"abcd'//'abcd"#),
            (r#""\"""#, r#""\"""#),
            (r#"\"/*abcd*/\""#, r#"\"\""#),
        ];

        for (input, expected) in cases {
            let stripped = strip_jsonc(input.as_bytes()).unwrap();
            assert_eq!(String::from_utf8(stripped).unwrap(), expected);
        }
    }

    #[test]
    fn test_one_byte_buffer_streaming_reads() {
        let cases = [
            (
                "loooooooooooooooooooooooooooooooooooooooog",
                "loooooooooooooooooooooooooooooooooooooooog",
            ),
            (
                r#"{"t": "\/testlooooooooooooooooooooooooooooong"}"#,
                r#"{"t": "\/testlooooooooooooooooooooooooooooong"}"#,
            ),
            (r#"{"t": "\/test"}"#, r#"{"t": "\/test"}"#),
            (r#""\// fake comment""#, r#""\// fake comment""#),
            (r#""\/\/\/\/\/""#, r#""\/\/\/\/\/""#),
            ("/test/test", "/test/test"),
        ];

        for (input, expected) in cases {
            let mut reader = JsoncReader::new(input.as_bytes());
            let mut out = Vec::new();
            let mut one = [0u8; 1];
            loop {
                let n = reader.read(&mut one).unwrap();
                if n == 0 {
                    break;
                }
                assert_eq!(n, 1);
                out.push(one[0]);
            }
            assert_eq!(String::from_utf8(out).unwrap(), expected);
        }
    }

    #[test]
    fn test_multiline_comment_star_newline_bugfix_and_line_preservation() {
        // Regression test for Go `reader.go:139` bug: `/* *\n/ */` must NOT close at `\n/`.
        let src = "{\n  /* *\n/ still inside block comment\n  */\n  \"port\": 1080 // inline\n}";
        let stripped = strip_jsonc(src.as_bytes()).unwrap();
        let val: serde_json::Value = serde_json::from_slice(&stripped).unwrap();
        assert_eq!(val["port"], 1080);

        // Verify exact error line number preservation across multiline block comments:
        // Line 1: {
        // Line 2:   /* line 2
        // Line 3:    *
        // Line 4:   / still comment */
        // Line 5:   "broken": @
        let bad = "{\n  /* line 2\n   *\n  / still comment */\n  \"broken\": @\n}";
        let err = decode_jsonc::<serde_json::Value>(bad.as_bytes()).unwrap_err();
        assert!(
            err.to_string().contains("line 5"),
            "expected error on line 5, got: {err}"
        );
    }
}
