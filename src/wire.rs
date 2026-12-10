//! The protocol's framing and primitive fields, version 3.0: a type byte,
//! a big-endian length that counts itself, and a body of integers and
//! NUL-terminated strings. The startup message alone has no type byte; the
//! version number opens it instead.
//!
//! What a client sends is in `frontend.rs` and what a server sends is in
//! `backend.rs`; this file is what both are made of — the framing, and the
//! protocol's own fields as [`Postgres`] on codec's byte cursor and
//! [`PostgresWrite`] beside its writer — and the constants the
//! two logins this crate speaks are named by. MD5 and SCRAM are not
//! implemented; a server that asks for either is answered with an error
//! that says so.

use std::io::Read;

use codec::cursor::Cursor;
use codec::unicode::Form;
use codec::writer::ByteWriter;
use net::MAX_BODY;
use net::ceiling;

use crate::{Result, classify, protocol_error};

/// Version 3.0, as the startup message writes it.
pub const PROTOCOL_3_0: i32 = 196_608;
/// The request for TLS a client may open with; answered `N` here.
pub const SSL_REQUEST: i32 = 80_877_103;

/// Authentication is done.
pub const AUTH_OK: i32 = 0;
/// Send the password as it is.
pub const AUTH_CLEARTEXT: i32 = 3;
/// Send the password hashed with MD5 and a salt. Not implemented.
pub const AUTH_MD5: i32 = 5;
/// Begin SASL, which is SCRAM. Not implemented.
pub const AUTH_SASL: i32 = 10;

/// Opens a message at the end of `out`: its type byte where there is one,
/// and room for the length [`close`] writes once the body is in. Where the
/// length starts.
pub fn open(out: &mut Vec<u8>, kind: Option<u8>) -> usize {
    if let Some(kind) = kind {
        out.byte(kind);
    }
    let start = out.len();
    out.i32_be(0);
    start
}

/// Ends the message [`open`] began at `start`: its length, counting
/// itself, as the wire's i32.
///
/// # Errors
/// A message longer than the i32 holds, or a `start` [`open`] did not give.
pub fn close(out: &mut [u8], start: usize) -> Result<()> {
    let (_, message) = out
        .split_at_mut_checked(start)
        .ok_or_else(|| protocol_error("a message closed that was not opened"))?;
    #[expect(
        clippy::map_err_ignore,
        reason = "a TryFromIntError says only that the value does not fit, which the refusal says"
    )]
    let length = i32::try_from(message.len()).map_err(|_| {
        protocol_error(format!(
            "a message of {} bytes is longer than its i32 length holds",
            message.len()
        ))
    })?;
    let field = message
        .first_chunk_mut::<4>()
        .ok_or_else(|| protocol_error("a message closed that was not opened"))?;
    *field = length.to_be_bytes();
    Ok(())
}

/// A typed message: its type byte and body, or `None` when the peer closed.
///
/// # Errors
/// A read that failed, a length under four or over `net::MAX_BODY`.
pub fn read_typed(reader: &mut impl Read) -> Result<Option<(u8, Vec<u8>)>> {
    let mut kind = 0u8;
    let read = reader
        .read(std::slice::from_mut(&mut kind))
        .map_err(|e| classify("reading a message type", &e))?;
    if read == 0 {
        return Ok(None);
    }
    read_body(reader, Some(kind)).map(|body| body.map(|b| (kind, b)))
}

/// The body behind a length, the length counting itself. Where `kind` is
/// `None` this is the startup and a closed connection is `None`.
///
/// # Errors
/// A read that failed, a length under four or over `net::MAX_BODY`.
pub fn read_body(reader: &mut impl Read, kind: Option<u8>) -> Result<Option<Vec<u8>>> {
    let mut length = [0u8; 4];
    if kind.is_none() {
        let [first, rest @ ..] = &mut length;
        let read = reader
            .read(std::slice::from_mut(first))
            .map_err(|e| classify("reading a message length", &e))?;
        if read == 0 {
            return Ok(None);
        }
        reader
            .read_exact(rest)
            .map_err(|e| classify("reading a message length", &e))?;
    } else {
        reader
            .read_exact(&mut length)
            .map_err(|e| classify("reading a message length", &e))?;
    }
    let length = usize::try_from(i32::from_be_bytes(length))
        .ok()
        .and_then(|l| l.checked_sub(4))
        .ok_or_else(|| protocol_error("a message length under four"))?;
    ceiling::within(length, MAX_BODY, "Xmip reads in one message")?;
    let mut body = vec![0u8; length];
    reader
        .read_exact(&mut body)
        .map_err(|e| classify("reading a message body", &e))?;
    Ok(Some(body))
}

/// The protocol's own fields, read off codec's cursor. Integers are codec's,
/// big-endian (`i32_be`).
pub trait Postgres {
    /// The next i16 count.
    ///
    /// # Errors
    /// Fewer than two bytes remain, or the count is negative.
    fn count(&mut self) -> Result<usize>;

    /// The next NUL-terminated string, strictly UTF-8.
    ///
    /// # Errors
    /// No NUL before the end, or bytes that are not UTF-8.
    fn cstring(&mut self) -> Result<String>;
}

impl Postgres for Cursor<'_> {
    #[expect(
        clippy::map_err_ignore,
        reason = "a TryFromIntError says only that the count is negative, which the refusal says"
    )]
    fn count(&mut self) -> Result<usize> {
        let count = self.i16_be()?;
        usize::try_from(count).map_err(|_| protocol_error(format!("a negative count, {count}")))
    }

    fn cstring(&mut self) -> Result<String> {
        Ok(Form::Utf8.decode(self.take_until(0)?)?)
    }
}

/// The protocol's own fields, written beside codec's writer.
pub trait PostgresWrite {
    /// `text` followed by the NUL that ends a wire string.
    fn cstring(&mut self, text: &str) -> &mut Self;

    /// `count` as the wire's i16.
    ///
    /// # Errors
    /// A count the i16 does not hold.
    fn count(&mut self, count: usize) -> Result<&mut Self>;

    /// `length` as the wire's i32.
    ///
    /// # Errors
    /// A length the i32 does not hold.
    fn length(&mut self, length: usize) -> Result<&mut Self>;
}

impl PostgresWrite for Vec<u8> {
    fn cstring(&mut self, text: &str) -> &mut Self {
        self.bytes(text.as_bytes()).byte(0)
    }

    fn count(&mut self, count: usize) -> Result<&mut Self> {
        #[expect(
            clippy::map_err_ignore,
            reason = "a TryFromIntError says only that the value does not fit, which the \
                      refusal says"
        )]
        let count = i16::try_from(count).map_err(|_| {
            protocol_error(format!("{count} fields are more than the i16 count holds"))
        })?;
        Ok(self.i16_be(count))
    }

    fn length(&mut self, length: usize) -> Result<&mut Self> {
        #[expect(
            clippy::map_err_ignore,
            reason = "a TryFromIntError says only that the value does not fit, which the \
                      refusal says"
        )]
        let length = i32::try_from(length).map_err(|_| {
            protocol_error(format!("{length} bytes are more than the i32 length holds"))
        })?;
        Ok(self.i32_be(length))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_frame_carries_its_length_and_a_body_reads_its_fields() {
        let mut framed = Vec::new();
        let start = open(&mut framed, Some(b'Q'));
        framed.cstring("SELECT 1");
        close(&mut framed, start).expect("a short message should close");
        assert_eq!(
            &framed[..5],
            &[b'Q', 0, 0, 0, 13],
            "the length counts itself"
        );
        let (kind, body) = read_typed(&mut framed.as_slice())
            .expect("a whole message should read")
            .expect("one message should be there");
        assert_eq!(kind, b'Q');
        let mut cursor = Cursor::new(&body);
        assert_eq!(
            cursor.cstring().expect("the SQL should be a string"),
            "SELECT 1"
        );
        assert!(
            read_typed(&mut &b""[..])
                .expect("a closed connection should read as none")
                .is_none()
        );

        let mut body = Vec::new();
        body.cstring("id")
            .count(3)
            .expect("3 should fit an i16")
            .length(70_000)
            .expect("70,000 should fit an i32")
            .byte(b'Z');
        let mut cursor = Cursor::new(&body);
        assert_eq!(cursor.cstring().expect("the name should be a string"), "id");
        assert_eq!(cursor.count().expect("an i16 should follow"), 3);
        assert_eq!(cursor.i32_be().expect("an i32 should follow"), 70_000);
        assert_eq!(cursor.byte().expect("a byte should follow"), b'Z');
        let error = cursor.byte().expect_err("a read past the end should fail");
        assert!(error.message.contains("runs past"), "{}", error.message);
    }

    #[test]
    fn a_count_or_length_its_field_does_not_hold_is_refused() {
        let mut body = Vec::new();
        assert!(body.count(40_000).is_err(), "over the i16");
        assert!(body.count(32_767).is_ok(), "the i16's most");
        assert!(Cursor::new(&[0xff, 0xff]).count().is_err(), "negative");
        assert!(close(&mut [0, 0], 4).is_err(), "never opened");
    }

    #[test]
    fn a_length_that_is_not_a_message_is_refused() {
        assert!(
            read_body(&mut &[0, 0, 0, 2][..], None).is_err(),
            "under four"
        );
        assert!(
            read_body(&mut &[0x7f, 0, 0, 0][..], Some(b'R')).is_err(),
            "over what Xmip will read"
        );
        assert!(
            read_body(&mut &[0, 0, 0, 8, 1][..], Some(b'R')).is_err(),
            "breaks off"
        );
        assert!(
            read_body(&mut &b""[..], None)
                .expect("a closed connection should read as none")
                .is_none()
        );
        assert!(Cursor::new(b"no NUL").cstring().is_err());
    }
}
