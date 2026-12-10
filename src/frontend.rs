//! What a client sends: the startup message that opens a connection, the
//! password it answers a challenge with, the query it runs, and the
//! goodbye. Read here as well as written, because the far-end
//! [`crate::Session`] reads exactly these.

use std::io::Read;

use codec::cursor::Cursor;
use codec::writer::ByteWriter;

use crate::wire::{
    PROTOCOL_3_0, Postgres, PostgresWrite, SSL_REQUEST, close, open, read_body, read_typed,
};
use crate::{Result, protocol_error};

/// What a client sends.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Frontend {
    SslRequest,
    Startup { user: String, database: String },
    Password(String),
    Query(String),
    Terminate,
}

/// `message` as bytes on the wire, at the end of `out`.
///
/// # Errors
/// A message longer than its length holds.
pub fn write_frontend(out: &mut Vec<u8>, message: &Frontend) -> Result<()> {
    match message {
        Frontend::SslRequest => {
            let start = open(out, None);
            out.i32_be(SSL_REQUEST);
            close(out, start)
        }
        Frontend::Startup { user, database } => write_startup(out, user, database),
        Frontend::Password(password) => write_text(out, b'p', password),
        Frontend::Query(sql) => write_text(out, b'Q', sql),
        Frontend::Terminate => {
            let start = open(out, Some(b'X'));
            close(out, start)
        }
    }
}

/// The startup message for `user` on `database`, at the end of `out`.
pub(crate) fn write_startup(out: &mut Vec<u8>, user: &str, database: &str) -> Result<()> {
    let start = open(out, None);
    out.i32_be(PROTOCOL_3_0);
    for (name, value) in [("user", user), ("database", database)] {
        out.cstring(name).cstring(value);
    }
    out.byte(0);
    close(out, start)
}

/// A message of one string — a password `p`, a query `Q` — at the end of
/// `out`.
pub(crate) fn write_text(out: &mut Vec<u8>, kind: u8, text: &str) -> Result<()> {
    let start = open(out, Some(kind));
    out.cstring(text);
    close(out, start)
}

/// Read what a client opens with: the startup message, or a request for
/// TLS. `None` when the client closed first.
///
/// # Errors
/// A version that is not 3.0, or a message that breaks off.
pub fn read_startup(reader: &mut impl Read) -> Result<Option<Frontend>> {
    let Some(body) = read_body(reader, None)? else {
        return Ok(None);
    };
    let mut cursor = Cursor::new(&body);
    let version = cursor.i32_be()?;
    if version == SSL_REQUEST {
        return Ok(Some(Frontend::SslRequest));
    }
    if version != PROTOCOL_3_0 {
        return Err(protocol_error(format!("protocol {version} is not 3.0")));
    }
    let (mut user, mut database) = (String::new(), None);
    loop {
        let name = cursor.cstring()?;
        if name.is_empty() {
            break;
        }
        let value = cursor.cstring()?;
        match name.as_str() {
            "user" => user = value,
            "database" => database = Some(value),
            _ => {}
        }
    }
    Ok(Some(Frontend::Startup {
        database: database.unwrap_or_else(|| user.clone()),
        user,
    }))
}

/// Read one typed message from a client, or `None` when it closed.
///
/// # Errors
/// A type this crate does not read, or a message that breaks off.
pub fn read_frontend(reader: &mut impl Read) -> Result<Option<Frontend>> {
    let Some((kind, body)) = read_typed(reader)? else {
        return Ok(None);
    };
    let mut cursor = Cursor::new(&body);
    Ok(Some(match kind {
        b'p' => Frontend::Password(cursor.cstring()?),
        b'Q' => Frontend::Query(cursor.cstring()?),
        b'X' => Frontend::Terminate,
        other => {
            return Err(protocol_error(format!(
                "{:?} is not a message the simple flow sends",
                char::from(other)
            )));
        }
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `message` as bytes on the wire.
    fn encoded(message: &Frontend) -> Vec<u8> {
        let mut out = Vec::new();
        write_frontend(&mut out, message).expect("a short message should encode");
        out
    }

    #[test]
    fn every_frontend_message_round_trips() {
        let startup = Frontend::Startup {
            user: "xmip".into(),
            database: "orders".into(),
        };
        let bytes = encoded(&startup);
        assert_eq!(
            &bytes[..8],
            &[0, 0, 0, 35, 0, 3, 0, 0],
            "the length counts itself"
        );
        assert_eq!(
            read_startup(&mut bytes.as_slice()).expect("the startup should read"),
            Some(startup)
        );
        let ssl = encoded(&Frontend::SslRequest);
        assert_eq!(
            read_startup(&mut ssl.as_slice()).expect("the request for TLS should read"),
            Some(Frontend::SslRequest)
        );
        assert!(
            read_startup(&mut &b""[..])
                .expect("a closed connection should read as none")
                .is_none()
        );
        for message in [
            Frontend::Password("secret".into()),
            Frontend::Query("SELECT 1".into()),
            Frontend::Terminate,
        ] {
            let bytes = encoded(&message);
            assert_eq!(
                read_frontend(&mut bytes.as_slice()).expect("the message should read"),
                Some(message)
            );
        }
        assert!(
            read_frontend(&mut &b""[..])
                .expect("a closed connection should read as none")
                .is_none()
        );
    }

    #[test]
    fn what_is_not_a_frontend_message_is_refused() {
        assert!(
            read_startup(&mut &[0, 0, 0, 8, 0, 2, 0, 0][..]).is_err(),
            "2.0"
        );
        assert!(read_startup(&mut &[0, 0, 0, 2][..]).is_err(), "under four");
        assert!(
            read_frontend(&mut &[b'B', 0, 0, 0, 4][..]).is_err(),
            "extended flow"
        );
        assert!(
            read_frontend(&mut &[b'Q', 0, 0, 0, 6, b'x'][..]).is_err(),
            "no NUL"
        );
    }
}
