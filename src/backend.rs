//! What a server sends: the authentication challenge or its absence, the
//! parameters and key it reports at login, the description and rows a
//! query answers with, the tag that completes it, and an error. Written
//! here as well as read, because the far-end [`crate::Session`] writes
//! exactly these.

use std::io::Read;

use codec::cursor::Cursor;
use codec::unicode::Form;
use codec::writer::ByteWriter;

use crate::Result;
use crate::wire::{Postgres, PostgresWrite, close, open, read_typed};

/// What a server sends.
#[derive(Clone, Debug, PartialEq, Eq)]
#[expect(
    clippy::enum_variant_names,
    reason = "BackendKeyData is the protocol's own name for the message"
)]
pub enum Backend {
    /// One of the `AUTH_*` methods, or done.
    Authentication(i32),
    ParameterStatus {
        name: String,
        value: String,
    },
    BackendKeyData {
        process: i32,
        secret: i32,
    },
    /// `I` idle, `T` in a transaction, `E` in a failed one.
    ReadyForQuery(u8),
    /// The columns of the rows to come.
    RowDescription(Vec<String>),
    /// One row, each column text or NULL.
    DataRow(Vec<Option<String>>),
    /// `SELECT 3`, `INSERT 0 1`.
    CommandComplete(String),
    EmptyQueryResponse,
    ErrorResponse {
        severity: String,
        code: String,
        message: String,
    },
    /// A message this crate reads past: a notice, a notification.
    Other(u8),
}

/// `message` as bytes on the wire.
///
/// # Panics
/// Where the message is longer than the wire's lengths hold: more than
/// 32,767 columns, or 2 GiB. [`write_backend`] says so as an error.
#[must_use]
#[expect(
    clippy::expect_used,
    reason = "under # Panics; the Result is write_backend's, and this signature is one its \
              caller outside this share holds"
)]
pub fn encode_backend(message: &Backend) -> Vec<u8> {
    let mut out = Vec::new();
    write_backend(&mut out, message)
        .expect("a message should fit the wire's i16 counts and i32 lengths");
    out
}

/// `message` as bytes on the wire, at the end of `out`.
///
/// # Errors
/// A message longer than the wire's lengths hold.
pub fn write_backend(out: &mut Vec<u8>, message: &Backend) -> Result<()> {
    match message {
        Backend::Authentication(method) => typed(out, b'R', |out| {
            out.i32_be(*method);
        }),
        Backend::ParameterStatus { name, value } => write_parameter_status(out, name, value),
        Backend::BackendKeyData { process, secret } => typed(out, b'K', |out| {
            out.i32_be(*process).i32_be(*secret);
        }),
        Backend::ReadyForQuery(status) => typed(out, b'Z', |out| {
            out.byte(*status);
        }),
        Backend::RowDescription(columns) => write_row_description(out, columns),
        Backend::DataRow(values) => write_data_row(out, values),
        Backend::CommandComplete(tag) => write_command_complete(out, tag),
        Backend::EmptyQueryResponse => typed(out, b'I', |_| {}),
        Backend::ErrorResponse {
            severity,
            code,
            message,
        } => write_error_response(out, severity, code, message),
        Backend::Other(kind) => typed(out, *kind, |_| {}),
    }
}

/// A message of `kind` whose body `body` writes, at the end of `out`.
pub(crate) fn typed(out: &mut Vec<u8>, kind: u8, body: impl FnOnce(&mut Vec<u8>)) -> Result<()> {
    let start = open(out, Some(kind));
    body(out);
    close(out, start)
}

/// A parameter the server reports at login, at the end of `out`.
pub(crate) fn write_parameter_status(out: &mut Vec<u8>, name: &str, value: &str) -> Result<()> {
    typed(out, b'S', |out| {
        out.cstring(name).cstring(value);
    })
}

/// The columns of the rows to come, each text, at the end of `out`.
pub(crate) fn write_row_description(out: &mut Vec<u8>, columns: &[String]) -> Result<()> {
    let start = open(out, Some(b'T'));
    out.count(columns.len())?;
    for column in columns {
        out.cstring(column)
            .i32_be(0) // table
            .i16_be(0) // attribute
            .i32_be(25) // text
            .i16_be(-1) // varlena
            .i32_be(-1) // no modifier
            .i16_be(0); // text format
    }
    close(out, start)
}

/// One row, each column text or NULL, at the end of `out`.
pub(crate) fn write_data_row(out: &mut Vec<u8>, values: &[Option<String>]) -> Result<()> {
    let start = open(out, Some(b'D'));
    out.count(values.len())?;
    for value in values {
        match value {
            Some(text) => out.length(text.len())?.bytes(text.as_bytes()),
            None => out.i32_be(-1),
        };
    }
    close(out, start)
}

/// The tag a statement completed with, at the end of `out`.
pub(crate) fn write_command_complete(out: &mut Vec<u8>, tag: &str) -> Result<()> {
    typed(out, b'C', |out| {
        out.cstring(tag);
    })
}

/// An error, at the end of `out`.
pub(crate) fn write_error_response(
    out: &mut Vec<u8>,
    severity: &str,
    code: &str,
    message: &str,
) -> Result<()> {
    let start = open(out, Some(b'E'));
    for (field, value) in [
        (b'S', severity),
        (b'V', severity),
        (b'C', code),
        (b'M', message),
    ] {
        out.byte(field).cstring(value);
    }
    out.byte(0);
    close(out, start)
}

/// Read one message from a server, or `None` when it closed.
///
/// # Errors
/// A message that breaks off.
pub fn read_backend(reader: &mut impl Read) -> Result<Option<Backend>> {
    let Some((kind, body)) = read_typed(reader)? else {
        return Ok(None);
    };
    let mut cursor = Cursor::new(&body);
    Ok(Some(match kind {
        b'R' => Backend::Authentication(cursor.i32_be()?),
        b'S' => Backend::ParameterStatus {
            name: cursor.cstring()?,
            value: cursor.cstring()?,
        },
        b'K' => Backend::BackendKeyData {
            process: cursor.i32_be()?,
            secret: cursor.i32_be()?,
        },
        b'Z' => Backend::ReadyForQuery(cursor.byte()?),
        b'T' => {
            let count = cursor.count()?;
            let mut columns = Vec::with_capacity(count);
            for _ in 0..count {
                columns.push(cursor.cstring()?);
                cursor.skip(18)?;
            }
            Backend::RowDescription(columns)
        }
        b'D' => {
            let count = cursor.count()?;
            let mut values = Vec::with_capacity(count);
            for _ in 0..count {
                // A negative length is NULL.
                values.push(match usize::try_from(cursor.i32_be()?) {
                    Ok(length) => Some(Form::Utf8.decode(cursor.take(length)?)?),
                    Err(_) => None,
                });
            }
            Backend::DataRow(values)
        }
        b'C' => Backend::CommandComplete(cursor.cstring()?),
        b'I' => Backend::EmptyQueryResponse,
        b'E' => {
            let (mut severity, mut code, mut message) =
                (String::new(), String::new(), String::new());
            loop {
                let field = cursor.byte()?;
                if field == 0 {
                    break;
                }
                let value = cursor.cstring()?;
                match field {
                    b'S' => severity = value,
                    b'C' => code = value,
                    b'M' => message = value,
                    _ => {}
                }
            }
            Backend::ErrorResponse {
                severity,
                code,
                message,
            }
        }
        other => Backend::Other(other),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::AUTH_CLEARTEXT;

    #[test]
    fn every_backend_message_round_trips() {
        for message in [
            Backend::Authentication(AUTH_CLEARTEXT),
            Backend::ParameterStatus {
                name: "server_version".into(),
                value: "16.0".into(),
            },
            Backend::BackendKeyData {
                process: 42,
                secret: -7,
            },
            Backend::ReadyForQuery(b'I'),
            Backend::RowDescription(vec!["id".into(), "payload".into()]),
            Backend::DataRow(vec![Some("1".into()), None, Some(String::new())]),
            Backend::CommandComplete("INSERT 0 1".into()),
            Backend::EmptyQueryResponse,
            Backend::ErrorResponse {
                severity: "FATAL".into(),
                code: "28P01".into(),
                message: "password authentication failed".into(),
            },
            Backend::Other(b'N'),
        ] {
            let bytes = encode_backend(&message);
            assert_eq!(
                read_backend(&mut bytes.as_slice()).expect("the message should read"),
                Some(message)
            );
        }
        assert!(
            read_backend(&mut &b""[..])
                .expect("a closed connection should read as none")
                .is_none()
        );
        let mut out = Vec::new();
        let wide = Backend::DataRow(vec![None; 40_000]);
        assert!(
            write_backend(&mut out, &wide).is_err(),
            "over the i16 count"
        );
    }

    #[test]
    fn what_is_not_a_backend_message_is_refused() {
        assert!(
            read_backend(&mut &[b'R', 0, 0, 0, 8, 0][..]).is_err(),
            "short"
        );
        assert!(
            read_backend(&mut &[b'R', 0x7f, 0, 0, 0][..]).is_err(),
            "too big"
        );
        assert!(
            read_backend(&mut &[b'C', 0, 0, 0, 6, b'x', b'y'][..]).is_err(),
            "a tag with no NUL"
        );
    }
}
