//! The client's side of one connection to a server: the login, a query
//! and its rows, a statement and its tag. Text format only, which is what
//! the simple query flow gives.

use std::borrow::Cow;
use std::io::{BufReader, Write};
use std::net::TcpStream;
use std::time::Duration;

use crate::backend::{Backend, read_backend};
use crate::frontend::{Frontend, write_frontend, write_startup, write_text};
use crate::wire::{AUTH_CLEARTEXT, AUTH_MD5, AUTH_OK, AUTH_SASL};
use crate::{Result, classify, protocol_error};

/// What a query came back with.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct QueryResult {
    pub columns: Vec<String>,
    /// Each row, each column as text or NULL.
    pub rows: Vec<Vec<Option<String>>>,
    /// `SELECT 3`, `INSERT 0 1`.
    pub tag: String,
}

/// One logged-in connection, kept between statements while the server
/// keeps it open.
pub struct Client {
    reader: BufReader<TcpStream>,
    writer: TcpStream,
    parameters: Vec<(String, String)>,
    /// Each message on its way, kept between them.
    out: Vec<u8>,
}

/// Not the message on its way, which may be a password.
impl core::fmt::Debug for Client {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Client")
            .field("server", &self.writer.peer_addr().ok())
            .field("parameters", &self.parameters)
            .finish_non_exhaustive()
    }
}

impl Client {
    /// Connect to `server` as `user` on `database`, giving `password` where
    /// the server asks for it in the clear.
    ///
    /// # Errors
    /// Where the server could not be reached, refused the login, or asks
    /// for MD5 or SCRAM, which this crate does not speak.
    pub fn connect(
        server: &str,
        user: &str,
        database: &str,
        password: Option<&str>,
        timeout: Option<Duration>,
    ) -> Result<Self> {
        // A crossing, reached within the proxy settings (`net::reach`;
        // ADR-0079).
        let stream = net::reach(server, timeout)?;
        let writer = stream
            .try_clone()
            .map_err(|e| classify("cloning the connection", &e))?;
        let mut client = Self {
            reader: BufReader::new(stream),
            writer,
            parameters: Vec::new(),
            out: Vec::new(),
        };
        client.send(|out| write_startup(out, user, database))?;
        loop {
            match read_backend(&mut client.reader)? {
                Some(Backend::Authentication(AUTH_OK)) => {}
                Some(Backend::Authentication(AUTH_CLEARTEXT)) => {
                    let Some(password) = password else {
                        return Err(protocol_error(
                            "the server asks for a password and none is configured",
                        ));
                    };
                    client.send(|out| write_text(out, b'p', password))?;
                }
                Some(Backend::Authentication(method)) => {
                    let name = match method {
                        AUTH_MD5 => Cow::Borrowed("MD5"),
                        AUTH_SASL => Cow::Borrowed("SCRAM"),
                        other => Cow::Owned(format!("method {other}")),
                    };
                    return Err(protocol_error(format!(
                        "the server asks for {name}, and this crate speaks trust and cleartext only"
                    )));
                }
                Some(Backend::ParameterStatus { name, value }) => {
                    client.parameters.push((name, value));
                }
                Some(Backend::ReadyForQuery(_)) => return Ok(client),
                Some(Backend::ErrorResponse { code, message, .. }) => {
                    return Err(sql_error(&code, &message));
                }
                Some(_) => {}
                None => return Err(protocol_error("the server closed during the login")),
            }
        }
    }

    /// A parameter the server reported at login, `server_version` say.
    #[must_use]
    pub fn parameter(&self, name: &str) -> Option<&str> {
        self.parameters
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    }

    /// The connection, for a caller that keeps it to ask whether the
    /// server still holds it open. Each statement runs in the simple query
    /// flow and ends at `ReadyForQuery`, so nothing of one is left for the
    /// next.
    #[must_use]
    pub const fn socket(&self) -> &TcpStream {
        &self.writer
    }

    /// Run `sql` and take its rows.
    ///
    /// # Errors
    /// Where the server went away or answered with an error.
    pub fn query(&mut self, sql: &str) -> Result<QueryResult> {
        self.send(|out| write_text(out, b'Q', sql))?;
        let mut result = QueryResult::default();
        let mut failed = None;
        loop {
            match read_backend(&mut self.reader)? {
                Some(Backend::RowDescription(columns)) => result.columns = columns,
                Some(Backend::DataRow(values)) => result.rows.push(values),
                Some(Backend::CommandComplete(tag)) => result.tag = tag,
                Some(Backend::ErrorResponse { code, message, .. }) => {
                    failed = Some(sql_error(&code, &message));
                }
                Some(Backend::ReadyForQuery(_)) => {
                    return failed.map_or(Ok(result), Err);
                }
                Some(_) => {}
                None => return Err(protocol_error("the server closed mid-query")),
            }
        }
    }

    /// Run `sql` for its effect; the tag the server completed it with.
    ///
    /// # Errors
    /// Where the server went away or answered with an error.
    pub fn execute(&mut self, sql: &str) -> Result<String> {
        self.query(sql).map(|result| result.tag)
    }

    /// Say goodbye and hang up.
    ///
    /// # Errors
    /// Where the server had already gone.
    pub fn close(mut self) -> Result<()> {
        self.send(|out| write_frontend(out, &Frontend::Terminate))
    }

    /// The message `write` puts in the kept buffer, sent.
    fn send(&mut self, write: impl FnOnce(&mut Vec<u8>) -> Result<()>) -> Result<()> {
        self.out.clear();
        write(&mut self.out)?;
        self.writer
            .write_all(&self.out)
            .map_err(|e| classify("writing a message", &e))?;
        self.writer
            .flush()
            .map_err(|e| classify("flushing a message", &e))
    }
}

/// An error the server answered, retryable where its SQLSTATE class says
/// the trouble is the connection, a rollback, a resource or an operator —
/// what a later attempt might not meet. Retryable is said the way every
/// library says it, by the kind of the connection's failure: the statement
/// was interrupted.
#[must_use]
pub fn sql_error(code: &str, message: &str) -> net::NetError {
    let transient = matches!(code.get(..2), Some("08" | "40" | "53" | "57"));
    net::NetError {
        message: format!("the server answered {code}: {message}"),
        io: transient.then_some(std::io::ErrorKind::Interrupted),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_error_is_judged_by_its_class() {
        let retryable = |code: &str| sql_error(code, "said").io.is_some();
        assert!(retryable("08006"), "connection failure");
        assert!(retryable("40P01"), "deadlock detected");
        assert!(retryable("57P03"), "the database system is starting up");
        assert!(!retryable("28P01"), "password authentication failed");
        assert!(!retryable("42P01"), "relation does not exist");
        assert!(!retryable(""), "nothing");
        assert_eq!(
            sql_error("42P01", "no such table").message,
            "the server answered 42P01: no such table"
        );
    }
}
