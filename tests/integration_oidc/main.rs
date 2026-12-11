//! Directory sign-in (ADR 035), through the real routes, PostgreSQL session
//! store and issuer client. The issuer is real HTTPS with a private CA.

#[path = "../common/mod.rs"]
mod common;
#[path = "../common/tls.rs"]
mod tls;

mod access;
mod accounts;
mod failures;
mod fixture;
mod harness;
mod limits;
mod races;
mod refresh;
mod session_bytes;
mod sessions;
mod tokens;
mod transport;
mod upgrade;
