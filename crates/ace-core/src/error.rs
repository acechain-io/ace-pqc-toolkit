// Copyright (c) 2025-2026 ACE-GF Labs
// SPDX-License-Identifier: Apache-2.0

use core::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    InvalidArg,
    InvalidMagic,
    AuthFailed,
    UnsupportedAlg,
    BufferTooSmall,
    MemlockFailed,
    /// `aced` policy does not allow the request.
    Denied,
    /// `aced` is unreachable, dropped the connection, or sent a bad reply.
    Agent,
    Internal,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Error::InvalidArg => "invalid argument",
            Error::InvalidMagic => "invalid sealed-artifact magic",
            Error::AuthFailed => "sealed artifact authentication failed",
            Error::UnsupportedAlg => "unsupported algorithm",
            Error::BufferTooSmall => "output buffer too small",
            Error::MemlockFailed => "mlock failed",
            Error::Denied => "denied by aced policy",
            Error::Agent => "aced unavailable or connection refused",
            Error::Internal => "internal error",
        })
    }
}

impl std::error::Error for Error {}
