use std::collections::BTreeMap;
use std::time::Instant;

use serde::Serialize;

use crate::provider::PollResponse;
use crate::secret::SecretString;

/// Lifecycle state for one approval handle.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum HandleStatus {
    /// Approval is still pending.
    Pending,
    /// Approval was granted.
    Approved,
    /// Approval was denied.
    Denied,
    /// The handle expired.
    Expired,
}

impl HandleStatus {
    /// Return the wire string for this status.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Approved => "approved",
            Self::Denied => "denied",
            Self::Expired => "expired",
        }
    }

    /// Parse one wire status.
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "pending" => Some(Self::Pending),
            "approved" => Some(Self::Approved),
            "denied" => Some(Self::Denied),
            "expired" => Some(Self::Expired),
            _ => None,
        }
    }

    /// Return whether this status is terminal.
    pub fn is_terminal(self) -> bool {
        !matches!(self, Self::Pending)
    }
}

/// The result of trying to start one in-flight poll.
#[derive(Debug)]
pub enum PollStart {
    /// The handle is already terminal.
    AlreadyDone(HandleStatus),
    /// Another poll is in flight.
    InFlight,
    /// The handle has no poll token.
    MissingToken,
    /// The poll can start.
    Started {
        /// Approval request id.
        request_id: String,
        /// Approval poll token.
        poll_token: SecretString,
    },
}

/// One approval request and its secret material.
#[derive(Debug)]
pub struct HandleEntry {
    /// Owning agent name.
    pub agent: String,
    /// Requested scope.
    pub scope: String,
    /// Requested secret path.
    pub path: String,
    /// Approved claims.
    pub claims: BTreeMap<String, String>,
    /// Provider request id.
    pub request_id: String,
    /// Provider poll token.
    pub poll_token: Option<SecretString>,
    /// Current status.
    pub status: HandleStatus,
    /// Approved grant, when present.
    pub grant: Option<SecretString>,
    /// Handle creation time.
    pub created: Instant,
    /// Handle expiry time.
    pub expires_at: Instant,
    /// One poll may be in flight.
    pub polling: bool,
    /// Whether a terminal state was recorded.
    pub done: bool,
    /// Whether one execute call consumed the approval.
    pub executed: bool,
}

impl HandleEntry {
    /// Create a new pending handle.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        agent: String,
        scope: String,
        path: String,
        claims: BTreeMap<String, String>,
        request_id: String,
        poll_token: SecretString,
        created: Instant,
        expires_at: Instant,
    ) -> Self {
        Self {
            agent,
            scope,
            path,
            claims,
            request_id,
            poll_token: Some(poll_token),
            status: HandleStatus::Pending,
            grant: None,
            created,
            expires_at,
            polling: false,
            done: false,
            executed: false,
        }
    }

    /// Expire this handle when the deadline passed. Returns true if it was pending.
    pub fn expire_if_due(&mut self, now: Instant) -> bool {
        if now <= self.expires_at {
            return false;
        }
        let was_done = self.done;
        self.status = HandleStatus::Expired;
        self.done = true;
        self.grant = None;
        self.poll_token = None;
        !was_done
    }

    /// Start one poll if the handle is live and no poll is in flight.
    pub fn start_poll(&mut self) -> PollStart {
        if self.done {
            return PollStart::AlreadyDone(self.status);
        }
        if self.polling {
            return PollStart::InFlight;
        }
        let Some(poll_token) = self.poll_token.clone() else {
            return PollStart::MissingToken;
        };
        self.polling = true;
        PollStart::Started {
            request_id: self.request_id.clone(),
            poll_token,
        }
    }

    /// Clear the in-flight poll marker.
    pub fn finish_poll(&mut self) {
        self.polling = false;
    }

    /// Apply a poll result. An expired handle is never overwritten.
    pub fn apply_poll(&mut self, response: PollResponse) -> HandleStatus {
        if self.done {
            return self.status;
        }
        self.status = response.status;
        if self.status.is_terminal() {
            self.done = true;
            self.poll_token = None;
            if self.status == HandleStatus::Approved {
                self.grant = response.grant;
            }
        }
        self.status
    }
}
