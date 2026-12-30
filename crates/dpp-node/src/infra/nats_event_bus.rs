//! NATS JetStream implementation of `EventBus`.
//!
//! Publishes versioned `DppEvent` envelopes to a JetStream stream.
//! The event's `event_type` field is used as the NATS subject (e.g.
//! `dpp.passport.published`), enabling subject-based routing and filtering.
//!
//! # Stream configuration
//!
//! On first connect, `NatsEventBus::connect()` creates (or re-uses) a stream
//! named `DPP_EVENTS` that captures all subjects matching `dpp.>`.
//! Retention is 7 days by default — tunable via `max_age`.
//!
//! # Reconnection
//!
//! The `async-nats` client handles TCP reconnection automatically with
//! exponential backoff. This adapter monitors connection state changes
//! and logs reconnection events. The JetStream context remains valid
//! across reconnects — no re-establishment is needed.

use std::{borrow::Cow, time::Duration};

use async_nats::jetstream::{self, stream};
use dpp_common::event::{DppEvent, EventBus, EventBusError};
use percent_encoding::percent_decode_str;
use url::Url;

/// Maximum number of publish retry attempts during transient NATS disruptions.
const MAX_PUBLISH_RETRIES: u32 = 3;
/// Base delay between publish retries.
const RETRY_BASE_DELAY: Duration = Duration::from_millis(250);

/// NATS JetStream event bus with automatic reconnection monitoring.
pub struct NatsEventBus {
    jetstream: jetstream::Context,
    client: async_nats::Client,
}

impl NatsEventBus {
    /// Connect to NATS and ensure the `DPP_EVENTS` stream exists.
    ///
    /// The `async-nats` client handles TCP reconnection automatically.
    /// This method also spawns a background task that logs connection
    /// state changes (disconnect, reconnect, slow consumer warnings).
    ///
    /// # Arguments
    /// * `nats_url` — e.g. `"nats://localhost:4222"`. A user and password in it,
    ///   or a token where a user would stand, log the node in; a character that
    ///   an address cannot hold is percent-encoded.
    /// * `max_age`  — retention period for events (default: 7 days)
    pub async fn connect(nats_url: &str, max_age: Duration) -> Result<Self, EventBusError> {
        let (login, address) = split_login(nats_url)?;
        if can_be_read_on_the_way(&login, &address) {
            // Not refused: a private network, such as the Compose file's own,
            // cannot be told from the outside by its server's name.
            tracing::warn!(
                "NATS_URL holds a login and is not tls://, so the login may be sent \
                 unencrypted: use tls:// unless the server is on this machine or a \
                 private network"
            );
        }
        let options = async_nats::ConnectOptions::new()
            .retry_on_initial_connect()
            .event_callback(|event| async move {
                match event {
                    async_nats::Event::Connected => {
                        tracing::info!("NATS connection established");
                    }
                    async_nats::Event::Disconnected => {
                        tracing::warn!("NATS disconnected — auto-reconnect in progress");
                    }
                    async_nats::Event::LameDuckMode => {
                        tracing::warn!("NATS server entering lame duck mode");
                    }
                    async_nats::Event::SlowConsumer(_) => {
                        tracing::warn!("NATS slow consumer detected");
                    }
                    _ => {
                        tracing::debug!(?event, "NATS connection event");
                    }
                }
            });
        let options = match login {
            Login::Anonymous => options,
            Login::Token(token) => options.token(token),
            Login::UserAndPassword(user, password) => options.user_and_password(user, password),
        };
        let client = options
            .connect(address)
            .await
            .map_err(|e| EventBusError::ConnectionLost(format!("NATS connect failed: {e}")))?;

        let jetstream = jetstream::new(client.clone());

        // Create or update the stream. `get_or_create_stream` is idempotent —
        // if the stream already exists with compatible config it's a no-op.
        jetstream
            .get_or_create_stream(stream::Config {
                name: "DPP_EVENTS".to_string(),
                subjects: vec!["dpp.>".to_string()],
                max_age,
                storage: stream::StorageType::File,
                retention: stream::RetentionPolicy::Limits,
                ..Default::default()
            })
            .await
            .map_err(|e| {
                EventBusError::ConnectionLost(format!("JetStream stream setup failed: {e}"))
            })?;

        tracing::info!(
            stream = "DPP_EVENTS",
            subjects = "dpp.>",
            max_age_secs = max_age.as_secs(),
            "JetStream event bus connected"
        );

        Ok(Self { jetstream, client })
    }

    /// Check if the NATS connection is currently active.
    pub fn is_connected(&self) -> bool {
        self.client.connection_state() == async_nats::connection::State::Connected
    }
}

#[async_trait::async_trait]
impl EventBus for NatsEventBus {
    async fn publish(&self, event: &DppEvent) -> Result<(), EventBusError> {
        let payload =
            serde_json::to_vec(event).map_err(|e| EventBusError::Serialisation(e.to_string()))?;

        // Retry publish with backoff during brief reconnection windows.
        let mut last_err = None;
        for attempt in 0..MAX_PUBLISH_RETRIES {
            match self
                .jetstream
                .publish(event.event_type.clone(), payload.clone().into())
                .await
            {
                Ok(ack_future) => {
                    // Await server acknowledgement to confirm persistence.
                    match ack_future.await {
                        Ok(_) => {
                            if attempt > 0 {
                                tracing::info!(
                                    event_type = %event.event_type,
                                    attempt = attempt + 1,
                                    "event published after retry"
                                );
                            } else {
                                tracing::debug!(
                                    event_type = %event.event_type,
                                    event_id = %event.event_id,
                                    "event published to JetStream"
                                );
                            }
                            return Ok(());
                        }
                        Err(e) => {
                            last_err = Some(format!("ack failed: {e}"));
                        }
                    }
                }
                Err(e) => {
                    last_err = Some(format!("publish failed: {e}"));
                }
            }

            if attempt + 1 < MAX_PUBLISH_RETRIES {
                let delay = RETRY_BASE_DELAY * 2u32.pow(attempt);
                tracing::warn!(
                    event_type = %event.event_type,
                    attempt = attempt + 1,
                    delay_ms = delay.as_millis() as u64,
                    error = last_err.as_deref().unwrap_or("unknown"),
                    "retrying NATS publish"
                );
                tokio::time::sleep(delay).await;
            }
        }

        Err(EventBusError::PublishFailed(
            last_err.unwrap_or_else(|| "unknown publish error".into()),
        ))
    }
}

/// What the user part of a NATS address says to log in with.
#[derive(PartialEq)]
enum Login {
    Anonymous,
    Token(String),
    UserAndPassword(String, String),
}

/// Whether somebody between this node and the server at `address` may see
/// `login`. A server can still ask for TLS on `nats://`, which is not known here.
fn can_be_read_on_the_way(login: &Login, address: &str) -> bool {
    *login != Login::Anonymous && !address.starts_with("tls://")
}

/// What `address` logs in with, and the address without it.
///
/// The library does not log in with what an address carries, and it writes the
/// address it connects to into its log, password included. So the two are
/// parted before it sees either.
///
/// # Errors
/// An address that cannot be read. The error does not repeat it.
fn split_login(address: &str) -> Result<(Login, String), EventBusError> {
    let unreadable = || EventBusError::ConnectionLost("the NATS address cannot be read".into());
    // As the library reads an address: without a scheme it is `nats://`.
    let mut url = if address.contains("://") {
        Url::parse(address)
    } else {
        Url::parse(&format!("nats://{address}"))
    }
    .map_err(|_| unreadable())?;
    let decode = |part: &str| {
        percent_decode_str(part)
            .decode_utf8()
            .map(Cow::into_owned)
            .map_err(|_| unreadable())
    };
    let user = decode(url.username())?;
    let login = match url.password() {
        Some(password) => Login::UserAndPassword(user, decode(password)?),
        None if !user.is_empty() => Login::Token(user),
        // An `@` that did not end a user part: a `/`, `#` or `?` before it was
        // not escaped, and the library would be given the secret as written.
        None if address.contains('@') => return Err(unreadable()),
        None => return Ok((Login::Anonymous, address.to_owned())),
    };
    url.set_username("")
        .and_then(|()| url.set_password(None))
        .map_err(|()| unreadable())?;
    Ok((login, url.into()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};

    fn split(address: &str) -> (Login, String) {
        split_login(address).unwrap_or_else(|e| panic!("{e}"))
    }

    /// A value made up for one run.
    fn generated() -> String {
        uuid::Uuid::new_v4().simple().to_string()
    }

    fn escaped(value: &str) -> String {
        utf8_percent_encode(value, NON_ALPHANUMERIC).to_string()
    }

    #[test]
    fn the_login_is_taken_out_of_the_address_and_unescaped() {
        // With the characters that an address has to hold escaped.
        let secret = format!("{}@/%", generated());
        let written = escaped(&secret);
        for (address, login, left) in [
            (
                format!("nats://odal:{written}@nats:4222"),
                Login::UserAndPassword("odal".into(), secret.clone()),
                "nats://nats:4222",
            ),
            (
                format!("odal:{written}@nats:4222"),
                Login::UserAndPassword("odal".into(), secret.clone()),
                "nats://nats:4222",
            ),
            (
                format!("tls://{written}@nats:4222"),
                Login::Token(secret.clone()),
                "tls://nats:4222",
            ),
        ] {
            let (got, address_left) = split(&address);
            assert!(got == login, "{left}");
            assert_eq!(address_left, left);
        }
    }

    #[test]
    fn only_a_login_without_tls_can_be_read_on_the_way() {
        let token = || Login::Token(generated());
        let password = || Login::UserAndPassword("odal".into(), generated());
        assert!(can_be_read_on_the_way(&token(), "nats://nats:4222"));
        assert!(can_be_read_on_the_way(&password(), "nats://nats:4222"));
        assert!(!can_be_read_on_the_way(&token(), "tls://nats:4222"));
        assert!(!can_be_read_on_the_way(&password(), "tls://nats:4222"));
        assert!(!can_be_read_on_the_way(
            &Login::Anonymous,
            "nats://nats:4222"
        ));
    }

    #[test]
    fn an_address_without_a_user_is_left_as_written() {
        for address in ["nats://nats:4222", "localhost:4222", "nats"] {
            let (login, left) = split(address);
            assert!(login == Login::Anonymous, "{address}");
            assert_eq!(left, address);
        }
    }

    /// Among them a password whose `/`, `#` or `?` was not escaped: what
    /// follows would be read as something other than a login, and be written
    /// into the log with the address.
    #[test]
    fn an_address_that_cannot_be_read_is_refused_without_repeating_it() {
        let secret = generated();
        for address in [
            format!("nats://odal:{secret}/x@nats:4222"),
            format!("nats://odal:1#{secret}@nats:4222"),
            format!("nats://{secret}?x@nats:4222"),
            format!("nats://odal:{secret}%ff@nats:4222"),
            format!("nats://{secret}@"),
            format!("nats://[{secret}"),
        ] {
            let message = match split_login(&address) {
                Ok(_) => panic!("an address was read"),
                Err(e) => e.to_string(),
            };
            // Without the message: with the secret in it, this would log it.
            assert!(!message.contains(&secret), "the refusal holds the secret");
            assert!(!message.contains("nats://"), "it repeats the address");
        }
    }
}
