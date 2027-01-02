//! Platform event bus — trait, envelope, and NoOp implementation.
//!
//! # Design decisions
//!
//! - **Trait location**: `dpp-common` (infrastructure), not `dpp-types` (pure data).
//!   The event bus is behaviour, not a domain type. `dpp-types` stays data-only.
//! - **Versioned envelope**: every event carries `version: u32` so consumers can
//!   handle schema evolution without breakage.
//! - **Fire-and-forget semantics**: callers emit events *after* the DB commit
//!   succeeds. If publish fails, the error is logged but the mutation is NOT
//!   rolled back. The database is the source of truth; events are notifications.
//! - **NoOp fallback**: when `NATS_URL` is not configured, `NoOpEventBus` is
//!   injected. This means self-hosted single-node deployments work without NATS.

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

// ─── Event envelope ──────────────────────────────────────────────────────────

/// Versioned event envelope. Every event published through the bus uses this
/// structure so consumers can deserialise without knowing the concrete type.
///
/// ```json
/// {
///   "version": 1,
///   "eventId": "01964f3a-...",
///   "eventType": "dpp.passport.published",
///   "timestamp": "2026-05-27T14:30:00Z",
///   "operatorId": "self_hosted",
///   "data": { "passportId": "...", "status": "active" }
/// }
/// ```
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DppEvent {
    /// Schema version of this event envelope. Starts at 1.
    /// Increment when the `data` shape changes in a breaking way.
    pub version: u32,
    /// Unique identifier for this event instance (UUIDv7, time-ordered).
    pub event_id: Uuid,
    /// Dot-separated event type, e.g. `dpp.passport.published`.
    /// Also used as the NATS subject.
    pub event_type: String,
    /// When the event was created.
    pub timestamp: DateTime<Utc>,
    /// Operator that owns the resource.
    pub operator_id: String,
    /// Event-specific payload. Shape depends on `event_type` + `version`.
    pub data: serde_json::Value,
}

impl DppEvent {
    /// Create a new v1 event with the given type, operator, and data payload.
    pub fn v1(
        event_type: impl Into<String>,
        operator_id: impl Into<String>,
        data: serde_json::Value,
    ) -> Self {
        Self {
            version: 1,
            event_id: Uuid::now_v7(),
            event_type: event_type.into(),
            timestamp: Utc::now(),
            operator_id: operator_id.into(),
            data,
        }
    }
}

// ─── Well-known event subjects ───────────────────────────────────────────────

/// Well-known NATS subject strings. Use these constants as the `event_type`
/// argument to `DppEvent::v1` so subjects are consistent across all publishers.
pub mod subjects {
    // Passport lifecycle
    pub const PASSPORT_CREATED: &str = "dpp.passport.created";
    pub const PASSPORT_UPDATED: &str = "dpp.passport.updated";
    pub const PASSPORT_PUBLISHED: &str = "dpp.passport.published";
    pub const PASSPORT_SUSPENDED: &str = "dpp.passport.suspended";
    /// A published passport was replaced by a corrected successor. The payload
    /// carries `successorId`; the superseded record stays resolvable.
    pub const PASSPORT_SUPERSEDED: &str = "dpp.passport.superseded";
    pub const PASSPORT_RETIRED: &str = "dpp.passport.retired";
    pub const PASSPORT_DEACTIVATED: &str = "dpp.passport.deactivated";
    pub const PASSPORT_TRANSFERRED: &str = "dpp.passport.transferred";

    // Batch import
    /// An apply import job finished. The payload carries `jobId`,
    /// `productGroup`, `totalRows` and the `created`, `updated` and
    /// `failedRows` counts. A dry run writes nothing and sends no event.
    pub const IMPORT_COMPLETED: &str = "dpp.import.completed";
    /// An apply import job could not finish: its batch panicked, or its result
    /// could not be recorded. The payload carries `jobId`, `productGroup`,
    /// `totalRows` and `reason`. Rows a finished job rejected are counted in
    /// `dpp.import.completed`, not reported here.
    pub const IMPORT_FAILED: &str = "dpp.import.failed";

    // Dated obligations, announced from the node's obligation calendar
    /// A dated obligation takes effect today (UTC). The payload carries
    /// `obligation`, the calendar's event for it.
    pub const OBLIGATION_EFFECTIVE: &str = "dpp.obligation.effective";
    /// A dated obligation takes effect in `leadDays` days (UTC). The payload
    /// carries `obligation` and `leadDays`.
    pub const OBLIGATION_UPCOMING: &str = "dpp.obligation.upcoming";

    /// Every subject above, in that order: what a webhook may ask for.
    pub const ALL: &[&str] = &[
        PASSPORT_CREATED,
        PASSPORT_UPDATED,
        PASSPORT_PUBLISHED,
        PASSPORT_SUSPENDED,
        PASSPORT_SUPERSEDED,
        PASSPORT_RETIRED,
        PASSPORT_DEACTIVATED,
        PASSPORT_TRANSFERRED,
        IMPORT_COMPLETED,
        IMPORT_FAILED,
        OBLIGATION_EFFECTIVE,
        OBLIGATION_UPCOMING,
    ];
}

/// The subject a dated-obligation notice is published under: `upcoming` for a
/// notice sent a lead time ahead of the date, `effective` for the date itself.
#[must_use]
pub fn obligation_subject(lead_days: Option<u32>) -> &'static str {
    if lead_days.is_some() {
        subjects::OBLIGATION_UPCOMING
    } else {
        subjects::OBLIGATION_EFFECTIVE
    }
}

// ─── Error type ──────────────────────────────────────────────────────────────

/// Lightweight error for event publishing. Callers log this and move on.
#[derive(Debug, thiserror::Error)]
pub enum EventBusError {
    #[error("event bus publish failed: {0}")]
    PublishFailed(String),
    #[error("event bus connection lost: {0}")]
    ConnectionLost(String),
    #[error("event serialisation failed: {0}")]
    Serialisation(String),
}

// ─── Trait ────────────────────────────────────────────────────────────────────

/// Platform event bus for publishing domain events.
///
/// Implementations:
/// - `NoOpEventBus` — silent discard (default when NATS is unavailable)
/// - `NatsEventBus` — publishes to NATS JetStream (in `dpp-node`)
#[async_trait]
pub trait EventBus: Send + Sync {
    /// Publish an event. The `event_type` field is used as the NATS subject.
    async fn publish(&self, event: &DppEvent) -> Result<(), EventBusError>;
}

// ─── NoOp implementation ─────────────────────────────────────────────────────

/// Silent event bus that discards all events. Used when NATS is not configured.
pub struct NoOpEventBus;

#[async_trait]
impl EventBus for NoOpEventBus {
    async fn publish(&self, event: &DppEvent) -> Result<(), EventBusError> {
        tracing::debug!(
            event_type = %event.event_type,
            event_id = %event.event_id,
            "event discarded (NoOp bus)"
        );
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A subject left out of the list is one no webhook can ask for by name.
    #[test]
    fn the_list_of_subjects_holds_every_subject() {
        let declared: Vec<&str> = include_str!("event.rs")
            .lines()
            .filter_map(|line| line.trim().strip_prefix("pub const "))
            .filter_map(|line| line.split_once(": &str = \"")?.1.strip_suffix("\";"))
            .collect();
        assert!(declared.contains(&subjects::PASSPORT_CREATED));
        assert_eq!(declared, subjects::ALL);
    }

    #[test]
    fn dpp_event_v1_sets_fields() {
        let evt = DppEvent::v1(
            subjects::PASSPORT_CREATED,
            "operator_1",
            serde_json::json!({"passportId": "abc-123"}),
        );
        assert_eq!(evt.version, 1);
        assert_eq!(evt.event_type, "dpp.passport.created");
        assert_eq!(evt.operator_id, "operator_1");
        assert_eq!(evt.data["passportId"], "abc-123");
    }

    #[test]
    fn dpp_event_serialises_to_camel_case() {
        let evt = DppEvent::v1(subjects::PASSPORT_PUBLISHED, "t1", serde_json::json!({}));
        let json = serde_json::to_value(&evt).unwrap();
        assert!(json.get("eventId").is_some());
        assert!(json.get("eventType").is_some());
        assert!(json.get("operatorId").is_some());
        // Snake-case keys should NOT exist
        assert!(json.get("event_id").is_none());
        assert!(json.get("event_type").is_none());
    }

    #[test]
    fn a_notice_sent_ahead_is_upcoming_and_one_on_the_day_is_effective() {
        assert_eq!(obligation_subject(Some(30)), "dpp.obligation.upcoming");
        assert_eq!(obligation_subject(Some(0)), "dpp.obligation.upcoming");
        assert_eq!(obligation_subject(None), "dpp.obligation.effective");
    }

    #[tokio::test]
    async fn noop_bus_succeeds_silently() {
        let bus = NoOpEventBus;
        let evt = DppEvent::v1("dpp.test", "t1", serde_json::json!({}));
        assert!(bus.publish(&evt).await.is_ok());
    }
}
