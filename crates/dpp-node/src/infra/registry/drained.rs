//! A published passport on its way to the registry: from the row its publication writes, through
//! the drain and the adapter, to what the registry ruled.
//!
//! The registry is the one of [`published`](super::published), so with the Commission's
//! documents at hand every body on the way is held to them.

use std::sync::Arc;

use dpp_dal::pg::{PgDal, PgPassportRepo, PgRegistrySyncRepo, sqlx};
use dpp_dal::test_harness::start_pg;
use dpp_domain::passport::{Passport, PassportId};
use dpp_domain::ports::passport_repo::PassportRepository as _;
use dpp_domain::ports::registry_sync::{
    RegisteringOperator, RegistrationGranularity, RegistrationRequest, RegistryStatus,
    RegistrySyncPort,
};
use dpp_domain::status::PassportStatus;
use dpp_types::{RegistrySyncOutbox, RegistrySyncRow, RegistrySyncStatus};
use tokio_util::sync::CancellationToken;

use super::published::{Published, Ruling};
use super::{EuRegistrySync, EuRegistrySyncConfig};
use crate::infra::registry_drain::drain_once;

/// A document this node stored, published again under another id.
async fn publish(dal: &PgDal, outbox: &Arc<dyn RegistrySyncOutbox>, stored: &str) -> Passport {
    let mut passport: Passport = serde_json::from_str(stored).expect("a stored passport");
    passport.id = PassportId::new();
    passport.status = PassportStatus::Draft;
    let repo = PgPassportRepo::new(dal.clone());
    repo.create(passport.clone()).await.expect("a draft");
    passport.status = PassportStatus::Published;
    let operator = RegisteringOperator {
        legal_name: "Example GmbH",
        country: "DE",
        identifier_scheme: "lei",
    };
    let request = RegistrationRequest::from_published_passport(
        &passport,
        operator,
        RegistrationGranularity::Item,
    )
    .expect("a registration");
    let payload = serde_json::to_value(request).unwrap();
    outbox.commit_publish(&passport, payload).await.unwrap();
    passport
}

struct Way {
    dal: PgDal,
    outbox: Arc<dyn RegistrySyncOutbox>,
    port: Arc<dyn RegistrySyncPort>,
}

impl Way {
    /// One pass of the drain, whenever the next attempt was due, and the row after it.
    async fn pass(&self, of: PassportId) -> RegistrySyncRow {
        sqlx::query("UPDATE odal.registry_sync SET next_attempt_at = now()")
            .execute(self.dal.pool())
            .await
            .unwrap();
        drain_once(
            &self.outbox,
            &self.port,
            None,
            10,
            &CancellationToken::new(),
        )
        .await;
        self.outbox.pending_for(of).await.unwrap().unwrap()
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_published_battery_is_registered_even_after_the_registry_failed_once() {
    let pg = start_pg().await;
    let registry = Published::default();
    let origin = registry.start().await;
    let config = EuRegistrySyncConfig {
        endpoint: dpp_registry::RegistryEndpoint::stand_in(&origin),
        ..EuRegistrySyncConfig::sandbox("id".into(), "secret".into())
    };
    let way = Way {
        dal: pg.dal.clone(),
        outbox: Arc::new(PgRegistrySyncRepo::new(pg.dal.clone())),
        port: Arc::new(EuRegistrySync::new(config).unwrap()),
    };
    let battery =
        include_str!("../../../../dpp-dal/tests/fixtures/passport_docs/battery/v2.12.0.json");
    let passport = publish(&way.dal, &way.outbox, battery).await;

    let row = way.pass(passport.id).await;
    assert_eq!(
        row.status,
        RegistrySyncStatus::Submitted,
        "{:?}",
        row.message
    );
    let first = row.registry_id.expect("the task");
    let row = way.pass(passport.id).await;
    assert_eq!(
        row.status,
        RegistrySyncStatus::Submitted,
        "still in progress"
    );

    registry.rule(&first, Ruling::Error("The validator was not available"));
    let row = way.pass(passport.id).await;
    assert_eq!(row.status, RegistrySyncStatus::Pending, "{:?}", row.message);
    let row = way.pass(passport.id).await;
    let second = row.registry_id.expect("another task");
    assert_ne!(second, first);

    registry.rule(&second, Ruling::Registered);
    let row = way.pass(passport.id).await;
    assert_eq!(
        row.status,
        RegistrySyncStatus::Registered,
        "{:?}",
        row.message
    );
    let record = way
        .port
        .check_status(&row.registry_id.unwrap())
        .await
        .unwrap();
    assert_eq!(record.status, RegistryStatus::Registered);

    let sent = registry.submissions();
    assert_eq!(sent.len(), 2);
    assert_eq!(sent[0], sent[1], "the same passport both times");
    let carrier = passport.qr_code_url.unwrap();
    let item = &sent[0]["submissionItems"][0];
    assert_eq!(item["uniqueProductIdentifier"], carrier.as_str());
    registry.assert_published();
}

/// The registry lists batteries and nothing else so far. A passport of another group is kept
/// out of it with the reason on its row, and asks nothing of the registry.
#[tokio::test(flavor = "multi_thread")]
async fn a_passport_the_registry_has_no_group_for_is_kept_with_the_reason() {
    let pg = start_pg().await;
    let registry = Published::default();
    let origin = registry.start().await;
    let config = EuRegistrySyncConfig {
        endpoint: dpp_registry::RegistryEndpoint::stand_in(&origin),
        ..EuRegistrySyncConfig::sandbox("id".into(), "secret".into())
    };
    let way = Way {
        dal: pg.dal.clone(),
        outbox: Arc::new(PgRegistrySyncRepo::new(pg.dal.clone())),
        port: Arc::new(EuRegistrySync::new(config).unwrap()),
    };
    let electronics =
        include_str!("../../../../dpp-dal/tests/fixtures/passport_docs/electronics/v1.6.0.json");
    let passport = publish(&way.dal, &way.outbox, electronics).await;
    let row = way.pass(passport.id).await;
    assert_eq!(row.status, RegistrySyncStatus::Rejected);
    let message = row.message.unwrap();
    assert!(message.contains("electronics"), "{message}");
    assert!(registry.submissions().is_empty());
}
