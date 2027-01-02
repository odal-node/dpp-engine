//! `WebhookService` — subscription lifecycle + test delivery for signed webhooks.
//!
//! Creation SSRF-validates the receiver URL (`https`, non-private host) and
//! generates the signing secret server-side, returning it exactly once. Removal
//! is a soft deactivate. `test` enqueues a synthetic delivery so an operator can
//! prove a receiver end-to-end without waiting for a real passport event.

use std::sync::Arc;

use base64::Engine as _;
use rand::Rng;
use uuid::Uuid;

use dpp_common::event::{DppEvent, subjects};
use dpp_common::url_guard::validate_webhook_url;
use dpp_domain::error::DppError;
use dpp_types::{
    CreateWebhookRequest, STANDALONE_OPERATOR_ID, WebhookOutbox, WebhookSubscription,
    WebhookSubscriptionStore,
};

const SECRET_PREFIX: &str = "whsec_";
const SECRET_ENTROPY_BYTES: usize = 32;

/// The filter that stands for every event.
const ALL_EVENTS: &str = "*";

/// Event type used for the synthetic `test` delivery.
pub const WEBHOOK_TEST_EVENT: &str = "dpp.webhook.test";

/// A newly created subscription plus its signing secret. The secret is returned
/// only here — it is never recoverable from a later list/get.
pub struct CreatedWebhook {
    /// The persisted (redacted) subscription.
    pub subscription: WebhookSubscription,
    /// The plaintext signing secret, shown once.
    pub secret: String,
}

/// Application service for webhook subscription lifecycle and test delivery.
pub struct WebhookService {
    subscriptions: Arc<dyn WebhookSubscriptionStore>,
    outbox: Arc<dyn WebhookOutbox>,
    allow_private_targets: bool,
}

impl WebhookService {
    /// Construct with the subscription store, the delivery outbox (for `test`),
    /// and the SSRF opt-out flag from node config.
    pub fn new(
        subscriptions: Arc<dyn WebhookSubscriptionStore>,
        outbox: Arc<dyn WebhookOutbox>,
        allow_private_targets: bool,
    ) -> Self {
        Self {
            subscriptions,
            outbox,
            allow_private_targets,
        }
    }

    /// List all subscriptions (active and retired), secrets redacted.
    pub async fn list(&self) -> Result<Vec<WebhookSubscription>, DppError> {
        self.subscriptions.list().await
    }

    /// Validate + persist a new subscription, returning its one-time secret.
    ///
    /// # Errors
    ///
    /// `DppError::Validation` if the URL fails the SSRF/https check, or the event
    /// filter is empty or names an event this node does not send.
    pub async fn create(
        &self,
        mut input: CreateWebhookRequest,
    ) -> Result<CreatedWebhook, DppError> {
        let normalised = validate_webhook_url(&input.url, self.allow_private_targets)
            .map_err(|m| DppError::Validation(m.into()))?;
        input.url = normalised;

        input.events = input
            .events
            .iter()
            .map(|event| event.trim().to_owned())
            .filter(|event| !event.is_empty())
            .collect();
        if input.events.is_empty() {
            return Err(DppError::Validation(
                "at least one event filter is required (use \"*\" for all events)".into(),
            ));
        }
        // The filter is matched to the letter, so a name no event has would make a
        // webhook that looks active and is never sent anything.
        if let Some(unknown) = input
            .events
            .iter()
            .find(|event| *event != ALL_EVENTS && !subjects::ALL.contains(&event.as_str()))
        {
            return Err(DppError::Validation(
                format!(
                    "this node sends no event named \"{unknown}\"; use \"{ALL_EVENTS}\" for all \
                     events, or: {}",
                    subjects::ALL.join(", ")
                )
                .into(),
            ));
        }

        let secret = generate_secret();
        let subscription = self.subscriptions.create(&input, &secret).await?;
        Ok(CreatedWebhook {
            subscription,
            secret,
        })
    }

    /// Soft-remove a subscription. What is still queued for it is not sent.
    ///
    /// # Errors
    ///
    /// `DppError::NotFound` if `id` does not match a subscription.
    pub async fn deactivate(&self, id: Uuid) -> Result<(), DppError> {
        if self.subscriptions.get(id).await?.is_none() {
            return Err(DppError::NotFound(id.to_string()));
        }
        self.subscriptions.deactivate(id).await?;
        Ok(())
    }

    /// Enqueue a synthetic test delivery to one subscription (regardless of its
    /// event filter). The node's drain then signs and POSTs it like any event.
    ///
    /// # Errors
    ///
    /// `DppError::NotFound` if `id` does not match a subscription, and
    /// `DppError::Validation` if that subscription was removed.
    pub async fn test(&self, id: Uuid) -> Result<(), DppError> {
        let sub = self
            .subscriptions
            .get(id)
            .await?
            .ok_or_else(|| DppError::NotFound(id.to_string()))?;
        if !sub.active {
            return Err(DppError::Validation(
                "this webhook was removed, so nothing is sent to it".into(),
            ));
        }
        let event = DppEvent::v1(
            WEBHOOK_TEST_EVENT,
            STANDALONE_OPERATOR_ID,
            serde_json::json!({
                "subscriptionId": sub.id,
                "message": "Test delivery from your Odal node.",
            }),
        );
        let body =
            serde_json::to_string(&event).map_err(|e| DppError::Serialisation(e.to_string()))?;
        let request_id = dpp_common::request_id::current();
        self.outbox
            .enqueue_for(sub.id, &event.event_type, &body, request_id.as_deref())
            .await?;
        Ok(())
    }
}

fn generate_secret() -> String {
    let mut buf = [0u8; SECRET_ENTROPY_BYTES];
    rand::rand_core::UnwrapErr(rand::rngs::SysRng).fill_bytes(&mut buf);
    let random = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(buf);
    format!("{SECRET_PREFIX}{random}")
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use async_trait::async_trait;
    use chrono::Utc;
    use dpp_domain::DppError;
    use dpp_types::{
        CreateWebhookRequest, WebhookClosed, WebhookCounts, WebhookDeliveryRow, WebhookOutbox,
        WebhookSubscription, WebhookSubscriptionStore,
    };
    use uuid::Uuid;

    use super::{WEBHOOK_TEST_EVENT, WebhookService, subjects};

    #[derive(Default)]
    struct MemorySubscriptions {
        subscriptions: Mutex<Vec<WebhookSubscription>>,
        created_secret: Mutex<Option<String>>,
    }

    #[async_trait]
    impl WebhookSubscriptionStore for MemorySubscriptions {
        async fn create(
            &self,
            input: &CreateWebhookRequest,
            secret: &str,
        ) -> Result<WebhookSubscription, DppError> {
            let subscription = WebhookSubscription {
                id: Uuid::now_v7(),
                url: input.url.clone(),
                events: input.events.clone(),
                active: true,
                description: input.description.clone(),
                created_at: Utc::now(),
                updated_at: Utc::now(),
            };
            self.subscriptions
                .lock()
                .unwrap()
                .push(subscription.clone());
            *self.created_secret.lock().unwrap() = Some(secret.to_owned());
            Ok(subscription)
        }

        async fn list(&self) -> Result<Vec<WebhookSubscription>, DppError> {
            Ok(self.subscriptions.lock().unwrap().clone())
        }

        async fn get(&self, id: Uuid) -> Result<Option<WebhookSubscription>, DppError> {
            Ok(self
                .subscriptions
                .lock()
                .unwrap()
                .iter()
                .find(|subscription| subscription.id == id)
                .cloned())
        }

        async fn deactivate(&self, id: Uuid) -> Result<bool, DppError> {
            let mut subscriptions = self.subscriptions.lock().unwrap();
            let Some(subscription) = subscriptions
                .iter_mut()
                .find(|subscription| subscription.id == id)
            else {
                return Ok(false);
            };
            subscription.active = false;
            Ok(true)
        }
    }

    #[derive(Default)]
    struct MemoryOutbox {
        test_deliveries: Mutex<Vec<(Uuid, String, String)>>,
    }

    #[async_trait]
    impl WebhookOutbox for MemoryOutbox {
        async fn enqueue(&self, _: &str, _: &str, _: Option<&str>) -> Result<u64, DppError> {
            Ok(0)
        }

        async fn enqueue_for(
            &self,
            subscription_id: Uuid,
            event_type: &str,
            body: &str,
            _: Option<&str>,
        ) -> Result<u64, DppError> {
            self.test_deliveries.lock().unwrap().push((
                subscription_id,
                event_type.to_owned(),
                body.to_owned(),
            ));
            Ok(1)
        }

        async fn receivers_due(&self) -> Result<Vec<Uuid>, DppError> {
            Ok(Vec::new())
        }

        async fn next_due(&self, _: Uuid) -> Result<Option<WebhookDeliveryRow>, DppError> {
            Ok(None)
        }

        async fn mark_delivered(&self, _: Uuid) -> Result<(), DppError> {
            Ok(())
        }

        async fn mark_attempt_failed(&self, _: Uuid, _: String, _: bool) -> Result<(), DppError> {
            Ok(())
        }

        async fn close_overdue(
            &self,
            _: std::time::Duration,
            _: i32,
        ) -> Result<WebhookClosed, DppError> {
            Ok(WebhookClosed::default())
        }

        async fn status_counts(&self) -> Result<WebhookCounts, DppError> {
            Ok(WebhookCounts::default())
        }
    }

    fn service() -> (WebhookService, Arc<MemorySubscriptions>, Arc<MemoryOutbox>) {
        let subscriptions = Arc::new(MemorySubscriptions::default());
        let outbox = Arc::new(MemoryOutbox::default());
        let service = WebhookService::new(
            Arc::clone(&subscriptions) as Arc<dyn WebhookSubscriptionStore>,
            Arc::clone(&outbox) as Arc<dyn WebhookOutbox>,
            false,
        );
        (service, subscriptions, outbox)
    }

    fn request(events: Vec<&str>) -> CreateWebhookRequest {
        CreateWebhookRequest {
            url: "https://hooks.example.test/events".into(),
            events: events.into_iter().map(str::to_owned).collect(),
            description: Some("CI receiver".into()),
        }
    }

    #[tokio::test]
    async fn create_lists_and_deactivates_a_subscription_with_a_one_time_secret() {
        let (service, subscriptions, _) = service();
        let created = service
            .create(request(vec!["*"]))
            .await
            .expect("a valid HTTPS subscription is created");

        assert!(created.secret.starts_with("whsec_"));
        assert_eq!(created.secret.len(), "whsec_".len() + 43);
        assert_eq!(
            subscriptions.created_secret.lock().unwrap().as_deref(),
            Some(created.secret.as_str())
        );

        let listed = service.list().await.expect("subscriptions are listed");
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].id, created.subscription.id);
        assert!(listed[0].active);

        service
            .deactivate(created.subscription.id)
            .await
            .expect("an existing subscription can be deactivated");
        let listed = service
            .list()
            .await
            .expect("retired subscriptions remain listed");
        assert!(!listed[0].active);
        assert!(service.deactivate(Uuid::now_v7()).await.is_err());
    }

    #[tokio::test]
    async fn creation_rejects_an_event_filter_containing_only_blank_values() {
        let (service, subscriptions, _) = service();

        assert!(service.create(request(vec!["  ", "\t"])).await.is_err());
        assert!(subscriptions.subscriptions.lock().unwrap().is_empty());
    }

    /// `fan_out` compares names to the letter, so each of these would be a webhook that
    /// looks active and is never sent anything.
    #[tokio::test]
    async fn creation_refuses_an_event_this_node_does_not_send() {
        let (service, subscriptions, _) = service();
        let published = subjects::PASSPORT_PUBLISHED;
        let misspelt = published.replace("published", "publised");
        let wildcard = published.replace("published", "*");

        for unknown in [misspelt.as_str(), wildcard.as_str(), WEBHOOK_TEST_EVENT] {
            let Err(DppError::Validation(refused)) =
                service.create(request(vec![published, unknown])).await
            else {
                panic!("{unknown} is accepted");
            };
            let refused = refused.to_string();
            assert!(refused.contains(unknown), "{refused}");
            assert!(
                refused.contains(published),
                "names what there is: {refused}"
            );
        }
        assert!(subscriptions.subscriptions.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn creation_takes_every_event_there_is_and_trims_the_names() {
        let (service, _, _) = service();
        let all = service.create(request(subjects::ALL.to_vec())).await;
        assert_eq!(all.expect("created").subscription.events, subjects::ALL);

        let spaced = format!(" {} ", subjects::PASSPORT_PUBLISHED);
        let trimmed = service.create(request(vec![&spaced, ""])).await;
        assert_eq!(
            trimmed.expect("created").subscription.events,
            [subjects::PASSPORT_PUBLISHED]
        );
    }

    #[tokio::test]
    async fn test_delivery_enqueues_the_synthetic_event_for_its_subscription() {
        let (service, _, outbox) = service();
        let created = service
            .create(request(vec![subjects::PASSPORT_PUBLISHED]))
            .await
            .expect("a valid subscription is created");

        service
            .test(created.subscription.id)
            .await
            .expect("the test event is enqueued");
        let deliveries = outbox.test_deliveries.lock().unwrap().clone();
        assert_eq!(deliveries.len(), 1);
        assert_eq!(deliveries[0].0, created.subscription.id);
        assert_eq!(deliveries[0].1, WEBHOOK_TEST_EVENT);
        let body: serde_json::Value =
            serde_json::from_str(&deliveries[0].2).expect("the event body is valid JSON");
        assert_eq!(body["eventType"], WEBHOOK_TEST_EVENT);
        assert_eq!(
            body["data"]["subscriptionId"],
            created.subscription.id.to_string()
        );
        assert!(service.test(Uuid::now_v7()).await.is_err());
    }
}
