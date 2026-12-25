use super::*;
use nostr::RelayMessage;

const CLOSED_REOPEN_INITIAL_SECS: u64 = 2;
const CLOSED_REOPEN_MAX_SECS: u64 = 60;
const CLOSED_REOPEN_RESET_AFTER: Duration = Duration::from_secs(60);
const MAX_LOGGED_CLOSED_REASON_CHARS: usize = 128;

#[derive(Debug, Clone)]
pub(super) struct ClosedSubReopenState {
    pending: bool,
    backoff_secs: u64,
    last_reopened: Option<Instant>,
}

impl Default for ClosedSubReopenState {
    fn default() -> Self {
        Self {
            pending: false,
            backoff_secs: CLOSED_REOPEN_INITIAL_SECS,
            last_reopened: None,
        }
    }
}

fn sanitize_relay_reason(reason: &str) -> String {
    let mut out = String::new();
    for ch in reason.chars().take(MAX_LOGGED_CLOSED_REASON_CHARS) {
        if ch.is_control() {
            out.extend(ch.escape_default());
        } else {
            out.push(ch);
        }
    }
    out
}

impl NostrDiscovery {
    pub(super) fn spawn_notify_loop(
        self: Arc<Self>,
        mut notifications: broadcast::Receiver<RelayPoolNotification>,
    ) -> JoinHandle<()> {
        tokio::spawn(async move {
            let started_at = Instant::now();
            let mut first_event_seen = false;
            info!("nostr notify loop entered");
            loop {
                let notification = match notifications.recv().await {
                    Ok(notification) => notification,
                    Err(broadcast::error::RecvError::Lagged(skipped)) => {
                        warn!(
                            skipped,
                            "nostr notification channel lagged; advert events dropped"
                        );
                        continue;
                    }
                    Err(broadcast::error::RecvError::Closed) => {
                        warn!("nostr notification channel closed; notify loop exiting");
                        break;
                    }
                };
                match notification {
                    RelayPoolNotification::Event { event, .. } => {
                        if !first_event_seen {
                            first_event_seen = true;
                            info!(
                                elapsed_ms = started_at.elapsed().as_millis() as u64,
                                "nostr notify loop received first event"
                            );
                        }
                        if event.kind == Kind::Custom(ADVERT_KIND) {
                            let _ = self.ingest_advert_event(event.as_ref()).await;
                            continue;
                        }

                        if event.kind == Kind::Custom(RATING_FACT_KIND) {
                            if self.process_rating_fact_event(event.as_ref()).await {
                                trace!(
                                    event = %short_id(&event.id.to_string()),
                                    "rating fact accepted for open-discovery trust cache"
                                );
                            }
                            continue;
                        }
                    }
                    RelayPoolNotification::Message {
                        relay_url,
                        message:
                            RelayMessage::Closed {
                                subscription_id,
                                message,
                            },
                    } => {
                        self.handle_relay_subscription_closed(
                            relay_url.to_string(),
                            subscription_id.to_string(),
                            message.as_ref(),
                        )
                        .await;
                    }
                    _ => {}
                }
            }
        })
    }

    async fn handle_relay_subscription_closed(
        self: &Arc<Self>,
        relay_url: String,
        subscription_id: String,
        reason: &str,
    ) {
        let Some((sub_name, filter)) = self.managed_subscription_filter(&subscription_id) else {
            return;
        };

        let key = (relay_url.clone(), subscription_id.clone());
        let delay = {
            let mut map = self.closed_sub_reopens.lock().await;
            let state = map.entry(key.clone()).or_default();
            if state.pending {
                return;
            }
            if state
                .last_reopened
                .is_some_and(|opened| opened.elapsed() >= CLOSED_REOPEN_RESET_AFTER)
            {
                state.backoff_secs = CLOSED_REOPEN_INITIAL_SECS;
            }
            let delay_secs = state.backoff_secs;
            state.backoff_secs = delay_secs.saturating_mul(2).min(CLOSED_REOPEN_MAX_SECS);
            state.pending = true;
            Duration::from_secs(delay_secs)
        };

        let is_auth_required = reason
            .trim_start()
            .get(..14)
            .is_some_and(|p| p.eq_ignore_ascii_case("auth-required:"));
        if !is_auth_required {
            warn!(
                relay = %relay_url,
                subscription = sub_name,
                retry_secs = delay.as_secs(),
                reason = %sanitize_relay_reason(reason),
                "Nostr relay closed subscription; scheduling reopen"
            );
        }

        let runtime = Arc::clone(self);
        let task_key = key.clone();
        let spawned = self
            .spawn_child_task(async move {
                tokio::time::sleep(delay).await;
                if runtime.shutting_down.load(Ordering::Acquire) {
                    return;
                }
                let still_configured =
                    runtime
                        .relay_config
                        .read()
                        .await
                        .advert_relays
                        .iter()
                        .any(|r| {
                            r == &relay_url
                                || nostr_sdk::RelayUrl::parse(r)
                                    .ok()
                                    .is_some_and(|u| u.as_str() == relay_url)
                        });
                if still_configured {
                    let sub_id = SubscriptionId::new(sub_name);
                    if let Ok(relay) = runtime.client.relay(&relay_url).await {
                        let _ = relay.unsubscribe(&sub_id).await;
                    }
                    match runtime
                        .client
                        .subscribe_with_id_to([relay_url.as_str()], sub_id, filter, None)
                        .await
                    {
                        Ok(output) if !output.success.is_empty() => {
                            debug!(
                                relay = %relay_url,
                                subscription = sub_name,
                                "Reopened Nostr subscription after relay CLOSED"
                            );
                        }
                        Ok(output) => {
                            warn!(
                                relay = %relay_url,
                                subscription = sub_name,
                                failed = ?output.failed,
                                "Failed to reopen Nostr subscription after relay CLOSED"
                            );
                        }
                        Err(error) => {
                            warn!(
                                relay = %relay_url,
                                subscription = sub_name,
                                error = %error,
                                "Failed to reopen Nostr subscription after relay CLOSED"
                            );
                        }
                    }
                }
                let mut map = runtime.closed_sub_reopens.lock().await;
                if let Some(state) = map.get_mut(&task_key) {
                    state.pending = false;
                    state.last_reopened = Some(Instant::now());
                }
            })
            .await;

        if !spawned {
            let mut map = self.closed_sub_reopens.lock().await;
            if let Some(state) = map.get_mut(&key) {
                state.pending = false;
            }
        }
    }

    fn managed_subscription_filter(&self, subscription_id: &str) -> Option<(&'static str, Filter)> {
        match subscription_id {
            "fips-ambient-adverts" if self.should_subscribe_ambient_adverts() => {
                Some(("fips-ambient-adverts", self.ambient_advert_filter()))
            }
            "fips-rating-facts"
                if self.config.uses_relay_peerfinding() && self.should_subscribe_rating_facts() =>
            {
                Some(("fips-rating-facts", self.rating_fact_filter()))
            }
            _ => None,
        }
    }
}
