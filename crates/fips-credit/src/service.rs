//! Private negotiation for a directly connected last-hop forwarding provider.
use super::{CreditForwarder, Route};
use fips_core::{
    NodeAddr, PeerIdentity,
    node::{ForwardingOutcome, OriginatedSessionObserver, OriginatedSessionRequest},
};
use fips_credit_link::{CreditLink, ServiceHandler, ServiceRequest};
use peer_payments::{
    AccountStore, Agreement, ControlMessage as Msg, Controller, Keypair, PurchaseIntent, Signed,
    WireMessage, sign_message,
};
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
    time::{SystemTime, UNIX_EPOCH},
};

const SERVICE: &str = "fips.forwarding.attempt_bytes";
const LIFETIME: u64 = 300;
pub fn now() -> Result<u64, String> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(err)
}
fn err(e: impl std::fmt::Display) -> String {
    e.to_string()
}

impl Route {
    pub fn direct(payer: &str, dest: &str) -> Result<Self, String> {
        let ingress_pubkey = hex::decode(payer)
            .map_err(err)?
            .try_into()
            .map_err(|_| "invalid payer")?;
        let destination = NodeAddr::from_slice(&hex::decode(dest).map_err(err)?).map_err(err)?;
        Ok(Self {
            ingress_pubkey,
            next_hop: destination,
            destination,
        })
    }
    fn terms(a: &Agreement) -> Result<Self, String> {
        let route = Self::direct(
            &a.payer,
            a.resource.rsplit(':').next().ok_or("missing destination")?,
        )?;
        if a.service != SERVICE || route.resource() != a.resource {
            return Err("unsupported credit service or route".into());
        }
        Ok(route)
    }
}

pub struct RelayCredit {
    pub store: Arc<Mutex<AccountStore>>,
    pub policy: Arc<CreditForwarder>,
    pub sent: Arc<SentMeter>,
    key: Keypair,
    price_sat: u64,
    unit_bytes: u64,
}
impl RelayCredit {
    pub fn new(
        store: Arc<Mutex<AccountStore>>,
        key: Keypair,
        identity: &PeerIdentity,
        price_sat: u64,
        unit_bytes: u64,
    ) -> Result<Self, String> {
        if price_sat == 0 || unit_bytes == 0 {
            return Err("invalid forwarding price".into());
        }
        Ok(Self {
            store,
            key,
            policy: Arc::new(CreditForwarder::new(identity)),
            sent: Arc::default(),
            price_sat,
            unit_bytes,
        })
    }
    fn terms(&self, a: &Agreement, peer: &str) -> Result<Route, String> {
        if a.payer != peer
            || a.provider != self.key.x_only_public_key().0.to_string()
            || a.price_sat != self.price_sat
            || a.price_per_units != self.unit_bytes
            || a.expires_at
                .checked_sub(a.created_at)
                .is_none_or(|d| d > LIFETIME)
        {
            return Err("forwarding terms outside local policy".into());
        }
        Route::terms(a)
    }
}
impl ServiceHandler for RelayCredit {
    fn handle(&self, peer: &str, request: ServiceRequest) -> Result<Msg, String> {
        let mut store = self
            .store
            .lock()
            .map_err(|_| "credit account unavailable")?;
        let t = now()?;
        match request {
            ServiceRequest::Terms(mut a) => {
                a.price_sat = self.price_sat;
                a.price_per_units = self.unit_bytes;
                a.max_amount_sat = a.amount_for(a.max_units).map_err(err)?;
                let route = self.terms(&a, peer)?;
                if !self.policy.room(&route, &a.id).map_err(err)? {
                    return Err("route unavailable".into());
                }
                if a.max_amount_sat
                    > store
                        .book()
                        .seller()
                        .available_credit_sat(peer)
                        .map_err(err)?
                {
                    return Err("credit limit exceeded".into());
                }
                Ok(Msg::Offer(
                    Controller::new(&mut store, &self.key)
                        .map_err(err)?
                        .offer(a, t)
                        .map_err(err)?,
                ))
            }
            ServiceRequest::Control(Msg::Acceptance(accepted)) => {
                let a = &accepted.payload;
                let route = self.terms(a, peer)?;
                // Serialize installs outside the packet lock. Admission can keep
                // consuming other routes while the journal persists this grant.
                let _install = self
                    .policy
                    .installing
                    .lock()
                    .map_err(|_| "route unavailable")?;
                if !self.policy.room(&route, &a.id).map_err(err)? {
                    return Err("route unavailable".into());
                }
                let mut c = Controller::new(&mut store, &self.key).map_err(err)?;
                let offer = c.offer(a.clone(), t).map_err(err)?;
                let opened = c.open(&offer, &accepted, t).map_err(err)?;
                if let Some(window) = opened.allowance {
                    self.policy
                        .install_locked(route.clone(), window)
                        .map_err(err)?;
                }
                let windows = self
                    .policy
                    .windows
                    .lock()
                    .map_err(|_| "meter unavailable")?;
                if !windows
                    .get(&route)
                    .is_some_and(|m| !m.sealed && m.window.agreement().id == a.id)
                {
                    return Err("meter unavailable".into());
                }
                Ok(Msg::Offer(offer))
            }
            ServiceRequest::Usage { agreement_id } => {
                let a = store
                    .book()
                    .seller()
                    .agreement(&agreement_id)
                    .filter(|a| a.payer == peer)
                    .ok_or("unknown route")?;
                let units = if let Some(r) = store
                    .book()
                    .seller()
                    .accepted_receipt(&agreement_id)
                    .filter(|r| r.payload.final_receipt)
                {
                    r.payload.cumulative_units
                } else {
                    self.policy
                        .seal(&Route::terms(a)?, &agreement_id)
                        .map_err(err)?
                };
                Ok(Msg::Usage {
                    agreement_id,
                    units,
                })
            }
            ServiceRequest::Control(Msg::Receipt(r)) => {
                let id = &r.payload.agreement_id;
                let a = store
                    .book()
                    .seller()
                    .agreement(id)
                    .filter(|a| {
                        a.payer == peer && r.payload.payer == peer && r.payload.final_receipt
                    })
                    .ok_or("unknown final receipt")?;
                let route = Route::terms(a)?;
                let replay = store
                    .book()
                    .seller()
                    .accepted_receipt(id)
                    .is_some_and(|old| old.payload == r.payload);
                // A malformed receipt must not freeze somebody else's service.
                let used = if replay {
                    r.payload.cumulative_units
                } else {
                    let meters = self
                        .policy
                        .windows
                        .lock()
                        .map_err(|_| "meter unavailable")?;
                    let m = meters
                        .get(&route)
                        .filter(|m| m.sealed && m.window.agreement().id == *id)
                        .ok_or("final usage required")?;
                    m.initial - m.window.remaining()
                };
                let ack = Controller::new(&mut store, &self.key)
                    .map_err(err)?
                    .receive_receipt(&r, used)
                    .map_err(err)?;
                if !replay {
                    self.policy.remove(&route).map_err(err)?;
                }
                Ok(Msg::Acknowledgement(ack))
            }
            ServiceRequest::Control(Msg::NettingProposal(proposal))
                if proposal.payload.left == peer =>
            {
                let ack = Controller::new(&mut store, &self.key)
                    .map_err(err)?
                    .accept_netting(&proposal)
                    .map_err(err)?;
                Ok(Msg::NettingAcknowledgement(ack))
            }
            _ => Err("unsupported forwarding request".into()),
        }
    }
}

#[derive(Default, Debug)]
pub struct SentMeter(Mutex<BTreeMap<(NodeAddr, NodeAddr), Sent>>);
#[derive(Debug)]
struct Sent {
    id: String,
    bytes: u64,
    max: u64,
    created_at: u64,
    expires_at: u64,
}
impl OriginatedSessionObserver for SentMeter {
    fn observe(&self, r: &OriginatedSessionRequest<'_>) -> Option<u64> {
        if let Ok(mut meters) = self.0.lock()
            && let Some(m) = meters.get_mut(&(r.next_hop, r.destination))
            && now().is_ok_and(|t| t >= m.created_at && t < m.expires_at)
        {
            m.bytes = m
                .bytes
                .saturating_add(r.session_payload.len() as u64)
                .min(m.max);
        }
        None
    }
    fn complete(&self, _: u64, _: ForwardingOutcome) {}
}
impl RelayCredit {
    /// Clear opposite completed debts at par. Only the canonical initiator
    /// prepares a proposal. An interrupted exchange resumes those exact terms.
    pub async fn net_connected(
        &self,
        link: &CreditLink,
        connected: &[String],
    ) -> Result<(), String> {
        let peers = {
            let store = self.store.try_lock().map_err(|_| "credit account busy")?;
            let account = store.book();
            let owner = self.key.x_only_public_key().0.to_string();
            let debts: std::collections::BTreeSet<_> = account
                .available_debts()
                .map(|(a, _)| a.provider.as_str())
                .collect();
            let mut peers: std::collections::BTreeSet<_> = account
                .pending_nettings()
                .filter(|n| n.left == owner)
                .map(|n| n.right.clone())
                .collect();
            peers.extend(
                account
                    .available_claims()
                    .filter(|(a, _)| a.payer > owner && debts.contains(a.payer.as_str()))
                    .map(|(a, _)| a.payer.clone()),
            );
            peers.retain(|p| connected.contains(p));
            peers
        };
        for peer in peers {
            let store = self.store.clone();
            let key = self.key;
            let p = peer.clone();
            let proposal = tokio::task::spawn_blocking(move || {
                let mut s = store.lock().map_err(|_| "credit account unavailable")?;
                Controller::new(&mut s, &key)
                    .map_err(err)?
                    .propose_netting(&p)
                    .map_err(err)
            })
            .await
            .map_err(err)??;
            let Some(proposal) = proposal else { continue };
            let Ok(Msg::NettingAcknowledgement(ack)) = link
                .service_call(
                    &peer,
                    ServiceRequest::Control(Msg::NettingProposal(proposal.clone())),
                )
                .await
            else {
                continue;
            };
            if ack.payload != proposal.payload {
                continue;
            }
            let store = self.store.clone();
            tokio::task::spawn_blocking(move || {
                let mut s = store.lock().map_err(|_| "credit account unavailable")?;
                Controller::new(&mut s, &key)
                    .map_err(err)?
                    .finish_netting(&ack)
                    .map_err(err)
            })
            .await
            .map_err(err)??;
        }
        Ok(())
    }
    /// The local wallet supplies both the byte allowance and absolute price ceiling.
    pub async fn buy(
        &self,
        link: &CreditLink,
        provider: PeerIdentity,
        destination: NodeAddr,
        units: u64,
        max_sat: u64,
    ) -> Result<String, String> {
        let id = format!("{:032x}", rand::random::<u128>());
        let payer = self.key.x_only_public_key().0.to_string();
        let peer = provider.pubkey().to_string();
        let route = Route::direct(&payer, &destination.to_string())?;
        let resource = route.resource();
        let t = now()?;
        let terms = Agreement {
            id: id.clone(),
            payer,
            provider: peer.clone(),
            service: SERVICE.into(),
            resource: resource.clone(),
            max_units: units,
            price_sat: max_sat,
            price_per_units: units,
            max_amount_sat: max_sat,
            created_at: t,
            expires_at: t + LIFETIME,
        };
        let Msg::Offer(offer) = link
            .service_call(&peer, ServiceRequest::Terms(terms))
            .await?
        else {
            return Err("expected signed offer".into());
        };
        if offer.payload.id != id {
            return Err("offer id mismatch".into());
        }
        let intent = PurchaseIntent {
            provider: &peer,
            service: SERVICE,
            resource: &resource,
            units,
            max_price_sat: max_sat,
            price_per_units: units,
            max_amount_sat: max_sat,
            max_duration_secs: LIFETIME,
        };
        let meter_key = (*provider.node_addr(), destination);
        let accepted = {
            let mut store = self
                .store
                .lock()
                .map_err(|_| "credit account unavailable")?;
            let mut meters = self.sent.0.lock().map_err(|_| "meter unavailable")?;
            if meters.len() >= 128 || meters.contains_key(&meter_key) {
                return Err("outgoing route already active or full".into());
            }
            let accepted = Controller::new(&mut store, &self.key)
                .map_err(err)?
                .accept_offer(&offer, &intent, now()?)
                .map_err(err)?;
            meters.insert(
                meter_key,
                Sent {
                    id: id.clone(),
                    bytes: 0,
                    max: units,
                    created_at: accepted.payload.created_at,
                    expires_at: accepted.payload.expires_at,
                },
            );
            accepted
        };
        self.open_purchase(link, &accepted)
            .await
            .map_err(|e| format!("agreement {id} pending: {e}"))?;
        Ok(id)
    }
    async fn open_purchase(
        &self,
        link: &CreditLink,
        accepted: &Signed<Agreement>,
    ) -> Result<(), String> {
        let Msg::Offer(ack) = link
            .service_call(
                &accepted.payload.provider,
                ServiceRequest::Control(Msg::Acceptance(accepted.clone())),
            )
            .await?
        else {
            return Err("expected forwarding acknowledgement".into());
        };
        if ack.payload != accepted.payload {
            return Err("wrong forwarding acknowledgement".into());
        }
        Ok(())
    }
    pub async fn retry_open(&self, link: &CreditLink, id: &str) -> Result<(), String> {
        let a = self
            .store
            .lock()
            .map_err(|_| "credit account unavailable")?
            .book()
            .buyer()
            .agreement(id)
            .cloned()
            .ok_or("unknown purchase")?;
        if !self
            .sent
            .0
            .lock()
            .map_err(|_| "meter unavailable")?
            .values()
            .any(|m| m.id == id)
        {
            return Err("local byte meter unavailable".into());
        }
        let signature = sign_message(&self.key, &WireMessage::Agreement(a.clone())).map_err(err)?;
        self.open_purchase(
            link,
            &Signed {
                payload: a,
                signature,
            },
        )
        .await
    }
    pub async fn close(&self, link: &CreditLink, id: &str) -> Result<u64, String> {
        let (a, persisted) = {
            let s = self
                .store
                .lock()
                .map_err(|_| "credit account unavailable")?;
            let b = s.book().buyer();
            (
                b.agreement(id).cloned().ok_or("unknown purchase")?,
                b.authorized_receipt(id)
                    .filter(|r| r.final_receipt)
                    .cloned(),
            )
        };
        let receipt = if let Some(r) = persisted {
            Signed {
                signature: sign_message(&self.key, &WireMessage::Receipt(r.clone()))
                    .map_err(err)?,
                payload: r,
            }
        } else {
            let Msg::Usage {
                agreement_id,
                units,
            } = link
                .service_call(
                    &a.provider,
                    ServiceRequest::Usage {
                        agreement_id: id.into(),
                    },
                )
                .await?
            else {
                return Err("expected final byte count".into());
            };
            let local = self
                .sent
                .0
                .lock()
                .map_err(|_| "meter unavailable")?
                .values()
                .find(|m| m.id == id)
                .map(|m| m.bytes)
                .ok_or("missing local byte evidence")?;
            if agreement_id != id || units > local {
                return Err("unverified forwarding usage".into());
            }
            let mut s = self
                .store
                .lock()
                .map_err(|_| "credit account unavailable")?;
            Controller::new(&mut s, &self.key)
                .map_err(err)?
                .receipt(id, units, true)
                .map_err(err)?
        };
        let Msg::Acknowledgement(ack) = link
            .service_call(
                &a.provider,
                ServiceRequest::Control(Msg::Receipt(receipt.clone())),
            )
            .await?
        else {
            return Err("receipt pending".into());
        };
        if ack.payload != receipt.payload {
            return Err("wrong receipt".into());
        }
        let mut s = self
            .store
            .lock()
            .map_err(|_| "credit account unavailable")?;
        Controller::new(&mut s, &self.key)
            .map_err(err)?
            .acknowledge(&ack)
            .map_err(err)?;
        self.sent
            .0
            .lock()
            .map_err(|_| "meter unavailable")?
            .retain(|_, m| m.id != id);
        a.amount_for(ack.payload.cumulative_units).map_err(err)
    }
}
