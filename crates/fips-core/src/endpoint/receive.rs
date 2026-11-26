use super::{ENDPOINT_RECV_BATCH_MAX, FipsEndpointMessage, FipsEndpointServiceDatagram};
use crate::node::{
    EndpointDataDelivery, EndpointEventReceiver, EndpointServiceDatagramDelivery,
    EndpointServiceEventReceiver,
};
use std::collections::VecDeque;

pub(super) trait EndpointEventQueue {
    type Delivery;
    type Public;

    async fn recv_messages(&mut self) -> Option<Vec<Self::Delivery>>;
    fn try_recv_messages(&mut self) -> Option<Vec<Self::Delivery>>;
    fn blocking_recv_messages(&mut self) -> Option<Vec<Self::Delivery>>;
    fn release_messages(&self, count: usize);
    fn into_public(delivery: Self::Delivery) -> Self::Public;
}

impl EndpointEventQueue for EndpointEventReceiver {
    type Delivery = EndpointDataDelivery;
    type Public = FipsEndpointMessage;

    async fn recv_messages(&mut self) -> Option<Vec<Self::Delivery>> {
        self.recv().await.map(|event| event.messages)
    }
    fn try_recv_messages(&mut self) -> Option<Vec<Self::Delivery>> {
        self.try_recv().ok().map(|event| event.messages)
    }
    fn blocking_recv_messages(&mut self) -> Option<Vec<Self::Delivery>> {
        self.blocking_recv().map(|event| event.messages)
    }
    fn release_messages(&self, count: usize) {
        EndpointEventReceiver::release_messages(self, count);
    }
    fn into_public(message: Self::Delivery) -> Self::Public {
        FipsEndpointMessage {
            source_peer: message.source_peer,
            data: message.payload,
            enqueued_at_ms: message.enqueued_at_ms,
        }
    }
}

impl EndpointEventQueue for EndpointServiceEventReceiver {
    type Delivery = EndpointServiceDatagramDelivery;
    type Public = FipsEndpointServiceDatagram;

    async fn recv_messages(&mut self) -> Option<Vec<Self::Delivery>> {
        self.recv().await.map(|event| event.messages)
    }
    fn try_recv_messages(&mut self) -> Option<Vec<Self::Delivery>> {
        self.try_recv().ok().map(|event| event.messages)
    }
    fn blocking_recv_messages(&mut self) -> Option<Vec<Self::Delivery>> {
        self.blocking_recv().map(|event| event.messages)
    }
    fn release_messages(&self, count: usize) {
        EndpointServiceEventReceiver::release_messages(self, count);
    }
    fn into_public(message: Self::Delivery) -> Self::Public {
        FipsEndpointServiceDatagram {
            source_peer: message.source_peer,
            source_port: message.source_port,
            destination_port: message.destination_port,
            data: message.payload,
            enqueued_at_ms: message.enqueued_at_ms,
        }
    }
}

pub(super) struct BatchReceiveState<Q: EndpointEventQueue> {
    rx: Q,
    pending: VecDeque<Q::Delivery>,
}

pub(super) type EndpointReceiveState = BatchReceiveState<EndpointEventReceiver>;
pub(super) type ServiceReceiveState = BatchReceiveState<EndpointServiceEventReceiver>;

impl<Q: EndpointEventQueue> BatchReceiveState<Q> {
    pub(super) fn new(rx: Q) -> Self {
        Self {
            rx,
            pending: VecDeque::new(),
        }
    }

    fn drain_pending_and_ready(&mut self, out: &mut Vec<Q::Public>, max: usize) {
        let mut released = 0usize;
        while out.len() < max {
            let Some(message) = self.pending.pop_front() else {
                break;
            };
            out.push(Q::into_public(message));
            released += 1;
        }
        self.rx.release_messages(released);
        self.drain_try_recv(out, max);
    }

    fn drain_try_recv(&mut self, out: &mut Vec<Q::Public>, max: usize) {
        while out.len() < max {
            let Some(messages) = self.rx.try_recv_messages() else {
                break;
            };
            self.push_messages_into(messages, out, max);
        }
    }

    fn push_messages_into(
        &mut self,
        messages: Vec<Q::Delivery>,
        out: &mut Vec<Q::Public>,
        limit: usize,
    ) {
        let mut released = 0usize;
        for message in messages {
            if out.len() < limit {
                out.push(Q::into_public(message));
                released += 1;
            } else {
                self.pending.push_back(message);
            }
        }
        self.rx.release_messages(released);
    }

    pub(super) async fn recv_batch_into(
        &mut self,
        out: &mut Vec<Q::Public>,
        max: usize,
    ) -> Option<usize> {
        let max = max.clamp(1, ENDPOINT_RECV_BATCH_MAX);
        out.clear();
        self.drain_pending_and_ready(out, max);
        if out.is_empty() {
            let messages = self.rx.recv_messages().await?;
            self.push_messages_into(messages, out, max);
            self.drain_try_recv(out, max);
        }
        Some(out.len())
    }

    pub(super) fn blocking_recv_batch_into(
        &mut self,
        out: &mut Vec<Q::Public>,
        max: usize,
    ) -> Option<usize> {
        let max = max.clamp(1, ENDPOINT_RECV_BATCH_MAX);
        out.clear();
        self.drain_pending_and_ready(out, max);
        if out.is_empty() {
            let messages = self.rx.blocking_recv_messages()?;
            self.push_messages_into(messages, out, max);
            self.drain_try_recv(out, max);
        }
        Some(out.len())
    }
}
