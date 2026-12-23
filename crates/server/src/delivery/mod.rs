mod broker;
mod routes;
pub(crate) use broker::probe;
pub(crate) use routes::Routes;

use super::*;
use broker::Broker;
use lapin::{
    acker::Acker,
    options::{BasicAckOptions, BasicRejectOptions},
};
use pb::client_frame::Action;
use prost::Message;
use routes::{Peer, failed};
use std::{
    collections::HashMap,
    time::{Duration, Instant},
};
use tokio::sync::mpsc;
use tokio_stream::{StreamExt, wrappers::ReceiverStream};

const OPEN_TIMEOUT: Duration = Duration::from_secs(10);
const ACK_TIMEOUT: Duration = Duration::from_secs(60);

struct Tunnel {
    api: Api,
    uid: String,
    generation: String,
    broker: Broker,
    pending: HashMap<String, Acker>,
}
impl Tunnel {
    fn current(&self) -> bool {
        self.api.routes.hub().current(&self.uid, &self.generation)
    }
    fn event(&self, event: Event) {
        let h = self.api.routes.hub();
        if h.current(&self.uid, &self.generation) {
            h.emit(&self.uid, event)
        }
    }
    async fn publish(&self, e: pb::Envelope) -> anyhow::Result<()> {
        let file = matches!(e.kind(), pb::Kind::FileChunk | pb::Kind::FileStart);
        if e.version != 1
            || e.kind() == pb::Kind::Unspecified
            || e.payload.is_empty()
            || e.payload.len() > 512 * 1024
            || !valid_id(&e.packet_id)
            || !valid_id(&e.room_id)
            || (file && !valid_id(&e.transfer_id))
            || (!file && !e.transfer_id.is_empty())
            || (e.kind() != pb::Kind::FileChunk && e.index != 0)
        {
            self.event(failed(&e.packet_id, "INVALID_PACKET"));
            return Ok(());
        }
        let reservation = self
            .api
            .routes
            .hub()
            .reserve(&self.uid, &self.generation, &e);
        let (queue, token) = match reservation {
            Ok(r) => r,
            Err(code) => {
                self.event(failed(&e.packet_id, code));
                return Ok(());
            }
        };
        let accepted = tokio::time::timeout(
            OPEN_TIMEOUT,
            self.broker.publish(&queue, &token, &e.encode_to_vec()),
        )
        .await??;
        if accepted {
            self.event(Event::Accepted(e.packet_id))
        } else {
            self.api.routes.hub().flights.remove(&token);
            self.event(failed(&e.packet_id, "UNROUTABLE"));
        }
        Ok(())
    }
    async fn receive(&mut self, d: lapin::message::Delivery) -> anyhow::Result<()> {
        let token = d
            .properties
            .message_id()
            .as_ref()
            .map(ToString::to_string)
            .unwrap_or_default();
        let envelope = pb::Envelope::decode(d.data.as_slice())?;
        let sent = {
            let h = self.api.routes.hub();
            if h.current(&self.uid, &self.generation)
                && h.flights.get(&token).is_some_and(|f| {
                    f.to == self.uid && f.packet == envelope.packet_id && f.room == envelope.room_id
                })
            {
                h.emit(
                    &self.uid,
                    Event::Incoming(pb::Incoming {
                        delivery_id: token.clone(),
                        envelope: Some(envelope),
                    }),
                );
                true
            } else {
                false
            }
        };
        if sent {
            self.pending.insert(token, d.acker);
        } else {
            d.reject(BasicRejectOptions { requeue: false }).await?;
        }
        Ok(())
    }
    async fn receipt(&mut self, token: String, accept: bool) -> anyhow::Result<()> {
        let Some(acker) = self.pending.remove(&token) else {
            self.event(failed(&token, "UNKNOWN_DELIVERY"));
            return Ok(());
        };
        let flight = self.api.routes.hub().flights.get(&token).cloned();
        let Some(f) = flight else {
            acker.reject(BasicRejectOptions { requeue: false }).await?;
            self.event(failed(&token, "EXPIRED"));
            return Ok(());
        };
        if accept && f.invitation {
            let _gate = self.api.changes.lock().await;
            if !self.api.routes.hub().flights.contains_key(&token) {
                acker.reject(BasicRejectOptions { requeue: false }).await?;
                return Ok(());
            }
            let updated = sqlx::query(
                "UPDATE rooms SET status='active' WHERE id=$1 AND guest=$2 AND status='pending'",
            )
            .bind(&f.room)
            .bind(&self.uid)
            .execute(&self.api.db)
            .await?;
            if updated.rows_affected() == 1 {
                self.api.routes.hub().activated(&f)
            }
        }
        if accept {
            anyhow::ensure!(
                acker.ack(BasicAckOptions::default()).await?,
                "ack channel closed"
            );
        } else {
            acker.reject(BasicRejectOptions { requeue: false }).await?;
        }
        let mut h = self.api.routes.hub();
        if h.flights.remove(&token).is_some() {
            h.emit(
                &f.from,
                if accept {
                    Event::Delivered(f.packet)
                } else {
                    failed(&f.packet, "REJECTED")
                },
            );
        }
        Ok(())
    }
    async fn action(&mut self, action: Action) -> anyhow::Result<()> {
        match action {
            Action::Send(e) => self.publish(e).await?,
            Action::Receipt(token) => self.receipt(token, true).await?,
            Action::Reject(token) => self.receipt(token, false).await?,
            Action::Join(id) => {
                let _gate = self.api.changes.lock().await;
                let room = self.api.room(&self.uid, &id).await;
                let mut h = self.api.routes.hub();
                if !h.current(&self.uid, &self.generation) {
                    return Ok(());
                }
                match room {
                    Ok(r) if r.status != "closed" => h.join(&self.uid, r),
                    Ok(_) => h.emit(&self.uid, failed(&id, "ROOM_CLOSED")),
                    Err(_) => h.emit(&self.uid, failed(&id, "NOT_FOUND")),
                }
            }
            control => {
                let mut h = self.api.routes.hub();
                if !h.current(&self.uid, &self.generation) {
                    return Ok(());
                }
                match control {
                    Action::Leave(id) => h.leave(&self.uid, &id),
                    Action::Disconnect(d) => h.disconnect(&self.uid, d),
                    Action::Cancel(c) if valid_id(&c.transfer_id) => h.cancel(&self.uid, c),
                    _ => h.emit(&self.uid, failed("", "INVALID_PACKET")),
                }
            }
        }
        Ok(())
    }
    async fn sweep(&mut self) -> anyhow::Result<()> {
        let stale = {
            let h = self.api.routes.hub();
            anyhow::ensure!(
                !h.flights
                    .values()
                    .any(|f| f.to == self.uid && f.started.elapsed() > ACK_TIMEOUT),
                "receipt timeout"
            );
            self.pending
                .keys()
                .filter(|k| !h.flights.contains_key(*k))
                .cloned()
                .collect::<Vec<_>>()
        };
        for key in stale {
            if let Some(a) = self.pending.remove(&key) {
                a.reject(BasicRejectOptions { requeue: false }).await?;
            }
        }
        Ok(())
    }
    async fn run(
        &mut self,
        mut input: tonic::Streaming<pb::ClientFrame>,
        mut stop: tokio::sync::watch::Receiver<bool>,
        expires: Duration,
    ) -> anyhow::Result<()> {
        let mut sweep = tokio::time::interval(Duration::from_secs(1));
        let expiry = tokio::time::sleep(expires);
        tokio::pin!(expiry);
        while self.current() {
            tokio::select! {
                _=stop.changed()=>break,
                _=&mut expiry=>{self.event(failed("","EXPIRED"));break}
                _=sweep.tick()=>self.sweep().await?,
                d=self.broker.consumer.next()=>match d{
                    Some(d)=>self.receive(d?).await?,
                    None=>break,
                },
                frame=input.message()=>match frame?{
                    Some(pb::ClientFrame{action:Some(action)})=>self.action(action).await?,
                    Some(_)=>self.event(failed("","INVALID_PACKET")),
                    None=>break
                }
            }
        }
        Ok(())
    }
}

#[tonic::async_trait]
impl pb::delivery_server::Delivery for Api {
    type TunnelStream = ReceiverStream<ResultS<pb::ServerFrame>>;
    async fn tunnel(
        &self,
        r: Request<tonic::Streaming<pb::ClientFrame>>,
    ) -> Rpc<Self::TunnelStream> {
        let uid = self.user(&r).await?;
        let hash = auth::token(&r)?;
        let broker = tokio::time::timeout(OPEN_TIMEOUT, Broker::open(&self.amqp))
            .await
            .ok()
            .and_then(Result::ok)
            .ok_or_else(|| Status::unavailable("broker unavailable"))?;
        let _gate = self.changes.lock().await;
        let ttl: f64 = sqlx::query_scalar(
            "SELECT extract(epoch from (access_until-now()))::float8 FROM sessions
            WHERE access_hash=$1 AND access_until>now()",
        )
        .bind(hash)
        .fetch_optional(&self.db)
        .await
        .map_err(db_error)?
        .ok_or_else(|| Status::unauthenticated("session expired"))?;
        let (tx, rx) = mpsc::channel(32);
        let (stop, signal) = tokio::sync::watch::channel(false);
        let generation = id();
        let snapshot = pb::Snapshot {
            contacts: self.contacts(&uid).await?,
            rooms: self.rooms(&uid).await?,
        };
        let peer = Peer {
            generation: generation.clone(),
            queue: broker.queue.clone(),
            tx,
            stop,
            rooms: HashMap::new(),
            cancelled: Default::default(),
        };
        {
            let mut h = self.routes.hub();
            h.insert(&uid, peer);
            h.emit(&uid, Event::Snapshot(snapshot));
        }
        let mut tunnel = Tunnel {
            api: self.clone(),
            uid,
            generation,
            broker,
            pending: HashMap::new(),
        };
        tokio::spawn(async move {
            if tunnel
                .run(r.into_inner(), signal, Duration::from_secs_f64(ttl))
                .await
                .is_err()
            {
                tracing::warn!("delivery stream interrupted");
            }
            {
                let mut h = tunnel.api.routes.hub();
                h.finish(&tunnel.uid, &tunnel.generation);
            }
            tunnel.broker.close().await;
        });
        Ok(Response::new(ReceiverStream::new(rx)))
    }
}
