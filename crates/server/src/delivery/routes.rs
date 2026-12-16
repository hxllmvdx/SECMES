use super::*;
use std::{
    collections::VecDeque,
    sync::{Mutex, MutexGuard},
};

pub(super) type Sender = mpsc::Sender<ResultS<pb::ServerFrame>>;
pub(super) struct Peer {
    pub generation: String,
    pub queue: String,
    pub tx: Sender,
    pub stop: tokio::sync::watch::Sender<bool>,
    pub rooms: HashMap<String, pb::Room>,
    // Suppress late chunks, bounded independently of payload volume.
    pub cancelled: VecDeque<pb::Cancel>,
}
impl Peer {
    fn emit(&self, event: Event) {
        // A slow reader must not block other users or silently lose control events.
        if self
            .tx
            .try_send(Ok(pb::ServerFrame { event: Some(event) }))
            .is_err()
        {
            self.stop.send_replace(true);
        }
    }
}
#[derive(Clone)]
pub(super) struct Flight {
    pub from: String,
    pub to: String,
    pub room: String,
    pub packet: String,
    pub transfer: String,
    pub invitation: bool,
    pub started: Instant,
}
#[derive(Default)]
pub(super) struct Hub {
    peers: HashMap<String, Peer>,
    // No ciphertext is retained in the routing table.
    pub flights: HashMap<String, Flight>,
}
#[derive(Default)]
pub(crate) struct Routes(Mutex<Hub>);

pub(super) fn other<'a>(room: &'a pb::Room, uid: &str) -> &'a str {
    if room.creator_id == uid {
        &room.guest_id
    } else {
        &room.creator_id
    }
}
pub(super) fn failed(id: &str, code: &str) -> Event {
    Event::Failed(pb::Failure {
        id: id.into(),
        code: code.into(),
    })
}
impl Routes {
    pub(super) fn hub(&self) -> MutexGuard<'_, Hub> {
        self.0.lock().unwrap()
    }
    pub(crate) fn notify(&self, uid: &str, event: Event) {
        self.hub().emit(uid, event)
    }
    pub(crate) fn revoke(&self, uid: &str) {
        self.hub().remove(uid)
    }
    pub(crate) fn shutdown(&self) {
        let mut h = self.hub();
        for p in h.peers.values() {
            p.stop.send_replace(true);
        }
        h.peers.clear();
        h.flights.clear();
    }
    pub(crate) fn closed(&self, room: &str, a: &str, b: &str) {
        let mut h = self.hub();
        for uid in [a, b] {
            h.leave(uid, room);
            h.emit(uid, Event::RoomChanged(room.into()))
        }
    }
}
impl Hub {
    pub fn emit(&self, uid: &str, event: Event) {
        if let Some(p) = self.peers.get(uid) {
            p.emit(event)
        }
    }
    pub fn current(&self, uid: &str, generation: &str) -> bool {
        self.peers
            .get(uid)
            .is_some_and(|p| p.generation == generation && !*p.stop.borrow())
    }
    pub fn finish(&mut self, uid: &str, generation: &str) {
        // A stopped generation still needs cleanup, unless it has been replaced.
        if self
            .peers
            .get(uid)
            .is_some_and(|p| p.generation == generation)
        {
            self.remove(uid)
        }
    }
    pub fn insert(&mut self, uid: &str, peer: Peer) {
        self.remove(uid);
        self.peers.insert(uid.into(), peer);
    }
    pub fn remove(&mut self, uid: &str) {
        if let Some(p) = self.peers.remove(uid) {
            p.stop.send_replace(true);
            for (id, room) in p.rooms {
                self.emit(other(&room, uid), Event::PeerLeft(id));
            }
            self.invalidate(|f| f.from == uid || f.to == uid, "PEER_OFFLINE");
        }
    }
    fn invalidate(&mut self, predicate: impl Fn(&Flight) -> bool, code: &str) {
        let peers = &self.peers;
        self.flights.retain(|_, f| {
            if !predicate(f) {
                return true;
            }
            if let Some(p) = peers.get(&f.from) {
                p.emit(failed(&f.packet, code))
            }
            false
        })
    }
    pub fn join(&mut self, uid: &str, room: pb::Room) {
        let peer = other(&room, uid).to_owned();
        let id = room.id.clone();
        let Some(p) = self.peers.get_mut(uid) else {
            return;
        };
        p.rooms.insert(id.clone(), room);
        p.emit(Event::Joined(id.clone()));
        if self.joined(&peer, &id).is_some() {
            self.emit(&peer, Event::PeerReady(id.clone()));
            self.emit(uid, Event::PeerReady(id));
        }
    }
    fn joined(&self, uid: &str, room: &str) -> Option<&pb::Room> {
        self.peers.get(uid)?.rooms.get(room)
    }
    pub fn leave(&mut self, uid: &str, id: &str) {
        if let Some(room) = self.peers.get_mut(uid).and_then(|p| p.rooms.remove(id)) {
            self.emit(uid, Event::Left(id.into()));
            self.emit(other(&room, uid), Event::PeerLeft(id.into()));
            self.invalidate(|f| f.room == id, "NOT_JOINED");
        }
    }
    pub fn disconnect(&mut self, uid: &str, d: pb::Disconnect) {
        let id = &d.room_id;
        let Some(room) = self.joined(uid, id) else {
            return self.emit(uid, failed(id, "NOT_JOINED"));
        };
        let peer = other(room, uid).to_owned();
        if d.target_id != uid
            && (room.creator_id != uid || (!d.target_id.is_empty() && d.target_id != peer))
        {
            return self.emit(uid, failed(id, "FORBIDDEN"));
        }
        if d.target_id.is_empty() || d.target_id == uid {
            self.leave(uid, id)
        }
        if d.target_id.is_empty() || d.target_id == peer {
            self.leave(&peer, id)
        }
    }
    pub fn cancel(&mut self, uid: &str, c: pb::Cancel) {
        let Some(room) = self.joined(uid, &c.room_id) else {
            return self.emit(uid, failed(&c.room_id, "NOT_JOINED"));
        };
        let peer = other(room, uid).to_owned();
        self.invalidate(
            |f| f.room == c.room_id && f.transfer == c.transfer_id,
            "CANCELLED",
        );
        for target in [uid, peer.as_str()] {
            if let Some(p) = self.peers.get_mut(target) {
                if p.cancelled.len() >= 256 {
                    p.cancelled.pop_front();
                }
                p.cancelled.push_back(c.clone());
            }
        }
        self.emit(&peer, Event::Cancelled(c.clone()));
        self.emit(uid, Event::Cancelled(c));
    }
    pub fn reserve(
        &mut self,
        uid: &str,
        generation: &str,
        e: &pb::Envelope,
    ) -> Result<(String, String), &'static str> {
        if !self.current(uid, generation) {
            return Err("EXPIRED");
        }
        let room = self.joined(uid, &e.room_id).ok_or("NOT_JOINED")?;
        let invitation = e.kind() == pb::Kind::Invitation;
        if room.status == "pending" && !invitation {
            return Err("NOT_ACTIVE");
        }
        if invitation && uid != room.creator_id {
            return Err("FORBIDDEN");
        }
        let dest = other(room, uid);
        if !e.transfer_id.is_empty()
            && [uid, dest].iter().any(|u| {
                self.peers.get(*u).is_some_and(|p| {
                    p.cancelled
                        .iter()
                        .any(|c| c.room_id == e.room_id && c.transfer_id == e.transfer_id)
                })
            })
        {
            return Err("CANCELLED");
        }
        let peer = self
            .peers
            .get(dest)
            .filter(|p| !*p.stop.borrow() && p.rooms.contains_key(&e.room_id))
            .ok_or("PEER_OFFLINE")?;
        if self
            .flights
            .values()
            .any(|f| f.from == uid && f.packet == e.packet_id)
        {
            return Err("IN_FLIGHT");
        }
        if self.flights.values().filter(|f| f.to == dest).count() >= 8 {
            return Err("BACKPRESSURE");
        }
        let flight = Flight {
            from: uid.into(),
            to: dest.into(),
            room: e.room_id.clone(),
            packet: e.packet_id.clone(),
            invitation,
            transfer: e.transfer_id.clone(),
            started: Instant::now(),
        };
        let queue = peer.queue.clone();
        let token = id();
        self.flights.insert(token.clone(), flight);
        Ok((queue, token))
    }
    pub fn activated(&mut self, f: &Flight) {
        for uid in [&f.from, &f.to] {
            if let Some(r) = self
                .peers
                .get_mut(uid)
                .and_then(|p| p.rooms.get_mut(&f.room))
            {
                r.status = "active".into();
            }
            self.emit(uid, Event::RoomChanged(f.room.clone()));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn session(
        h: &mut Hub,
        uid: &str,
        generation: &str,
    ) -> mpsc::Receiver<ResultS<pb::ServerFrame>> {
        let (tx, rx) = mpsc::channel(16);
        let (stop, _) = tokio::sync::watch::channel(false);
        h.insert(
            uid,
            Peer {
                generation: generation.into(),
                queue: id(),
                tx,
                stop,
                rooms: HashMap::new(),
                cancelled: Default::default(),
            },
        );
        rx
    }
    #[test]
    fn bounded_delivery_window_and_replaced_stream() {
        let mut h = Hub::default();
        let _a = session(&mut h, "alice", "a");
        let _b = session(&mut h, "bob", "b");
        let room = pb::Room {
            id: id(),
            creator_id: "alice".into(),
            guest_id: "bob".into(),
            status: "active".into(),
            suite: None,
        };
        for user in ["alice", "bob"] {
            h.join(user, room.clone());
        }
        let mut p = pb::Envelope {
            room_id: room.id,
            kind: pb::Kind::Message.into(),
            ..Default::default()
        };
        for _ in 0..8 {
            p.packet_id = id();
            h.reserve("alice", "a", &p).unwrap();
        }
        assert_eq!(h.reserve("alice", "a", &p), Err("IN_FLIGHT"));
        p.packet_id = id();
        assert_eq!(h.reserve("alice", "a", &p), Err("BACKPRESSURE"));
        let _new = session(&mut h, "bob", "c");
        h.finish("bob", "b");
        assert!(h.current("bob", "c"));
        assert!(h.flights.is_empty());
        assert_eq!(h.reserve("alice", "a", &p), Err("PEER_OFFLINE"));
    }
    #[test]
    fn slow_consumer_cleanup() {
        let mut h = Hub::default();
        let _rx = session(&mut h, "alice", "a");
        for _ in 0..17 {
            h.emit("alice", Event::Joined(id()))
        }
        assert!(!h.current("alice", "a"));
        h.finish("alice", "a");
        assert!(h.peers.is_empty());
    }
}
