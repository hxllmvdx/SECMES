use crate::{network::*, vault::Vault};
use anyhow::{Context, Result, bail, ensure};
use crypto_core::{Chat, Device, Invitation, Message, x3dh::PublicIdentity};
use proto::v1::{
    auth_client::AuthClient, client_frame::Action, contacts_client::ContactsClient,
    keys_client::KeysClient, rooms_client::RoomsClient, server_frame::Event, *,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::time::Duration;
use std::{
    collections::{HashMap, HashSet},
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};
use tokio::sync::{mpsc, oneshot};
#[path = "crypto.rs"]
mod crypto;
mod files;
use files::Transfer;

pub type Reply = oneshot::Sender<std::result::Result<Value, String>>;
pub type Call = (Command, Reply);
pub type Emit = Box<dyn Fn(Value) + Send + Sync>;
#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum Command {
    Find {
        login: String,
    },
    Request {
        id: String,
    },
    Respond {
        id: String,
        accept: bool,
    },
    Remove {
        id: String,
    },
    Create {
        id: String,
        suite: [i32; 3],
    },
    Join {
        id: String,
    },
    Leave {
        id: String,
    },
    Disconnect {
        id: String,
        target: String,
    },
    Close {
        id: String,
    },
    Text {
        id: String,
        text: String,
    },
    History {
        id: String,
        before: String,
    },
    Cancel {
        id: String,
    },
    Preview {
        room: String,
        id: String,
    },
    #[serde(skip)]
    File {
        room: String,
        path: PathBuf,
    },
    #[serde(skip)]
    Save {
        room: String,
        id: String,
        path: PathBuf,
    },
    Verify {
        id: String,
    },
    Logout,
}
#[derive(Serialize, Deserialize)]
struct IdentityState {
    device: Device,
    keys: Vec<crypto_core::PreKeyBundle>,
}
#[derive(Serialize, Deserialize)]
struct Session {
    chat: Chat,
    invitation: Vec<u8>,
    fingerprint: String,
    verified: bool,
}
#[derive(Serialize, Deserialize, Clone)]
pub struct Item {
    id: String,
    mine: bool,
    time: u64,
    text: String,
    name: String,
    size: u64,
    status: String,
}
impl Item {
    fn new(id: String, mine: bool, text: String, name: String, size: u64) -> Self {
        Self {
            id,
            mine,
            time: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis() as u64,
            text,
            name,
            size,
            status: if mine { "sending" } else { "received" }.into(),
        }
    }
}
enum Pending {
    Text(Item),
    Invite,
    Chunk(String),
}
pub struct Client {
    net: Net,
    db: Vault,
    identity: IdentityState,
    contacts: Vec<Contact>,
    rooms: HashMap<String, Room>,
    sessions: HashMap<String, Session>,
    joined: HashSet<String>,
    ready: HashSet<String>,
    left: HashSet<String>,
    pending: HashMap<String, (String, Pending)>,
    transfers: HashMap<String, Transfer>,
    cancelled: std::collections::VecDeque<String>,
    emit: Emit,
}
pub fn error(e: anyhow::Error) -> String {
    use tonic::Code::*;
    if let Some(s) = e.downcast_ref::<tonic::Status>() {
        return match s.code() {
            AlreadyExists => "Логин занят или запись уже существует",
            NotFound => "Пользователь или чат не найден",
            Unauthenticated => "Неверный логин или пароль, либо сессия истекла",
            InvalidArgument => "Проверьте логин, имя и пароль",
            ResourceExhausted => "Слишком много попыток. Повторите через минуту",
            Unavailable => "Сервер или очередь недоступны",
            PermissionDenied => "Действие недоступно",
            FailedPrecondition => {
                "Ключи недоступны. Проверьте устройство и подключение собеседника"
            }
            _ => "Ошибка запроса к серверу",
        }
        .into();
    }
    e.to_string()
}
impl Client {
    pub async fn new(net: Net, dir: &Path, password: &str, emit: Emit) -> Result<Self> {
        let db = Vault::open(dir, &net.me.id, password)?;
        let identity = match db.get("local", "identity")? {
            Some(v) => v,
            None => IdentityState {
                device: Device::generate()?,
                keys: vec![],
            },
        };
        let mut this = Self {
            net,
            db,
            identity,
            contacts: vec![],
            rooms: HashMap::new(),
            sessions: HashMap::new(),
            joined: HashSet::new(),
            ready: HashSet::new(),
            left: HashSet::new(),
            pending: HashMap::new(),
            transfers: HashMap::new(),
            cancelled: Default::default(),
            emit,
        };
        this.replenish().await?;
        Ok(this)
    }
    fn peer<'a>(&self, r: &'a Room) -> &'a str {
        if r.creator_id == self.net.me.id {
            &r.guest_id
        } else {
            &r.creator_id
        }
    }
    fn update(&self) {
        let contacts = self
            .contacts
            .iter()
            .filter_map(|c| {
                Some(json!({"peer":user(c.peer.as_ref()?),"status":c.status,"incoming":c.incoming}))
            })
            .collect::<Vec<_>>();
        let rooms = self
            .rooms
            .values()
            .map(|r| {
                let suite = r.suite.unwrap_or_default();
                let session = self.sessions.get(&r.id);
                json!({
                    "id": r.id, "peer": self.peer(r), "owner": r.creator_id == self.net.me.id,
                    "suite": [suite.cipher, suite.mode, suite.padding],
                    "joined": self.joined.contains(&r.id), "online": self.ready.contains(&r.id),
                    "active": r.status == "active" && session.is_some(),
                    "fingerprint": session.map(|s| &s.fingerprint),
                    "verified": session.is_some_and(|s| s.verified)
                })
            })
            .collect::<Vec<_>>();
        (self.emit)(
            json!({"type":"state","me":user(&self.net.me),"contacts":contacts,"rooms":rooms}),
        );
    }
    fn warn(&self, e: anyhow::Error) {
        (self.emit)(json!({"type":"error","message":error(e)}))
    }
    fn sync_rooms(&mut self, rooms: Vec<Room>) -> Result<()> {
        let old = std::mem::take(&mut self.rooms);
        for r in rooms {
            let id = &r.id;
            if !self.sessions.contains_key(id)
                && let Some(s) = self.db.get("session", id)?
            {
                self.sessions.insert(id.clone(), s);
            }
            if !old.contains_key(id) && !self.left.contains(id) {
                self.net.send(Action::Join(id.clone()))?;
            }
            self.rooms.insert(id.clone(), r);
        }
        for id in self.db.ids("session")? {
            if !self.rooms.contains_key(&id) {
                self.sessions.remove(&id);
                self.db.remove("session", &id)?;
            }
        }
        self.update();
        Ok(())
    }
    fn packet(
        &mut self,
        room: &str,
        kind: Kind,
        payload: Vec<u8>,
        transfer: &str,
        index: u64,
        pending: Pending,
    ) -> Result<()> {
        let packet_id = uuid();
        self.net.send(Action::Send(Envelope {
            room_id: room.into(),
            packet_id: packet_id.clone(),
            kind: kind as i32,
            payload,
            transfer_id: transfer.into(),
            index,
            version: 1,
        }))?;
        self.pending.insert(packet_id, (room.into(), pending));
        Ok(())
    }
    fn item(&self, room: &str, item: &Item) -> Result<()> {
        self.db.put(&format!("log/{room}"), &item.id, item)?;
        (self.emit)(json!({"type":"item","room":room,"item":item}));
        Ok(())
    }
    fn live(&mut self, id: &str) -> Result<&mut Session> {
        ensure!(
            self.ready.contains(id) && self.rooms.get(id).is_some_and(|r| r.status == "active"),
            "Собеседник отключён"
        );
        self.sessions.get_mut(id).context("Нет ключей чата")
    }
    fn text(&mut self, id: &str, text: String) -> Result<()> {
        ensure!(
            !text.trim().is_empty() && text.len() <= 32768,
            "Введите сообщение до 32 КиБ"
        );
        let s = self.live(id)?;
        let data = serde_json::to_vec(&s.chat.encrypt(text.as_bytes())?)?;
        self.db.put("session", id, &self.sessions[id])?;
        let item = Item::new(uuid(), true, text, String::new(), 0);
        self.packet(id, Kind::Message, data, "", 0, Pending::Text(item.clone()))?;
        self.item(id, &item)
    }
    async fn receive(&mut self, e: &Envelope) -> Result<()> {
        ensure!(e.version == 1);
        let room = &e.room_id;
        match e.kind() {
            Kind::Invitation => self.accept(e).await?,
            Kind::Message => {
                let m: Message = serde_json::from_slice(&e.payload)?;
                let text = String::from_utf8(self.live(room)?.chat.decrypt(&m)?)?;
                let item = Item::new(uuid(), false, text, String::new(), 0);
                self.db.atomic(|| {
                    self.db.put("session", room, &self.sessions[room])?;
                    self.db.put(&format!("log/{room}"), &item.id, &item)
                })?;
                (self.emit)(json!({"type":"item","room":room,"item":item}));
            }
            Kind::FileStart => self.begin_receive(e)?,
            Kind::FileChunk => self.receive_chunk(e)?,
            _ => bail!("Неизвестный пакет"),
        }
        Ok(())
    }
    fn finish(&mut self, packet: &str, ok: bool) -> Result<()> {
        if let Some((room, pending)) = self.pending.remove(packet) {
            match pending {
                Pending::Text(mut item) => {
                    item.status = if ok { "delivered" } else { "failed" }.into();
                    self.item(&room, &item)?
                }
                Pending::Chunk(t) => {
                    if ok {
                        if let Err(e) = self.next_chunk(&t) {
                            self.abort(&t, true)?;
                            return Err(e);
                        }
                    } else {
                        self.abort(&t, true)?
                    }
                }
                Pending::Invite => {}
            }
        }
        Ok(())
    }
    fn interrupt(&mut self, room: Option<&str>) -> Result<()> {
        let packets: Vec<_> = self
            .pending
            .iter()
            .filter(|(_, (r, _))| room.is_none_or(|id| id == r))
            .map(|(k, _)| k.clone())
            .collect();
        for p in packets {
            self.finish(&p, false)?
        }
        let jobs: Vec<_> = self
            .transfers
            .iter()
            .filter(|(_, t)| room.is_none_or(|r| r == t.room))
            .map(|(k, _)| k.clone())
            .collect();
        for t in jobs {
            self.abort(&t, false)?
        }
        Ok(())
    }
    async fn event(&mut self, event: Event) -> Result<()> {
        match event {
            Event::Snapshot(s) => {
                self.contacts = s.contacts;
                self.sync_rooms(s.rooms)?;
            }
            Event::ContactChanged(_) => {
                self.contacts = ContactsClient::new(self.net.ch.clone())
                    .list(self.net.req(Empty {})?)
                    .await?
                    .into_inner()
                    .contacts;
                self.update()
            }
            Event::RoomChanged(_) => {
                let rooms = RoomsClient::new(self.net.ch.clone())
                    .list(self.net.req(Empty {})?)
                    .await?
                    .into_inner()
                    .rooms;
                self.sync_rooms(rooms)?
            }
            Event::Joined(r) => {
                self.left.remove(&r);
                self.joined.insert(r);
                self.update()
            }
            Event::PeerReady(r) => {
                self.ready.insert(r.clone());
                self.update();
                self.invite(&r).await?
            }
            Event::Left(ref r) | Event::PeerLeft(ref r) => {
                if matches!(event, Event::Left(_)) {
                    self.joined.remove(r);
                    self.left.insert(r.clone());
                }
                self.ready.remove(r);
                self.interrupt(Some(r))?;
                self.update()
            }
            Event::Incoming(i) => {
                let e = i.envelope.context("Нет данных")?;
                // A chunk may already be in the stream when the receiver cancels.
                if self.cancelled.contains(&e.transfer_id) {
                    self.net.send(Action::Reject(i.delivery_id))?;
                    return Ok(());
                }
                if let Err(err) = self.receive(&e).await {
                    self.net.send(Action::Reject(i.delivery_id))?;
                    if !e.transfer_id.is_empty() {
                        self.abort(&e.transfer_id, true)?;
                    }
                    return Err(err.context("Не удалось проверить или сохранить входящие данные"));
                }
                self.net.send(Action::Receipt(i.delivery_id))?;
                if e.kind() == Kind::Invitation {
                    self.replenish().await?;
                }
            }
            Event::Delivered(id) => self.finish(&id, true)?,
            Event::Failed(f) => {
                self.finish(&f.id, false)?;
                if !matches!(f.code.as_str(), "CANCELLED" | "EXPIRED") {
                    bail!("Ошибка доставки · {}", f.code)
                }
            }
            Event::Cancelled(c) => self.abort(&c.transfer_id, false)?,
            Event::Accepted(_) => {}
        }
        Ok(())
    }
    pub async fn command(&mut self, c: Command) -> Result<Value> {
        use Command::*;
        let mut contacts = ContactsClient::new(self.net.ch.clone());
        let mut rooms = RoomsClient::new(self.net.ch.clone());
        match c {
            Find { login } => {
                return Ok(user(
                    &contacts
                        .find_by_login(self.net.req(Login { login })?)
                        .await?
                        .into_inner(),
                ));
            }
            Request { id } => {
                contacts.request(self.net.req(Id { id })?).await?;
            }
            Respond { id, accept } => {
                contacts
                    .respond(self.net.req(Decision {
                        user_id: id,
                        accept,
                    })?)
                    .await?;
            }
            Remove { id } => {
                contacts
                    .remove(self.net.req(Id { id: id.clone() })?)
                    .await?;
                self.db.remove("pin", &id)?;
            }
            Create {
                id,
                suite: [cipher, mode, padding],
            } => {
                let suite = Suite {
                    cipher,
                    mode,
                    padding,
                };
                config(suite)?;
                let room = rooms
                    .create(self.net.req(CreateRoom {
                        peer_id: id,
                        request_id: uuid(),
                        suite: Some(suite),
                    })?)
                    .await?
                    .into_inner();
                return Ok(json!(room.id));
            }
            Close { id } => {
                rooms.close(self.net.req(Id { id })?).await?;
            }
            Leave { id } => self.net.send(Action::Leave(id))?,
            Join { id } => self.net.send(Action::Join(id))?,
            Disconnect { id, target } => {
                self.net.send(Action::Disconnect(proto::v1::Disconnect {
                    room_id: id,
                    target_id: target,
                }))?
            }
            History { id, before } => return Ok(json!(self.db.history(&id, &before)?)),
            Text { id, text } => self.text(&id, text)?,
            File { room, path } => self.begin_send(&room, &path)?,
            Cancel { id } => self.abort(&id, true)?,
            Preview { room, id } => return self.preview(&room, &id),
            Save { room, id, path } => self.save(&room, &id, &path)?,
            Verify { id } => {
                let s = self.sessions.get_mut(&id).context("Нет ключей чата")?;
                s.verified = true;
                self.db.put("session", &id, s)?;
                self.update()
            }
            Logout => {
                AuthClient::new(self.net.ch.clone())
                    .logout(self.net.req(Empty {})?)
                    .await?;
            }
        }
        Ok(Value::Null)
    }
    async fn recover(&mut self, mut refresh: bool) -> Result<()> {
        self.interrupt(None)?;
        self.ready.clear();
        self.joined.clear();
        self.rooms.clear();
        (self.emit)(json!({"type":"offline"}));
        for n in 0..6 {
            tokio::time::sleep(Duration::from_secs(1 << n.min(3))).await;
            match self.net.reconnect(refresh).await {
                Ok(()) => return Ok(()),
                Err(e)
                    if e.downcast_ref::<tonic::Status>()
                        .is_some_and(|s| s.code() == tonic::Code::Unauthenticated) =>
                {
                    if refresh {
                        return Err(e);
                    }
                    refresh = true
                }
                Err(_) => {}
            }
        }
        bail!("Соединение прервано. Войдите снова")
    }
    pub async fn run(mut self, mut calls: mpsc::Receiver<Call>) {
        loop {
            tokio::select! {
                c=calls.recv()=>{
                    let Some((c,reply))=c else {break};
                    let logout=matches!(c,Command::Logout);
                    if logout{let _=self.interrupt(None);}
                    let result=self.command(c).await.map_err(error);
                    let _=reply.send(result);
                    if logout{break}
                }
                frame=self.net.rx.message()=>{
                    let e=frame.ok().flatten().and_then(|f|f.event);
                    let expired=matches!(&e,Some(Event::Failed(f)) if f.code=="EXPIRED"&&f.id.is_empty());
                    if let Some(event)=e && !expired{
                        if let Err(e)=self.event(event).await{self.warn(e)}
                    }else if let Err(e)=self.recover(expired).await{
                        (self.emit)(json!({"type":"ended","message":error(e)}));break
                    }
                }
            }
        }
    }
}
