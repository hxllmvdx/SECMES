//! Run with ./scripts/dev.sh test. Uses an isolated database and real AMQP queues.
use crypto_core::{CipherConfig, CipherKind, Device, ModeKind, PaddingKind};
use proto::v1::{
    auth_client::AuthClient, client_frame::Action, contacts_client::ContactsClient,
    delivery_client::DeliveryClient, keys_client::KeysClient, rooms_client::RoomsClient,
    server_frame::Event, *,
};
use tokio::{
    sync::mpsc,
    time::{Duration, timeout},
};
use tokio_stream::wrappers::ReceiverStream;
use tonic::{
    Code, Request,
    transport::{Certificate, Channel, ClientTlsConfig, Endpoint},
};
use uuid::Uuid;

fn uuid() -> String {
    Uuid::new_v4().to_string()
}
fn auth<T>(t: &Tokens, body: T) -> Request<T> {
    let mut r = Request::new(body);
    r.metadata_mut().insert(
        "authorization",
        format!("Bearer {}", t.access).parse().unwrap(),
    );
    r
}
fn user(t: &Tokens) -> String {
    t.user.as_ref().unwrap().id.clone()
}
fn id(s: &str) -> Id {
    Id { id: s.to_owned() }
}
async fn account(channel: Channel, name: &str) -> Tokens {
    let mut c = AuthClient::new(channel);
    let login = Credentials {
        login: name.into(),
        password: uuid(),
        display_name: String::new(),
    };
    c.register(login.clone()).await.unwrap();
    let mut duplicate = login.clone();
    duplicate.login = name.to_uppercase();
    assert_eq!(
        c.register(duplicate).await.unwrap_err().code(),
        Code::AlreadyExists
    );
    c.login(login).await.unwrap().into_inner()
}
struct Pipe {
    tx: mpsc::Sender<ClientFrame>,
    rx: tonic::Streaming<ServerFrame>,
}
impl Pipe {
    async fn open(channel: Channel, t: &Tokens) -> Self {
        let (tx, rx) = mpsc::channel(16);
        let rx = DeliveryClient::new(channel)
            .tunnel(auth(t, ReceiverStream::new(rx)))
            .await
            .unwrap()
            .into_inner();
        let mut p = Self { tx, rx };
        assert!(matches!(p.next().await, Event::Snapshot(_)));
        p
    }
    async fn send(&self, a: Action) {
        self.tx.send(ClientFrame { action: Some(a) }).await.unwrap()
    }
    async fn next(&mut self) -> Event {
        timeout(Duration::from_secs(8), self.rx.message())
            .await
            .expect("event timeout")
            .unwrap()
            .expect("stream closed")
            .event
            .unwrap()
    }
    async fn data(&mut self) -> Event {
        loop {
            match self.next().await {
                Event::RoomChanged(_) | Event::ContactChanged(_) => continue,
                e => return e,
            }
        }
    }
    async fn join(&mut self, r: &str) {
        self.send(Action::Join(r.into())).await;
        assert_eq!(self.data().await, Event::Joined(r.into()))
    }
}
fn packet(room: &str, kind: Kind, payload: Vec<u8>) -> Envelope {
    Envelope {
        room_id: room.into(),
        version: 1,
        kind: kind as i32,
        packet_id: uuid(),
        payload,
        ..Default::default()
    }
}
async fn relay(sender: &mut Pipe, receiver: &mut Pipe, e: Envelope) -> Incoming {
    sender.send(Action::Send(e.clone())).await;
    assert_eq!(sender.data().await, Event::Accepted(e.packet_id.clone()));
    let Event::Incoming(incoming) = receiver.data().await else {
        panic!("missing delivery")
    };
    assert_eq!(incoming.envelope.as_ref(), Some(&e));
    incoming
}
async fn ack(sender: &mut Pipe, receiver: &mut Pipe, incoming: Incoming) {
    receiver.send(Action::Receipt(incoming.delivery_id)).await;
    assert_eq!(
        sender.data().await,
        Event::Delivered(incoming.envelope.unwrap().packet_id)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires local TLS, PostgreSQL and RabbitMQ"]
async fn encrypted_chat() {
    assert!(
        std::env::var("DATABASE_URL")
            .unwrap()
            .contains("/secmes_test_")
    );
    let socket = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    let (stop, shutdown) = tokio::sync::oneshot::channel();
    let mut server = tokio::spawn(server::serve(socket, async {
        let _ = shutdown.await;
    }));
    let ca =
        std::fs::read(std::path::PathBuf::from(std::env::var("TLS_DIR").unwrap()).join("ca.pem"))
            .unwrap();
    let endpoint = Endpoint::from_shared(format!("https://{addr}"))
        .unwrap()
        .tls_config(
            ClientTlsConfig::new()
                .ca_certificate(Certificate::from_pem(ca))
                .domain_name("localhost"),
        )
        .unwrap();
    let ch = tokio::select! {
        result=&mut server=>panic!("server startup failed: {result:?}"),
        result=timeout(Duration::from_secs(20),endpoint.connect())=>result.unwrap().unwrap()
    };
    timeout(Duration::from_secs(60), scenario(ch))
        .await
        .unwrap();
    stop.send(()).unwrap();
    timeout(Duration::from_secs(5), server)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
}
async fn scenario(ch: Channel) {
    let alice = account(ch.clone(), "alice").await;
    let bob = account(ch.clone(), "bob").await;
    let mut contacts = ContactsClient::new(ch.clone());
    let mut rooms = RoomsClient::new(ch.clone());
    let mut keys = KeysClient::new(ch.clone());
    let mut sessions = AuthClient::new(ch.clone());
    assert_eq!(
        rooms.list(Empty {}).await.unwrap_err().code(),
        Code::Unauthenticated
    );
    let create = CreateRoom {
        request_id: uuid(),
        peer_id: user(&bob),
        suite: Some(Suite {
            cipher: Cipher::Serpent as i32,
            mode: Mode::Cbc as i32,
            padding: Padding::Zeros as i32,
        }),
    };
    assert_eq!(
        rooms
            .create(auth(&alice, create.clone()))
            .await
            .unwrap_err()
            .code(),
        Code::PermissionDenied
    );
    let peer = contacts
        .find_by_login(auth(
            &alice,
            Login {
                login: "BOB".into(),
            },
        ))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(peer.id, user(&bob));
    contacts.request(auth(&alice, id(&peer.id))).await.unwrap();
    assert!(
        contacts
            .respond(auth(
                &alice,
                Decision {
                    user_id: user(&bob),
                    accept: true
                }
            ))
            .await
            .is_err()
    );
    contacts
        .respond(auth(
            &bob,
            Decision {
                user_id: user(&alice),
                accept: true,
            },
        ))
        .await
        .unwrap();
    assert_eq!(
        contacts
            .list(auth(&alice, Empty {}))
            .await
            .unwrap()
            .into_inner()
            .contacts[0]
            .status,
        "accepted"
    );

    let a = Device::generate().unwrap();
    let mut b = Device::generate().unwrap();
    let bundle = b.issue_bundle().unwrap();
    let (opk_id, opk) = bundle.one_time_prekey.clone().unwrap();
    for (device, t) in [(&a, &alice), (&b, &bob)] {
        let public = device.public().unwrap();
        keys.publish_identity(auth(
            t,
            Identity {
                dh: public.dh,
                signing: public.signing.to_vec(),
            },
        ))
        .await
        .unwrap();
    }
    let identity = keys
        .get_identity(auth(&alice, id(&user(&bob))))
        .await
        .unwrap()
        .into_inner();
    let key = PreKey {
        signed_id: bundle.signed_prekey_id,
        signed_key: bundle.signed_prekey.clone(),
        signature: bundle.signature.clone(),
        one_time_id: opk_id,
        one_time_key: opk,
    };
    keys.upload_bundles(auth(
        &bob,
        Upload {
            identity: Some(identity.clone()),
            keys: vec![key.clone()],
        },
    ))
    .await
    .unwrap();
    let room = rooms
        .create(auth(&alice, create.clone()))
        .await
        .unwrap()
        .into_inner()
        .id;
    assert_eq!(
        rooms
            .create(auth(&alice, create.clone()))
            .await
            .unwrap()
            .into_inner()
            .id,
        room
    );
    assert!(keys.claim_bundle(auth(&bob, id(&room))).await.is_err());
    let mut keys2 = keys.clone();
    let (left, right) = tokio::join!(
        keys.claim_bundle(auth(&alice, id(&room))),
        keys2.claim_bundle(auth(&alice, id(&room)))
    );
    let claimed = left.unwrap().into_inner();
    assert_eq!(claimed, right.unwrap().into_inner());
    assert_eq!(
        claimed,
        Bundle {
            identity: Some(identity),
            key: Some(key)
        }
    );

    let identity = claimed.identity.unwrap();
    let prekey = claimed.key.unwrap();
    let bundle = crypto_core::PreKeyBundle {
        identity: crypto_core::x3dh::PublicIdentity {
            dh: identity.dh,
            signing: identity.signing.try_into().unwrap(),
        },
        signed_prekey_id: prekey.signed_id,
        signed_prekey: prekey.signed_key,
        signature: prekey.signature,
        one_time_prekey: Some((prekey.one_time_id, prekey.one_time_key)),
    };
    let mut x = Pipe::open(ch.clone(), &alice).await;
    let mut y = Pipe::open(ch.clone(), &bob).await;
    x.join(&room).await;
    let config = CipherConfig {
        cipher: CipherKind::Serpent,
        mode: ModeKind::Cbc,
        padding: PaddingKind::Zeros,
    };
    let (mut ca, invite) = a
        .start(
            room.as_bytes(),
            config,
            &b.public().unwrap(),
            &bundle,
            b"hello\0",
        )
        .unwrap();
    let first = packet(
        &room,
        Kind::Invitation,
        serde_json::to_vec(&invite).unwrap(),
    );
    x.send(Action::Send(first.clone())).await;
    assert!(matches!(x.data().await,Event::Failed(f) if f.code=="PEER_OFFLINE"));
    y.join(&room).await;
    assert_eq!(x.data().await, Event::PeerReady(room.clone()));
    assert_eq!(y.data().await, Event::PeerReady(room.clone()));
    let got = relay(&mut x, &mut y, first).await;
    x.send(Action::Receipt(got.delivery_id.clone())).await;
    assert!(matches!(x.data().await,Event::Failed(f) if f.code=="UNKNOWN_DELIVERY"));
    let invite = serde_json::from_slice(&got.envelope.as_ref().unwrap().payload).unwrap();
    let (mut cb, pt) = b
        .accept(room.as_bytes(), config, &a.public().unwrap(), &invite)
        .unwrap();
    assert_eq!(pt, b"hello\0");
    ack(&mut x, &mut y, got).await;
    assert_eq!(
        rooms
            .get(auth(&alice, id(&room)))
            .await
            .unwrap()
            .into_inner()
            .status,
        "active"
    );

    let reply = cb.encrypt("Привет".as_bytes()).unwrap();
    let got = relay(
        &mut y,
        &mut x,
        packet(&room, Kind::Message, serde_json::to_vec(&reply).unwrap()),
    )
    .await;
    let msg = serde_json::from_slice(&got.envelope.as_ref().unwrap().payload).unwrap();
    assert_eq!(ca.decrypt(&msg).unwrap(), "Привет".as_bytes());
    ack(&mut y, &mut x, got).await;

    let mut data: Vec<_> = (0..crypto_core::chunker::CHUNK_SIZE + 17)
        .map(|i| (i % 251) as u8)
        .collect();
    *data.last_mut().unwrap() = 0;
    let (enc, header) = ca.send_file(data.len() as u64).unwrap();
    let mut enc = enc.into_transfer();
    let mut start = packet(&room, Kind::FileStart, serde_json::to_vec(&header).unwrap());
    let transfer = uuid();
    start.transfer_id = transfer.clone();
    let got = relay(&mut x, &mut y, start).await;
    let header = serde_json::from_slice(&got.envelope.as_ref().unwrap().payload).unwrap();
    let mut dec = cb.receive_file(&header).unwrap().into_transfer();
    ack(&mut x, &mut y, got).await;
    let mut output = Vec::new();
    for (index, chunk) in data.chunks(crypto_core::chunker::CHUNK_SIZE).enumerate() {
        let mut p = packet(&room, Kind::FileChunk, enc.transform(chunk).unwrap());
        p.transfer_id = transfer.clone();
        p.index = index as u64;
        let got = relay(&mut x, &mut y, p).await;
        output.extend(
            dec.transform(&got.envelope.as_ref().unwrap().payload)
                .unwrap(),
        );
        ack(&mut x, &mut y, got).await;
    }
    assert_eq!(data, output);
    assert!(dec.next_input_len().is_none());
    // Cancel with an unacknowledged packet. No subsequent chunk may slip through.
    let (aborted, h) = ca.send_file(1).unwrap();
    let mut start = packet(&room, Kind::FileStart, serde_json::to_vec(&h).unwrap());
    let cancel = Cancel {
        room_id: room.clone(),
        transfer_id: uuid(),
    };
    start.transfer_id = cancel.transfer_id.clone();
    let _ = relay(&mut x, &mut y, start).await;
    y.send(Action::Cancel(cancel.clone())).await;
    assert!(matches!(x.data().await,Event::Failed(f) if f.code=="CANCELLED"));
    assert_eq!(y.data().await, Event::Cancelled(cancel.clone()));
    assert_eq!(x.data().await, Event::Cancelled(cancel.clone()));
    let mut late = packet(
        &room,
        Kind::FileChunk,
        aborted.into_transfer().transform(&[1]).unwrap(),
    );
    late.transfer_id = cancel.transfer_id;
    x.send(Action::Send(late)).await;
    assert!(matches!(x.data().await,Event::Failed(f) if f.code=="CANCELLED"));
    // Disconnect before ACK, then retry exactly the same bytes via a fresh queue.
    let message = ca.encrypt(b"retry").unwrap();
    let retry = packet(&room, Kind::Message, serde_json::to_vec(&message).unwrap());
    let lost = relay(&mut x, &mut y, retry.clone()).await;
    drop(y);
    assert_eq!(x.data().await, Event::PeerLeft(room.clone()));
    assert!(matches!(x.data().await,Event::Failed(f) if f.code=="PEER_OFFLINE"));
    let mut y = Pipe::open(ch.clone(), &bob).await;
    y.join(&room).await;
    assert_eq!(y.data().await, Event::PeerReady(room.clone()));
    assert_eq!(x.data().await, Event::PeerReady(room.clone()));
    y.send(Action::Receipt(lost.delivery_id)).await;
    assert!(matches!(y.data().await,Event::Failed(f) if f.code=="UNKNOWN_DELIVERY"));
    let got = relay(&mut x, &mut y, retry).await;
    let msg = serde_json::from_slice(&got.envelope.as_ref().unwrap().payload).unwrap();
    assert_eq!(cb.decrypt(&msg).unwrap(), b"retry");
    ack(&mut x, &mut y, got).await;
    x.send(Action::Disconnect(Disconnect {
        room_id: room.clone(),
        target_id: user(&bob),
    }))
    .await;
    assert_eq!(y.data().await, Event::Left(room.clone()));
    assert_eq!(x.data().await, Event::PeerLeft(room.clone()));
    rooms.close(auth(&alice, id(&room))).await.unwrap();
    assert!(
        rooms
            .list(auth(&bob, Empty {}))
            .await
            .unwrap()
            .into_inner()
            .rooms
            .is_empty()
    );
    let new_room = rooms
        .create(auth(
            &alice,
            CreateRoom {
                request_id: uuid(),
                ..create
            },
        ))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(
        keys.claim_bundle(auth(&alice, id(&new_room.id)))
            .await
            .unwrap_err()
            .code(),
        Code::FailedPrecondition
    );
    contacts
        .remove(auth(&alice, id(&user(&bob))))
        .await
        .unwrap();
    assert_eq!(
        rooms
            .get(auth(&alice, id(&new_room.id)))
            .await
            .unwrap()
            .into_inner()
            .status,
        "closed"
    );
    let refresh = RefreshToken {
        refresh: alice.refresh.clone(),
    };
    let fresh = sessions
        .refresh(refresh.clone())
        .await
        .unwrap()
        .into_inner();
    assert!(sessions.refresh(refresh).await.is_err());
    assert!(contacts.list(auth(&alice, Empty {})).await.is_err());
    sessions.logout(auth(&fresh, Empty {})).await.unwrap();
    assert!(contacts.list(auth(&fresh, Empty {})).await.is_err());
}
