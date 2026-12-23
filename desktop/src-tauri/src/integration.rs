//! Uses the same session actor, encrypted storage and network as the desktop.
use super::*;
use client::Command::*;
use network::*;
use std::time::Duration;
use tokio::time::{sleep, timeout};
struct Desktop {
    tx: mpsc::Sender<Call>,
    events: mpsc::UnboundedReceiver<Value>,
    id: String,
}
impl Desktop {
    async fn start(
        ch: tonic::transport::Channel,
        dir: &std::path::Path,
        c: Credentials,
        register: bool,
    ) -> Self {
        let net = Net::login(ch, c.clone(), register).await.unwrap();
        let id = net.me.id.clone();
        let (emit, events) = mpsc::unbounded_channel();
        let client = Client::new(
            net,
            dir,
            &c.password,
            Box::new(move |v| {
                let _ = emit.send(v);
            }),
        )
        .await
        .unwrap();
        let (tx, rx) = mpsc::channel(16);
        tokio::spawn(client.run(rx));
        let mut d = Self { tx, events, id };
        d.until(|v| v["type"] == "state").await;
        d
    }
    async fn call(&self, c: Command) -> Value {
        let kind = std::mem::discriminant(&c);
        dispatch(self.tx.clone(), c)
            .await
            .unwrap_or_else(|e| panic!("command {kind:?}: {e}"))
    }
    async fn until(&mut self, check: impl Fn(&Value) -> bool) -> Value {
        timeout(Duration::from_secs(30), async {
            loop {
                let v = self.events.recv().await.unwrap();
                assert!(v["type"] != "error" && v["type"] != "ended", "{v}");
                if check(&v) {
                    return v;
                }
            }
        })
        .await
        .expect("timed out waiting for desktop event")
    }
    async fn online(&mut self, room: &str) -> Value {
        self.until(|v| {
            v["rooms"][0]["id"] == room
                && v["rooms"][0]["active"] == true
                && v["rooms"][0]["online"] == true
        })
        .await
    }
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "scripts/dev.sh test"]
async fn desktop_roundtrip() {
    assert!(
        std::env::var("DATABASE_URL")
            .unwrap()
            .contains("/secmes_test_")
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let (stop, rx) = oneshot::channel();
    let server = tokio::spawn(server::serve(listener, async {
        let _ = rx.await;
    }));
    let ch = timeout(Duration::from_secs(20), async {
        loop {
            if let Ok(ch) = connect(&addr).await {
                break ch;
            }
            sleep(Duration::from_millis(100)).await
        }
    })
    .await
    .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let cred = |name: &str| Credentials {
        login: uuid(),
        password: uuid(),
        display_name: name.into(),
    };
    let c = cred("Борис");
    let mut a = Desktop::start(ch.clone(), dir.path(), cred("Алиса"), true).await;
    let mut b = Desktop::start(ch.clone(), dir.path(), c.clone(), true).await;
    let found = a
        .call(Find {
            login: c.login.clone(),
        })
        .await;
    assert_eq!(found["name"], "Борис");
    a.call(Request { id: b.id.clone() }).await;
    b.until(|v| v["contacts"][0]["incoming"] == true).await;
    b.call(Respond {
        id: a.id.clone(),
        accept: true,
    })
    .await;
    a.until(|v| v["contacts"][0]["status"] == "accepted").await;
    let id = a
        .call(Create {
            id: b.id.clone(),
            suite: [2, 6, 2],
        })
        .await
        .as_str()
        .unwrap()
        .to_string();
    let x = a.online(&id).await;
    let y = b.online(&id).await;
    assert_eq!(x["rooms"][0]["fingerprint"], y["rooms"][0]["fingerprint"]);
    b.call(Verify { id: id.clone() }).await;
    a.call(Text {
        id: id.clone(),
        text: "Привет!".into(),
    })
    .await;
    b.until(|v| v["item"]["text"] == "Привет!").await;
    a.until(|v| v["item"]["status"] == "delivered").await;
    let path = dir.path().join("test.bin");
    let bytes = vec![42u8; 270001];
    std::fs::write(&path, &bytes).unwrap();
    b.call(File {
        room: id.clone(),
        path,
    })
    .await;
    let file = a.until(|v| v["item"]["name"] == "test.bin").await;
    b.until(|v| v["item"]["status"] == "delivered").await;
    let out = dir.path().join("out");
    a.call(Save {
        room: id.clone(),
        id: file["item"]["id"].as_str().unwrap().to_owned(),
        path: out.clone(),
    })
    .await;
    assert_eq!(std::fs::read(out).unwrap(), bytes);
    b.call(Logout).await;
    drop(b);
    let mut b = Desktop::start(ch, dir.path(), c, false).await;
    assert_eq!(b.online(&id).await["rooms"][0]["verified"], true);
    let history = b
        .call(History {
            id: id.clone(),
            before: String::new(),
        })
        .await;
    assert_eq!(history[0]["text"], "Привет!");
    b.call(Text {
        id: id.clone(),
        text: "Ответ".into(),
    })
    .await;
    a.until(|v| v["item"]["text"] == "Ответ").await;
    b.until(|v| v["item"]["status"] == "delivered").await;
    a.call(Disconnect {
        id: id.clone(),
        target: String::new(),
    })
    .await;
    b.until(|v| v["rooms"][0]["joined"] == false).await;
    a.call(Join { id: id.clone() }).await;
    b.call(Join { id: id.clone() }).await;
    b.online(&id).await;
    a.call(Close { id: id.clone() }).await;
    b.until(|v| v["rooms"].as_array().is_some_and(Vec::is_empty))
        .await;
    let room = b
        .call(Create {
            id: a.id.clone(),
            suite: [1, 7, 4],
        })
        .await
        .as_str()
        .unwrap()
        .to_owned();
    a.online(&room).await;
    b.online(&room).await;
    let path = dir.path().join("cancel.bin");
    std::fs::File::create(&path)
        .unwrap()
        .set_len(4 * 1024 * 1024)
        .unwrap();
    a.call(File {
        room: room.clone(),
        path,
    })
    .await;
    let progress = b
        .until(|v| v["type"] == "progress" && v["done"].as_u64().unwrap() > 0)
        .await;
    b.call(Cancel {
        id: progress["id"].as_str().unwrap().to_owned(),
    })
    .await;
    a.until(|v| v["type"] == "stop" && v["id"] == progress["id"])
        .await;
    b.until(|v| v["type"] == "stop" && v["id"] == progress["id"])
        .await;
    let log = b
        .call(History {
            id: room.clone(),
            before: String::new(),
        })
        .await;
    assert_eq!(log, serde_json::json!([]));
    let db = rusqlite::Connection::open(dir.path().join(&b.id).join("history.sqlite")).unwrap();
    let partial:i64=db.query_row("SELECT COUNT(*) FROM records WHERE scope LIKE 'chunks/%' AND substr(scope,8) NOT IN (SELECT id FROM records WHERE scope LIKE 'log/%')",[],|row|row.get(0)).unwrap();
    assert_eq!(partial, 0);
    a.call(Text {
        id: room,
        text: "RC6".into(),
    })
    .await;
    b.until(|v| v["item"]["text"] == "RC6").await;
    a.until(|v| v["item"]["status"] == "delivered").await;
    a.call(Remove { id: b.id.clone() }).await;
    b.until(|v| v["rooms"].as_array().is_some_and(Vec::is_empty))
        .await;
    a.call(Logout).await;
    b.call(Logout).await;
    stop.send(()).unwrap();
    server.await.unwrap().unwrap();
}
