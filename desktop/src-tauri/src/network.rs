use anyhow::{Context, Result, bail};
use crypto_core::{
    CipherConfig, CipherKind, ModeKind, PaddingKind, PreKeyBundle, x3dh::PublicIdentity,
};
use proto::v1::{
    auth_client::AuthClient, delivery_client::DeliveryClient, keys_client::KeysClient, *,
};
use std::{path::PathBuf, time::Duration};
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use tonic::{
    Request, Streaming,
    transport::{Certificate, Channel, ClientTlsConfig, Endpoint},
};

pub fn id(s: &str) -> Id {
    Id { id: s.to_owned() }
}
pub fn uuid() -> String {
    uuid::Uuid::new_v4().to_string()
}
pub fn user(u: &User) -> serde_json::Value {
    serde_json::json!({"id":u.id,"login":u.login,"name":if u.display_name.is_empty(){&u.login}else{&u.display_name}})
}
pub fn config(s: Suite) -> Result<CipherConfig> {
    Ok(CipherConfig {
        cipher: match s.cipher {
            1 => CipherKind::Rc6,
            2 => CipherKind::Serpent,
            _ => bail!("Неизвестный алгоритм"),
        },
        mode: match s.mode {
            1 => ModeKind::Ecb,
            2 => ModeKind::Cbc,
            3 => ModeKind::Pcbc,
            4 => ModeKind::Cfb,
            5 => ModeKind::Ofb,
            6 => ModeKind::Ctr,
            7 => ModeKind::RandomDelta,
            _ => bail!("Неизвестный режим"),
        },
        padding: match s.padding {
            1 => PaddingKind::Zeros,
            2 => PaddingKind::Pkcs7,
            3 => PaddingKind::AnsiX923,
            4 => PaddingKind::Iso10126,
            _ => bail!("Неизвестная набивка"),
        },
    })
}
pub fn public(i: Identity) -> Result<PublicIdentity> {
    Ok(PublicIdentity {
        dh: i.dh,
        signing: i.signing.try_into().ok().context("Неверная подпись")?,
    })
}
pub fn bundle(b: Bundle) -> Result<PreKeyBundle> {
    let k = b.key.context("Нет ключа")?;
    Ok(PreKeyBundle {
        identity: public(b.identity.context("Нет ключей")?)?,
        signed_prekey_id: k.signed_id,
        signed_prekey: k.signed_key,
        signature: k.signature,
        one_time_prekey: Some((k.one_time_id, k.one_time_key)),
    })
}
pub async fn connect(addr: &str) -> Result<Channel> {
    let ca = std::env::var_os("SECMES_CA")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../secrets/dev/ca.pem")
        });
    let pem = std::fs::read(ca)
        .context("Не найден сертификат. Запустите scripts/dev.sh или задайте SECMES_CA")?;
    Endpoint::from_shared(format!("https://{addr}"))?
        .tls_config(ClientTlsConfig::new().ca_certificate(Certificate::from_pem(pem)))?
        .connect_timeout(Duration::from_secs(5))
        .timeout(Duration::from_secs(20))
        .connect()
        .await
        .context("Нет соединения с сервером. Проверьте адрес и сертификат")
}
pub struct Net {
    pub ch: Channel,
    pub me: User,
    tokens: Tokens,
    pub tx: mpsc::Sender<ClientFrame>,
    pub rx: Streaming<ServerFrame>,
}
fn auth<T>(tokens: &Tokens, body: T) -> Result<Request<T>> {
    let mut r = Request::new(body);
    r.metadata_mut().insert(
        "authorization",
        format!("Bearer {}", tokens.access).parse()?,
    );
    Ok(r)
}
impl Net {
    pub async fn login(ch: Channel, c: Credentials, register: bool) -> Result<Self> {
        let mut a = AuthClient::new(ch.clone());
        if register {
            a.register(c.clone()).await?;
        }
        let tokens = a.login(c).await?.into_inner();
        Self::open(ch, tokens).await
    }
    async fn open(ch: Channel, tokens: Tokens) -> Result<Self> {
        let me = tokens.user.clone().context("Нет профиля")?;
        let (tx, rx) = mpsc::channel(64);
        let rx = DeliveryClient::new(ch.clone())
            .tunnel(auth(&tokens, ReceiverStream::new(rx))?)
            .await?
            .into_inner();
        Ok(Self {
            ch,
            me,
            tokens,
            tx,
            rx,
        })
    }
    pub async fn reconnect(&mut self, refresh: bool) -> Result<()> {
        if refresh {
            self.tokens = AuthClient::new(self.ch.clone())
                .refresh(RefreshToken {
                    refresh: self.tokens.refresh.clone(),
                })
                .await?
                .into_inner();
        }
        *self = Self::open(self.ch.clone(), self.tokens.clone()).await?;
        Ok(())
    }
    pub fn req<T>(&self, body: T) -> Result<Request<T>> {
        auth(&self.tokens, body)
    }
    pub fn send(&self, action: client_frame::Action) -> Result<()> {
        self.tx
            .try_send(ClientFrame {
                action: Some(action),
            })
            .context("Очередь отправки недоступна")
    }
    pub async fn upload(&mut self, identity: PublicIdentity, keys: Vec<PreKey>) -> Result<()> {
        let mut api = KeysClient::new(self.ch.clone());
        let identity = Identity {
            dh: identity.dh,
            signing: identity.signing.to_vec(),
        };
        api.publish_identity(self.req(identity.clone())?).await
            .context("Не удалось опубликовать ключ устройства. Для существующих чатов нужен исходный профиль")?;
        if !keys.is_empty() {
            api.upload_bundles(self.req(Upload {
                identity: Some(identity),
                keys,
            })?)
            .await?;
        }
        Ok(())
    }
}
