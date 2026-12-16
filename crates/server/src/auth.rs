use super::*;
use argon2::{Argon2, PasswordHash, PasswordHasher, PasswordVerifier, password_hash::SaltString};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    net::IpAddr,
    time::{Duration, Instant},
};
use tokio::sync::Semaphore;

const TTL: i32 = 3600;
static HASH_SLOTS: Semaphore = Semaphore::const_new(4);
#[derive(Default)]
pub(super) struct Attempts(std::sync::Mutex<HashMap<IpAddr, (Instant, u32)>>);
impl Attempts {
    fn check(&self, req: &Request<pb::Credentials>) -> ResultS<()> {
        let addr = req.remote_addr().ok_or_else(unauthorized)?.ip();
        let mut map = self.0.lock().unwrap();
        map.retain(|_, (time, _)| time.elapsed() < Duration::from_secs(60));
        let (_, n) = map.entry(addr).or_insert((Instant::now(), 0));
        if *n >= 30 {
            return Err(Status::resource_exhausted("retry later"));
        }
        *n += 1;
        Ok(())
    }
}
fn unauthorized() -> Status {
    Status::unauthenticated("invalid credentials or expired session")
}
fn random<const N: usize>() -> ResultS<[u8; N]> {
    let mut bytes = [0; N];
    getrandom::fill(&mut bytes).map_err(|_| Status::internal("random source unavailable"))?;
    Ok(bytes)
}
fn digest(s: &str) -> Vec<u8> {
    Sha256::digest(s.as_bytes()).to_vec()
}
pub(super) fn token<T>(r: &Request<T>) -> ResultS<Vec<u8>> {
    let value = r
        .metadata()
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        .filter(|s| s.len() == 64)
        .ok_or_else(unauthorized)?;
    Ok(digest(value))
}
pub(super) fn normalize(login: &str) -> ResultS<String> {
    let s = login.trim();
    if !(3..=48).contains(&s.chars().count())
        || !s
            .chars()
            .all(|c| c.is_alphanumeric() || matches!(c, '_' | '-' | '.'))
    {
        return Err(Status::invalid_argument("invalid login"));
    }
    Ok(s.to_lowercase())
}

async fn password(value: String, verify: Option<String>) -> ResultS<String> {
    if !(8..=1024).contains(&value.len()) {
        return Err(Status::invalid_argument("password must be 8..1024 bytes"));
    }
    let permit = HASH_SLOTS
        .try_acquire()
        .map_err(|_| Status::resource_exhausted("try again"))?;
    tokio::task::spawn_blocking(move || {
        let _slot = permit;
        let hasher = Argon2::default();
        if let Some(phc) = verify {
            let parsed = PasswordHash::new(&phc).map_err(|_| unauthorized())?;
            hasher
                .verify_password(value.as_bytes(), &parsed)
                .map_err(|_| unauthorized())?;
            Ok(phc)
        } else {
            let salt = SaltString::encode_b64(&random::<16>()?)
                .map_err(|_| Status::internal("invalid salt"))?;
            hasher
                .hash_password(value.as_bytes(), &salt)
                .map(|p| p.to_string())
                .map_err(|_| Status::internal("password hashing failed"))
        }
    })
    .await
    .map_err(|_| Status::internal("password worker failed"))?
}
impl Api {
    pub(super) async fn user<T>(&self, r: &Request<T>) -> ResultS<String> {
        self.lookup(&token(r)?).await
    }
    pub(super) async fn lookup(&self, hash: &[u8]) -> ResultS<String> {
        sqlx::query_scalar(
            "SELECT user_id FROM sessions WHERE access_hash=$1 AND access_until>now()",
        )
        .bind(hash)
        .fetch_optional(&self.db)
        .await
        .map_err(db_error)?
        .ok_or_else(unauthorized)
    }
    async fn issue(&self, user: pb::User, old: Option<Vec<u8>>) -> Rpc<pb::Tokens> {
        let access = hex::encode(random::<32>()?);
        let refresh = hex::encode(random::<32>()?);
        let _gate = self.changes.lock().await;
        let q = if old.is_some() {
            "UPDATE sessions
             SET access_hash=$2, refresh_hash=$3,
               access_until=now()+make_interval(secs=>$4), refresh_until=now()+interval
               '30 days'
             WHERE user_id=$1 AND refresh_hash=$5 AND refresh_until>now()"
        } else {
            "INSERT INTO sessions
             VALUES($1, $2, $3, now()+make_interval(secs=>$4), now()+interval '30 days')
             ON CONFLICT(user_id)
             DO UPDATE
             SET access_hash=excluded.access_hash, refresh_hash=excluded.refresh_hash,
               access_until=excluded.access_until, refresh_until=excluded.refresh_until"
        };
        let mut query = sqlx::query(q)
            .bind(&user.id)
            .bind(digest(&access))
            .bind(digest(&refresh))
            .bind(TTL as f64);
        if let Some(hash) = old {
            query = query.bind(hash)
        }
        if query
            .execute(&self.db)
            .await
            .map_err(db_error)?
            .rows_affected()
            == 0
        {
            return Err(unauthorized());
        }
        self.routes.revoke(&user.id);
        Ok(Response::new(pb::Tokens {
            user: Some(user),
            access,
            refresh,
            expires_in: TTL as u32,
        }))
    }
}
#[tonic::async_trait]
impl pb::auth_server::Auth for Api {
    async fn register(&self, r: Request<pb::Credentials>) -> Rpc<pb::User> {
        self.attempts.check(&r)?;
        let c = r.into_inner();
        let normalized = normalize(&c.login)?;
        let name = c.display_name.trim();
        let name = if name.is_empty() {
            c.login.trim()
        } else {
            name
        };
        if name.chars().count() > 48 || name.chars().any(char::is_control) {
            return Err(Status::invalid_argument("invalid display name"));
        }
        let phc = password(c.password, None).await?;
        let user = pb::User {
            id: id(),
            login: c.login.trim().to_owned(),
            display_name: name.to_owned(),
        };
        sqlx::query("INSERT INTO users(id,login,normalized,password_phc,display_name) VALUES($1,$2,$3,$4,$5)")
            .bind(&user.id)
            .bind(&user.login)
            .bind(normalized)
            .bind(phc).bind(&user.display_name)
            .execute(&self.db)
            .await
            .map_err(db_error)?;
        Ok(Response::new(user))
    }
    async fn login(&self, r: Request<pb::Credentials>) -> Rpc<pb::Tokens> {
        self.attempts.check(&r)?;
        let c = r.into_inner();
        let row: Option<(String, String, String, String)> = sqlx::query_as(
            "SELECT id,login,display_name,password_phc FROM users WHERE normalized=$1",
        )
        .bind(normalize(&c.login)?)
        .fetch_optional(&self.db)
        .await
        .map_err(db_error)?;
        let Some((id, login, display_name, phc)) = row else {
            password(c.password, None).await?;
            return Err(unauthorized());
        };
        password(c.password, Some(phc)).await?;
        self.issue(
            pb::User {
                id,
                login,
                display_name,
            },
            None,
        )
        .await
    }
    async fn refresh(&self, r: Request<pb::RefreshToken>) -> Rpc<pb::Tokens> {
        let hash = digest(&r.get_ref().refresh);
        let (id, login, display_name) = sqlx::query_as(
            "SELECT id, login, display_name FROM users
             JOIN sessions ON user_id=id
             WHERE refresh_hash=$1 AND refresh_until>now()",
        )
        .bind(&hash)
        .fetch_optional(&self.db)
        .await
        .map_err(db_error)?
        .ok_or_else(unauthorized)?;
        self.issue(
            pb::User {
                id,
                login,
                display_name,
            },
            Some(hash),
        )
        .await
    }
    async fn logout(&self, r: Request<pb::Empty>) -> Rpc<pb::Empty> {
        let _gate = self.changes.lock().await;
        let uid: String =
            sqlx::query_scalar("DELETE FROM sessions WHERE access_hash=$1 RETURNING user_id")
                .bind(token(&r)?)
                .fetch_optional(&self.db)
                .await
                .map_err(db_error)?
                .ok_or_else(unauthorized)?;
        self.routes.revoke(&uid);
        empty()
    }
}
