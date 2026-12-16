use super::*;

fn public(key: &[u8]) -> bool {
    key.len() == 65 && key[0] == 4
}
fn invalid() -> Status {
    Status::invalid_argument("invalid public key bundle")
}

#[tonic::async_trait]
impl pb::keys_server::Keys for Api {
    async fn publish_identity(&self, r: Request<pb::Identity>) -> Rpc<pb::Empty> {
        let uid = self.user(&r).await?;
        let key = r.into_inner();
        if !public(&key.dh) || key.signing.len() != 32 {
            return Err(invalid());
        }
        let _gate = self.changes.lock().await;
        // A changed identity invalidates all prior unclaimed prekeys. Never swap
        // identities underneath an existing chat.
        let result = sqlx::query(
            "INSERT INTO devices(user_id, dh, signing)
             VALUES($1, $2, $3)
             ON CONFLICT(user_id)
             DO UPDATE
             SET dh=$2, signing=$3, version=devices.version + CASE WHEN devices.dh=$2 AND
               devices.signing=$3 THEN 0 ELSE 1 END
             WHERE (devices.dh=$2 AND devices.signing=$3) OR NOT EXISTS (SELECT FROM
               rooms
             WHERE $1 IN(creator, guest) AND status<>'closed')",
        )
        .bind(uid)
        .bind(key.dh)
        .bind(key.signing)
        .execute(&self.db)
        .await
        .map_err(db_error)?;
        if result.rows_affected() == 0 {
            return Err(Status::failed_precondition(
                "close existing rooms before rotating identity",
            ));
        }
        empty()
    }
    async fn get_identity(&self, r: Request<pb::Id>) -> Rpc<pb::Identity> {
        let uid = self.user(&r).await?;
        let peer = r.into_inner().id;
        let (lo, hi) = contacts::pair(&uid, &peer);
        let (dh, signing) = sqlx::query_as(
            "SELECT dh, signing FROM devices
             WHERE user_id=$1 AND ($1=$2 OR EXISTS(SELECT FROM contacts
             WHERE lo=$3 AND hi=$4 AND status='accepted'))",
        )
        .bind(&peer)
        .bind(&uid)
        .bind(lo)
        .bind(hi)
        .fetch_one(&self.db)
        .await
        .map_err(db_error)?;
        Ok(Response::new(pb::Identity { dh, signing }))
    }
    async fn upload_bundles(&self, r: Request<pb::Upload>) -> Rpc<pb::Empty> {
        let uid = self.user(&r).await?;
        let upload = r.into_inner();
        let identity = upload.identity.ok_or_else(invalid)?;
        if !(1..=100).contains(&upload.keys.len()) {
            return Err(invalid());
        }
        let mut tx = self.db.begin().await.map_err(db_error)?;
        let version: i64 = sqlx::query_scalar(
            "SELECT version FROM devices
             WHERE user_id=$1 AND dh=$2 AND signing=$3
             FOR UPDATE",
        )
        .bind(&uid)
        .bind(identity.dh)
        .bind(identity.signing)
        .fetch_one(&mut *tx)
        .await
        .map_err(db_error)?;
        for k in upload.keys {
            if !public(&k.signed_key) || !public(&k.one_time_key) || k.signature.len() != 64 {
                return Err(invalid());
            }
            let result = sqlx::query(
                "INSERT INTO prekeys(owner, version, opk_id, signed_id, signed_key,
                   signature, opk)
                 VALUES($1, $2, $3, $4, $5, $6, $7)
                 ON CONFLICT(owner, version, opk_id)
                 DO UPDATE
                 SET opk=excluded.opk
                 WHERE prekeys.opk=$7 AND prekeys.signed_id=$4 AND prekeys.signed_key=$5 AND
                   prekeys.signature=$6",
            )
            .bind(&uid)
            .bind(version)
            .bind(k.one_time_id as i64)
            .bind(k.signed_id as i64)
            .bind(k.signed_key)
            .bind(k.signature)
            .bind(k.one_time_key)
            .execute(&mut *tx)
            .await
            .map_err(db_error)?;
            if result.rows_affected() == 0 {
                return Err(Status::already_exists("prekey id reused"));
            }
        }
        tx.commit().await.map_err(db_error)?;
        empty()
    }
    async fn claim_bundle(&self, r: Request<pb::Id>) -> Rpc<pb::Bundle> {
        let uid = self.user(&r).await?;
        let room = r.into_inner().id;
        let mut tx = self.db.begin().await.map_err(db_error)?;
        let owner: String = sqlx::query_scalar(
            "SELECT guest FROM rooms
             WHERE id=$1 AND creator=$2 AND status='pending'
             FOR UPDATE",
        )
        .bind(&room)
        .bind(uid)
        .fetch_one(&mut *tx)
        .await
        .map_err(db_error)?;
        let (dh, signing, version): (Vec<u8>, Vec<u8>, i64) =
            sqlx::query_as("SELECT dh,signing,version FROM devices WHERE user_id=$1 FOR UPDATE")
                .bind(&owner)
                .fetch_one(&mut *tx)
                .await
                .map_err(db_error)?;
        sqlx::query(
            "INSERT INTO claims(room_id, owner, version, opk_id)
             SELECT $1, p.owner, p.version, p.opk_id FROM prekeys p
             WHERE p.owner=$2 AND p.version=$3 AND NOT EXISTS(SELECT FROM claims c
             WHERE (c.owner, c.version, c.opk_id)=(p.owner, p.version, p.opk_id))
             ORDER BY p.opk_id LIMIT 1
             FOR UPDATE SKIP LOCKED
             ON CONFLICT(room_id) DO NOTHING",
        )
        .bind(&room)
        .bind(owner)
        .bind(version)
        .execute(&mut *tx)
        .await
        .map_err(db_error)?;
        let (signed, signed_key, signature, one, one_time_key): (
            i64,
            Vec<u8>,
            Vec<u8>,
            i64,
            Vec<u8>,
        ) = sqlx::query_as(
            "SELECT signed_id, signed_key, signature, opk_id, opk FROM claims
             JOIN prekeys USING(owner, version, opk_id)
             WHERE room_id=$1",
        )
        .bind(room)
        .fetch_optional(&mut *tx)
        .await
        .map_err(db_error)?
        .ok_or_else(|| Status::failed_precondition("no available prekey"))?;
        tx.commit().await.map_err(db_error)?;
        Ok(Response::new(pb::Bundle {
            identity: Some(pb::Identity { dh, signing }),
            key: Some(pb::PreKey {
                signed_id: signed as u32,
                signed_key,
                signature,
                one_time_id: one as u32,
                one_time_key,
            }),
        }))
    }
}
