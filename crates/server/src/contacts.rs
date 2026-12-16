use super::*;

pub(super) fn pair<'a>(a: &'a str, b: &'a str) -> (&'a str, &'a str) {
    if a < b { (a, b) } else { (b, a) }
}
impl Api {
    pub(super) async fn contacts(&self, uid: &str) -> ResultS<Vec<pb::Contact>> {
        let rows: Vec<(String, String, String, String, bool)> = sqlx::query_as(
            "SELECT u.id, u.login, u.display_name, c.status, c.requester<>$1 FROM contacts c
             JOIN users u ON u.id=CASE WHEN c.lo=$1 THEN c.hi ELSE c.lo END
             WHERE $1 IN(c.lo, c.hi) AND c.status IN ('accepted', 'pending')
             ORDER BY u.normalized",
        )
        .bind(uid)
        .fetch_all(&self.db)
        .await
        .map_err(db_error)?;
        Ok(rows
            .into_iter()
            .map(|(id, login, display_name, status, incoming)| pb::Contact {
                peer: Some(pb::User {
                    id,
                    login,
                    display_name,
                }),
                status,
                incoming,
            })
            .collect())
    }
    fn changed(&self, uid: &str, peer: &str) -> Rpc<pb::Empty> {
        self.routes.notify(uid, Event::ContactChanged(peer.into()));
        self.routes.notify(peer, Event::ContactChanged(uid.into()));
        empty()
    }
}
#[tonic::async_trait]
impl pb::contacts_server::Contacts for Api {
    async fn find_by_login(&self, r: Request<pb::Login>) -> Rpc<pb::User> {
        self.user(&r).await?;
        let (id, login, display_name) =
            sqlx::query_as("SELECT id,login,display_name FROM users WHERE normalized=$1")
                .bind(auth::normalize(&r.get_ref().login)?)
                .fetch_one(&self.db)
                .await
                .map_err(db_error)?;
        Ok(Response::new(pb::User {
            id,
            login,
            display_name,
        }))
    }
    async fn request(&self, r: Request<pb::Id>) -> Rpc<pb::Empty> {
        let uid = self.user(&r).await?;
        let peer = r.into_inner().id;
        if uid == peer || !valid_id(&peer) {
            return Err(Status::invalid_argument("invalid peer"));
        }
        let (lo, hi) = pair(&uid, &peer);
        let _gate = self.changes.lock().await;
        let result = sqlx::query(
            "INSERT INTO contacts
             VALUES($1, $2, $3, 'pending')
             ON CONFLICT(lo, hi)
             DO UPDATE
             SET requester=$3, status='pending'
             WHERE contacts.status IN ('removed', 'rejected')",
        )
        .bind(lo)
        .bind(hi)
        .bind(&uid)
        .execute(&self.db)
        .await
        .map_err(db_error)?;
        if result.rows_affected() == 0 {
            return Err(Status::already_exists("contact or request already exists"));
        }
        self.changed(&uid, &peer)
    }
    async fn respond(&self, r: Request<pb::Decision>) -> Rpc<pb::Empty> {
        let uid = self.user(&r).await?;
        let d = r.into_inner();
        let (lo, hi) = pair(&uid, &d.user_id);
        let _gate = self.changes.lock().await;
        let result = sqlx::query(
            "UPDATE contacts
             SET status=$4
             WHERE lo=$1 AND hi=$2 AND requester=$3 AND status='pending'",
        )
        .bind(lo)
        .bind(hi)
        .bind(&d.user_id)
        .bind(if d.accept { "accepted" } else { "rejected" })
        .execute(&self.db)
        .await
        .map_err(db_error)?;
        if result.rows_affected() == 0 {
            return Err(Status::not_found("no incoming request"));
        }
        self.changed(&uid, &d.user_id)
    }
    async fn remove(&self, r: Request<pb::Id>) -> Rpc<pb::Empty> {
        let uid = self.user(&r).await?;
        let peer = r.into_inner().id;
        let (lo, hi) = pair(&uid, &peer);
        let _gate = self.changes.lock().await;
        let mut tx = self.db.begin().await.map_err(db_error)?;
        let result = sqlx::query(
            "UPDATE contacts
             SET status='removed'
             WHERE lo=$1 AND hi=$2 AND status IN ('pending', 'accepted')",
        )
        .bind(lo)
        .bind(hi)
        .execute(&mut *tx)
        .await
        .map_err(db_error)?;
        if result.rows_affected() == 0 {
            return Err(Status::not_found("contact not found"));
        }
        let rooms: Vec<String> = sqlx::query_scalar(
            "UPDATE rooms
             SET status='closed', closed_at=now()
             WHERE least(creator, guest)=$1 AND greatest(creator, guest)=$2 AND
               status<>'closed'
             RETURNING id",
        )
        .bind(lo)
        .bind(hi)
        .fetch_all(&mut *tx)
        .await
        .map_err(db_error)?;
        tx.commit().await.map_err(db_error)?;
        for room in rooms {
            self.routes.closed(&room, &uid, &peer)
        }
        self.changed(&uid, &peer)
    }
    async fn list(&self, r: Request<pb::Empty>) -> Rpc<pb::ContactList> {
        let uid = self.user(&r).await?;
        Ok(Response::new(pb::ContactList {
            contacts: self.contacts(&uid).await?,
        }))
    }
}
