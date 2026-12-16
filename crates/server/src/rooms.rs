use super::*;

#[derive(sqlx::FromRow)]
struct Row {
    id: String,
    creator: String,
    guest: String,
    cipher: i32,
    mode: i32,
    padding: i32,
    status: String,
}
impl From<Row> for pb::Room {
    fn from(r: Row) -> Self {
        Self {
            id: r.id,
            creator_id: r.creator,
            guest_id: r.guest,
            status: r.status,
            suite: Some(pb::Suite {
                cipher: r.cipher,
                mode: r.mode,
                padding: r.padding,
            }),
        }
    }
}
impl Api {
    pub(super) async fn room(&self, uid: &str, room: &str) -> ResultS<pb::Room> {
        sqlx::query_as::<_, Row>("SELECT * FROM rooms WHERE id=$1 AND $2 IN(creator,guest)")
            .bind(room)
            .bind(uid)
            .fetch_one(&self.db)
            .await
            .map(Into::into)
            .map_err(db_error)
    }
    pub(super) async fn rooms(&self, uid: &str) -> ResultS<Vec<pb::Room>> {
        let rows = sqlx::query_as::<_, Row>(
            "SELECT * FROM rooms
             WHERE $1 IN(creator, guest) AND status<>'closed'
             ORDER BY created_at",
        )
        .bind(uid)
        .fetch_all(&self.db)
        .await
        .map_err(db_error)?;
        Ok(rows.into_iter().map(Into::into).collect())
    }
    pub(super) fn room_event(&self, room: &pb::Room) {
        for uid in [&room.creator_id, &room.guest_id] {
            self.routes.notify(uid, Event::RoomChanged(room.id.clone()))
        }
    }
}
#[tonic::async_trait]
impl pb::rooms_server::Rooms for Api {
    async fn create(&self, r: Request<pb::CreateRoom>) -> Rpc<pb::Room> {
        let me = self.user(&r).await?;
        let input = r.into_inner();
        let suite = input.suite.unwrap_or_default();
        if !valid_id(&input.request_id)
            || suite.cipher() == pb::Cipher::Unspecified
            || suite.mode() == pb::Mode::Unspecified
            || suite.padding() == pb::Padding::Unspecified
        {
            return Err(Status::invalid_argument(
                "invalid request ID or cipher suite",
            ));
        }
        let _gate = self.changes.lock().await;
        let (lo, hi) = contacts::pair(&me, &input.peer_id);
        let row: Row = sqlx::query_as(
            "INSERT INTO rooms(id, creator, guest, request_id, cipher, mode, padding)
             SELECT $1, $2, $3, $4, $5, $6, $7 FROM contacts
             WHERE lo=$8 AND hi=$9 AND status='accepted'
             ON CONFLICT(creator, request_id)
             DO UPDATE
             SET request_id=excluded.request_id
             RETURNING *",
        )
        .bind(id())
        .bind(&me)
        .bind(&input.peer_id)
        .bind(input.request_id)
        .bind(suite.cipher)
        .bind(suite.mode)
        .bind(suite.padding)
        .bind(lo)
        .bind(hi)
        .fetch_optional(&self.db)
        .await
        .map_err(db_error)?
        .ok_or_else(|| Status::permission_denied("accepted contact required"))?;
        let room: pb::Room = row.into();
        if room.guest_id != input.peer_id || room.suite != Some(suite) {
            return Err(Status::already_exists("request ID reused"));
        }
        self.room_event(&room);
        Ok(Response::new(room))
    }
    async fn get(&self, r: Request<pb::Id>) -> Rpc<pb::Room> {
        let uid = self.user(&r).await?;
        Ok(Response::new(self.room(&uid, &r.get_ref().id).await?))
    }
    async fn list(&self, r: Request<pb::Empty>) -> Rpc<pb::RoomList> {
        let uid = self.user(&r).await?;
        Ok(Response::new(pb::RoomList {
            rooms: self.rooms(&uid).await?,
        }))
    }
    async fn close(&self, r: Request<pb::Id>) -> Rpc<pb::Empty> {
        let uid = self.user(&r).await?;
        let _gate = self.changes.lock().await;
        let row: Row = sqlx::query_as(
            "UPDATE rooms
             SET status='closed', closed_at=coalesce(closed_at, now())
             WHERE id=$1 AND $2 IN(creator, guest)
             RETURNING *",
        )
        .bind(&r.get_ref().id)
        .bind(uid)
        .fetch_one(&self.db)
        .await
        .map_err(db_error)?;
        self.routes.closed(&row.id, &row.creator, &row.guest);
        empty()
    }
}
