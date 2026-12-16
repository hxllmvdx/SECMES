//! Device publication, TOFU pins and authenticated room handshakes.
//! This is an internal part of the session actor. It has no IPC entry point.
use super::*;
impl Client {
    pub(super) async fn replenish(&mut self) -> Result<()> {
        while self.identity.keys.len() < 8 {
            self.identity
                .keys
                .push(self.identity.device.issue_bundle()?);
        }
        self.db.put("local", "identity", &self.identity)?;
        let keys = self
            .identity
            .keys
            .iter()
            .map(|b| {
                let (one_time_id, one_time_key) = b
                    .one_time_prekey
                    .clone()
                    .context("Нет одноразового ключа")?;
                Ok(PreKey {
                    signed_id: b.signed_prekey_id,
                    signed_key: b.signed_prekey.clone(),
                    signature: b.signature.clone(),
                    one_time_id,
                    one_time_key,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        self.net.upload(self.identity.device.public()?, keys).await
    }
    async fn identity_for(&mut self, r: &Room) -> Result<(PublicIdentity, String)> {
        let peer = self.peer(r).to_owned();
        let other = public(
            KeysClient::new(self.net.ch.clone())
                .get_identity(self.net.req(id(&peer))?)
                .await?
                .into_inner(),
        )?;
        if let Some(pin) = self.db.get::<PublicIdentity>("pin", &peer)? {
            ensure!(
                pin == other,
                "Ключ собеседника изменился. Удалите контакт и добавьте заново после проверки."
            );
        }
        let mine = self.identity.device.public()?;
        let mut keys = [&mine, &other];
        keys.sort_by_key(|i| i.signing);
        let mut digest = Sha256::new();
        for key in keys {
            digest.update(&key.dh);
            digest.update(key.signing);
        }
        Ok((other, hex::encode(digest.finalize())))
    }
    pub(super) async fn invite(&mut self, room: &str) -> Result<()> {
        let r = self.rooms.get(room).context("Нет чата")?.clone();
        if r.creator_id != self.net.me.id
            || r.status != "pending"
            || self
                .pending
                .values()
                .any(|(id, p)| id == room && matches!(p, Pending::Invite))
        {
            return Ok(());
        }
        if !self.sessions.contains_key(room) {
            let (peer, fingerprint) = self.identity_for(&r).await?;
            let bundle = bundle(
                KeysClient::new(self.net.ch.clone())
                    .claim_bundle(self.net.req(id(room))?)
                    .await?
                    .into_inner(),
            )?;
            let (chat, invite) = self.identity.device.start(
                room.as_bytes(),
                config(r.suite.context("Нет параметров")?)?,
                &peer,
                &bundle,
                b"SECMES/1",
            )?;
            let s = Session {
                chat,
                invitation: serde_json::to_vec(&invite)?,
                fingerprint,
                verified: false,
            };
            self.db.atomic(|| {
                self.db.put("pin", &r.guest_id, &peer)?;
                self.db.put("session", room, &s)
            })?;
            self.sessions.insert(room.into(), s);
        }
        self.packet(
            room,
            Kind::Invitation,
            self.sessions[room].invitation.clone(),
            "",
            0,
            Pending::Invite,
        )
    }
    pub(super) async fn accept(&mut self, e: &Envelope) -> Result<()> {
        let room = &e.room_id;
        let r = self.rooms.get(room).context("Нет чата")?.clone();
        ensure!(r.guest_id == self.net.me.id && r.status == "pending");
        if let Some(session) = self.sessions.get(room) {
            ensure!(session.invitation == e.payload);
            return Ok(());
        }
        let (peer, fingerprint) = self.identity_for(&r).await?;
        let invite: Invitation = serde_json::from_slice(&e.payload)?;
        let (chat, first) = self.identity.device.accept(
            room.as_bytes(),
            config(r.suite.context("Нет параметров")?)?,
            &peer,
            &invite,
        )?;
        ensure!(first == b"SECMES/1");
        self.identity.keys.retain(|b| {
            b.one_time_prekey.as_ref().map(|k| k.0) != invite.initial.one_time_prekey_id
        });
        let session = Session {
            chat,
            invitation: e.payload.clone(),
            fingerprint,
            verified: false,
        };
        self.db.atomic(|| {
            self.db.put("pin", &r.creator_id, &peer)?;
            self.db.put("local", "identity", &self.identity)?;
            self.db.put("session", room, &session)
        })?;
        self.sessions.insert(room.clone(), session);
        Ok(())
    }
}
