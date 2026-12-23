//! One acknowledged chunk at a time per transfer. No plaintext temporary downloads.
use super::*;
use base64::{Engine, engine::general_purpose::STANDARD};
use crypto_core::chunker::{FileHeader, FileTransfer};
use std::{fs::File, io::Read};

#[derive(Serialize, Deserialize)]
struct Start {
    header: FileHeader,
    metadata: Message,
}
#[derive(Serialize, Deserialize)]
struct Metadata {
    transfer: String,
    name: String,
    header_hash: [u8; 32],
}
pub(super) struct Transfer {
    pub room: String,
    item: Item,
    source: Option<File>,
    codec: FileTransfer,
    index: u64,
}
fn validate(name: &str) -> Result<()> {
    ensure!(
        !name.is_empty()
            && name.len() <= 1024
            && !matches!(name, "." | "..")
            && !name.contains(['/', '\\', ':'])
            && !name.chars().any(char::is_control),
        "Недопустимое имя файла"
    );
    Ok(())
}
impl Client {
    fn progress(&self, id: &str) {
        if let Some(t) = self.transfers.get(id) {
            (self.emit)(
                json!({"type":"progress","room":t.room,"id":id,"name":t.item.name,"size":t.item.size,"mine":t.item.mine,"done":t.codec.processed()}),
            );
        } else {
            (self.emit)(json!({"type":"stop","id":id}))
        }
    }
    pub(super) fn begin_send(&mut self, room: &str, path: &Path) -> Result<()> {
        ensure!(
            self.transfers.len() < 4,
            "Слишком много одновременных передач"
        );
        let name = path
            .file_name()
            .and_then(|s| s.to_str())
            .context("Неверное имя")?
            .to_owned();
        validate(&name)?;
        let file = File::open(path)?;
        ensure!(file.metadata()?.is_file(), "Выберите обычный файл");
        let size = file.metadata()?.len();
        let id = uuid();
        let s = self.live(room)?;
        let (codec, header) = s.chat.send_file(size)?;
        let info = Metadata {
            transfer: id.clone(),
            name: name.clone(),
            header_hash: Sha256::digest(serde_json::to_vec(&header)?).into(),
        };
        let metadata = s.chat.encrypt(&serde_json::to_vec(&info)?)?;
        self.db.put("session", room, &self.sessions[room])?;
        self.packet(
            room,
            Kind::FileStart,
            serde_json::to_vec(&Start { header, metadata })?,
            &id,
            0,
            Pending::Chunk(id.clone()),
        )?;
        self.transfers.insert(
            id.clone(),
            Transfer {
                room: room.into(),
                item: Item::new(uuid(), true, String::new(), name, size),
                source: Some(file),
                codec: codec.into_transfer(),
                index: 0,
            },
        );
        self.progress(&id);
        Ok(())
    }
    pub(super) fn begin_receive(&mut self, e: &Envelope) -> Result<()> {
        let id = &e.transfer_id;
        ensure!(self.transfers.len() < 4 && !self.transfers.contains_key(id));
        let Start { header, metadata } = serde_json::from_slice(&e.payload)?;
        let s = self.live(&e.room_id)?;
        let codec = s.chat.receive_file(&header)?.into_transfer();
        let info: Metadata = serde_json::from_slice(&s.chat.decrypt(&metadata)?)?;
        ensure!(
            &info.transfer == id
                && info.header_hash
                    == <[u8; 32]>::from(Sha256::digest(serde_json::to_vec(&header)?))
        );
        validate(&info.name)?;
        self.db
            .put("session", &e.room_id, &self.sessions[&e.room_id])?;
        self.transfers.insert(
            id.clone(),
            Transfer {
                room: e.room_id.clone(),
                item: Item::new(uuid(), false, String::new(), info.name, header.length),
                source: None,
                codec,
                index: 0,
            },
        );
        self.progress(id);
        Ok(())
    }
    pub(super) fn receive_chunk(&mut self, e: &Envelope) -> Result<()> {
        let id = &e.transfer_id;
        let t = self.transfers.get_mut(id).context("Передача прервана")?;
        ensure!(t.room == e.room_id && t.index == e.index && t.source.is_none());
        let data = t.codec.transform(&e.payload)?;
        self.db.put(
            &format!("chunks/{}", t.item.id),
            &t.index.to_string(),
            &data,
        )?;
        t.index += 1;
        if t.codec.next_input_len().is_none() {
            self.complete(id)?
        } else {
            self.progress(id)
        }
        Ok(())
    }
    pub(super) fn next_chunk(&mut self, id: &str) -> Result<()> {
        let Some(t) = self.transfers.get_mut(id) else {
            return Ok(());
        };
        let Some(n) = t.codec.next_input_len() else {
            return self.complete(id);
        };
        let mut plain = vec![0; n];
        let f = t.source.as_mut().context("Нет файла")?;
        f.read_exact(&mut plain)?;
        let data = t.codec.transform(&plain)?;
        if t.codec.next_input_len().is_none() {
            ensure!(f.read(&mut [0])? == 0, "Файл изменился")
        }
        let i = t.index;
        t.index += 1;
        let room = t.room.clone();
        self.db
            .put(&format!("chunks/{}", t.item.id), &i.to_string(), &plain)?;
        self.packet(
            &room,
            Kind::FileChunk,
            data,
            id,
            i,
            Pending::Chunk(id.into()),
        )?;
        self.progress(id);
        Ok(())
    }
    fn complete(&mut self, id: &str) -> Result<()> {
        let mut t = self.transfers.remove(id).context("Нет передачи")?;
        self.progress(id);
        if t.item.mine {
            t.item.status = "delivered".into();
        }
        self.item(&t.room, &t.item)
    }
    pub(super) fn abort(&mut self, id: &str, notify: bool) -> Result<()> {
        if let Some(t) = self.transfers.remove(id) {
            if self.cancelled.len() >= 256 {
                self.cancelled.pop_front();
            }
            self.cancelled.push_back(id.to_owned());
            self.progress(id);
            if notify {
                let _ = self.net.send(Action::Cancel(Cancel {
                    room_id: t.room,
                    transfer_id: id.into(),
                }));
            }
            self.db.clean(&t.item.id)?;
        }
        Ok(())
    }
    fn attachment(&self, room: &str, id: &str) -> Result<Item> {
        let item: Item = self
            .db
            .get(&format!("log/{room}"), id)?
            .context("Файл не найден")?;
        validate(&item.name)?;
        Ok(item)
    }
    pub(super) fn save(&self, room: &str, id: &str, path: &Path) -> Result<()> {
        let item = self.attachment(room, id)?;
        let mut tmp = tempfile::NamedTempFile::new_in(path.parent().context("Нет каталога")?)?;
        self.db.write_file(id, item.size, &mut tmp)?;
        tmp.persist(path)?;
        Ok(())
    }
    pub(super) fn preview(&self, room: &str, id: &str) -> Result<Value> {
        let item = self.attachment(room, id)?;
        if item.size > 16 * 1024 * 1024 {
            return Ok(Value::Null);
        }
        let mut data = vec![];
        self.db.write_file(id, item.size, &mut data)?;
        let mime = if data.starts_with(b"\x89PNG\r\n\x1a\n") {
            "png"
        } else if data.starts_with(&[255, 216, 255]) {
            "jpeg"
        } else if data.starts_with(b"GIF8") {
            "gif"
        } else if data.get(8..12) == Some(b"WEBP") {
            "webp"
        } else {
            return Ok(Value::Null);
        };
        Ok(json!(format!(
            "data:image/{mime};base64,{}",
            STANDARD.encode(data)
        )))
    }
}
