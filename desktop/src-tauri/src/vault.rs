//! SQLite only sees opaque record IDs and sealed values. One writer per account.
use crate::client::Item;
use anyhow::{Context, Result, ensure};
use ring::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Serialize, de::DeserializeOwned};
use std::{fs, io::Write, path::Path};
use zeroize::Zeroizing;

pub struct Vault {
    db: Connection,
    key: LessSafeKey,
    _lock: fs::File,
}
fn random<const N: usize>() -> Result<[u8; N]> {
    let mut data = [0; N];
    getrandom::fill(&mut data).map_err(|_| anyhow::anyhow!("Нет источника случайных чисел"))?;
    Ok(data)
}
impl Vault {
    pub fn open(dir: &Path, account: &str, password: &str) -> Result<Self> {
        let id = uuid::Uuid::parse_str(account)?.to_string();
        let dir = dir.join(id);
        fs::create_dir_all(&dir)?;
        let lock = fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(dir.join("lock"))?;
        lock.try_lock()
            .context("Аккаунт уже открыт на этом компьютере")?;
        let path = dir.join("device");
        if !path.exists() {
            let mut opts = fs::OpenOptions::new();
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let mut f = opts.create_new(true).write(true).open(&path)?;
            f.write_all(&random::<32>()?)?;
            f.sync_all()?;
        }
        let secret = Zeroizing::new(fs::read(path)?);
        ensure!(secret.len() == 32, "Повреждён ключ устройства");
        let mut bytes = Zeroizing::new([0u8; 32]);
        argon2::Argon2::default()
            .hash_password_into(password.as_bytes(), &secret, &mut *bytes)
            .map_err(|_| anyhow::anyhow!("Не удалось открыть хранилище"))?;
        let key = LessSafeKey::new(
            UnboundKey::new(&AES_256_GCM, &*bytes).map_err(|_| anyhow::anyhow!("Ошибка ключа"))?,
        );
        let db = Connection::open(dir.join("history.sqlite"))?;
        db.execute_batch("PRAGMA secure_delete=ON;
            CREATE TABLE IF NOT EXISTS records(scope TEXT, id TEXT, body BLOB NOT NULL, PRIMARY KEY(scope,id));
            DELETE FROM records WHERE scope LIKE 'chunks/%' AND substr(scope,8) NOT IN
              (SELECT id FROM records WHERE scope LIKE 'log/%');")?;
        Ok(Self {
            db,
            key,
            _lock: lock,
        })
    }
    pub fn atomic(&self, f: impl FnOnce() -> Result<()>) -> Result<()> {
        let tx = self.db.unchecked_transaction()?;
        f()?;
        tx.commit()?;
        Ok(())
    }
    pub fn put(&self, scope: &str, id: &str, value: &impl Serialize) -> Result<()> {
        let nonce = random::<12>()?;
        let mut data = Zeroizing::new(bincode::serialize(value)?);
        self.key
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(format!("{scope}:{id}")),
                &mut *data,
            )
            .map_err(|_| anyhow::anyhow!("Ошибка записи"))?;
        data.extend(nonce);
        self.db.execute("INSERT INTO records VALUES (?,?,?) ON CONFLICT(scope,id) DO UPDATE SET body=excluded.body",params![scope,id,&*data])?;
        Ok(())
    }
    pub fn get<T: DeserializeOwned>(&self, scope: &str, id: &str) -> Result<Option<T>> {
        let row: Option<Vec<u8>> = self
            .db
            .query_row(
                "SELECT body FROM records WHERE scope=? AND id=?",
                [scope, id],
                |r| r.get(0),
            )
            .optional()?;
        let Some(row) = row else { return Ok(None) };
        let mut data = Zeroizing::new(row);
        ensure!(data.len() >= 28);
        let n = data.len() - 12;
        let nonce = Nonce::try_assume_unique_for_key(&data[n..])
            .map_err(|_| anyhow::anyhow!("Ошибка nonce"))?;
        let plain = self
            .key
            .open_in_place(nonce, Aad::from(format!("{scope}:{id}")), &mut data[..n])
            .map_err(|_| anyhow::anyhow!("Не удалось расшифровать локальную базу"))?;
        Ok(Some(bincode::deserialize(plain)?))
    }
    pub fn ids(&self, scope: &str) -> Result<Vec<String>> {
        Ok(self
            .db
            .prepare("SELECT id FROM records WHERE scope=? ORDER BY rowid")?
            .query_map([scope], |r| r.get(0))?
            .collect::<rusqlite::Result<_>>()?)
    }
    pub fn remove(&self, scope: &str, id: &str) -> Result<()> {
        self.db
            .execute("DELETE FROM records WHERE scope=? AND id=?", [scope, id])?;
        Ok(())
    }
    pub fn clean(&self, id: &str) -> Result<()> {
        self.db.execute(
            "DELETE FROM records WHERE scope=?",
            [format!("chunks/{id}")],
        )?;
        Ok(())
    }
    pub fn history(&self, room: &str, before: &str) -> Result<Vec<Item>> {
        let scope = format!("log/{room}");
        let mut stmt=self.db.prepare("SELECT id FROM records WHERE scope=?1 AND rowid<COALESCE((SELECT rowid FROM records WHERE scope=?1 AND id=?2),9223372036854775807) ORDER BY rowid DESC LIMIT 60")?;
        let mut rows = stmt.query([&scope, before])?;
        let mut items = vec![];
        while let Some(row) = rows.next()? {
            if let Some(item) = self.get(&scope, row.get::<_, String>(0)?.as_str())? {
                items.push(item)
            }
        }
        items.reverse();
        Ok(items)
    }
    pub fn write_file(&self, id: &str, size: u64, mut out: impl Write) -> Result<()> {
        let mut left = size;
        for i in 0..size
            .div_ceil(crypto_core::chunker::CHUNK_SIZE as u64)
            .max(1)
        {
            let data: Vec<u8> = self
                .get(&format!("chunks/{id}"), &i.to_string())?
                .context("Нет фрагмента файла")?;
            ensure!(data.len() as u64 <= left);
            out.write_all(&data)?;
            left -= data.len() as u64;
        }
        ensure!(left == 0);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn encrypted_records_are_bound_to_account_and_row() -> Result<()> {
        let root = tempfile::tempdir()?;
        let account = crate::network::uuid();
        let db = Vault::open(root.path(), &account, "test-password")?;
        let text = "секретное сообщение".to_string();
        db.put("log/a", "one", &text)?;
        db.db.execute(
            "INSERT INTO records SELECT 'log/b',id,body FROM records WHERE scope='log/a'",
            [],
        )?;
        assert!(db.get::<String>("log/b", "one").is_err());
        assert!(
            db.atomic(|| {
                db.remove("log/a", "one")?;
                anyhow::bail!("rollback")
            })
            .is_err()
        );
        drop(db);
        let data = fs::read(root.path().join(&account).join("history.sqlite"))?;
        assert!(!data.windows(text.len()).any(|w| w == text.as_bytes()));
        let wrong = Vault::open(root.path(), &account, "wrong-password")?;
        assert!(wrong.get::<String>("log/a", "one").is_err());
        drop(wrong);
        let db = Vault::open(root.path(), &account, "test-password")?;
        assert_eq!(db.get::<String>("log/a", "one")?, Some(text));
        Ok(())
    }
}
