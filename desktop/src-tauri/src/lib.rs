mod client;
#[cfg(test)]
mod integration;
mod network;
mod vault;

use client::{Call, Client, Command};
use proto::v1::Credentials;
use serde_json::Value;
use tauri::{Manager, State, ipc::Channel};
use tokio::sync::{Mutex, mpsc, oneshot};

#[derive(Default)]
struct App(Mutex<Option<mpsc::Sender<Call>>>);
impl App {
    async fn sender(&self) -> Result<mpsc::Sender<Call>, String> {
        self.0
            .lock()
            .await
            .clone()
            .ok_or_else(|| "Войдите снова".into())
    }
}
async fn dispatch(tx: mpsc::Sender<Call>, op: Command) -> Result<Value, String> {
    let (reply, rx) = oneshot::channel();
    tx.send((op, reply)).await.map_err(|_| "Сессия завершена")?;
    rx.await.map_err(|_| "Сессия завершена")?
}
#[tauri::command]
async fn login(
    app: tauri::AppHandle,
    state: State<'_, App>,
    login: String,
    password: String,
    name: Option<String>,
    events: Channel<Value>,
) -> Result<(), String> {
    let mut slot = state.0.lock().await;
    let dir = app.path().app_local_data_dir().map_err(|e| e.to_string())?;
    let addr = std::env::var("GRPC_ADDR").unwrap_or_else(|_| "127.0.0.1:50051".into());
    let ch = network::connect(&addr).await.map_err(client::error)?;
    let password = zeroize::Zeroizing::new(password);
    let register = name.is_some();
    let net = network::Net::login(
        ch,
        Credentials {
            login,
            password: password.to_string(),
            display_name: name.unwrap_or_default(),
        },
        register,
    )
    .await
    .map_err(client::error)?;
    let client = Client::new(
        net,
        &dir,
        &password,
        Box::new(move |v| {
            let _ = events.send(v);
        }),
    )
    .await
    .map_err(client::error)?;
    let (tx, rx) = mpsc::channel(32);
    *slot = Some(tx);
    tauri::async_runtime::spawn(client.run(rx));
    Ok(())
}
#[tauri::command]
async fn request(state: State<'_, App>, command: Command) -> Result<Value, String> {
    let tx = state.sender().await?;
    if matches!(command, Command::Logout) {
        state.0.lock().await.take();
    }
    dispatch(tx, command).await
}
#[tauri::command]
async fn attach(state: State<'_, App>, room: String) -> Result<Value, String> {
    let tx = state.sender().await?;
    let Some(file) = rfd::AsyncFileDialog::new()
        .set_title("Отправить файл")
        .pick_file()
        .await
    else {
        return Ok(Value::Null);
    };
    let name = file.file_name();
    let answer = rfd::AsyncMessageDialog::new()
        .set_title("Отправить файл?")
        .set_description(name)
        .set_buttons(rfd::MessageButtons::OkCancelCustom(
            "Отправить".into(),
            "Отмена".into(),
        ))
        .show()
        .await;
    if answer != rfd::MessageDialogResult::Custom("Отправить".into())
        && answer != rfd::MessageDialogResult::Ok
    {
        return Ok(Value::Null);
    }
    dispatch(
        tx,
        Command::File {
            room,
            path: file.path().into(),
        },
    )
    .await
}
#[tauri::command]
async fn save(
    state: State<'_, App>,
    room: String,
    id: String,
    name: String,
) -> Result<Value, String> {
    let tx = state.sender().await?;
    if name.contains(['/', '\\', ':']) || matches!(name.as_str(), "." | "..") {
        return Err("Проверьте имя файла".into());
    }
    let Some(file) = rfd::AsyncFileDialog::new()
        .set_file_name(name)
        .save_file()
        .await
    else {
        return Ok(Value::Null);
    };
    dispatch(
        tx,
        Command::Save {
            room,
            id,
            path: file.path().into(),
        },
    )
    .await
}
pub fn run() {
    tauri::Builder::default()
        .manage(App::default())
        .invoke_handler(tauri::generate_handler![login, request, attach, save])
        .run(tauri::generate_context!())
        .expect("Cannot start SECMES");
}
