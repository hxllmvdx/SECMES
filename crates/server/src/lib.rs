//! Single-node SECMES server. Private keys and chat history belong to the desktop.
mod auth;
mod contacts;
mod delivery;
mod keys;
mod rooms;

use proto::v1::{self as pb, server_frame::Event};
use sqlx::{PgPool, postgres::PgPoolOptions};
use std::{env, path::PathBuf, sync::Arc};
use tokio::{net::TcpListener, sync::Mutex};
use tonic::{
    Request, Response, Status,
    transport::{Identity, Server, ServerTlsConfig},
};
use uuid::Uuid;

type Rpc<T> = Result<Response<T>, Status>;
type ResultS<T> = Result<T, Status>;
type App = Arc<State>;
struct State {
    db: PgPool,
    amqp: String,
    routes: delivery::Routes,
    // Order room/contact mutations with joins and access revocation on this node.
    changes: Mutex<()>,
    attempts: auth::Attempts,
}
#[derive(Clone)]
struct Api(App);
impl std::ops::Deref for Api {
    type Target = State;
    fn deref(&self) -> &State {
        &self.0
    }
}

fn db_error(e: sqlx::Error) -> Status {
    match &e {
        sqlx::Error::RowNotFound => Status::not_found("not found"),
        sqlx::Error::Database(err) if err.is_unique_violation() => {
            Status::already_exists("already exists")
        }
        sqlx::Error::Database(err) if err.is_foreign_key_violation() => {
            Status::not_found("not found")
        }
        _ => {
            tracing::error!(kind=?std::mem::discriminant(&e),"database operation failed");
            Status::unavailable("database unavailable")
        }
    }
}
fn id() -> String {
    Uuid::new_v4().to_string()
}
fn valid_id(x: &str) -> bool {
    Uuid::parse_str(x).is_ok_and(|v| !v.is_nil() && v.to_string() == x)
}
fn empty() -> Rpc<pb::Empty> {
    Ok(Response::new(pb::Empty {}))
}

pub async fn serve(
    listener: TcpListener,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> anyhow::Result<()> {
    let dir = PathBuf::from(env::var("TLS_DIR")?);
    let identity = Identity::from_pem(
        tokio::fs::read(dir.join("server.pem")).await?,
        tokio::fs::read(dir.join("server.key")).await?,
    );
    let db = PgPoolOptions::new()
        .max_connections(12)
        .connect(&env::var("DATABASE_URL")?)
        .await?;
    sqlx::migrate!().run(&db).await?;
    let amqp = env::var("AMQP_URL")?;
    delivery::probe(&amqp).await?;
    let api = Api(Arc::new(State {
        db,
        amqp,
        routes: Default::default(),
        changes: Mutex::new(()),
        attempts: Default::default(),
    }));
    let (_health, service) = tonic_health::server::health_reporter();
    let addr = listener.local_addr()?;
    let mut server = Server::builder().tls_config(ServerTlsConfig::new().identity(identity))?;
    tracing::info!(%addr,"SECMES ready (gRPC/TLS)");
    server
        .add_service(service)
        .add_service(pb::auth_server::AuthServer::new(api.clone()))
        .add_service(pb::contacts_server::ContactsServer::new(api.clone()))
        .add_service(pb::rooms_server::RoomsServer::new(api.clone()))
        .add_service(pb::keys_server::KeysServer::new(api.clone()))
        .add_service(
            pb::delivery_server::DeliveryServer::new(api.clone()).max_decoding_message_size(525312),
        )
        .serve_with_incoming_shutdown(
            tokio_stream::wrappers::TcpListenerStream::new(listener),
            async move {
                shutdown.await;
                api.routes.shutdown();
            },
        )
        .await?;
    Ok(())
}
