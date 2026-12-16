use lapin::{
    BasicProperties, Channel, Connection, ConnectionProperties, Consumer,
    options::*,
    publisher_confirm::Confirmation,
    types::{AMQPValue, FieldTable},
};
use std::time::Duration;

pub(super) struct Broker {
    pub connection: Connection,
    channel: Channel,
    pub queue: String,
    pub consumer: Consumer,
}
impl Broker {
    pub async fn open(url: &str) -> anyhow::Result<Self> {
        // One connection per desktop stream owns its exclusive queue. Closing
        // the connection also cleans up on errors before registration.
        let connection = Connection::connect(url, ConnectionProperties::default()).await?;
        let channel = connection.create_channel().await?;
        channel
            .confirm_select(ConfirmSelectOptions::default())
            .await?;
        channel.basic_qos(8, BasicQosOptions::default()).await?;
        let mut args = FieldTable::default();
        args.insert(
            "x-max-length-bytes".into(),
            AMQPValue::LongInt(16 * 1024 * 1024),
        );
        args.insert(
            "x-overflow".into(),
            AMQPValue::LongString("reject-publish".into()),
        );
        let queue = channel
            .queue_declare(
                "",
                QueueDeclareOptions {
                    exclusive: true,
                    auto_delete: true,
                    ..Default::default()
                },
                args,
            )
            .await?
            .name()
            .to_string();
        let consumer = channel
            .basic_consume(
                &queue,
                "",
                BasicConsumeOptions::default(),
                FieldTable::default(),
            )
            .await?;
        Ok(Self {
            connection,
            channel,
            queue,
            consumer,
        })
    }
    pub async fn publish(&self, queue: &str, token: &str, data: &[u8]) -> anyhow::Result<bool> {
        let options = BasicPublishOptions {
            mandatory: true,
            ..Default::default()
        };
        let props = BasicProperties::default()
            .with_delivery_mode(1)
            .with_message_id(token.into());
        let confirmation = self
            .channel
            .basic_publish("", queue, options, data, props)
            .await?
            .await?;
        Ok(matches!(confirmation, Confirmation::Ack(None)))
    }
    pub async fn close(&self) {
        let _ =
            tokio::time::timeout(Duration::from_secs(2), self.connection.close(200, "done")).await;
    }
}
pub(crate) async fn probe(url: &str) -> anyhow::Result<()> {
    let b = tokio::time::timeout(Duration::from_secs(10), Broker::open(url)).await??;
    b.close().await;
    Ok(())
}
