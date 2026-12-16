//! Shared gRPC clients and servers. All authenticated methods use authorization: Bearer <access>.
pub mod v1 {
    tonic::include_proto!("secmes.v1");
}
