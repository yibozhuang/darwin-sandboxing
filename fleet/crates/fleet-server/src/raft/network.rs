// SPDX-License-Identifier: MIT

//! Raft RPC transport over HTTP. Each node serves `/raft/*` (see `api` in
//! `store.rs`); this is the client side that ships AppendEntries/Vote/
//! InstallSnapshot to peers. Blocking `ureq` calls run on the blocking pool.
//! Single-node clusters never exercise this; it's what lets a multi-node cluster
//! replicate + elect.

use super::{NodeId, TypeConfig};
use openraft::error::{InstallSnapshotError, NetworkError, RaftError, RemoteError};
use openraft::network::{RPCOption, RaftNetwork, RaftNetworkFactory};
use openraft::raft::{
    AppendEntriesRequest, AppendEntriesResponse, InstallSnapshotRequest, InstallSnapshotResponse,
    VoteRequest, VoteResponse,
};
use openraft::BasicNode;
use serde::de::DeserializeOwned;
use serde::Serialize;

type RpcErr<E> = openraft::error::RPCError<NodeId, BasicNode, RaftError<NodeId, E>>;

/// Factory: builds a client bound to a peer's advertised address.
pub struct NetworkFactory;

impl RaftNetworkFactory<TypeConfig> for NetworkFactory {
    type Network = PeerClient;

    async fn new_client(&mut self, target: NodeId, node: &BasicNode) -> PeerClient {
        PeerClient {
            target,
            addr: node.addr.clone(),
        }
    }
}

pub struct PeerClient {
    target: NodeId,
    addr: String,
}

impl PeerClient {
    /// POST a request to `/raft/<path>`; the peer replies with a JSON-encoded
    /// `Result<Resp, RaftError>` which we map back into openraft's RPCError shape.
    // RaftNetwork requires this unboxed error type; callers return it directly.
    #[allow(clippy::result_large_err)]
    async fn call<Req, Resp, E>(&self, path: &str, req: Req) -> Result<Resp, RpcErr<E>>
    where
        Req: Serialize + Send + 'static,
        Resp: DeserializeOwned + Send + 'static,
        E: DeserializeOwned + std::error::Error + Send + Sync + 'static,
    {
        let url = format!("{}://{}/raft/{path}", super::scheme(), self.addr);
        let target = self.target;
        let joined = tokio::task::spawn_blocking(
            move || -> Result<Result<Resp, RaftError<NodeId, E>>, String> {
                let resp = fleet_api::client::build_agent()
                    .post(&url)
                    .send_json(&req)
                    .map_err(|e| e.to_string())?;
                resp.into_json().map_err(|e| e.to_string())
            },
        )
        .await;
        let net_err = |msg: String| {
            openraft::error::RPCError::Network(NetworkError::new(&std::io::Error::other(msg)))
        };
        match joined {
            Ok(Ok(Ok(resp))) => Ok(resp),
            Ok(Ok(Err(raft_err))) => Err(openraft::error::RPCError::RemoteError(RemoteError::new(
                target, raft_err,
            ))),
            Ok(Err(msg)) => Err(net_err(msg)),
            Err(e) => Err(net_err(e.to_string())),
        }
    }
}

impl RaftNetwork<TypeConfig> for PeerClient {
    async fn append_entries(
        &mut self,
        rpc: AppendEntriesRequest<TypeConfig>,
        _option: RPCOption,
    ) -> Result<AppendEntriesResponse<NodeId>, RpcErr<openraft::error::Infallible>> {
        self.call("append-entries", rpc).await
    }

    async fn vote(
        &mut self,
        rpc: VoteRequest<NodeId>,
        _option: RPCOption,
    ) -> Result<VoteResponse<NodeId>, RpcErr<openraft::error::Infallible>> {
        self.call("vote", rpc).await
    }

    async fn install_snapshot(
        &mut self,
        rpc: InstallSnapshotRequest<TypeConfig>,
        _option: RPCOption,
    ) -> Result<InstallSnapshotResponse<NodeId>, RpcErr<InstallSnapshotError>> {
        self.call("install-snapshot", rpc).await
    }
}
