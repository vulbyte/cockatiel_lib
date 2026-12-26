//! Cockatiel protocol types — the single source of truth for the wire format.
//!
//! This crate compiles [`cockatiel_protobuf.proto`] and exposes the generated
//! protobuf types. Every component that speaks the Cockatiel protocol — the
//! engine, the client SDKs, and every module — depends on this crate so the
//! generated Rust types always match.
//!
//! [`cockatiel_protobuf.proto`]: https://github.com/vulbyte/cockatiel_proto/blob/main/cockatiel_protobuf.proto

pub mod proto {
    include!(concat!(env!("OUT_DIR"), "/cockatiel_protobuf.rs"));
}

/// The only protocol generation this pre-alpha SDK supports.
pub const PROTOCOL_VERSION: i32 = 3;

/// Version of the separate node-link control plane (`NodeEnvelope`).
pub const NODE_PROTOCOL_VERSION: i32 = 1;

use proto::Prompt;

/// The kind of answer a `Prompt` expects. The UI picks its input widget from
/// this; [`Prompt::kind`] derives it from `prompt_type` with a legacy fallback
/// (empty `input_label` -> boolean, non-empty -> free-text string).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PromptKind {
    Boolean,
    String,
    Credential,
}

impl Prompt {
    /// What kind of answer this prompt wants.
    pub fn kind(&self) -> PromptKind {
        // `prompt_type` is an i32 (prost). 1=boolean, 2=string, 3=credential.
        match self.prompt_type {
            1 => PromptKind::Boolean,
            2 => PromptKind::String,
            3 => PromptKind::Credential,
            // Legacy / unspecified: infer from the input label.
            _ => {
                if self.input_label.is_empty() {
                    PromptKind::Boolean
                } else {
                    PromptKind::String
                }
            }
        }
    }
}

#[cfg(test)]
mod proxy_roundtrip_tests {
    use super::proto::{ProxyIdentity, SendToPlatforms};
    use prost::Message;

    /// The Discord RP proxy fields round-trip: a `SendToPlatforms` carrying a
    /// `ProxyIdentity` (character key + name + avatar) and a trigger id to
    /// delete survives encode/decode with every field intact.
    #[test]
    fn proxy_identity_round_trips() {
        let send = SendToPlatforms {
            msg: "hello".into(),
            platform: "discord".into(),
            channel_id: "123".into(),
            actor_handle: "alice".into(),
            proxy: Some(ProxyIdentity {
                character_key: "char-1".into(),
                display_name: "Alice".into(),
                avatar: vec![1, 2, 3, 4],
            }),
            delete_message_id: "trig-9".into(),
            ..Default::default()
        };
        let mut buf = Vec::new();
        send.encode(&mut buf).unwrap();
        let back = SendToPlatforms::decode(buf.as_slice()).unwrap();
        assert_eq!(back.msg, "hello");
        let p = back.proxy.expect("proxy present");
        assert_eq!(p.character_key, "char-1");
        assert_eq!(p.display_name, "Alice");
        assert_eq!(p.avatar, vec![1, 2, 3, 4]);
        assert_eq!(back.delete_message_id, "trig-9");
        // A plain send carries no proxy and nothing to delete.
        let plain = SendToPlatforms::default();
        assert!(plain.proxy.is_none());
        assert!(plain.delete_message_id.is_empty());
    }

    /// A generic `EventUpdate` / `EventSync` survives encode/decode with all
    /// fields (state enum, blocks_json, schema_version, removed) intact.
    #[test]
    fn event_update_and_sync_round_trip() {
        use super::proto::{EventState, EventSync, EventUpdate};
        let update = EventUpdate {
            event_id: "evt-1".into(),
            source: "events".into(),
            source_instance_uuid7: "inst-1".into(),
            revision: 4,
            state: EventState::Active as i32,
            priority: 10,
            title: "Poll".into(),
            markdown: "**body**".into(),
            blocks_json: "[{\"type\":\"bar\"}]".into(),
            schema_version: 1,
            removed: false,
        };
        let sync = EventSync {
            events: vec![update.clone()],
        };
        let mut buf = Vec::new();
        sync.encode(&mut buf).unwrap();
        let back = EventSync::decode(buf.as_slice()).unwrap();
        assert_eq!(back.events.len(), 1);
        assert_eq!(back.events[0], update);
        assert_eq!(back.events[0].state, EventState::Active as i32);
        assert_eq!(EventState::try_from(0), Ok(EventState::Unspecified));
        assert_eq!(EventState::try_from(7), Ok(EventState::Error));
        assert!(EventState::try_from(99).is_err());
    }

    /// A `StatusNotice` survives encode/decode with its source, level, text and
    /// ttl intact; an empty text still round-trips (it means "clear").
    #[test]
    fn status_notice_round_trips() {
        use super::proto::StatusNotice;
        let notice = StatusNotice {
            source: "youtube".into(),
            level: "warning".into(),
            text: "YouTube API quota exhausted; live chat paused".into(),
            ttl_secs: 0,
        };
        let mut buf = Vec::new();
        notice.encode(&mut buf).unwrap();
        let back = StatusNotice::decode(buf.as_slice()).unwrap();
        assert_eq!(back, notice);
        let clear = StatusNotice {
            source: "youtube".into(),
            text: String::new(),
            ..Default::default()
        };
        let mut buf = Vec::new();
        clear.encode(&mut buf).unwrap();
        assert_eq!(StatusNotice::decode(buf.as_slice()).unwrap(), clear);
    }

    #[test]
    fn node_envelope_round_trips() {
        use super::proto::{
            node_envelope, node_operation::Params, NodeEnvelope, NodeIdentity, NodeOperation,
            NodeOperationAck, NodeOpKind, NodeOpOutcome, NodeRegister, NodeStartParams,
        };
        let register = NodeEnvelope {
            version: super::NODE_PROTOCOL_VERSION,
            engine_epoch: 7,
            node_id: "0190a0b0-0000-7000-8000-000000000001".into(),
            correlation_id: String::new(),
            seq: 1,
            payload: Some(node_envelope::Payload::Register(NodeRegister {
                identity: Some(NodeIdentity {
                    node_id: "0190a0b0-0000-7000-8000-000000000001".into(),
                    node_boot_id: "0190a0b0-0000-7000-8000-000000000002".into(),
                    name: "rig".into(),
                    os: "linux".into(),
                    arch: "x86_64".into(),
                    node_version: "0.1.0".into(),
                }),
                protocol_version: super::NODE_PROTOCOL_VERSION,
                engine_epoch: 7,
                auth_token: "node-secret".into(),
            })),
        };
        let mut buf = Vec::new();
        register.encode(&mut buf).unwrap();
        let back = NodeEnvelope::decode(buf.as_slice()).unwrap();
        assert_eq!(back, register);
        assert_eq!(back.version, 1);

        let op = NodeEnvelope {
            version: super::NODE_PROTOCOL_VERSION,
            engine_epoch: 7,
            node_id: "node-1".into(),
            correlation_id: "op-1".into(),
            seq: 2,
            payload: Some(node_envelope::Payload::Operation(NodeOperation {
                op_id: "op-1".into(),
                kind: NodeOpKind::Start as i32,
                instance_id: "inst-1".into(),
                module_name: "tts".into(),
                node_id: "node-1".into(),
                engine_epoch: 7,
                placement_generation: 1,
                timeout_secs: 60,
                source_module_name: String::new(),
                params: Some(Params::Start(NodeStartParams {
                    config_revision: "r1".into(),
                    config_json: b"{}".to_vec(),
                    env_json: Vec::new(),
                    artifact_hash: "sha256:abc".into(),
                    force_rebuild: false,
                    allow_standby: false,
                    standby_idle_secs: 0,
                })),
            })),
        };
        let mut buf = Vec::new();
        op.encode(&mut buf).unwrap();
        assert_eq!(NodeEnvelope::decode(buf.as_slice()).unwrap(), op);

        let ack = NodeEnvelope {
            version: super::NODE_PROTOCOL_VERSION,
            engine_epoch: 7,
            node_id: "node-1".into(),
            correlation_id: "op-1".into(),
            seq: 3,
            payload: Some(node_envelope::Payload::OperationAck(NodeOperationAck {
                op_id: "op-1".into(),
                instance_id: "inst-1".into(),
                outcome: NodeOpOutcome::Accepted as i32,
                reason: String::new(),
                engine_epoch: 7,
            })),
        };
        let mut buf = Vec::new();
        ack.encode(&mut buf).unwrap();
        assert_eq!(NodeEnvelope::decode(buf.as_slice()).unwrap(), ack);
        assert_eq!(NodeOpKind::try_from(7), Ok(NodeOpKind::StandbyRequest));
        assert_eq!(NodeOpOutcome::try_from(5), Ok(NodeOpOutcome::Cancelled));
    }

    #[test]
    fn connection_request_placement_fields_round_trip() {
        use super::proto::ConnectionRequest;
        let req = ConnectionRequest {
            pin: 123,
            process_position: 2,
            priority: 100,
            module_instance_uuid7: "mod-inst".into(),
            node_id: "node-1".into(),
            placement_instance_id: "place-1".into(),
            node_boot_id: "boot-1".into(),
            ..Default::default()
        };
        let mut buf = Vec::new();
        req.encode(&mut buf).unwrap();
        let back = ConnectionRequest::decode(buf.as_slice()).unwrap();
        assert_eq!(back, req);
        let legacy = ConnectionRequest {
            pin: 123,
            process_position: 2,
            priority: 100,
            module_instance_uuid7: "mod-inst".into(),
            ..Default::default()
        };
        let mut buf = Vec::new();
        legacy.encode(&mut buf).unwrap();
        let decoded = ConnectionRequest::decode(buf.as_slice()).unwrap();
        assert!(decoded.node_id.is_empty() && decoded.placement_instance_id.is_empty());
    }
}