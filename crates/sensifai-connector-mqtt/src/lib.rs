#![forbid(unsafe_code)]
//! Strictly passive, read-only MQTT 3.1.1 / MQTT 5.0 and Sparkplug B v3.0 consumer worker.
//!
//! Structural write-lock guarantees:
//! - Zero outgoing `PUBLISH` calls (`subscribe` / `subscribe_many` only).
//! - Forbids Sparkplug `NCMD`, `DCMD`, and `STATE` command/write topics.
//! - Hardcodes `CapabilityFlags::supports_controlled_write = false`.

pub mod client;
pub mod service;
pub mod sparkplug;
pub mod tls;

pub mod sparkplug_pb {
    include!(concat!(env!("OUT_DIR"), "/sensifai.sparkplug.v3.rs"));
}

pub use client::run_passive_mqtt_consumer;
pub use service::{MqttWorkerIdentity, PassiveMqttConnectorService};
pub use sparkplug::{
    EdgeNodeLifecycle, IngestReport, PassiveMqttStore, SparkplugMessageKind, SparkplugTopic,
    TrackedMqttPoint, parse_sparkplug_topic,
};
