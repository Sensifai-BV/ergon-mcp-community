use sensifai_domain::DomainError;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ModbusMapError {
    #[error("failed to read Modbus YAML map `{path}`: {detail}")]
    Io { path: String, detail: String },

    #[error("invalid Modbus YAML map syntax: {0}")]
    YamlParse(#[from] yaml_serde::Error),

    #[error("invalid Modbus register map schema: {0}")]
    SchemaValidation(String),

    #[error("unknown Modbus point_id `{0}`")]
    UnknownPoint(String),

    #[error("invalid Modbus read plan configuration: {0}")]
    PlanError(String),

    #[error("domain invariant rejected Modbus point or measurement: {0}")]
    Domain(#[from] DomainError),
}
