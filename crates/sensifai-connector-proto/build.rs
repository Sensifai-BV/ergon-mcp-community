fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("cargo:rerun-if-changed=proto/sensifai/connector/v1/connector.proto");
    tonic_prost_build::compile_protos("proto/sensifai/connector/v1/connector.proto")?;
    Ok(())
}
