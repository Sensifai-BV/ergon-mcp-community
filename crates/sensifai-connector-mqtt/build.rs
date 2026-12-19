fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("cargo:rerun-if-changed=proto/sensifai/sparkplug/v3/sparkplug_b.proto");
    prost_build::compile_protos(
        &["proto/sensifai/sparkplug/v3/sparkplug_b.proto"],
        &["proto"],
    )?;
    Ok(())
}
