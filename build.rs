// SPDX-License-Identifier: Apache-2.0
//! Build script compiling `ibitus.v0` Protobuf and gRPC service contracts.

use std::error::Error;

fn main() -> Result<(), Box<dyn Error>> {
    println!("cargo:rerun-if-changed=proto");
    println!("cargo:rerun-if-changed=policy");
    println!("cargo:rerun-if-changed=wit");

    tonic_prost_build::configure()
        .build_server(true)
        .build_client(true)
        .compile_protos(
            &[
                "proto/ibitus/v0/common.proto",
                "proto/ibitus/v0/node.proto",
                "proto/ibitus/v0/cotis.proto",
                "proto/ibitus/v0/aron.proto",
                "proto/ibitus/v0/pisan.proto",
                "proto/ibitus/v0/inspect.proto",
                "proto/ibitus/v0/pisasu.proto",
                "proto/ibitus/v0/storage.proto",
            ],
            &["proto"],
        )?;

    Ok(())
}
