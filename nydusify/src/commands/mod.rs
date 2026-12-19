// Copyright (C) 2026 Nydus Developers. All rights reserved.
//
// SPDX-License-Identifier: (Apache-2.0 AND BSD-3-Clause)

pub mod check;
pub mod chunkdict;
pub mod commit;
pub mod common;
pub mod convert;
pub mod copy;
pub mod mount;
pub mod optimize;

use anyhow::Result;

use crate::cli::{ChunkdictCommands, Commands};
use crate::signal::interruptible;

/// Every command but `mount` (which supervises its own teardown) runs under
/// [`interruptible`], so a termination signal removes its temporary work.
pub async fn execute(command: Commands) -> Result<()> {
    match command {
        Commands::Mount(args) => mount::run(*args).await,
        Commands::Convert(args) => interruptible(convert::run(*args)).await,
        Commands::Check(args) => interruptible(check::run(*args)).await,
        Commands::Copy(args) => interruptible(copy::run(*args)).await,
        Commands::Optimize(args) => interruptible(optimize::run(*args)).await,
        Commands::Commit(args) => interruptible(commit::run(*args)).await,
        Commands::Chunkdict(ChunkdictCommands::Generate(args)) => {
            interruptible(chunkdict::run(*args)).await
        }
    }
}
