//! OTD-Bypass GUI — Tauri 2 + Svelte 5, работает без прав администратора,
//! общается со службой daemon через Named Pipe.

pub mod error;
pub mod link_tip;
pub mod pipe_client;
pub mod tray;

pub use error::{GuiError, GuiResult};
pub use pipe_client::PipeClient;
