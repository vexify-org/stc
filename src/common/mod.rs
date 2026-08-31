//! 公共类型定义和工具模块

pub mod error;
pub mod frame;
pub mod types;

pub use error::{StcError, StcResult};
pub use frame::StcFrame;
pub use types::*;
