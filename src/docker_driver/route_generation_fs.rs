//! Compatibility facade for package-owned route-generation filesystem policy.

pub(super) use control_driver::route_generation_fs::*;
pub(super) use control_driver_os::descriptor::{
    open_at_directory, open_at_file, open_directory, validate_directory, validate_regular_file,
};
