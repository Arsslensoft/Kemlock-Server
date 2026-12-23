//! One module per table: the SeaORM entity and the mapping between its rows and the domain.
//!
//! Nothing here leaves the crate. SeaORM's derive macros write `pub` items, which are not
//! reachable from outside, so the lint that flags that is allowed for these modules.
#![allow(unreachable_pub)]

pub(crate) mod account_bundles;
pub(crate) mod admin;
pub(crate) mod attachments;
pub(crate) mod auth_requests;
pub(crate) mod blob_deletions;
pub(crate) mod change_password_requests;
pub(crate) mod changes;
pub(crate) mod custom_fields;
pub(crate) mod dedup_owners;
pub(crate) mod device_key_copies;
pub(crate) mod devices;
pub(crate) mod duplicate_dismissals;
pub(crate) mod email_changes;
pub(crate) mod email_confirmations;
pub(crate) mod erased_owners;
pub(crate) mod emergency_access;
pub(crate) mod events;
pub(crate) mod federation;
pub(crate) mod federation_insight;
pub(crate) mod federation_keys;
pub(crate) mod federation_logs;
pub(crate) mod federation_wiring;
pub(crate) mod item_tags;
pub(crate) mod items;
pub(crate) mod job_leases;
pub(crate) mod live_nudges;
pub(crate) mod opaque_epochs;
pub(crate) mod passkeys;
pub(crate) mod pending_erasures;
pub(crate) mod policies;
pub(crate) mod push_tokens;
pub(crate) mod recovery_kits;
pub(crate) mod refresh_tokens;
pub(crate) mod report_email_proofs;
pub(crate) mod report_quotas;
pub(crate) mod revoked_families;
pub(crate) mod rotation_previous_keys;
pub(crate) mod rotation_staged_items;
pub(crate) mod second_step_attempts;
pub(crate) mod sends;
pub(crate) mod server_meta;
pub(crate) mod settings;
pub(crate) mod sign_in_log;
pub(crate) mod signed_manifests;
pub(crate) mod signed_writes;
pub(crate) mod space_chain;
pub(crate) mod space_recovery;
pub(crate) mod space_report_meta;
pub(crate) mod space_tables;
pub(crate) mod sso;
pub(crate) mod step_up_attempts;
pub(crate) mod sync_horizon;
pub(crate) mod two_factor;
pub(crate) mod two_factor_recovery;
pub(crate) mod users;
pub(crate) mod webauthn_challenges;
