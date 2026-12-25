//! Forward-only migrations, written with the schema builder so one definition makes the same
//! tables on SQLite, PostgreSQL and MySQL.
//!
//! Conventions: ids are `uuid` columns (a 16-byte blob on SQLite and MySQL, native on
//! PostgreSQL); times are `timestamp with time zone`, always written in UTC; ciphertext and keys
//! are binary; counters are 64-bit integers. Every statement is `IF NOT EXISTS`, so a migration
//! that stopped half way on a backend without transactional DDL (MySQL) can run again.

mod cols;
mod m20261121_000001_server_meta;
mod m20261121_000002_accounts;
mod m20261121_000003_items;
mod m20261121_000004_events_settings;
mod m20261122_010001_attachments;
mod m20261122_020001_bw_accounts;
mod m20261122_030001_spaces;
mod m20261122_040001_sso;
mod m20261122_050001_auth_requests_and_copies;
mod m20261122_050002_emergency_access;
mod m20261122_060001_federation;
mod m20261123_010001_space_policies;
mod m20261123_020001_manifests_and_api_use;
mod m20261123_030001_passkeys;
mod m20261123_040001_notify;
mod m20261123_050001_bw_docs;
mod m20261123_060001_sends;
mod m20261123_060002_space_policy_settings;
mod m20261123_070001_admin;
mod m20261123_080001_privacy;
mod m20261123_090001_duplicates;
mod m20261123_100001_federation_wiring;
mod m20261123_110001_vaultwarden_import;
mod m20261124_010001_merge_space_policies;
mod m20261125_010001_recovery_codes;
mod m20261125_020001_event_reader_index;
mod m20261125_030001_bw_devices;
mod m20261125_050001_federation_erasures;
mod m20261125_090001_peer_events;
mod m20261125_090002_key_records;
mod m20261125_090003_learned_keys;
mod m20261126_010001_space_chain;
mod m20261126_020001_two_step_version;
mod m20261126_030001_pending_changes;
mod m20261126_040001_federation_insight;
mod m20261127_030001_space_recovery_boxes;
mod m20261128_010001_bw_user_key_ids;
mod m20261128_020001_held_demotions;
mod m20261128_030001_recovery_kits;
mod m20261129_010001_push_kind_width;
mod m20261129_030001_replicated_sends;
mod m20261129_040001_withheld_changes;
mod m20261130_010001_email_changes;
mod m20261130_020001_custom_fields;
mod m20261201_010001_second_step_attempts;
mod m20261201_020001_vw_import_ids;
mod m20261201_030001_email_confirmations;
mod m20261201_040001_sso_identity_confirmed;
mod m20261201_050001_bw_tries;
mod m20261201_060001_forget_email_new_tokens;
mod m20261201_070001_bw_api_key_width;
mod m20261201_080001_imported_manager_collections;
mod m20261201_090001_vault_home_history;
mod m20261201_100001_peer_key_history;
mod m20261201_110001_peer_trusted_addresses;
mod m20261202_010001_root_rotation;
mod m20261202_010001_signed_writes;
mod m20261202_020001_account_bundles;
mod m20261203_010001_key_box_signatures;
mod m20261203_020001_rotation_staged_signatures;
mod m20261204_010001_refresh_token_api;
mod m20261204_010003_require_sso_one_table;
mod m20261204_020001_step_up_attempts;
mod m20261204_030001_chain_signer_index;
mod m20261204_050001_vault_rank_pins;
mod m20261204_050002_held_rotations;
mod m20261204_050003_peer_events_received;
mod m20261204_050004_peer_blob_cursors;
mod m20261204_060001_email_change_key_version;
mod m20261204_060002_sso_sessions;
mod m20261204_060003_sso_identity_unconfirm;
mod m20261204_060004_exact_text_columns;
mod m20261205_010001_resilience_v2;
mod m20261205_020001_opaque2_pq;
mod m20261206_010001_single_account_kind;
mod m20261206_020001_report_email_proofs;
mod m20261206_030001_report_quotas;
mod m20261206_040001_change_password_requests;
mod m20261206_050001_space_report_meta;
mod m20261207_010001_policy_no_passkey_use;
mod m20261219_010001_learned_keys_per_vault;
mod m20261222_000001_email_change_credentials;
mod m20261222_000002_auth_request_approver_auth_time;
mod m20261222_000003_s3_attachment_owner_index;
mod m20261222_010001_s1_auth_request_approver;
mod m20261222_010002_s1_refresh_token_indexes;
mod m20261222_010003_s1_refresh_token_successor;
mod m20261222_040001_s4_promotion_chain;
mod m20261222_040002_s4_account_copy_home;
mod m20261222_040003_s4_device_registered_jkt;
mod m20261222_s2_000001_blob_deletions;
mod m20261222_s2_000002_erased_owners;
mod m20261222_s2_000003_emergency_request_told;
mod m20261223_040001_s4_account_copy_origin;
mod m20261223_040002_s4_member_removals;
mod m20261223_050001_emergency_request_first_told;
mod m20261223_p_060001_push_keys;
mod m20261225_010001_manifest_outlives_signer;

use sea_orm_migration::prelude::*;

pub(crate) use m20261121_000001_server_meta::job_leases_table;

#[derive(Debug)]
pub(crate) struct Migrator;

#[async_trait::async_trait]
impl MigratorTrait for Migrator {
    fn migrations() -> Vec<Box<dyn MigrationTrait>> {
        vec![
            Box::new(m20261121_000001_server_meta::Migration),
            Box::new(m20261121_000002_accounts::Migration),
            Box::new(m20261121_000003_items::Migration),
            Box::new(m20261121_000004_events_settings::Migration),
            Box::new(m20261122_010001_attachments::Migration),
            Box::new(m20261122_050001_auth_requests_and_copies::Migration),
            Box::new(m20261122_050002_emergency_access::Migration),
            Box::new(m20261122_020001_bw_accounts::Migration),
            Box::new(m20261122_030001_spaces::Migration),
            Box::new(m20261122_040001_sso::Migration),
            Box::new(m20261122_060001_federation::Migration),
            Box::new(m20261123_010001_space_policies::Migration),
            Box::new(m20261123_020001_manifests_and_api_use::Migration),
            Box::new(m20261123_090001_duplicates::Migration),
            Box::new(m20261123_110001_vaultwarden_import::Migration),
            Box::new(m20261123_060001_sends::Migration),
            Box::new(m20261123_060002_space_policy_settings::Migration),
            Box::new(m20261123_040001_notify::Migration),
            Box::new(m20261123_070001_admin::Migration),
            Box::new(m20261123_030001_passkeys::Migration),
            Box::new(m20261123_080001_privacy::Migration),
            Box::new(m20261123_050001_bw_docs::Migration),
            Box::new(m20261123_100001_federation_wiring::Migration),
            Box::new(m20261124_010001_merge_space_policies::Migration),
            Box::new(m20261125_010001_recovery_codes::Migration),
            Box::new(m20261125_020001_event_reader_index::Migration),
            Box::new(m20261125_050001_federation_erasures::Migration),
            Box::new(m20261125_030001_bw_devices::Migration),
            Box::new(m20261125_090001_peer_events::Migration),
            Box::new(m20261125_090002_key_records::Migration),
            Box::new(m20261125_090003_learned_keys::Migration),
            Box::new(m20261126_010001_space_chain::Migration),
            Box::new(m20261126_020001_two_step_version::Migration),
            Box::new(m20261126_030001_pending_changes::Migration),
            Box::new(m20261126_040001_federation_insight::Migration),
            Box::new(m20261127_030001_space_recovery_boxes::Migration),
            Box::new(m20261128_010001_bw_user_key_ids::Migration),
            Box::new(m20261128_020001_held_demotions::Migration),
            Box::new(m20261128_030001_recovery_kits::Migration),
            Box::new(m20261129_010001_push_kind_width::Migration),
            Box::new(m20261129_030001_replicated_sends::Migration),
            Box::new(m20261129_040001_withheld_changes::Migration),
            Box::new(m20261130_010001_email_changes::Migration),
            Box::new(m20261130_020001_custom_fields::Migration),
            Box::new(m20261201_010001_second_step_attempts::Migration),
            Box::new(m20261201_020001_vw_import_ids::Migration),
            Box::new(m20261201_030001_email_confirmations::Migration),
            Box::new(m20261201_040001_sso_identity_confirmed::Migration),
            Box::new(m20261201_050001_bw_tries::Migration),
            Box::new(m20261201_060001_forget_email_new_tokens::Migration),
            Box::new(m20261201_070001_bw_api_key_width::Migration),
            Box::new(m20261201_080001_imported_manager_collections::Migration),
            Box::new(m20261201_090001_vault_home_history::Migration),
            Box::new(m20261201_100001_peer_key_history::Migration),
            Box::new(m20261201_110001_peer_trusted_addresses::Migration),
            Box::new(m20261202_010001_root_rotation::Migration),
            Box::new(m20261202_010001_signed_writes::Migration),
            Box::new(m20261202_020001_account_bundles::Migration),
            Box::new(m20261203_010001_key_box_signatures::Migration),
            Box::new(m20261203_020001_rotation_staged_signatures::Migration),
            Box::new(m20261204_010001_refresh_token_api::Migration),
            Box::new(m20261204_010003_require_sso_one_table::Migration),
            Box::new(m20261204_020001_step_up_attempts::Migration),
            Box::new(m20261204_030001_chain_signer_index::Migration),
            Box::new(m20261204_050001_vault_rank_pins::Migration),
            Box::new(m20261204_050002_held_rotations::Migration),
            Box::new(m20261204_050003_peer_events_received::Migration),
            Box::new(m20261204_050004_peer_blob_cursors::Migration),
            Box::new(m20261204_060001_email_change_key_version::Migration),
            Box::new(m20261204_060002_sso_sessions::Migration),
            Box::new(m20261204_060003_sso_identity_unconfirm::Migration),
            Box::new(m20261204_060004_exact_text_columns::Migration),
            Box::new(m20261205_010001_resilience_v2::Migration),
            Box::new(m20261205_020001_opaque2_pq::Migration),
            Box::new(m20261206_010001_single_account_kind::Migration),
            Box::new(m20261206_020001_report_email_proofs::Migration),
            Box::new(m20261206_030001_report_quotas::Migration),
            Box::new(m20261206_040001_change_password_requests::Migration),
            Box::new(m20261206_050001_space_report_meta::Migration),
            Box::new(m20261207_010001_policy_no_passkey_use::Migration),
            Box::new(m20261219_010001_learned_keys_per_vault::Migration),
            Box::new(m20261222_000001_email_change_credentials::Migration),
            Box::new(m20261222_000002_auth_request_approver_auth_time::Migration),
            Box::new(m20261222_010001_s1_auth_request_approver::Migration),
            Box::new(m20261222_010002_s1_refresh_token_indexes::Migration),
            Box::new(m20261222_s2_000001_blob_deletions::Migration),
            Box::new(m20261222_s2_000002_erased_owners::Migration),
            Box::new(m20261222_s2_000003_emergency_request_told::Migration),
            Box::new(m20261222_000003_s3_attachment_owner_index::Migration),
            Box::new(m20261222_040001_s4_promotion_chain::Migration),
            Box::new(m20261222_010003_s1_refresh_token_successor::Migration),
            Box::new(m20261222_040002_s4_account_copy_home::Migration),
            Box::new(m20261222_040003_s4_device_registered_jkt::Migration),
            Box::new(m20261223_040001_s4_account_copy_origin::Migration),
            Box::new(m20261223_040002_s4_member_removals::Migration),
            Box::new(m20261223_050001_emergency_request_first_told::Migration),
            Box::new(m20261223_p_060001_push_keys::Migration),
            Box::new(m20261225_010001_manifest_outlives_signer::Migration),
        ]
    }
}
