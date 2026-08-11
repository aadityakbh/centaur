# Backfill. Carrying the live mode forward is the whole risk in this reshape:
# it runs against a console that may be enforcing right now, and the column
# holding "enforce" is dropped by the next migration. Every existing principal
# is seeded from the outgoing global value, never from a column default.
#
# Separate from the DDL on purpose, and separate from the drop: an operator can
# stop here, verify what landed against a still-intact source column, and only
# then contract.
class BackfillSandboxEgressCapability < ActiveRecord::Migration[8.1]
  def up
    execute <<~SQL.squish
      UPDATE system_settings
        SET default_sandbox_egress_mode = egress_allowlist_mode,
            sandbox_egress_base_rules   = egress_allowlist_base_rules,
            updated_at                  = CURRENT_TIMESTAMP
    SQL

    # COALESCE covers a console with no settings row yet: nothing was enforcing,
    # so "off" is the honest answer rather than a NULL the next migration would
    # reject.
    execute <<~SQL.squish
      UPDATE principals
        SET sandbox_egress_mode = COALESCE(
              (SELECT egress_allowlist_mode FROM system_settings LIMIT 1),
              'off'
            ),
            updated_at = CURRENT_TIMESTAMP
    SQL

    # The deploy that carries this migration also changes what the payload
    # contains -- the control-plane host now rides the api-server capability
    # rather than a credential that does not exist for every principal. Snapshots
    # are served stale-while-revalidate for up to PrincipalSyncConfigSnapshot::TTL,
    # so without an explicit bump a proxy can keep enforcing the previous rule set
    # for ten minutes after the rollout. Invalidate once, here, rather than leave
    # a live egress boundary lagging its own deploy.
    execute <<~SQL.squish
      UPDATE principals
        SET sync_config_cache_version = sync_config_cache_version + 1
    SQL
  end

  def down
    execute <<~SQL.squish
      UPDATE system_settings
        SET egress_allowlist_mode       = default_sandbox_egress_mode,
            egress_allowlist_base_rules = sandbox_egress_base_rules,
            updated_at                  = CURRENT_TIMESTAMP
    SQL
  end
end
