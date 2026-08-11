# Contract. The backfill has run, so the principal column can take the shape its
# three sibling capabilities have -- defaulted and NOT NULL -- and the global
# columns it replaced can go.
#
# Dropping is the irreversible half, which is why it is its own migration rather
# than the tail of the backfill: up to this point the source of truth is still
# on disk and the reshape can be re-run against it.
class DropLegacyEgressAllowlistColumns < ActiveRecord::Migration[8.1]
  def up
    change_column_default :principals, :sandbox_egress_mode, "off"
    change_column_null :principals, :sandbox_egress_mode, false

    remove_column :system_settings, :egress_allowlist_mode
    remove_column :system_settings, :egress_allowlist_base_rules
  end

  def down
    add_column :system_settings, :egress_allowlist_mode, :string,
      default: "off", null: false
    add_column :system_settings, :egress_allowlist_base_rules, :jsonb,
      default: [], null: false

    change_column_null :principals, :sandbox_egress_mode, true
    change_column_default :principals, :sandbox_egress_mode, nil
  end
end
