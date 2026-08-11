# Expand. Egress joins the other three sandbox capabilities: a
# `default_sandbox_*` on the singleton setting that seeds new principals, and a
# `sandbox_*` on the principal that decides.
#
# The base rules stay org-wide and take a name that says so rather than a
# `default_` prefix implying a principal column that does not exist: they are
# the hosts every sandbox needs to boot at all (model provider, package
# registries, git host), not a policy a channel should differ on.
#
# `principals.sandbox_egress_mode` is deliberately nullable here and given no
# default. A NOT NULL column with a default would stamp "off" onto all 467
# existing principals before the backfill could read the mode the deployment is
# actually running -- which on a console that is enforcing today means the whole
# fleet silently unprotects. The next migration fills it; the one after tightens
# it.
class AddSandboxEgressCapability < ActiveRecord::Migration[8.1]
  def change
    add_column :system_settings, :default_sandbox_egress_mode, :string,
      default: "off", null: false
    add_column :system_settings, :sandbox_egress_base_rules, :jsonb,
      default: [], null: false
    add_column :principals, :sandbox_egress_mode, :string
  end
end
