require "test_helper"
require Rails.root.join("db/migrate/20260810140000_add_sandbox_egress_capability")
require Rails.root.join("db/migrate/20260810140100_backfill_sandbox_egress_capability")
require Rails.root.join("db/migrate/20260810140200_drop_legacy_egress_allowlist_columns")

# The egress allowlist: which destinations a sandbox may reach at all.
#
# The load-bearing distinction throughout is *omitted* vs *empty*. Omitting
# `rules` leaves iron-proxy with no allowlist transform, so nothing is blocked.
# Sending `rules: []` gives it an allowlist that matches nothing, so *everything*
# is blocked. The two are one keystroke apart and mean opposite things.
class SandboxEgressTest < ActiveSupport::TestCase
  setup do
    @principal = principals(:acme_channel)
    @setting = SystemSetting.current
  end

  # -- off (the default, and every deployment before this) --------------------

  test "off omits rules entirely, so the proxy builds no allowlist transform" do
    assert_equal "off", @principal.sandbox_egress_mode

    config = PrincipalSyncConfigSnapshot.config_for(@principal)

    # Not `assert_empty config["rules"]` -- the key must be ABSENT. An empty
    # array here would 403 every request the sandbox makes.
    refute config.key?("rules"), "off must omit `rules`, not send an empty list"
    refute config.key?("allowlist_warn")
  end

  test "off leaves the cached snapshot payload without rules too" do
    # config_for and payload_for assemble separately; the cached path is the one
    # iron-proxy actually polls, so an omission that only holds on the uncached
    # path is no omission at all.
    config = PrincipalSyncConfigSnapshot.payload_for(@principal).fetch("config")

    refute config.key?("rules")
    refute config.key?("allowlist_warn")
  end

  # -- enforce ----------------------------------------------------------------

  test "enforce serves the base list unioned with every granted credential's hosts" do
    secret = static_secrets(:github_token_inject)
    secret.rules.create!(host: "api.github.com", position: 0)

    enable!(mode: "enforce", base: [ { "host" => "api.anthropic.com" } ])

    rules = PrincipalSyncConfigSnapshot.config_for(@principal).fetch("rules")

    assert_includes rules, { "host" => "api.anthropic.com" }, "base list must survive"
    assert_includes rules, { "host" => "api.github.com" }, "granted credential's host must be derived"
  end

  test "the cached snapshot payload carries the same rules the live config does" do
    secret = static_secrets(:github_token_inject)
    secret.rules.create!(host: "api.github.com", position: 0)

    enable!(mode: "enforce", base: [ { "host" => "api.anthropic.com" } ])

    payload_rules = PrincipalSyncConfigSnapshot.payload_for(@principal).fetch("config").fetch("rules")

    assert_includes payload_rules, { "host" => "api.anthropic.com" }
    assert_includes payload_rules, { "host" => "api.github.com" }
  end

  test "a host reachable only via a granted credential needs no second list" do
    # The point of deriving: granting a tool its secret is what allows its host.
    # There is no separate allowlist to forget to update -- the failure mode
    # where a new tool 403s in production with CI green.
    secret = static_secrets(:github_token_inject)
    secret.rules.create!(host: "api.newtool.example", position: 0)

    enable!(mode: "enforce", base: [ { "host" => "api.anthropic.com" } ])

    rules = PrincipalSyncConfigSnapshot.config_for(@principal).fetch("rules")
    assert_includes rules, { "host" => "api.newtool.example" }
  end

  test "a credential whose source cannot be delivered still allows its host" do
    # The allowlist derives from GRANTED credentials, not from the served subset
    # (which drops anything currently undeliverable). Otherwise a vault blip
    # silently rewrites the egress boundary and 403s a host that is still
    # perfectly well authorized. Losing a credential should cost the request its
    # credential -- never its destination.
    secret = static_secrets(:github_token_inject)
    secret.rules.create!(host: "api.github.com", position: 0)
    served = PrincipalSyncConfigSnapshot.send(:served_credentials_for, @principal)
    refute_includes served[:static], secret,
      "fixture guard: this secret must be undeliverable for the test to mean anything"

    enable!(mode: "enforce", base: [ { "host" => "api.anthropic.com" } ])

    rules = PrincipalSyncConfigSnapshot.config_for(@principal).fetch("rules")
    assert_includes rules, { "host" => "api.github.com" }
  end

  test "a host in both the base list and a credential's rules appears once" do
    secret = static_secrets(:github_token_inject)
    secret.rules.create!(host: "api.github.com", position: 0)

    enable!(mode: "enforce", base: [ { "host" => "api.github.com" } ])

    rules = PrincipalSyncConfigSnapshot.config_for(@principal).fetch("rules")
    assert_equal 1, rules.count { |rule| rule == { "host" => "api.github.com" } }
  end

  test "method and path scoping survives into the proxy rule" do
    secret = static_secrets(:github_token_inject)
    secret.rules.create!(host: "api.github.com", http_methods: [ "GET" ], paths: [ "/repos" ], position: 0)

    enable!(mode: "enforce", base: [ { "host" => "api.anthropic.com" } ])

    rules = PrincipalSyncConfigSnapshot.config_for(@principal).fetch("rules")
    # `http_methods` on our side, `methods` on the proxy's -- RequestRule#to_proxy_rule
    # does the translation, and the allowlist is worthless if it silently drops it.
    assert_includes rules, {
      "host" => "api.github.com", "methods" => [ "GET" ], "paths" => [ "/repos" ]
    }
  end

  # -- the credentials console mints rather than grants ------------------------

  test "the sandbox's own control plane is allowed, or the allowlist kills every turn" do
    # Since #1002 sandbox->api traffic rides the proxy. If the API host is not in the
    # allowlist the sandbox cannot reach api-rs at all -- the allowlist takes the bot
    # DOWN rather than bounding it. The api-server JWT is a GENERATED secret, not a
    # granted one, so deriving only from grants misses it. That is the whole bug.
    with_env(
      "CENTAUR_JWT_SIGNING_SECRET" => "test-secret",
      "CENTAUR_API_URL" => "http://api.internal:8080",
      "CENTAUR_API_SERVER_PROXY_HOSTS" => nil
    ) do
      enable!(mode: "enforce", base: [ { "host" => "api.anthropic.com" } ])

      rules = PrincipalSyncConfigSnapshot.config_for(@principal).fetch("rules")
      assert_includes rules, { "host" => "api.internal" },
        "the control-plane host must survive into the allowlist"
    end
  end

  test "the control plane is allowed for a principal that is minted no JWT at all" do
    # ApiServer::Jwt.encode_for_principal returns nil when a principal holds no
    # Slack channel permissions -- most DMs, every workflow principal. Deriving
    # the control-plane host from that credential 403s api-rs for exactly the
    # principals that never get one, so the host rides the capability instead.
    @principal.slack_channel_permissions.destroy_all
    assert_nil ApiServer::Jwt.encode_for_principal(@principal),
      "fixture guard: this principal must be minted no JWT for the test to mean anything"

    with_env(
      "CENTAUR_JWT_SIGNING_SECRET" => "test-secret",
      "CENTAUR_API_URL" => "http://api.internal:8080",
      "CENTAUR_API_SERVER_PROXY_HOSTS" => nil
    ) do
      enable!(mode: "enforce", base: [ { "host" => "api.anthropic.com" } ])

      rules = PrincipalSyncConfigSnapshot.config_for(@principal).fetch("rules")
      assert_includes rules, { "host" => "api.internal" }
    end
  end

  test "a principal denied the control plane is not handed its host" do
    @principal.update!(sandbox_api_server_enabled: false)

    with_env("CENTAUR_API_URL" => "http://api.internal:8080") do
      enable!(mode: "enforce", base: [ { "host" => "api.anthropic.com" } ])

      rules = PrincipalSyncConfigSnapshot.config_for(@principal).fetch("rules")
      refute_includes rules, { "host" => "api.internal" },
        "the allowlist must not re-grant a destination the capability denies"
    end
  end

  test "the sandbox entitlements host is allowed, and it is minted per proxy" do
    # The entitlements JWT is minted for a PROXY, not a principal, so it is
    # attached after the principal's cached config is rendered -- past the point
    # where the principal-level derivation can see its host. Same law, later
    # seam: a credential console mints names a host the sandbox must reach.
    with_env("CENTAUR_JWT_SIGNING_SECRET" => "test-secret") do
      enable!(mode: "enforce", base: [ { "host" => "api.anthropic.com" } ])

      config = PrincipalSyncConfigSnapshot.config_for_proxy(
        proxies(:acme_proxy), sandbox_entitlements_hosts: [ "console.internal" ]
      )

      hosts = config.fetch("rules").map { |rule| rule["host"] }
      assert_includes hosts, "console.internal",
        "the entitlements host must survive into the allowlist"
    end
  end

  test "the entitlements secret does not switch the allowlist on when it is off" do
    # Attaching rules at the proxy seam when the principal served none would turn
    # the allowlist on for every proxy at once -- and an allowlist holding only
    # the console host 403s everything else, including the model provider.
    with_env("CENTAUR_JWT_SIGNING_SECRET" => "test-secret") do
      assert_equal "off", @principal.sandbox_egress_mode

      config = PrincipalSyncConfigSnapshot.config_for_proxy(
        proxies(:acme_proxy), sandbox_entitlements_hosts: [ "console.internal" ]
      )

      refute config.key?("rules")
    end
  end

  # -- warn (the audit pass before enforcing) ---------------------------------

  test "warn serves the same rules but tells the proxy not to enforce them" do
    enable!(mode: "warn", base: [ { "host" => "api.anthropic.com" } ])

    config = PrincipalSyncConfigSnapshot.config_for(@principal)

    assert_includes config.fetch("rules"), { "host" => "api.anthropic.com" }
    assert_equal true, config.fetch("allowlist_warn")
  end

  test "enforce does not set the warn flag" do
    enable!(mode: "enforce", base: [ { "host" => "api.anthropic.com" } ])

    refute PrincipalSyncConfigSnapshot.config_for(@principal).key?("allowlist_warn")
  end

  # -- the blackout guard -----------------------------------------------------

  test "a principal cannot be switched on against an empty base list" do
    # Without this guard: a principal holding no credentials derives no rules,
    # is served `rules: []`, and 403s every request it makes -- including the one
    # to the model provider. The sandbox is bricked on the proxy's next 5s poll.
    @setting.update!(sandbox_egress_base_rules: [])
    @principal.sandbox_egress_mode = "enforce"

    refute @principal.valid?
    assert_match(/denies everything/, @principal.errors[:sandbox_egress_mode].join)
  end

  test "the base list cannot be emptied while a principal is still enforcing" do
    # The same blackout approached from the other side. Guarding only the
    # principal would leave the floor removable underneath one already on.
    enable!(mode: "enforce", base: [ { "host" => "api.anthropic.com" } ])

    @setting.sandbox_egress_base_rules = []

    refute @setting.valid?
    assert_match(/denies everything/, @setting.errors[:sandbox_egress_base_rules].join)
  end

  test "a base rule must name a host or a cidr, and never both" do
    @setting.sandbox_egress_base_rules = [ { "http_methods" => [ "GET" ] } ]
    refute @setting.valid?, "a rule naming no destination is not a rule"

    @setting.sandbox_egress_base_rules = [ { "host" => "a.example", "cidr" => "10.0.0.0/8" } ]
    refute @setting.valid?, "host and cidr are mutually exclusive"

    @setting.sandbox_egress_base_rules = [ { "host" => "a.example" } ]
    assert @setting.valid?
  end

  test "an unknown mode is refused" do
    @principal.sandbox_egress_mode = "enforcing"
    refute @principal.valid?
  end

  # -- egress is a per-principal capability, like the other three -------------

  test "one principal can enforce while another does not" do
    # The whole point of the reshape. A support channel can be bounded to its
    # CRM without bounding an engineering DM on the same deployment.
    other = principals(:acme_user_alice)
    enable!(mode: "enforce", base: [ { "host" => "api.anthropic.com" } ])

    assert PrincipalSyncConfigSnapshot.config_for(@principal).key?("rules")
    refute PrincipalSyncConfigSnapshot.config_for(other).key?("rules"),
      "a principal left off must still be served no allowlist"
  end

  test "a new principal inherits the deployment default, and changing it spares existing ones" do
    @setting.update!(
      sandbox_egress_base_rules: [ { "host" => "api.anthropic.com" } ],
      default_sandbox_egress_mode: "enforce"
    )

    fresh = Principal.new(namespace: "acme", foreign_id: "C9999999999",
                          kind: "slack_channel", slack_channel_id: "C9999999999",
                          created_by: users(:acme_admin))
    fresh.apply_default_sandbox_capabilities!
    fresh.save!
    assert_equal "enforce", fresh.sandbox_egress_mode, "new principals start from the default"

    @setting.update!(default_sandbox_egress_mode: "off")
    assert_equal "enforce", fresh.reload.sandbox_egress_mode,
      "changing a default must not rewrite principals that already exist"
  end

  test "changing the mode invalidates the cached snapshot the proxy polls" do
    # Without the bump, the operator flips a channel to enforce, the console says
    # it saved, and iron-proxy keeps serving the previous snapshot until the 10
    # minute TTL retires it -- enforcement that reads as on and is not yet.
    enable!(mode: "enforce", base: [ { "host" => "api.anthropic.com" } ])
    previous_version = @principal.reload.sync_config_cache_version

    @principal.update!(sandbox_egress_mode: "off")

    assert_equal previous_version + 1, @principal.reload.sync_config_cache_version
  end

  # -- the reshape must not unprotect a deployment already enforcing ----------

  test "the reshape carries a live enforcing deployment forward" do
    # This runs against a console that may be enforcing right now, and it drops
    # the global column that says so in the same migration. A principal left on
    # the new column's "off" default would silently unprotect the whole fleet on
    # the proxy's next poll. Exercised through the migration's own SQL -- down
    # rebuilds the pre-reshape shape, up must carry it back.
    enable!(mode: "enforce", base: [ { "host" => "api.anthropic.com" } ])
    # The pre-reshape world had ONE global mode; `default_sandbox_egress_mode`
    # is its successor, so that is the column the contract step reconstructs it
    # from when rolling back.
    @setting.update!(default_sandbox_egress_mode: "enforce")
    versions_before = Principal.pluck(:id, :sync_config_cache_version).to_h

    # Reverse order, as `rails db:rollback` would run it, back to the shape a
    # console enforcing today is actually on.
    migrate!(DropLegacyEgressAllowlistColumns, :down)
    migrate!(BackfillSandboxEgressCapability, :down)
    migrate!(AddSandboxEgressCapability, :down)
    assert_equal "enforce", SystemSetting.current.egress_allowlist_mode,
      "guard: rollback must reconstruct the shape the reshape migrates from"
    refute SystemSetting.column_names.include?("default_sandbox_egress_mode")

    migrate!(AddSandboxEgressCapability, :up)
    assert_nil Principal.first.sandbox_egress_mode,
      "expand must not stamp a default before the backfill can read the live mode"

    migrate!(BackfillSandboxEgressCapability, :up)
    migrate!(DropLegacyEgressAllowlistColumns, :up)

    assert_equal "enforce", SystemSetting.current.default_sandbox_egress_mode
    assert_equal [ { "host" => "api.anthropic.com" } ], SystemSetting.current.sandbox_egress_base_rules
    assert_empty Principal.where.not(sandbox_egress_mode: "enforce"),
      "every existing principal must carry the deployment's live mode forward"
    Principal.pluck(:id, :sync_config_cache_version).each do |id, version|
      assert_equal versions_before.fetch(id) + 1, version,
        "the reshape must invalidate cached snapshots rather than let a live " \
        "egress boundary lag its own deploy by the snapshot TTL"
    end
  ensure
    # The DDL above changes the result type of statements Postgres has already
    # planned, so anything this worker runs next dies with
    # PreparedStatementCacheExpired unless the cache is dropped with the column
    # information. Leaving it behind fails unrelated tests, in a way that reads
    # as flakiness rather than as this test's doing.
    resync_schema!
  end

  private

  # The base list is org-wide; the mode is the principal's own. Turning egress on
  # for a test means both, in that order -- a principal cannot be switched on
  # against an empty floor.
  # Runs one migration and resyncs, so a step's effect is asserted against the
  # schema it actually left behind.
  def migrate!(klass, direction)
    migration = klass.new
    migration.verbose = false
    # `migrate`, not `up`/`down` -- it is what inverts a `change`-only migration.
    # Calling `down` on one directly is a silent no-op.
    migration.migrate(direction)
    resync_schema!
  end

  def resync_schema!
    ActiveRecord::Base.connection.clear_cache!
    SystemSetting.reset_column_information
    Principal.reset_column_information
  end

  def enable!(mode:, base:, principal: @principal)
    @setting.update!(sandbox_egress_base_rules: base)
    principal.update!(sandbox_egress_mode: mode)
  end
end
