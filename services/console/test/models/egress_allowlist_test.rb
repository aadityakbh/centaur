require "test_helper"

# The egress allowlist: which destinations a sandbox may reach at all.
#
# The load-bearing distinction throughout is *omitted* vs *empty*. Omitting
# `rules` leaves iron-proxy with no allowlist transform, so nothing is blocked.
# Sending `rules: []` gives it an allowlist that matches nothing, so *everything*
# is blocked. The two are one keystroke apart and mean opposite things.
class EgressAllowlistTest < ActiveSupport::TestCase
  setup do
    @principal = principals(:acme_channel)
    @setting = SystemSetting.current
  end

  # -- off (the default, and every deployment before this) --------------------

  test "off omits rules entirely, so the proxy builds no allowlist transform" do
    assert_equal "off", @setting.egress_allowlist_mode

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
      assert_equal "off", @setting.egress_allowlist_mode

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

  test "the allowlist cannot be turned on with an empty base list" do
    # Without this guard: a principal holding no credentials derives no rules,
    # is served `rules: []`, and 403s every request it makes -- including the one
    # to the model provider. The sandbox is bricked on the proxy's next 5s poll.
    @setting.egress_allowlist_mode = "enforce"
    @setting.egress_allowlist_base_rules = []

    refute @setting.valid?
    assert_match(/denies everything/, @setting.errors[:egress_allowlist_base_rules].join)
  end

  test "a base rule must name a host or a cidr, and never both" do
    @setting.egress_allowlist_mode = "enforce"

    @setting.egress_allowlist_base_rules = [ { "http_methods" => [ "GET" ] } ]
    refute @setting.valid?, "a rule naming no destination is not a rule"

    @setting.egress_allowlist_base_rules = [ { "host" => "a.example", "cidr" => "10.0.0.0/8" } ]
    refute @setting.valid?, "host and cidr are mutually exclusive"

    @setting.egress_allowlist_base_rules = [ { "host" => "a.example" } ]
    assert @setting.valid?
  end

  test "an unknown mode is refused" do
    @setting.egress_allowlist_mode = "enforcing"
    refute @setting.valid?
  end

  private

  def enable!(mode:, base:)
    @setting.update!(egress_allowlist_mode: mode, egress_allowlist_base_rules: base)
  end
end
