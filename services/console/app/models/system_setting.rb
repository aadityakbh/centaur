class SystemSetting < ApplicationRecord
  attr_readonly :singleton

  before_validation :force_singleton, on: :create

  validates :singleton, inclusion: { in: [ true ] }, uniqueness: true
  validates :default_sandbox_repo_cache, inclusion: { in: Principal::SANDBOX_REPO_CACHE_VALUES }
  validates :default_sandbox_observability_enabled, inclusion: { in: [ true, false ] }
  validates :default_sandbox_api_server_enabled, inclusion: { in: [ true, false ] }
  validates :default_sandbox_egress_mode, inclusion: { in: Principal::SANDBOX_EGRESS_MODES }
  validate :base_rules_are_wellformed
  validate :base_list_covers_every_enforcing_principal

  def self.current
    first || create!(singleton: true)
  rescue ActiveRecord::RecordNotUnique
    first
  end

  # The values a new principal starts from. Changing a default here does not
  # rewrite principals that already exist.
  def principal_defaults
    {
      sandbox_repo_cache: default_sandbox_repo_cache,
      sandbox_observability_enabled: default_sandbox_observability_enabled,
      sandbox_api_server_enabled: default_sandbox_api_server_enabled,
      sandbox_egress_mode: default_sandbox_egress_mode
    }
  end

  private

  # Emptying the base list is the same blackout as switching a principal on
  # without one, approached from the other side: the hosts in this list are the
  # ones no credential can derive (model provider, package registries, git), so
  # a principal left enforcing against an empty floor 403s every request it
  # makes -- including the one to the model provider -- on the proxy's next 5s
  # poll. Refuse the edit rather than brick every sandbox already enforcing.
  def base_list_covers_every_enforcing_principal
    return if sandbox_egress_base_rules.present?

    enforcing = default_sandbox_egress_mode != "off" ||
      (persisted? && Principal.where.not(sandbox_egress_mode: "off").exists?)
    return unless enforcing

    errors.add(:sandbox_egress_base_rules,
      "must list at least one host while any principal has egress enforcement on " \
      "(an empty allowlist denies everything, including the model provider)")
  end

  def base_rules_are_wellformed
    unless sandbox_egress_base_rules.is_a?(Array)
      errors.add(:sandbox_egress_base_rules, "must be an array")
      return
    end

    sandbox_egress_base_rules.each do |rule|
      unless rule.is_a?(Hash)
        errors.add(:sandbox_egress_base_rules, "each rule must be an object")
        next
      end
      # Same shape iron-proxy's hostmatch.RuleConfig expects, and the same
      # host-xor-cidr law RequestRule enforces for per-secret rules.
      if rule["host"].blank? && rule["cidr"].blank?
        errors.add(:sandbox_egress_base_rules, "each rule needs a host or a cidr")
      elsif rule["host"].present? && rule["cidr"].present?
        errors.add(:sandbox_egress_base_rules, "host and cidr are mutually exclusive")
      end
    end
  end

  def force_singleton
    self.singleton = true
  end
end
