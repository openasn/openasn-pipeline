# frozen_string_literal: true

# G9 - verdict-move gate: a single network changed verdict between the
# previous published build and this one, the network is large, and no
# OpenASN override line touches it.
#
# Why. On 2026-12-12 upstream (ipverse as-metadata) re-labelled AS18881,
# Vivo / Telefonica Brasil, from isp to hosting. Every existing gate passed:
# G4 counts records, not meanings; the crosscheck measures hosting coverage,
# which a mislabelled ISP only RAISES; and the spot panel had no Brazilian
# probe. 4.6M IPv4 addresses of home broadband shipped as :hosting. This gate
# compares the ASN-level verdict of every ASN in both builds, weighted by the
# IPv4 addresses the ASN originates in THIS build, and reports the large
# moves that no curated line explains.
#
# ASN level, not range level: the verdict here is the core-v1 profile of the
# ASN's category, role and flag bits, with no range overlay. Overlay moves
# (X4B ranges) and origin changes (RouteViews) are other inputs and are not
# what this gate is for; `rake diff` (tools/build_diff.rb) reports those.
#
# Inputs it needs from the previous build: only `asn-categories.csv`
# (~3 MB, already a release asset), so no extra artifact download.
#
# Exclusions: an ASN that any data/overrides/ flag file or corrections.yml
# lists is skipped - a reviewed, sourced line moved it on purpose. Moves
# INTO or OUT OF `unknown` count like any other move.
#
# Modes (OPENASN_VERDICT_MOVE_GATE): `warn` (default) logs every move and
# never blocks; `fail` fails the build when any move is found; `off` skips the
# gate. Threshold (OPENASN_VERDICT_MOVE_MIN_ADDRESSES): IPv4 addresses the ASN
# originates in this build, default 262,144 (a /14). The default is WARN on
# purpose: making it blocking is the owner's call (DECISIONS.md needs an
# entry and an ack path first, the way D-GATE-1 did it for G4).

require "csv"
require "set"
require_relative "env"
require_relative "binary"
require_relative "../export/contract"
require_relative "../export/profile"

module OpenASNPipeline
  module VerdictMoveGate
    MODE_ENV = "OPENASN_VERDICT_MOVE_GATE"
    THRESHOLD_ENV = "OPENASN_VERDICT_MOVE_MIN_ADDRESSES"
    MODES = %w[warn fail off].freeze
    DEFAULT_MODE = "warn"
    DEFAULT_THRESHOLD = 262_144
    NO_RANGE = { vpn_range: false, datacenter_range: false }.freeze

    Move = Struct.new(:asn, :org, :old_verdict, :new_verdict, :addresses, keyword_init: true) do
      def to_s = "AS#{asn}#{org.to_s.empty? ? '' : " (#{org})"}: #{old_verdict} -> #{new_verdict}, " \
                 "#{addresses} IPv4 addresses"
    end
    Result = Struct.new(:status, :mode, :threshold, :moves, :skipped_overridden, keyword_init: true)

    module_function

    def mode(value = ENV[MODE_ENV])
      m = value.to_s.strip.downcase
      return DEFAULT_MODE if m.empty?

      Env.fail_stage!("#{MODE_ENV}=#{value.inspect}: expected one of #{MODES.join(', ')}") unless MODES.include?(m)
      m
    end

    def threshold(value = ENV[THRESHOLD_ENV])
      return DEFAULT_THRESHOLD if value.to_s.strip.empty?

      Integer(value.to_s.strip, 10).tap do |n|
        Env.fail_stage!("#{THRESHOLD_ENV}=#{value.inspect}: must be >= 1") if n < 1
      end
    rescue ArgumentError
      Env.fail_stage!("#{THRESHOLD_ENV}=#{value.inspect}: not an integer")
    end

    # previous_csv: the previous build's asn-categories.csv text (nil = no
    # previous build; the gate skips). flags_by_asn: compile's ASN -> u16.
    # addresses_by_asn: ASN -> IPv4 addresses originated in this build.
    # overridden: Set of ASNs any override line touches. org_names: ASN -> name.
    def evaluate(previous_csv:, flags_by_asn:, addresses_by_asn:, overridden:, org_names: {},
                 mode: self.mode, threshold: self.threshold)
      return Result.new(status: :off, mode: mode, threshold: threshold, moves: [], skipped_overridden: []) if mode == "off"
      return Result.new(status: :skip, mode: mode, threshold: threshold, moves: [], skipped_overridden: []) if previous_csv.nil?

      previous = previous_verdicts(previous_csv)
      moves = []
      skipped = []
      addresses_by_asn.each do |asn, addresses|
        next if addresses < threshold

        old_verdict = previous[asn]
        next if old_verdict.nil? # new to the table: nothing to compare

        new_verdict = verdict_for_flags(asn, flags_by_asn.fetch(asn, 0))
        next if old_verdict == new_verdict

        move = Move.new(asn: asn, org: org_names[asn], old_verdict: old_verdict, new_verdict: new_verdict,
                        addresses: addresses)
        (overridden.include?(asn) ? skipped : moves) << move
      end
      moves.sort_by! { |m| [-m.addresses, m.asn] }
      skipped.sort_by! { |m| [-m.addresses, m.asn] }
      status = if moves.empty? then :pass
               elsif mode == "fail" then :fail
               else :warn
               end
      Result.new(status: status, mode: mode, threshold: threshold, moves: moves, skipped_overridden: skipped)
    end

    # Logs the result; raises only in `fail` mode with at least one move.
    def enforce!(result)
      case result.status
      when :off
        Env.log("G9: verdict-move gate off (#{MODE_ENV}=off)")
      when :skip
        Env.log("G9: no previous asn-categories.csv - verdict-move gate skipped (expected on a first build)")
      else
        result.skipped_overridden.each { |m| Env.log("G9: #{m} - explained by an override line, not reported") }
        if result.moves.empty?
          Env.log("G9: no un-overridden verdict move at or above #{result.threshold} IPv4 addresses")
        else
          lines = result.moves.map(&:to_s)
          message = "G9: #{result.moves.size} network(s) of >= #{result.threshold} IPv4 addresses changed verdict " \
                    "with no override line (upstream input changed):\n  - #{lines.join("\n  - ")}\n" \
                    "Check each: a real change, or an upstream relabel that needs a sourced corrections.yml line."
          Env.fail_stage!(message) if result.status == :fail
          Env.warn(message)
        end
      end
      result
    end

    def previous_verdicts(csv_text)
      CSV.parse(csv_text.dup.force_encoding(Encoding::UTF_8), headers: true).each_with_object({}) do |row, out|
        asn = Integer(row["asn"], 10)
        names = row["openasn_flags"].to_s.split("|").map(&:to_sym)
        signals = Export::Contract::ASN_SIGNALS.to_h { |s| [s, names.include?(s)] }.merge(NO_RANGE)
        category = blank(row["category"])
        role = blank(row["network_role"])
        out[asn] = Export::Profile.call(asn: asn, category: category, network_role: role, signals: signals).verdict
      end
    end

    def verdict_for_flags(asn, flags)
      category, role, signals = Export::Contract.decode_flags(flags)
      Export::Profile.call(asn: asn, category: category, network_role: role, signals: signals.merge(NO_RANGE)).verdict
    end

    # base rows: [start, end, asn, flags]
    def addresses_by_asn(base_rows)
      base_rows.each_with_object(Hash.new(0)) { |(s, e, asn, _), h| h[asn] += e - s + 1 }
    end

    def blank(value) = value.to_s.empty? ? nil : value
  end
end
