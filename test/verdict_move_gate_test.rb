# frozen_string_literal: true

# G9 verdict-move gate (lib/verdict_move_gate.rb): large single-network
# verdict moves with no override line, against the previous build's
# asn-categories.csv.

require_relative "test_helper"
require_relative "../pipeline/lib/verdict_move_gate"

module OpenASNPipeline
  class VerdictMoveGateTest < Minitest::Test
    ISP_ACCESS = 0x41 # isp / access_provider
    HOSTING_CN = 0x52 # hosting / content_network
    BUSINESS   = 0x03
    G = VerdictMoveGate

    PREVIOUS = <<~CSV
      asn,org,country,category,network_role,openasn_flags
      18881,"Vivo (Telefônica Brasil)",BR,isp,access_provider,""
      64500,,,isp,access_provider,""
      64501,,,hosting,,"bad_asn"
      64502,,,isp,access_provider,""
      64503,,,business,stub,""
    CSV

    def flags
      { 18_881 => HOSTING_CN, 64_500 => ISP_ACCESS, 64_501 => ISP_ACCESS | 0x100, 64_502 => HOSTING_CN,
        64_503 => BUSINESS }
    end

    def addresses
      { 18_881 => 4_599_808, 64_500 => 1_000_000, 64_501 => 500_000, 64_502 => 300_000, 64_503 => 1_000 }
    end

    def evaluate(**kw)
      G.evaluate(previous_csv: PREVIOUS, flags_by_asn: flags, addresses_by_asn: addresses, overridden: Set.new,
                 org_names: { 18_881 => "Vivo (Telefônica Brasil)" }, mode: "warn", threshold: 262_144, **kw)
    end

    def test_a_large_isp_relabelled_hosting_is_reported_largest_first
      r = evaluate

      assert_equal :warn, r.status
      assert_equal [18_881, 64_502], r.moves.map(&:asn)
      vivo = r.moves.first
      assert_equal %w[residential_isp hosting], [vivo.old_verdict, vivo.new_verdict]
      assert_equal "AS18881 (Vivo (Telefônica Brasil)): residential_isp -> hosting, 4599808 IPv4 addresses", vivo.to_s
    end

    def test_unchanged_verdicts_do_not_count_even_when_bits_change
      # 64501 gains no verdict change: hosting (bad_asn) before, hosting (bad_asn) after.
      refute_includes evaluate.moves.map(&:asn), 64_501
    end

    def test_below_threshold_moves_are_ignored
      r = evaluate(threshold: 1_000_000)

      assert_equal [18_881], r.moves.map(&:asn)
    end

    def test_an_override_line_explains_the_move_and_takes_it_out_of_the_report
      r = evaluate(overridden: Set[18_881])

      assert_equal [64_502], r.moves.map(&:asn)
      assert_equal [18_881], r.skipped_overridden.map(&:asn)
    end

    def test_warn_mode_logs_and_never_raises
      out, = capture_io { G.enforce!(evaluate) }
      # Env logs to its own logger; the contract is simply that warn does not raise.
      assert_kind_of String, out
    end

    def test_fail_mode_raises_with_every_move_named
      err = assert_raises(StageFailure) { G.enforce!(evaluate(mode: "fail")) }

      assert_match(/G9: 2 network\(s\)/, err.message)
      assert_match(/AS18881/, err.message)
      assert_match(/AS64502/, err.message)
    end

    def test_fail_mode_passes_when_nothing_moved
      r = evaluate(mode: "fail", overridden: Set[18_881, 64_502])

      assert_equal :pass, r.status
      G.enforce!(r)
    end

    def test_off_mode_and_missing_previous_build_skip
      assert_equal :off, evaluate(mode: "off").status
      assert_equal :skip, G.evaluate(previous_csv: nil, flags_by_asn: flags, addresses_by_asn: addresses,
                                     overridden: Set.new, mode: "warn", threshold: 1).status
    end

    def test_new_asns_without_a_previous_row_are_not_moves
      r = G.evaluate(previous_csv: PREVIOUS, flags_by_asn: { 70_000 => HOSTING_CN },
                     addresses_by_asn: { 70_000 => 9_999_999 }, overridden: Set.new, mode: "warn", threshold: 1)

      assert_empty r.moves
    end

    def test_mode_and_threshold_come_from_the_environment_with_safe_defaults
      assert_equal "warn", G.mode(nil)
      assert_equal "warn", G.mode("")
      assert_equal "fail", G.mode(" FAIL ")
      assert_raises(StageFailure) { G.mode("block") }
      assert_equal 262_144, G.threshold(nil)
      assert_equal 1_048_576, G.threshold("1048576")
      assert_raises(StageFailure) { G.threshold("0") }
      assert_raises(StageFailure) { G.threshold("lots") }
    end

    def test_addresses_are_summed_per_asn_from_base_rows
      rows = [[0, 255, 1, 0], [256, 511, 1, 0], [1024, 1024, 2, 0]]

      assert_equal({ 1 => 512, 2 => 1 }, G.addresses_by_asn(rows))
    end

    def test_previous_flags_and_categories_go_through_the_core_profile
      v = G.previous_verdicts(PREVIOUS)

      assert_equal({ 18_881 => "residential_isp", 64_500 => "residential_isp", 64_501 => "hosting",
                     64_502 => "residential_isp", 64_503 => "business" }, v)
    end
  end
end
