# frozen_string_literal: true

# Unit tests for the pipeline's pure logic. The heavyweight correctness
# checks (spot panel, round-trip, delta gates) run inside every real build
# (pipeline/validate.rb); these tests cover the algorithms and parsers that
# gates depend on, so a bug can't hide inside the gate machinery itself.

require_relative "test_helper"
require "stringio"
require "json"
require_relative "../pipeline/crosscheck"
require_relative "../pipeline/validate"

module OpenASNPipeline
  class IPMathTest < Minitest::Test
    def test_cidr_to_range_v4
      assert_equal [0x01020300, 0x010203FF, :ipv4], IPMath.cidr_to_range("1.2.3.0/24")
      assert_equal [0x08080808, 0x08080808, :ipv4], IPMath.cidr_to_range("8.8.8.8")
    end

    def test_cidr_to_range_v6
      s, e, fam = IPMath.cidr_to_range("2a00::/16")
      assert_equal :ipv6, fam
      assert_equal 0x2a00 << 112, s
      assert_equal ((0x2a00 << 112) | ((1 << 112) - 1)), e
    end

    def test_v4_to_int_fast_path_agrees_with_ipaddr
      %w[0.0.0.0 255.255.255.255 8.8.8.8 100.64.0.1 192.168.1.254].each do |ip|
        assert_equal IPAddr.new(ip).to_i, IPMath.v4_to_int(ip), ip
      end
      assert_nil IPMath.v4_to_int("300.1.2.3")
      assert_nil IPMath.v4_to_int("1.2.3")
      assert_nil IPMath.v4_to_int("::1")
    end

    def test_merge_ranges_merges_overlapping_and_adjacent
      assert_equal [[1, 12]], IPMath.merge_ranges([[1, 5], [6, 9], [8, 12]])
      assert_equal [[1, 5], [7, 9]], IPMath.merge_ranges([[7, 9], [1, 5]])
      assert_equal [], IPMath.merge_ranges([])
    end

    def test_subtract_covered_returns_gaps_only
      covered = [[10, 20], [30, 40]]
      assert_equal [[5, 9], [21, 29], [41, 45]], IPMath.subtract_covered(5, 45, covered)
      assert_equal [], IPMath.subtract_covered(12, 18, covered)
      assert_equal [[50, 60]], IPMath.subtract_covered(50, 60, covered)
    end
  end

  class BinaryTest < Minitest::Test
    def setup
      @dir = File.join(WORK_DIR, "test-#{name}")
      FileUtils.mkdir_p(@dir)
    end

    def teardown
      FileUtils.rm_rf(@dir)
    end

    def test_ipv4_round_trip_and_lookup
      path = File.join(@dir, "t4.bin")
      base = [[100, 200, 65_001, 0x0102], [300, 400, 65_002, Binary::FLAG_VPN_PROVIDER]]
      Binary.write(path, family: :ipv4, build_ts: 1_751_000_000,
                   base_rows: base, vpn_rows: [[150, 160]], dc_rows: [[300, 350]])

      a = Binary::Artifact.new(path)
      assert_equal :ipv4, a.family
      assert_equal({ base: 2, vpn: 1, dc: 1, relay: 0 }, a.counts)
      assert_equal [100, 200, 65_001, 0x0102], a.find_base(100)
      assert_equal [100, 200, 65_001, 0x0102], a.find_base(200)
      assert_nil a.find_base(250)
      assert a.in_vpn?(155)
      refute a.in_vpn?(165)
      assert a.in_dc?(320)
    end

    def test_ipv6_round_trip_with_128bit_values
      path = File.join(@dir, "t6.bin")
      s = IPAddr.new("2a00:1450::").to_i
      e = IPAddr.new("2a00:1450:ffff:ffff:ffff:ffff:ffff:ffff").to_i
      Binary.write(path, family: :ipv6, build_ts: 1, base_rows: [[s, e, 15_169, 0x52]])

      a = Binary::Artifact.new(path)
      assert_equal [s, e, 15_169, 0x52], a.find_base(IPAddr.new("2a00:1450::8888").to_i)
      assert_nil a.find_base(IPAddr.new("2a01::1").to_i)
    end

    def test_header_is_byte_exact_per_format_md
      path = File.join(@dir, "hdr.bin")
      Binary.write(path, family: :ipv4, build_ts: 0x0102030405060708,
                   base_rows: [[1, 2, 3, 4]])
      bytes = File.binread(path)
      assert_equal "OASN", bytes[0, 4]
      assert_equal [0x01, 0x04], bytes[4, 2].unpack("CC")
      assert_equal 0, bytes[6, 2].unpack1("n")
      assert_equal 0x0102030405060708, bytes[8, 8].unpack1("Q>")
      assert_equal [1, 0, 0, 0], bytes[16, 16].unpack("NNNN")
      assert_equal 32 + 14, bytes.bytesize
    end

    def test_writer_rejects_overlapping_base_rows
      path = File.join(@dir, "bad.bin")
      assert_raises(StageFailure) do
        Binary.write(path, family: :ipv4, build_ts: 1,
                     base_rows: [[1, 10, 1, 0], [5, 20, 2, 0]])
      end
    end
  end

  class LicenseExtractionTest < Minitest::Test
    def test_x4b_license_section_extraction
      readme = <<~MD
        # Usage
        blah blah stats table that churns daily

        # License

        Software in the below license corresponds to the scripts, automation, and the list itself (source files and generated output).

        ```
        MIT License
        Copyright (c) 2024 X4B (Mathew Heard)
        ```

        # Contributing
        more churn
      MD
      extracted = LicenseGate.extract(readme, :license_heading_section, "x4b")
      assert_includes extracted, "source files and generated output"
      assert_includes extracted, "Copyright (c) 2024 X4B"
      refute_includes extracted, "stats table"
      refute_includes extracted, "Contributing"
    end

    # X4B's wording since X4BNet/lists_vpn ea035c77 (2026-10-29): a new
    # "## ASN database" section (IPLocate, CC BY-SA 4.0) sits ABOVE the
    # License heading and is not part of the pinned extract (D-SRC-4).
    def test_x4b_license_section_extraction_2026_10_wording
      readme = <<~MD
        ## ASN database

        The upstream IPLocate database is licensed under CC BY-SA 4.0.

        # License

        The scripts, automation, curated source files, and generated IP lists produced by
        this project are licensed under the MIT License. Upstream database licenses are
        identified in the ASN database section above.

        ```
        MIT License

        Copyright (c) 2026 X4B (Mathew Heard)
        ```
      MD
      extracted = LicenseGate.extract(readme, :license_heading_section, "x4b")
      assert extracted.start_with?("# License\n")
      assert_includes extracted, "curated source files"
      assert_includes extracted, "Copyright (c) 2026 X4B"
      refute_includes extracted, "CC BY-SA"
    end

    def test_extraction_failure_is_loud
      assert_raises(StageFailure) do
        LicenseGate.extract("# Totally Different README", :license_heading_section, "x4b")
      end
    end
  end

  class OverridesTest < Minitest::Test
    def setup
      @dir = File.join(WORK_DIR, "test-overrides-#{name}")
      FileUtils.mkdir_p(@dir)
    end

    def teardown
      FileUtils.rm_rf(@dir)
    end

    def write(file, content) = File.write(File.join(@dir, file), content)

    def test_parses_sourced_lines_and_rejects_unsourced
      write("vpn_provider.txt", <<~TXT)
        # header comment
        AS9009  # M247 - src: https://example.com/evidence (2026-07-04)
      TXT
      o = Overrides.load(@dir)
      assert_equal Set[9009], o.sets[:vpn_provider]

      write("vpn_provider.txt", "AS1234  # no source here\n")
      assert_raises(StageFailure) { Overrides.load(@dir) }
    end

    def test_eyeball_infra_conflict_fails_build
      write("vpn_provider.txt", "AS1  # x src: https://e (d)\n")
      write("eyeball_confirm.txt", "AS1  # y src: https://e (d)\n")
      assert_raises(StageFailure) { Overrides.load(@dir) }
    end

    def test_special_use_numbers_cannot_acquire_a_public_identity
      {
        "vpn_provider.txt" => "AS64512  # src: https://example.com/",
        "org_names.txt" => "AS4200000000  Example  # src: https://example.com/",
        "asn_country.txt" => "AS23456  GB  # src: https://example.com/",
        "corrections.yml" => "64496: {reason: example, source_url: https://example.com/, date: 2026-07-04}"
      }.each do |file, content|
        write(file, content)
        error = assert_raises(StageFailure, file) { Overrides.load(@dir) }
        assert_match(/outside the public ASN namespace/, error.message, file)
        File.unlink(File.join(@dir, file))
      end
    end

    def test_corrections_yaml_validation
      write("corrections.yml", <<~YAML)
        64494:
          category: hosting
          reason: "verified mislabel"
          source_url: "https://example.com"
          date: 2026-07-04
      YAML
      o = Overrides.load(@dir)
      assert_equal "hosting", o.corrections[64_494]["category"]

      write("corrections.yml", <<~YAML)
        64495:
          category: not_a_category
          reason: "r"
          source_url: "u"
          date: 2026-07-04
      YAML
      assert_raises(StageFailure) { Overrides.load(@dir) }
    end
  end

  # Shared helpers for the drift-gate suites: quiet, capturable logging and
  # fixture builders. The gates log through Env.logger (memoized on $stdout
  # at creation), so Minitest's capture_io cannot see them; we swap the
  # memoized logger for one on a StringIO and restore the memo afterwards.
  module DriftTestHelpers
    def setup
      DriftGate.reset!
      @log = StringIO.new
      logger = Logger.new(@log)
      logger.formatter = proc { |sev, _t, _p, msg| "[#{sev}] #{msg}\n" }
      Env.instance_variable_set(:@logger, logger)
    end

    def teardown
      DriftGate.reset!
      Env.instance_variable_set(:@logger, nil)
    end

    def log = @log.string

    def pin(label, stats) = Crosscheck::Pin.new(label: label, stats: stats)
    def hosting_pin(label, hosting) = pin(label, { "hosting_asns" => hosting })
    def baselines(*pairs) = pairs.map { |label, value| DriftGate::Baseline.new(label: label, value: value) }

    def ev(now:, prev:, baselines: [], ack: nil, policy: DriftGate::HOSTING_POLICY)
      DriftGate.evaluate(metric: "hosting_asns", now: now, prev: prev, baselines: baselines, policy: policy, ack: ack)
    end

    def enforce(now:, prev:, baselines: [], ack: nil, policy: DriftGate::HOSTING_POLICY, gate: "crosscheck")
      DriftGate.enforce!(gate: gate, metric: "hosting_asns", now: now, prev: prev, baselines: baselines,
                         policy: policy, ack: ack)
    end
  end

  # lib/drift_gate.rb - the policy behind the 2026-08-24 -> 09-05 deadlock
  # fix (drift_gate.rb header; data-repo DECISIONS.md D-GATE-1). Numbers in
  # these tests are the real incident numbers: hosting ASNs 12,393 (Aug 23
  # pin) -> 9,342 (Aug 24 degraded build, published) -> 12,393 on Aug 25 and
  # 12,442 by Sep 5. NB: the Aug 25 03:17 run saw 12,393, not 12,442 - the
  # revert was still HEAD and that day's own commit landed 76 min after our
  # cron. 12,442 is Sep 5 live data, which is what the online verification
  # build actually compared, so both values appear here on purpose.
  class DriftGateTest < Minitest::Test
    include DriftTestHelpers

    def test_deadlock_scenario_passes_as_recovery
      # Sep 5 live value vs the degraded latest, against the Aug 16 pin.
      r = ev(now: 12_442, prev: 9_342, baselines: baselines(["v2026.08.16", 12_377]))
      assert_equal :recovery, r.status
      refute r.blocking?
      assert_in_delta 0.332, r.drift, 0.001
      assert_equal "v2026.08.16", r.baseline.label
      assert_in_delta 0.0053, r.baseline_drift, 0.0005
      assert_equal "hosting_asns: 9342 -> 12442 (+33.2% vs previous build); within +0.5% of weekly pin v2026.08.16 (12377)",
                   r.summary

      # ...and against the actual most recent pin (v2026.08.23 = 12,393).
      r = enforce(now: 12_442, prev: 9_342, baselines: baselines(["v2026.08.23", 12_393], ["v2026.08.16", 12_377]))
      assert_equal :recovery, r.status
      assert_equal "v2026.08.23", r.baseline.label
      assert_match(/\[WARN\] crosscheck: drift RECOVERY hosting_asns: 9342 -> 12442 \(\+33\.2% vs previous build\); within \+0\.4% of weekly pin v2026\.08\.23 \(12393\)/, log)
      assert_match(/PASSING/, log)
      assert_equal [:recovery], DriftGate.events.map(&:status)
      assert_equal 1, DriftGate.manifest_stamp[:drift_recovery].size
      refute DriftGate.manifest_stamp.key?(:drift_ack)
    end

    def test_genuine_catastrophe_fails_even_with_a_pin
      r = ev(now: 6_000, prev: 12_400, baselines: baselines(["v2026.08.16", 12_377]))
      assert_equal :fail, r.status
      assert r.blocking?
      err = assert_raises(StageFailure) do
        enforce(now: 6_000, prev: 12_400, baselines: baselines(["v2026.08.16", 12_377]))
      end
      assert_match(/drift FAIL hosting_asns: 12400 -> 6000 \(-51\.6% vs previous build\)/, err.message)
      assert_match(/beyond the 10% drop line/, err.message)
      assert_match(/v2026\.08\.16=12377/, err.message)
      assert_match(/OPENASN_ACK_DRIFT="<reason>"/, err.message) # the unblock instruction travels with the failure
      assert_empty DriftGate.events
      assert_equal({}, DriftGate.manifest_stamp)
    end

    def test_ack_turns_a_fail_into_a_stamped_warn
      reason = "ipverse reclassified 6k ASNs on purpose, see ipverse/as-metadata#123"
      r = enforce(now: 6_000, prev: 12_400, baselines: baselines(["v2026.08.16", 12_377]), ack: reason)
      assert_equal :acked, r.status
      refute r.blocking?
      assert_match(/\[WARN\] crosscheck: drift ACKED hosting_asns: 12400 -> 6000 \(-51\.6% vs previous build\)/, log)
      assert_match(/acknowledged: "ipverse reclassified/, log)
      stamp = DriftGate.manifest_stamp
      assert_equal reason, stamp[:drift_ack][:reason]
      assert_equal 1, stamp[:drift_ack][:gates].size
      assert_match(%r{\Ahosting_asns: 12400 -> 6000 \(-51\.6% vs previous build\)}, stamp[:drift_ack][:gates].first)
      assert_match(/acknowledged:/, stamp[:drift_ack][:gates].first)

      # A blank ack is no ack; whitespace is not a reason.
      assert_equal :fail, ev(now: 6_000, prev: 12_400, ack: "   ").status
      assert_equal :fail, ev(now: 6_000, prev: 12_400, ack: nil).status
      # An ack never touches a passing gate (nothing to stamp).
      DriftGate.reset!
      assert_equal :pass, enforce(now: 12_442, prev: 12_400, ack: reason).status
      assert_equal({}, DriftGate.manifest_stamp)
    end

    def test_drop_and_rise_lines_are_asymmetric
      # The 2026-08-24 drop (12,393 -> 9,342, -24.6%) only WARNED under the
      # old symmetric 30% line and shipped. It FAILS now.
      assert_equal :fail, ev(now: 9_342, prev: 12_393).status
      # Drop of 11.3% fails; the same-sized rise only warns.
      assert_equal :fail, ev(now: 11_000, prev: 12_400).status
      assert_equal :warn, ev(now: 13_800, prev: 12_400).status
      # A 21% rise fails; a 19% rise warns.
      assert_equal :fail, ev(now: 15_000, prev: 12_400).status
      assert_equal :warn, ev(now: 14_750, prev: 12_400).status
      # Exactly on the lines: <= is inside.
      assert_equal :warn, ev(now: 11_160, prev: 12_400).status # -10.0%
      assert_equal :pass, ev(now: 11_780, prev: 12_400).status # -5.0%
      assert_equal :pass, ev(now: 12_393, prev: 12_377).status # the real Aug 16 -> 23 move (+0.13%)
      assert_equal "warn>5%, fail: drop>10% rise>20%, recovery band +-5% of a weekly pin", DriftGate::HOSTING_POLICY.describe
    end

    def test_every_status_logs_one_engagement_line_with_numbers
      enforce(now: 12_393, prev: 12_377)                                             # pass
      enforce(now: 11_650, prev: 12_400)                                             # warn (-6.0%)
      enforce(now: 12_442, prev: 9_342, baselines: baselines(["v2026.08.23", 12_393])) # recovery
      enforce(now: 6_000, prev: 12_400, ack: "x")                                    # acked
      enforce(now: 12_442, prev: nil)                                                # skipped
      lines = log.lines.grep(/drift (PASS|WARN|RECOVERY|ACKED|SKIP) hosting_asns:/)
      assert_equal 5, lines.size, log
      assert_match(/\[INFO\] crosscheck: drift PASS hosting_asns: 12377 -> 12393 \(\+0\.1% vs previous build\); warn>5%/, lines[0])
      assert_match(/\[WARN\] crosscheck: drift WARN hosting_asns: 12400 -> 11650 \(-6\.0% vs previous build\) - beyond the 5% warn line/, lines[1])
      assert_match(/\[WARN\] crosscheck: drift RECOVERY/, lines[2])
      assert_match(/\[WARN\] crosscheck: drift ACKED/, lines[3])
      assert_match(/\[INFO\] crosscheck: drift SKIP hosting_asns: no previous build stats and no weekly pin/, lines[4])
    end

    def test_no_previous_stats_paths
      # Nothing to compare against: SKIP, never raises, nothing stamped.
      r = enforce(now: 12_442, prev: nil)
      assert_equal :skipped, r.status
      refute r.blocking?
      assert_empty DriftGate.events
      assert_equal :skipped, ev(now: 12_442, prev: 0).status # a zero prev is "absent", not a division by zero

      # No previous build but pins exist (e.g. the `latest` asset failed to
      # download): the most recent pin stands in - the gate stays armed.
      r = ev(now: 12_442, prev: nil, baselines: baselines(["v2026.08.23", 12_393]))
      assert_equal :pass, r.status
      assert_equal "weekly pin v2026.08.23", r.prev_label
      assert_equal 12_393, r.prev
      assert_equal :fail, ev(now: 6_000, prev: nil, baselines: baselines(["v2026.08.23", 12_393])).status

      # No prev, a degraded newest pin, a healthy older pin: recovery via the older one.
      r = ev(now: 12_442, prev: nil, baselines: baselines(["v2026.08.30", 9_342], ["v2026.08.23", 12_393]))
      assert_equal :recovery, r.status
      assert_equal "v2026.08.23", r.baseline.label

      # Pins without the metric (older manifest shape) are ignored, not crashed on.
      assert_equal :skipped, ev(now: 12_442, prev: nil, baselines: baselines(["v2026.07.05", nil])).status
    end

    def test_two_pins_protect_against_a_drop_that_got_pinned_on_a_sunday
      r = ev(now: 12_442, prev: 9_342, baselines: baselines(["v2026.08.30", 9_350], ["v2026.08.23", 12_393]))
      assert_equal :recovery, r.status
      assert_equal "v2026.08.23", r.baseline.label
    end

    def test_recovery_band_is_tight_so_a_real_shift_still_needs_an_ack
      # +5.7% above the only pin: not a snap-back, a new state -> FAIL.
      r = ev(now: 13_100, prev: 9_342, baselines: baselines(["v2026.08.23", 12_393]))
      assert_equal :fail, r.status
      assert r.blocking?, "a drop away from the healthy baseline must block, not recover"
      # ...but the ack still works there.
      assert_equal :acked, ev(now: 13_100, prev: 9_342, baselines: baselines(["v2026.08.23", 12_393]), ack: "ok").status
    end

    # The blind spot every night-vs-night threshold shares: 4% a night for a
    # week is -25% and no single night trips. The weekly pins close it.
    def test_a_slow_slide_that_never_trips_a_single_night_is_caught_against_the_pins
      pins = baselines(["v2026.08.23", 12_393], ["v2026.08.16", 12_377])

      # Night-over-night is a comfortable -4.2%; cumulatively we are 18.5%
      # below the best pin. PASS becomes a WARN that names the slide.
      r = ev(now: 10_100, prev: 10_542, baselines: pins)
      assert_equal :warn, r.status
      assert r.slide
      refute r.blocking? # a slide never blocks - see check_slide's rationale
      assert_equal "v2026.08.23", r.baseline.label
      assert_in_delta(-0.185, r.baseline_drift, 0.001)
      assert_equal "hosting_asns: 10542 -> 10100 (-4.2% vs previous build); but -18.5% from the best " \
                   "weekly pin v2026.08.23 (12393) - a SLOW SLIDE no single night tripped", r.summary

      # It logs as its own thing, not as an ordinary warn.
      enforce(now: 10_100, prev: 10_542, baselines: pins)
      assert_match(/\[WARN\] crosscheck: drift WARN\(SLIDE\) hosting_asns: 10542 -> 10100/, log)
      assert_match(/SLOW SLIDE no single night tripped/, log)
      assert_match(/cumulative move is past the 10% drop line even though no single night was/, log)
      assert_match(/Investigate upstream NOW/, log)
      assert_match(/absolute floor is the hard stop/, log)

      # Within the drop line of the best pin: ordinary business, no slide.
      r = ev(now: 11_500, prev: 11_600, baselines: pins) # -7.2% from the pin
      assert_equal :pass, r.status
      refute r.slide

      # A RISE away from the pins is not a slide (blanks, not labels, are the
      # upstream failure mode), and the day-over-day lines still judge it.
      refute ev(now: 15_000, prev: 14_900, baselines: pins).slide

      # No pins: nothing to slide against, and the gate must not invent one.
      refute ev(now: 10_100, prev: 10_542).slide
      # The anchor is the BEST pin, so a pin cut during a degraded week
      # cannot lower the bar and hide the slide.
      r = ev(now: 10_100, prev: 10_542, baselines: baselines(["v2026.08.30", 10_600], ["v2026.08.23", 12_393]))
      assert_equal "v2026.08.23", r.baseline.label
      assert r.slide
    end

    # The slide check must never turn a real recovery into a warning, nor
    # take priority over a failing night.
    def test_the_slide_check_never_overrides_the_night_over_night_verdict
      pins = baselines(["v2026.08.23", 12_393], ["v2026.08.16", 12_377])
      # The incident night: recovery still wins, no slide bookkeeping.
      r = ev(now: 12_442, prev: 9_342, baselines: pins)
      assert_equal :recovery, r.status
      refute r.slide
      # A failing night stays a FAIL - never downgraded to a slide warning -
      # but it DOES now carry the slide fact, because an operator deciding
      # whether to ack needs to know the value is also far below every pin.
      r = ev(now: 8_000, prev: 12_393, baselines: pins)
      assert_equal :fail, r.status
      assert r.blocking?
      assert r.slide
      assert_in_delta(-0.354, r.slide_drift, 0.001)
      # A night that already warns on its own AND is sliding reports the slide.
      r = ev(now: 10_100, prev: 10_800, baselines: pins) # -6.5% night, -18.5% cumulative
      assert_equal :warn, r.status
      assert r.slide
      # Skipped stays skipped.
      assert_equal :skipped, ev(now: 10_100, prev: nil).status
    end

    # Adversarial review, 2026-09-05. Recovery turns a FAIL into a PASS, so it
    # is the one rule that can ship bad data. Before these tests it was
    # direction-agnostic AND pin-agnostic: any pin near the bad value rescued.
    def test_recovery_never_rescues_a_drop_against_a_degraded_pin
      healthy = ["v2026.08.23", 12_393]

      # A failing DROP "rescued" by a pin cut from an already-degraded build.
      # Every recovery assertion in this suite used to be a rise; this is the
      # branch that had no coverage, and it published 1,250 lost labels.
      r = ev(now: 11_150, prev: 12_400, baselines: baselines(["v2026.09.06", 11_300], healthy))
      assert_equal :fail, r.status
      assert r.blocking?, "a drop away from the healthy baseline must block, not recover"

      # Worse: -19.3% in one night, still clearing the 10,000 floor, passing
      # as :recovery with no ack and stamped as a good build.
      r = ev(now: 10_001, prev: 12_400, baselines: baselines(["v2026.09.06", 10_300], healthy))
      assert_equal :fail, r.status

      # A pin only anchors a recovery if it agrees with the best pin.
      assert DriftGate.healthy_pin?(DriftGate::Baseline.new(label: "x", value: 12_400),
                                    DriftGate::Baseline.new(label: "a", value: 12_393), DriftGate::HOSTING_POLICY)
      refute DriftGate.healthy_pin?(DriftGate::Baseline.new(label: "x", value: 11_300),
                                    DriftGate::Baseline.new(label: "a", value: 12_393), DriftGate::HOSTING_POLICY)

      # The real incident is untouched: a genuine snap-back still recovers.
      r = ev(now: 12_442, prev: 9_342, baselines: baselines(healthy, ["v2026.08.16", 12_377]))
      assert_equal :recovery, r.status
      assert_equal "v2026.08.23", r.baseline.label

      # Closest pin anchors, not the newest — the newest is likeliest degraded.
      r = ev(now: 12_390, prev: 9_342, baselines: baselines(["v2026.09.06", 12_100], healthy))
      assert_equal :recovery, r.status
      assert_equal "v2026.08.23", r.baseline.label
    end

    # An auditor reading stats.drift_ack most needs to know the value they are
    # sanctioning is also far below every known-good state. The slide used to
    # be computed only on the pass/warn path, hiding exactly that.
    def test_recovery_and_ack_still_report_the_slide
      pins = baselines(["v2026.08.23", 12_393])
      r = ev(now: 10_500, prev: 12_400, baselines: pins, ack: "verified")
      assert_equal :acked, r.status
      assert r.slide
      assert_in_delta(-0.153, r.slide_drift, 0.001)
      assert_equal "v2026.08.23", r.slide_from.label
      assert_match(/a SLOW SLIDE no single night tripped - acknowledged: "verified"/, r.summary)
    end

    # A pin cut from a warned build poisons the recovery rule's only frozen
    # reference. Sequence test — the incident was a state machine, and this
    # hole is invisible to any single-evaluation test.
    def test_a_warned_build_is_not_clean_so_publish_refuses_to_pin_it
      assert DriftGate.clean?, "a fresh run with no gate events is clean"

      enforce(now: 12_393, prev: 12_377) # ordinary pass
      assert DriftGate.clean?, "a passing gate leaves the build pinnable"

      enforce(now: 11_300, prev: 12_393, baselines: baselines(["v2026.08.16", 12_377])) # -8.8% warn
      refute DriftGate.clean?, "a warned build must never be frozen as a weekly pin"

      DriftGate.reset!
      enforce(now: 12_442, prev: 9_342, baselines: baselines(["v2026.08.23", 12_393]))
      refute DriftGate.clean?, "a recovery build is correct but not a known-good baseline"
    end

    def test_layer_policy_keeps_the_founding_20pct_lines_and_gains_a_warn_tier
      p = DriftGate::LAYER_POLICY
      assert_equal [0.05, 0.20, 0.20, 0.05], [p.warn, p.fail_drop, p.fail_rise, p.recovery_band]
      assert_equal :pass, ev(now: 439_214, prev: 439_199, policy: p).status
      assert_equal :warn, ev(now: 400_000, prev: 439_199, policy: p).status # -8.9%
      assert_equal :fail, ev(now: 350_000, prev: 439_199, policy: p).status # -20.3%
      assert_equal :fail, ev(now: 530_000, prev: 439_199, policy: p).status # +20.7%
    end
  end

  # Crosscheck.run end to end with a synthetic as-metadata table: the drift
  # gate, the count floor and the returned stats, using the incident numbers.
  class CrosscheckDriftTest < Minitest::Test
    include DriftTestHelpers

    # `hosting` hosting-labelled ASNs plus 500 ISPs; the reference set is 900
    # ASNs of which 820 are hosting -> coverage 91.1%, like live data.
    def normalized(hosting)
      meta = {}
      (1..hosting).each { |i| meta[i] = AsJson::Record.new(i, "host #{i}", "US", "hosting", "stub") }
      (1..500).each { |i| meta[900_000 + i] = AsJson::Record.new(900_000 + i, "isp #{i}", "ES", "isp", "access_provider") }
      reference = Set.new((1..820).to_a + (900_001..900_080).to_a)
      { asn_meta: meta, x4b_dc_asns: reference, bad_asns: Set.new }
    end

    def test_the_deadlock_night_passes_as_a_recovery_and_returns_stats
      stats = Crosscheck.run(normalized(12_442), previous_stats: { "hosting_asns" => 9_342 },
                                                 baseline_stats: [hosting_pin("v2026.08.23", 12_393), hosting_pin("v2026.08.16", 12_377)])
      assert_equal 12_442, stats[:hosting_asns]
      assert_equal 900, stats[:reference_dc_asns]
      assert_in_delta 0.9111, stats[:reference_coverage], 0.0001
      assert_equal [:recovery], DriftGate.events.map(&:status)
      assert_match(/crosscheck: as-metadata hosting=12442 ASNs; reference dc set=900; coverage=91\.1%/, log)
      assert_match(/drift RECOVERY hosting_asns: 9342 -> 12442/, log)
    end

    def test_the_aug_24_build_can_no_longer_ship
      # 9,342 trips the raised count floor before the drift gate even runs...
      err = assert_raises(StageFailure) do
        Crosscheck.run(normalized(9_342), previous_stats: { "hosting_asns" => 12_393 }, baseline_stats: [])
      end
      assert_match(/hosting count 9342 < floor 10000/, err.message)
      # ...and the floor is NOT ackable: it means the category field broke.
      ENV[DriftGate::ACK_ENV] = "trying to force it through"
      err = assert_raises(StageFailure) do
        Crosscheck.run(normalized(9_342), previous_stats: { "hosting_asns" => 12_393 }, baseline_stats: [])
      end
      assert_match(/< floor 10000/, err.message)
      ENV.delete(DriftGate::ACK_ENV)
      # A milder drop (-11.2%) clears the floor and fails on the drop line.
      err = assert_raises(StageFailure) do
        Crosscheck.run(normalized(11_000), previous_stats: { "hosting_asns" => 12_393 },
                                           baseline_stats: [hosting_pin("v2026.08.23", 12_393)])
      end
      assert_match(/crosscheck: drift FAIL hosting_asns: 12393 -> 11000 \(-11\.2% vs previous build\)/, err.message)
    ensure
      ENV.delete(DriftGate::ACK_ENV)
    end

    def test_ack_env_var_flows_through_run_into_the_manifest_stamp
      ENV[DriftGate::ACK_ENV] = "operator verified: ipverse merged 1.4k hosting ASNs into parents"
      stats = Crosscheck.run(normalized(11_000), previous_stats: { "hosting_asns" => 12_393 },
                                                 baseline_stats: [hosting_pin("v2026.08.23", 12_393)])
      assert_equal 11_000, stats[:hosting_asns]
      stamp = DriftGate.manifest_stamp
      assert_equal "operator verified: ipverse merged 1.4k hosting ASNs into parents", stamp[:drift_ack][:reason]
      assert_match(/\Ahosting_asns: 12393 -> 11000 \(-11\.2% vs previous build\)/, stamp[:drift_ack][:gates].first)
      assert_match(/acknowledged:/, stamp[:drift_ack][:gates].first)
    ensure
      ENV.delete(DriftGate::ACK_ENV)
    end

    def test_no_previous_stats_is_skipped_loudly_not_silently
      stats = Crosscheck.run(normalized(12_442), previous_stats: nil, baseline_stats: [])
      assert_equal 12_442, stats[:hosting_asns]
      assert_match(/drift SKIP hosting_asns: no previous build stats and no weekly pin/, log)
      assert_empty DriftGate.events
      # previous manifest present but from before the stats existed
      Crosscheck.run(normalized(12_442), previous_stats: { "layer_counts" => {} }, baseline_stats: [])
      assert_equal 2, log.scan(/drift SKIP/).size
    end
  end

  # Operational helpers in crosscheck.rb: stale-latest tripwire + pin discovery.
  class CrosscheckFreshnessTest < Minitest::Test
    include DriftTestHelpers

    def test_stale_latest_tripwire_warns_with_the_age
      now = Time.utc(2026, 9, 5, 4, 0, 0)
      age = Crosscheck.check_latest_freshness("2026-08-24T04:05:04Z", now: now)
      assert_in_delta 287.9, age, 0.1
      assert_match(/\[WARN\] STALE LATEST: previous published build 2026-08-24T04:05:04Z is 12\.0 days old \(288h > 48h\)/, log)

      age = Crosscheck.check_latest_freshness("2026-09-04T04:05:04Z", now: now)
      assert_in_delta 23.9, age, 0.1
      refute_match(/STALE/, log.lines.last)
      assert_match(/previous published build 2026-09-04T04:05:04Z \(23\.9h old\)/, log)

      assert_nil Crosscheck.check_latest_freshness(nil, now: now)
      assert_nil Crosscheck.check_latest_freshness("not-a-time", now: now)
    end

    def test_sunday_probe_fallback_lists_recent_pin_tags_newest_first
      tags = Crosscheck.recent_sunday_tags(today: Time.utc(2026, 9, 5, 12))
      assert_equal %w[v2026.08.30 v2026.08.23 v2026.08.16 v2026.08.09], tags.first(4)
      assert_equal 8, tags.size
      assert(tags.all? { |t| t.match?(Crosscheck::WEEKLY_TAG) })
      # A Sunday counts as itself (the pin is cut that morning).
      assert_equal "v2026.09.06", Crosscheck.recent_sunday_tags(today: Time.utc(2026, 9, 6, 23)).first
    end

    def test_weekly_tag_pattern_matches_only_dated_pins
      assert "v2026.08.23".match?(Crosscheck::WEEKLY_TAG)
      refute "latest".match?(Crosscheck::WEEKLY_TAG)
      refute "2026-07-05".match?(Crosscheck::WEEKLY_TAG) # the renamed pre-standard tag form
      refute "v2026.08.23-rc1".match?(Crosscheck::WEEKLY_TAG)
    end
  end

  # `rake gates:status` — the operator's one-command answer to "is the
  # nightly healthy?". Network calls are not exercised here; the reporting
  # and the verdict logic are (they are what an operator acts on).
  class GatesStatusTest < Minitest::Test
    include DriftTestHelpers

    def setup
      super
      require_relative "../pipeline/tools/gates_status"
      @out = StringIO.new
    end

    def latest(hosting:, build_id: "2026-08-24T04:05:04Z")
      { "build_id" => build_id, "stats" => { "hosting_asns" => hosting, "layer_counts" => { "base_ipv4" => 439_214 } } }
    end

    def test_stale_latest_is_reported_as_an_action_item
      problems = GatesStatus.report_latest(latest(hosting: 9_342), @out)
      assert_match(/latest: build 2026-08-24T04:05:04Z \(\d+\.\dh \/ \d+\.\d days old\)/, @out.string)
      assert_match(/hosting_asns: 9342/, @out.string)
      assert_equal 1, problems.size
      assert_match(/the nightly has not published since 2026-08-24T04:05:04Z/, problems.first)

      # A fresh latest is not an action item.
      @out.truncate(@out.rewind)
      assert_empty GatesStatus.report_latest(latest(hosting: 12_442, build_id: Time.now.utc.strftime("%Y-%m-%dT%H:%M:%SZ")), @out)

      # An unreachable latest is the loudest problem of all.
      assert_equal 1, GatesStatus.report_latest(nil, @out).size
    end

    # The forecast is the part that would have ended the incident on night
    # one: it names a deadlock, and says whether it self-heals.
    def test_forecast_names_a_deadlock_and_whether_it_self_heals
      pins = [hosting_pin("v2026.08.23", 12_393), hosting_pin("v2026.08.16", 12_377)]

      # The real 2026-09-05 state: day-over-day alone would FAIL forever;
      # the weekly pins turn it into a recovery. Both verdicts are printed.
      problems = GatesStatus.report_forecast(latest(hosting: 9_342), pins, @out)
      assert_match(/forecast: a healthy upstream tonight \(hosting=12393\) vs latest \(9342\):/, @out.string)
      assert_match(/day-over-day only: FAIL — hosting_asns: 9342 -> 12393 \(\+32\.7%/, @out.string)
      assert_match(/with weekly pins:  RECOVERY — .*within \+0\.0% of weekly pin v2026\.08\.23/, @out.string)
      assert_match(/DEADLOCK DETECTED, and the recovery rule clears it automatically/, @out.string)
      # Two action items: the published value has slid 24.6% below the pin,
      # and it is under today's floor.
      assert_equal 2, problems.size
      assert_match(/SLOW SLIDE: the published hosting count is -24\.6% from the best weekly pin v2026\.08\.23 \(12393\)/,
                   problems[0])
      assert_match(%r{Production is serving degraded data: `latest` has 9342 hosting ASNs, under the 10000 floor and 3051 short of the last healthy build \(12393\)\. .*not a verdict count},
                   problems[1])

      # A normal night: plain PASS both ways, no deadlock banner, no action.
      @out.truncate(@out.rewind)
      assert_empty GatesStatus.report_forecast(latest(hosting: 12_400), pins, @out)
      assert_match(/day-over-day only: PASS/, @out.string)
      assert_match(/with weekly pins:  PASS/, @out.string)
      refute_match(/DEADLOCK/, @out.string)

      # No pin reachable: the recovery rule is disarmed, and that is itself
      # an action item — it is the condition that made the incident possible.
      @out.truncate(@out.rewind)
      problems = GatesStatus.report_forecast(latest(hosting: 12_400), [], @out)
      assert_match(/no weekly pin reachable — the recovery rule is DISARMED/, @out.string)
      assert_equal 1, problems.size
      assert_match(/no frozen baseline and a bad night could deadlock again/, problems.first)

      # No published latest at all: say so, do not invent a verdict.
      @out.truncate(@out.rewind)
      assert_empty GatesStatus.report_forecast(nil, pins, @out)
      assert_match(/no published `latest` hosting count/, @out.string)
    end

    def test_policy_block_prints_the_live_numbers_not_a_copy
      GatesStatus.report_policy(@out)
      assert_match(/hosting_asns  warn>5%, fail: drop>10% rise>20%/, @out.string)
      assert_match(/absolute floor: hosting_asns >= #{Crosscheck::MIN_HOSTING_ASNS} \(NOT ackable\)/, @out.string)
      assert_match(/OPENASN_ACK_DRIFT: not set \(normal\)/, @out.string)

      ENV[DriftGate::ACK_ENV] = "verified: upstream merged ASNs"
      @out.truncate(@out.rewind)
      GatesStatus.report_policy(@out)
      assert_match(/OPENASN_ACK_DRIFT: SET — "verified: upstream merged ASNs"/, @out.string)
    ensure
      ENV.delete(DriftGate::ACK_ENV)
    end

    def test_age_hours_never_raises_on_a_malformed_build_id
      assert_nil GatesStatus.age_hours(nil)
      assert_nil GatesStatus.age_hours("not-a-time")
      assert_in_delta 24.0, GatesStatus.age_hours("2026-09-04T00:00:00Z", now: Time.utc(2026, 9, 5)), 0.01
    end
  end

  # validate.rb G4 through the same machinery: recovery, catastrophe, ack, skip.
  class ValidateDeltaGateTest < Minitest::Test
    include DriftTestHelpers

    FakeArtifact = Struct.new(:counts)

    def artifacts(base4: 439_214, vpn: 6_565, dc: 29_064, base6: 126_073)
      { ipv4: FakeArtifact.new({ base: base4, vpn: vpn, dc: dc, relay: 0 }),
        ipv6: FakeArtifact.new({ base: base6, vpn: 0, dc: 0, relay: 0 }) }
    end

    def counts(base4: 439_199, vpn: 6_565, dc: 29_070, base6: 126_053)
      { "base_ipv4" => base4, "vpn_ipv4" => vpn, "dc_ipv4" => dc, "base_ipv6" => base6 }
    end

    def test_normal_night_passes_and_logs_every_layer
      Validate.check_deltas!(artifacts, { "layer_counts" => counts }, [pin("v2026.08.23", { "layer_counts" => counts })])
      assert_equal 4, log.scan(/G4: drift PASS/).size
      assert_match(/G4: deltas gate done, 4\/4 layers within ±5% of previous build \(base_ipv4 439199→439214, vpn_ipv4 6565→6565, dc_ipv4 29070→29064, base_ipv6 126053→126073\)/, log)
      assert_empty DriftGate.events
    end

    def test_deadlock_shape_recovers_via_the_weekly_pin
      degraded = { "layer_counts" => counts(dc: 20_000) } # a -31% dc overlay night that got published
      Validate.check_deltas!(artifacts, degraded, [pin("v2026.08.23", { "layer_counts" => counts })])
      assert_equal [:recovery], DriftGate.events.map(&:status)
      assert_match(/G4: drift RECOVERY dc_ipv4: 20000 -> 29064 \(\+45\.3% vs previous build\); within -0\.0% of weekly pin v2026\.08\.23 \(29070\)/, log)
      assert_match(/dc_ipv4 20000→29064 \[RECOVERY\]/, log)
    end

    def test_catastrophe_fails_and_ack_rescues_with_a_stamp
      err = assert_raises(StageFailure) do
        Validate.check_deltas!(artifacts(base4: 200_000), { "layer_counts" => counts }, [pin("v2026.08.23", { "layer_counts" => counts })])
      end
      assert_match(/G4: drift FAIL base_ipv4: 439199 -> 200000 \(-54\.5% vs previous build\)/, err.message)

      DriftGate.reset!
      ENV[DriftGate::ACK_ENV] = "sapics rebuilt the v4 table, verified"
      Validate.check_deltas!(artifacts(base4: 200_000), { "layer_counts" => counts }, [])
      assert_equal "sapics rebuilt the v4 table, verified", DriftGate.manifest_stamp[:drift_ack][:reason]
      assert_match(/\Abase_ipv4: 439199 -> 200000/, DriftGate.manifest_stamp[:drift_ack][:gates].first)
    ensure
      ENV.delete(DriftGate::ACK_ENV)
    end

    def test_skip_paths
      Validate.check_deltas!(artifacts, nil, [])
      assert_match(/G4: no previous build stats and no weekly pin - delta gate skipped/, log)
      # No previous build, but a pin: the pin stands in.
      Validate.check_deltas!(artifacts, nil, [pin("v2026.08.23", { "layer_counts" => counts })])
      assert_match(/G4: drift PASS base_ipv4: 439199 -> 439214 \(\+0\.0% vs weekly pin v2026\.08\.23\)/, log)
      # A layer new since the previous build is SKIP for that layer only, never a division by zero.
      Validate.check_deltas!(artifacts, { "layer_counts" => counts.merge("base_ipv6" => 0) }, [])
      assert_match(/G4: drift SKIP base_ipv6/, log)
    end

    # The gate evaluates the UNION of current/previous/pin layers. Keying it
    # off the previous manifest alone left two silent holes: a degenerate
    # `layer_counts: {}` gated nothing while logging a reassuring "0/0
    # layers", and a layer added after the last publish stayed unguarded.
    def test_every_layer_is_evaluated_even_when_the_previous_manifest_is_thin
      # Degenerate previous manifest: every layer must still be accounted for.
      Validate.check_deltas!(artifacts, { "layer_counts" => {} }, [])
      assert_equal 4, log.scan(/G4: drift SKIP/).size, log
      refute_match(%r{0/0 layers}, log)

      # A layer the previous build did not know about is still evaluated -
      # against the pin, which does know it.
      @log.truncate(@log.rewind)
      Validate.check_deltas!(artifacts, { "layer_counts" => counts.reject { |k, _| k == "dc_ipv4" } },
                             [pin("v2026.08.23", { "layer_counts" => counts })])
      assert_equal 4, log.scan(/G4: drift (PASS|SKIP|WARN)/).size, log
      assert_match(/G4: drift PASS dc_ipv4: 29070 -> 29064 \(-0\.0% vs weekly pin v2026\.08\.23\)/, log)

      # A layer that VANISHES from the build is a -100% FAIL, never a skip.
      @log.truncate(@log.rewind)
      gone = artifacts
      gone[:ipv4].counts.delete(:dc)
      err = assert_raises(StageFailure) do
        Validate.check_deltas!(gone, { "layer_counts" => counts }, [])
      end
      assert_match(/G4: drift FAIL dc_ipv4: 29070 -> 0 \(-100\.0% vs previous build\)/, err.message)
    end
  end

  # REVIEWED BASELINES (lib/drift_gate.rb header; data-repo D-GATE-1 rule 8).
  # The real case: D-SRC-3 removed X4B's Tier B feeds, vpn_ipv4 6,639 ->
  # 4,692 (-29.3%). Before this, the acked publish was followed by a
  # WARN(SLIDE) every night against the 6,593 pin, every build was unclean,
  # and no weekly pin could ever be cut again. A state machine, so these are
  # night-by-night sequence tests through the real G4 gate.
  class ReviewedBaselineTest < Minitest::Test
    include DriftTestHelpers

    FakeArtifact = Struct.new(:counts)
    ACK = "D-SRC-3: X4B third-party feeds removed from the vpn overlay"
    PIN_0913 = { "base_ipv4" => 442_462, "vpn_ipv4" => 6_593, "dc_ipv4" => 30_068, "base_ipv6" => 125_775 }.freeze
    PIN_0823 = { "base_ipv4" => 439_199, "vpn_ipv4" => 6_565, "dc_ipv4" => 29_070, "base_ipv6" => 126_053 }.freeze
    LATEST   = { "base_ipv4" => 443_267, "vpn_ipv4" => 6_639, "dc_ipv4" => 30_143, "base_ipv6" => 125_825 }.freeze

    def artifacts(vpn:, dc: 30_105, base4: 443_282, base6: 125_796)
      { ipv4: FakeArtifact.new({ base: base4, vpn: vpn, dc: dc, relay: 0 }),
        ipv6: FakeArtifact.new({ base: base6, vpn: 0, dc: 0, relay: 0 }) }
    end

    def old_pins
      [Crosscheck::Pin.new(label: "v2026.09.13", stats: { "layer_counts" => PIN_0913 }, build_id: "2026-09-13T08:18:05Z"),
       Crosscheck::Pin.new(label: "v2026.08.23", stats: { "layer_counts" => PIN_0823 }, build_id: "2026-08-23T03:59:55Z")]
    end

    # What the next night reads back: the published manifest's stats, as JSON.
    def published_stats(counts)
      JSON.parse(JSON.generate({ "layer_counts" => counts }.merge(DriftGate.manifest_stamp(now: Time.utc(2026, 9, 19, 8)))))
    end

    def ack_night
      ENV[DriftGate::ACK_ENV] = ACK
      ENV[DriftGate::REANCHOR_ENV] = "vpn_ipv4" # the D-SRC-3 dispatch names its metric
      Validate.check_deltas!(artifacts(vpn: 4_692), { "layer_counts" => LATEST }, old_pins)
      published_stats(LATEST.merge("vpn_ipv4" => 4_692, "dc_ipv4" => 30_105))
    ensure
      ENV.delete(DriftGate::ACK_ENV)
      ENV.delete(DriftGate::REANCHOR_ENV)
    end

    def next_night(prev_stats, vpn: 4_700, dc: 30_110, pins: old_pins)
      DriftGate.reset!
      @log.truncate(@log.rewind)
      Validate.check_deltas!(artifacts(vpn: vpn, dc: dc), prev_stats, pins)
      published_stats(prev_stats["layer_counts"].merge("vpn_ipv4" => vpn, "dc_ipv4" => dc))
    end

    def test_the_ack_records_a_reviewed_baseline_for_exactly_the_acked_metric
      stats = ack_night
      assert_equal [:acked], DriftGate.events.map(&:status)
      refute DriftGate.clean?, "the acked build itself is never pinnable"
      assert_equal ["vpn_ipv4"], stats["reviewed_baselines"].keys, "dc/base passed: they get no reviewed baseline"
      assert_equal({ "value" => 4_692, "reason" => ACK, "reviewed_at" => "2026-09-19T08:00:00Z" },
                   stats["reviewed_baselines"]["vpn_ipv4"])
    end

    def test_next_night_is_clean_with_no_slide_warning
      stats = next_night(ack_night)
      assert DriftGate.clean?, "no perpetual warn: the night after the ack must be pinnable (#{DriftGate.events.map(&:summary)})"
      refute_match(/SLIDE/, log)
      assert_match(/G4: drift PASS vpn_ipv4: 4692 -> 4700/, log)
      assert_equal "2026-09-19T08:00:00Z", stats.dig("reviewed_baselines", "vpn_ipv4", "reviewed_at"),
                   "carried forward unchanged until a clean pin supersedes it"
      # A week of ordinary nights stays clean too.
      [4_688, 4_705, 4_699, 4_710, 4_694].each { |v| stats = next_night(stats, vpn: v) }
      assert DriftGate.clean?
    end

    def pin_of(label, at, stats) = Crosscheck::Pin.new(label: label, build_id: at, stats: { "layer_counts" => stats["layer_counts"] })

    def test_pins_resume_and_the_review_retires_once_no_older_pin_is_consulted
      stats = next_night(ack_night)
      assert DriftGate.clean? # so publish.rb cuts the Sunday pin from this build
      p1 = pin_of("v2026.09.20", "2026-09-20T08:10:00Z", stats)

      # Crosscheck consults the two newest pins: [new clean pin, old 6,593 pin].
      stats = next_night(stats, pins: [p1, old_pins.first])
      assert DriftGate.clean?, "the old 6,593 pin must not come back as the slide anchor (#{DriftGate.events.map(&:summary)})"
      refute_match(/SLIDE/, log)
      assert stats["reviewed_baselines"], "still carried: it is the cutoff that keeps the pre-review pin out"
      p2 = pin_of("v2026.09.27", "2026-09-27T08:10:00Z", stats)

      stats = next_night(stats, pins: [p2, p1])
      assert DriftGate.clean?
      assert_nil stats["reviewed_baselines"], "both consulted pins postdate the review: retired"

      # From here the ordinary pin machinery is back: a slide is measured from the new pins.
      low = { "layer_counts" => stats["layer_counts"].merge("vpn_ipv4" => 3_900) }
      next_night(low, vpn: 3_700, pins: [p2, p1])
      assert_match(/drift WARN\(SLIDE\) vpn_ipv4: 3900 -> 3700 .*best weekly pin v2026\.09\.(20|27) \(47\d\d\)/, log)
    end

    def test_the_reviewed_baseline_still_guards_its_metric
      stats = ack_night
      # A real new -25% drop after the review still FAILS - the old 6,593 pin
      # must not be able to "rescue" anything, and the review is no free pass.
      err = assert_raises(StageFailure) { next_night(stats, vpn: 3_500) }
      assert_match(/drift FAIL vpn_ipv4: 4692 -> 3500/, err.message)
      # And a snap-back to the reviewed value after a bad published night is a recovery.
      degraded = stats.merge("layer_counts" => stats["layer_counts"].merge("vpn_ipv4" => 3_000))
      next_night(degraded, vpn: 4_690)
      assert_equal [:recovery], DriftGate.events.map(&:status)
      assert_match(/within -0\.0% of reviewed baseline 2026-09-19 \(ack: D-SRC-3/, log)
    end

    def test_an_unacked_metric_is_still_gated_against_the_old_pins
      stats = ack_night
      # dc has no reviewed baseline: a -25% dc cliff fails exactly as before...
      err = assert_raises(StageFailure) { next_night(stats, dc: 22_000) }
      assert_match(/drift FAIL dc_ipv4: 30105 -> 22000/, err.message)
      # ...and a dc value sitting 21% under the old pin still warns as a slide.
      stats_low = stats.merge("layer_counts" => stats["layer_counts"].merge("dc_ipv4" => 24_000))
      next_night(stats_low, dc: 23_800)
      assert_match(/drift WARN\(SLIDE\) dc_ipv4: 24000 -> 23800 .*best weekly pin v2026\.09\.13 \(30068\)/, log)
      refute DriftGate.clean?
    end

    # crosscheck's hosting gate reads the same stamp.
    def test_crosscheck_honours_a_reviewed_hosting_baseline
      meta = {}
      (1..11_000).each { |i| meta[i] = AsJson::Record.new(i, "h", "US", "hosting", "stub") }
      normalized = { asn_meta: meta, x4b_dc_asns: Set.new(1..900), bad_asns: Set.new }
      prev = { "hosting_asns" => 11_000,
               "reviewed_baselines" => { "hosting_asns" => { "value" => 11_000, "reason" => "verified merge",
                                                             "reviewed_at" => "2026-09-19T08:00:00Z" } } }
      pins = [Crosscheck::Pin.new(label: "v2026.09.13", stats: { "hosting_asns" => 12_467 }, build_id: "2026-09-13T08:18:05Z")]
      Crosscheck.run(normalized, previous_stats: prev, baseline_stats: pins)
      assert DriftGate.clean?, log
      Crosscheck.run(normalized, previous_stats: prev.except("reviewed_baselines"), baseline_stats: pins)
      assert_match(/WARN\(SLIDE\) hosting_asns/, log, "without the review the -11.8% step is a perpetual slide")
    end

    def test_a_pin_of_unknown_date_cannot_supersede_a_review
      r = DriftGate::Reviewed.new(metric: "vpn_ipv4", value: 4_692, reason: ACK, reviewed_at: "2026-09-19T08:00:00Z")
      res = DriftGate.evaluate(metric: "vpn_ipv4", now: 4_700, prev: 4_692, policy: DriftGate::LAYER_POLICY, ack: nil,
                               baselines: [DriftGate::Baseline.new(label: "v?", value: 6_593)], reviewed: r)
      assert_equal :pass, res.status
      assert_equal r, res.reviewed
      assert_empty DriftGate.reviewed_from(nil)
      assert_empty DriftGate.reviewed_from({ "reviewed_baselines" => { "vpn_ipv4" => { "value" => 0 } } })
    end

    # --- RX adversarial review, 2026-09-19 -------------------------------

    # A run stops at the FIRST failing gate, so the operator acks having seen
    # only the vpn failure. A real dc cliff behind it is acked by the same env
    # var. It must NOT be re-anchored: that would silence it for good.
    def test_an_unseen_second_failure_is_acked_for_one_run_but_never_reanchored
      ENV[DriftGate::ACK_ENV] = ACK
      ENV[DriftGate::REANCHOR_ENV] = "vpn_ipv4"
      Validate.check_deltas!(artifacts(vpn: 4_692, dc: 22_000), { "layer_counts" => LATEST }, old_pins)
      assert_equal %w[dc_ipv4 vpn_ipv4], DriftGate.events.map(&:metric).sort, "both failures were acked this run"
      assert_equal ["vpn_ipv4"], DriftGate.reanchored
      stats = published_stats(LATEST.merge("vpn_ipv4" => 4_692, "dc_ipv4" => 22_000))
      assert_equal ["vpn_ipv4"], stats["reviewed_baselines"].keys
      ENV.delete(DriftGate::ACK_ENV)
      ENV.delete(DriftGate::REANCHOR_ENV)

      next_night(stats, vpn: 4_700, dc: 22_010)
      refute DriftGate.clean?, "the dc cliff must stay visible"
      assert_match(/drift WARN\(SLIDE\) dc_ipv4: 22000 -> 22010 .*best weekly pin v2026\.09\.13 \(30068\)/, log)
      refute_match(/SLIDE\) vpn_ipv4/, log)
    ensure
      ENV.delete(DriftGate::ACK_ENV)
      ENV.delete(DriftGate::REANCHOR_ENV)
    end

    # A bare ack keeps D-GATE-1 rule 4's meaning: this run only. An operator
    # who acks a TRANSIENT upstream drop as real must not lose the recovery
    # rule: when upstream snaps back, the old pin still rescues it. (With the
    # ack re-anchoring implicitly, this FAILED every night: the D-GATE-1
    # deadlock, 10,200 -> 12,400 "not within 5% of v2026.08.23=12393".)
    def test_a_bare_ack_records_no_reviewed_baseline_so_recovery_still_self_heals
      hp = [Crosscheck::Pin.new(label: "v2026.08.23", build_id: "2026-08-23T03:59:55Z", stats: { "hosting_asns" => 12_393 })]
      pins = DriftGate.baselines_from(hp) { |s| s["hosting_asns"] }
      r = DriftGate.enforce!(metric: "hosting_asns", now: 10_200, prev: 12_393, baselines: pins,
                             policy: DriftGate::HOSTING_POLICY, ack: "looks real to me", reanchor: nil)
      assert_equal :acked, r.status
      stats = JSON.parse(JSON.generate({ "hosting_asns" => 10_200 }.merge(DriftGate.manifest_stamp)))
      assert_nil stats["reviewed_baselines"], "no metric named: nothing re-anchored"
      assert_match(/overridden for this run only .*OPENASN_ACK_DRIFT_REANCHOR=hosting_asns/, log)

      DriftGate.reset!
      r = DriftGate.enforce!(metric: "hosting_asns", now: 12_400, prev: 10_200, baselines: pins,
                             policy: DriftGate::HOSTING_POLICY, ack: nil,
                             reviewed: DriftGate.reviewed_from(stats)["hosting_asns"])
      assert_equal :recovery, r.status
    end

    def test_reanchor_without_an_ack_or_for_a_passing_metric_records_nothing
      ENV[DriftGate::REANCHOR_ENV] = "vpn_ipv4, dc_ipv4"
      assert_raises(StageFailure) { Validate.check_deltas!(artifacts(vpn: 4_692), { "layer_counts" => LATEST }, old_pins) }
      assert_empty DriftGate.reviewed_state, "no ack, no review"
      DriftGate.reset!
      ENV[DriftGate::ACK_ENV] = ACK
      Validate.check_deltas!(artifacts(vpn: 4_692), { "layer_counts" => LATEST }, old_pins)
      assert_equal ["vpn_ipv4"], DriftGate.reviewed_state.keys, "dc passed: naming it re-anchors nothing"
    ensure
      ENV.delete(DriftGate::ACK_ENV)
      ENV.delete(DriftGate::REANCHOR_ENV)
    end

    # The FAIL message must name what the gate consulted, not the raw pins.
    def test_fail_message_names_the_reviewed_baseline_not_the_ignored_pins
      stats = ack_night
      err = assert_raises(StageFailure) { next_night(stats, vpn: 6_600) }
      assert_match(/drift FAIL vpn_ipv4: 4692 -> 6600/, err.message)
      assert_match(/\(reviewed baseline 2026-09-19 \(ack: D-SRC-3[^)]*\)=4692; weekly pins older than the reviewed baseline are ignored/, err.message)
      refute_match(/v2026\.09\.13=6593/, err.message)
    end

    def test_malformed_reviewed_stamps_degrade_to_no_review
      assert_empty DriftGate.reviewed_from({ "reviewed_baselines" => "vpn_ipv4" })
      assert_empty DriftGate.reviewed_from({ "reviewed_baselines" => [["vpn_ipv4", { "value" => 5 }]] })
      assert_empty DriftGate.reviewed_from({ "reviewed_baselines" => { "vpn_ipv4" => 4_692 } })
      assert_empty DriftGate.reviewed_from("not a hash")
    end
  end

  class ClassifierSpecialsTest < Minitest::Test
    def test_v4_special_ranges
      assert_equal [:private, :special_loopback], Classifier.special_for(IPAddr.new("127.0.0.1").to_i, :ipv4)
      assert_equal [:cgnat, :special_cgnat], Classifier.special_for(IPAddr.new("100.64.0.0").to_i, :ipv4)
      assert_equal [:cgnat, :special_cgnat], Classifier.special_for(IPAddr.new("100.127.255.255").to_i, :ipv4)
      # boundary: first public IP above CGNAT space is NOT special
      assert_nil Classifier.special_for(IPAddr.new("100.128.0.0").to_i, :ipv4)
      assert_equal [:private, :special_rfc1918], Classifier.special_for(IPAddr.new("172.16.0.1").to_i, :ipv4)
      assert_nil Classifier.special_for(IPAddr.new("172.32.0.1").to_i, :ipv4)
    end

    def test_v6_special_ranges
      assert_equal [:private, :special_loopback], Classifier.special_for(IPAddr.new("::1").to_i, :ipv6)
      assert_equal [:private, :special_ula], Classifier.special_for(IPAddr.new("fd00::1").to_i, :ipv6)
      assert_nil Classifier.special_for(IPAddr.new("2a00::1").to_i, :ipv6)
    end
  end
end
