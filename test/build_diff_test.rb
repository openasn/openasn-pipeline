# frozen_string_literal: true

# Build-to-build change report (pipeline/tools/build_diff.rb), on synthetic
# native artifacts written with the real writers.

require_relative "test_helper"
require "json"
require "tmpdir"
require "zlib"
require "csv"
require_relative "../pipeline/lib/orgs"
require_relative "../pipeline/tools/build_diff"

module OpenASNPipeline
  class BuildDiffTest < Minitest::Test
    ISP_ACCESS = 0x41 # category isp, role access_provider
    HOSTING    = 0x02 # category hosting, no role
    BUSINESS   = 0x03 # category business, no role

    def ip(str) = IPAddr.new(str).to_i

    def setup
      @tmp = Dir.mktmpdir("build-diff-test")
    end

    def teardown
      FileUtils.rm_rf(@tmp)
    end

    def write_build(name, build_ts:, v4_base:, v4_vpn: [], v4_dc: [], v6_base: [], manifest: true)
      dir = File.join(@tmp, name)
      FileUtils.mkdir_p(dir)
      Binary.write(File.join(dir, "openasn-ipv4.bin"), family: :ipv4, build_ts: build_ts,
                                                       base_rows: v4_base, vpn_rows: v4_vpn, dc_rows: v4_dc)
      Binary.write(File.join(dir, "openasn-ipv6.bin"), family: :ipv6, build_ts: build_ts, base_rows: v6_base)
      Orgs.write(File.join(dir, "openasn-orgs.bin"), { 64_500 => { "name" => "Example ISP" } })
      if manifest
        File.write(File.join(dir, "manifest.json"),
                   JSON.generate("build_id" => Time.at(build_ts).utc.strftime("%Y-%m-%dT%H:%M:%SZ")))
      end
      dir
    end

    def run_diff(old_dir, new_dir)
      out = File.join(@tmp, "out")
      summary = Tools::BuildDiff.call(old_dir: old_dir, new_dir: new_dir, output: out)
      rows = Zlib::GzipReader.open(File.join(out, "changes.csv.gz")) { |gz| CSV.parse(gz.read, headers: true) }
      [summary, rows, out]
    end

    def test_identical_builds_report_nothing
      base = [[ip("10.0.0.0"), ip("10.0.0.255"), 64_500, ISP_ACCESS]]
      old_dir = write_build("old", build_ts: 1_000, v4_base: base)
      new_dir = write_build("new", build_ts: 2_000, v4_base: base)

      summary, rows, = run_diff(old_dir, new_dir)

      assert_equal 0, rows.length
      assert_equal 0, summary.dig("families", "ipv4", "changed_ranges")
      assert_equal "0", summary.dig("families", "ipv4", "changed_addresses")
    end

    def test_a_category_flip_inside_a_larger_range_reports_only_the_flipped_part
      old_dir = write_build("old", build_ts: 1_000,
                                   v4_base: [[ip("10.0.0.0"), ip("10.0.3.255"), 64_500, ISP_ACCESS]])
      new_dir = write_build("new", build_ts: 2_000,
                                   v4_base: [[ip("10.0.0.0"), ip("10.0.1.255"), 64_500, ISP_ACCESS],
                                             [ip("10.0.2.0"), ip("10.0.3.255"), 64_500, HOSTING]])

      summary, rows, = run_diff(old_dir, new_dir)

      assert_equal 1, rows.length
      row = rows.first
      assert_equal %w[4 10.0.2.0 10.0.3.255 512 verdict], row.fields(0..4)
      assert_equal ["64500", "residential_isp", '["asn_category"]'], row.fields(5..7)
      assert_equal ["64500", "hosting", '["asn_category"]'], row.fields(8..10)
      assert_equal [{ "transition" => "residential_isp -> hosting", "ranges" => 1, "addresses" => "512" }],
                   summary.dig("families", "ipv4", "verdict_transitions")
    end

    def test_new_and_withdrawn_space_have_an_empty_side
      old_dir = write_build("old", build_ts: 1_000,
                                   v4_base: [[ip("10.0.0.0"), ip("10.0.0.255"), 64_500, ISP_ACCESS]])
      new_dir = write_build("new", build_ts: 2_000,
                                   v4_base: [[ip("10.0.1.0"), ip("10.0.1.255"), 64_501, BUSINESS]])

      summary, rows, = run_diff(old_dir, new_dir)

      assert_equal 2, rows.length
      withdrawn, announced = rows[0], rows[1]
      assert_equal ["10.0.0.0", "verdict+asn", "64500", "residential_isp", nil, nil],
                   [withdrawn["start_ip"], withdrawn["change"], withdrawn["old_asn"], withdrawn["old_verdict"],
                    withdrawn["new_asn"], withdrawn["new_verdict"]]
      assert_equal ["10.0.1.0", nil, nil, "64501", "business"],
                   [announced["start_ip"], announced["old_asn"], announced["old_verdict"],
                    announced["new_asn"], announced["new_verdict"]]
      transitions = summary.dig("families", "ipv4", "verdict_transitions").map { |t| t["transition"] }
      assert_equal ["(none) -> business", "residential_isp -> (none)"], transitions.sort
    end

    def test_an_origin_change_with_the_same_verdict_is_an_asn_change
      old_dir = write_build("old", build_ts: 1_000,
                                   v4_base: [[ip("10.0.0.0"), ip("10.0.0.255"), 64_500, ISP_ACCESS]])
      new_dir = write_build("new", build_ts: 2_000,
                                   v4_base: [[ip("10.0.0.0"), ip("10.0.0.255"), 64_501, ISP_ACCESS]])

      summary, rows, = run_diff(old_dir, new_dir)

      assert_equal 1, rows.length
      assert_equal "asn", rows.first["change"]
      assert_equal({ "asn" => "256" }, summary.dig("families", "ipv4", "changed_addresses_by_kind"))
    end

    def test_an_overlay_appearing_changes_the_verdict_and_names_the_overlay_rule
      base = [[ip("10.0.0.0"), ip("10.0.0.255"), 64_500, ISP_ACCESS]]
      old_dir = write_build("old", build_ts: 1_000, v4_base: base)
      new_dir = write_build("new", build_ts: 2_000, v4_base: base,
                                   v4_vpn: [[ip("10.0.0.16"), ip("10.0.0.31")]])

      _, rows, = run_diff(old_dir, new_dir)

      assert_equal 1, rows.length
      assert_equal ["10.0.0.16", "10.0.0.31", "16", "verdict", "vpn", '["x4b_vpn"]'],
                   [rows.first["start_ip"], rows.first["end_ip"], rows.first["addresses"], rows.first["change"],
                    rows.first["new_verdict"], rows.first["new_sources"]]
    end

    def test_adjacent_segments_with_the_same_story_coalesce_across_new_record_boundaries
      # The new build splits the old range into two records with the SAME
      # verdict, ASN and rule (the second carries the mobile_carrier bit,
      # which the hosting rule outranks); the report must still show one
      # changed range, not two.
      old_dir = write_build("old", build_ts: 1_000,
                                   v4_base: [[ip("10.0.0.0"), ip("10.0.1.255"), 64_500, ISP_ACCESS]])
      new_dir = write_build("new", build_ts: 2_000,
                                   v4_base: [[ip("10.0.0.0"), ip("10.0.0.255"), 64_500, HOSTING],
                                             [ip("10.0.1.0"), ip("10.0.1.255"), 64_500, HOSTING | 0x400]])

      _, rows, = run_diff(old_dir, new_dir)

      assert_equal 1, rows.length
      assert_equal %w[10.0.0.0 10.0.1.255 512], [rows.first["start_ip"], rows.first["end_ip"], rows.first["addresses"]]
    end

    def test_ipv6_addresses_are_formatted_and_counted_exactly
      v4 = [[ip("10.0.0.0"), ip("10.0.0.255"), 64_500, ISP_ACCESS]]
      old_dir = write_build("old", build_ts: 1_000, v4_base: v4,
                                   v6_base: [[ip("2001:db8::"), ip("2001:db8:0:ffff:ffff:ffff:ffff:ffff"), 64_500, ISP_ACCESS]])
      new_dir = write_build("new", build_ts: 2_000, v4_base: v4,
                                   v6_base: [[ip("2001:db8::"), ip("2001:db8:0:ffff:ffff:ffff:ffff:ffff"), 64_500, HOSTING]])

      summary, rows, = run_diff(old_dir, new_dir)

      assert_equal 1, rows.length
      assert_equal %w[6 2001:db8:: 2001:db8:0:ffff:ffff:ffff:ffff:ffff], rows.first.fields(0..2)
      assert_equal (2**80).to_s, rows.first["addresses"]
      assert_equal (2**80).to_s, summary.dig("families", "ipv6", "changed_addresses")
    end

    def test_build_identity_comes_from_the_manifest_or_the_artifact_header
      base = [[ip("10.0.0.0"), ip("10.0.0.255"), 64_500, ISP_ACCESS]]
      old_dir = write_build("old", build_ts: 1_700_000_000, v4_base: base, manifest: false)
      new_dir = write_build("new", build_ts: 1_800_000_000, v4_base: base)

      summary, _, out = run_diff(old_dir, new_dir)

      assert_equal "2023-11-14T22:13:20Z", summary.dig("old", "build_id")
      assert_equal "2027-01-15T08:00:00Z", summary.dig("new", "build_id")
      assert_equal summary, JSON.parse(File.read(File.join(out, "summary.json")))
    end
  end
end
