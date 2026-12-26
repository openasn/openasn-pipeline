# frozen_string_literal: true

# G10 (lib/catalog_gate.rb): asn-categories.csv against the address tables,
# the name sidecar and the manifest counts. The comparison runs on plain
# values, so each failure here is one edit to a release that passes.

require_relative "test_helper"
require "tmpdir"
require_relative "../pipeline/lib/catalog_gate"

module OpenASNPipeline
  class CatalogGateTest < Minitest::Test
    ISP_ACCESS = 1 | (4 << Binary::ROLE_SHIFT)
    LONG = ("é" * 60).freeze # 120 bytes: the sidecar keeps 48 whole characters

    # 100 routed in both families, 300 routed v6, 200 country only, 400 flag only, 500 long name only.
    def release
      { table: [CatalogGate::HEADER.dup,
                ["100", "Access, A", "ES", "isp", "access_provider", ""],
                ["200", nil, "US", nil, nil, ""],
                ["300", "Six C", nil, nil, nil, "bad_asn|cdn"],
                ["400", nil, nil, nil, nil, "vpn_provider"],
                ["500", LONG, nil, nil, nil, ""]],
        names: { 100 => "Access, A", 300 => "Six C", 500 => "é" * 48 },
        origins: { 100 => [ISP_ACCESS, ISP_ACCESS], 300 => [Binary::FLAG_BAD_ASN | Binary::FLAG_CDN] },
        base_records: { "openasn-ipv4.bin" => 2, "openasn-ipv6.bin" => 2 },
        manifest: { "files" => [{ "name" => "openasn-ipv4.bin", "records" => 2 },
                                { "name" => "openasn-ipv6.bin", "records" => 2 },
                                { "name" => "openasn-orgs.bin", "records" => 3 },
                                { "name" => "asn-categories.csv", "records" => 5 }],
                    "stats" => { "org_names" => 3, "countries" => 2 } } }
    end

    def test_a_consistent_release_has_no_problems
      assert_empty CatalogGate.problems(**release)
    end

    def test_each_inconsistency_is_reported_by_as_number_and_never_by_content
      [[/1 routed origins with no row: AS64500\z/, ->(r) { r[:origins][64_500] = [0] }],
       [/1 routed origins with no row: AS100\z/, ->(r) { r[:table].delete_at(1) }],
       [/differ from the address tables: AS100\z/, ->(r) { r[:origins][100] = [ISP_ACCESS, 0] }],
       [/differ from the address tables: AS300\z/, ->(r) { r[:table][3][5] = "cdn" }],
       [/differ from the address tables: AS100\z/, ->(r) { r[:origins][100] = [ISP_ACCESS | (1 << 14)] }],
       [/not routed and carries no field: AS400\z/, ->(r) { r[:table][4][5] = "" }],
       [/sidecar names with no org in the catalog: AS600\z/, ->(r) { r[:names][600] = "Ghost" }],
       [/org is missing from the sidecar: AS300\z/, ->(r) { r[:names].delete(300) }],
       [/org is not the sidecar name: AS300\z/, ->(r) { r[:names][300] = "Six D" }],
       [/org is not the sidecar name: AS500\z/, ->(r) { r[:names][500] = "é" * 47 }],
       [/rows outside the public AS number namespace: AS64512\z/, ->(r) { r[:table] << ["64512", nil, "ES", nil, nil, ""] }],
       [/routed origins outside the public AS number namespace: AS23456\z/, ->(r) { r[:origins][23_456] = [0] }],
       [/sidecar names outside the public AS number namespace: AS4200000000\z/, ->(r) { r[:names][4_200_000_000] = "P" }],
       [/ascending order or repeated: AS100\z/, ->(r) { r[:table].insert(2, r[:table][1].dup) }],
       [/outside the format: AS200\z/, ->(r) { r[:table][2][3] = "residential" }],
       [/outside the format: AS300\z/, ->(r) { r[:table][3][5] = "cdn|cdn" }],
       [/country is not two capital letters: AS200\z/, ->(r) { r[:table][2][2] = "usa" }],
       [/plain decimal AS number: line 3\z/, ->(r) { r[:table][2][0] = "AS200" }],
       [/plain decimal AS number: line 3\z/, ->(r) { r[:table][2] << "extra" }],
       [/records 5 for asn-categories.csv, the file holds 6\z/, ->(r) { r[:table] << ["700", nil, "FR", nil, nil, ""] }],
       [/records 2 for openasn-ipv4.bin, the file holds 3\z/, ->(r) { r[:base_records]["openasn-ipv4.bin"] = 3 }],
       [/stats.org_names is 4, the release holds 3\z/, ->(r) { r[:manifest]["stats"]["org_names"] = 4 }],
       [/stats.countries is nil, the release holds 2\z/, ->(r) { r[:manifest]["stats"].delete("countries") }],
       [/\Athe header is not asn,org,country/, ->(r) { r[:table][0] = %w[asn name country category network_role openasn_flags] }]
      ].each do |expected, break_it|
        found = CatalogGate.problems(**release.tap(&break_it))
        assert(found.any? { |line| line.match?(expected) }, "#{expected.inspect} not in #{found.inspect}")
        refute(found.any? { |line| line.match?(/Access|Six|Ghost|residential|usa/) }, found.inspect)
      end
    end

    def test_compiled_fields_catch_equal_counts_and_unrouted_flags
      compiled = {
        org_names: { 100 => { "name" => "Access, A" }, 300 => { "name" => "Six C" }, 500 => { "name" => LONG } },
        countries: { 100 => { "cc" => "ES" }, 200 => { "cc" => "US" } },
        flags_by_asn: { 100 => ISP_ACCESS, 200 => 0, 300 => Binary::FLAG_BAD_ASN | Binary::FLAG_CDN,
                        400 => Binary::FLAG_VPN_PROVIDER }
      }
      assert_empty CatalogGate.problems(**release, compiled: compiled)

      compiled[:countries][200]["cc"] = "SE"
      compiled[:org_names][500]["name"] = LONG + "extra"
      compiled[:flags_by_asn][600] = Binary::FLAG_BAD_ASN
      found = CatalogGate.problems(**release, compiled: compiled)
      assert_equal 3, found.size
      assert found.any? { |line| line.include?("compiled evidence: AS200") }
      assert found.any? { |line| line.include?("compiled evidence: AS500") }
      assert found.any? { |line| line.include?("compiled evidence: AS600") }
      refute_match(/extra/, found.join)
    end

    def test_missing_header_and_malformed_counts
      assert_includes CatalogGate.problems(**release.merge(table: [])), "the header is missing"
      parts = release
      parts[:manifest]["stats"]["org_names"] = "private text"
      message = CatalogGate.problems(**parts).join
      assert_match(/not an integer/, message)
      refute_match(/private text/, message)
    end

    def test_a_long_failure_list_is_sampled
      found = CatalogGate.problems(**release.tap { |r| (1000..1009).each { |asn| r[:origins][asn] = [0] } })
      assert_includes found, "10 routed origins with no row: AS1000, AS1001, AS1002, AS1003, AS1004, …"
    end

    # The same release as files: the gate reads only what an uploader would send.
    def test_the_gate_reads_the_candidate_from_disk_and_fails_on_a_dropped_row
      Dir.mktmpdir do |dir|
        write_candidate(dir, release)
        CatalogGate.run!(dir: dir)

        table = File.join(dir, "asn-categories.csv")
        File.write(table, File.readlines(table).reject { |line| line.start_with?("300,") }.join)
        error = assert_raises(StageFailure) { CatalogGate.run!(dir: dir) }
        assert_match(/\AG10: asn-categories.csv does not agree/, error.message)
        assert_includes error.message, "1 routed origins with no row: AS300"
        assert_includes error.message, "1 sidecar names with no org in the catalog: AS300"
        assert_includes error.message, "manifest.json records 5 for asn-categories.csv, the file holds 4"
        refute_includes error.message, "Six C"
      end
    end

    private

    def write_candidate(dir, parts)
      CSV.open(File.join(dir, "asn-categories.csv"), "wb") { |csv| parts[:table].each { |row| csv << row } }
      Orgs.write(File.join(dir, "openasn-orgs.bin"), { 100 => { "name" => "Access, A" }, 300 => { "name" => "Six C" },
                                                       500 => { "name" => LONG } })
      Binary.write(File.join(dir, "openasn-ipv4.bin"), family: :ipv4, build_ts: 1, vpn_rows: [[5, 6]],
                   base_rows: [[10, 19, 100, ISP_ACCESS], [30, 39, 100, ISP_ACCESS]])
      Binary.write(File.join(dir, "openasn-ipv6.bin"), family: :ipv6, build_ts: 1,
                   base_rows: [[2**99, 2**99 + 9, 100, ISP_ACCESS],
                               [2**100, 2**100 + 9, 300, Binary::FLAG_BAD_ASN | Binary::FLAG_CDN]])
      File.write(File.join(dir, "manifest.json"), JSON.generate(parts[:manifest]))
    end
  end
end
