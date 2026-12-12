# frozen_string_literal: true

# Evidence index (pipeline/tools/evidence_index.rb) over a synthetic data
# repo: the join from an ASN back to the sourced override lines behind it.

require_relative "test_helper"
require "json"
require "tmpdir"
require_relative "../pipeline/tools/evidence_index"

module OpenASNPipeline
  class EvidenceIndexTest < Minitest::Test
    def setup
      @repo = Dir.mktmpdir("evidence-index-test")
      @dir = File.join(@repo, "data", "overrides")
      FileUtils.mkdir_p(@dir)
      write("vpn_provider.txt", <<~TXT)
        # header comments are skipped
        AS9009    # M247 Europe SRL - VPN infra. src: https://example.org/x4b/ASN.txt (2026-07-04)
      TXT
      write("eyeball_confirm.txt", <<~TXT)
        AS3352    # Telefonica de Espana. src: https://rdap.example/autnum/3352 + https://www.example.es/ (2026-09-19)
      TXT
      write("org_names.txt", <<~TXT)
        AS9009    M247 Global  # src: https://www.m247global.com/about-us (2026-10-02)
      TXT
      write("asn_country.txt", <<~TXT)

        AS3352    ES  # src: https://www.telefonica.es/es/aviso-legal/ ("Gran Via 28, Madrid") (2026-09-19)
      TXT
      write("corrections.yml", <<~YML)
        # comment
        29447:
          category: isp
          reason: "Iliad Italia is a consumer mobile and fixed operator."
          source_url: "https://www.iliad.it/"
          date: 2026-12-12
      YML
    end

    def teardown
      FileUtils.rm_rf(@repo)
    end

    def write(name, body) = File.write(File.join(@dir, name), body)

    def index = Tools::EvidenceIndex.build(repo: @repo)

    def test_a_flag_line_maps_to_its_effect_rule_sources_date_and_line
      vpn = index.dig("asns", "9009").find { |e| e["file"].end_with?("vpn_provider.txt") }

      assert_equal({ "file" => "data/overrides/vpn_provider.txt", "line" => 2, "effect" => "flag:vpn_provider",
                     "rules" => ["asn_vpn_provider"], "sources" => ["https://example.org/x4b/ASN.txt"],
                     "date" => "2026-07-04",
                     "comment" => "M247 Europe SRL - VPN infra. src: https://example.org/x4b/ASN.txt (2026-07-04)" },
                   vpn)
    end

    def test_every_source_url_on_a_line_is_kept_in_order_without_trailing_punctuation
      eyeball = index.dig("asns", "3352").find { |e| e["file"].end_with?("eyeball_confirm.txt") }

      assert_equal %w[https://rdap.example/autnum/3352 https://www.example.es/], eyeball["sources"]
      assert_equal "category:isp/access_provider", eyeball["effect"]
      assert_equal ["asn_category"], eyeball["rules"]
    end

    def test_names_and_countries_carry_their_value_and_no_rule
      name = index.dig("asns", "9009").find { |e| e["effect"] == "org_name" }
      country = index.dig("asns", "3352").find { |e| e["effect"] == "country" }

      assert_equal "M247 Global", name["value"]
      refute name.key?("rules")
      assert_equal ["ES", 2], [country["value"], country["line"]]
      assert_equal ["https://www.telefonica.es/es/aviso-legal/"], country["sources"]
    end

    def test_a_correction_points_at_its_key_line_with_its_own_fields
      correction = index.dig("asns", "29447").first

      assert_equal({ "file" => "data/overrides/corrections.yml", "line" => 2, "effect" => "category:isp",
                     "rules" => ["asn_category"], "sources" => ["https://www.iliad.it/"], "date" => "2026-12-12",
                     "comment" => "Iliad Italia is a consumer mobile and fixed operator." },
                   correction)
    end

    def test_counts_order_and_commit_fields
      idx = index

      assert_equal Tools::EvidenceIndex::SCHEMA, idx["schema"]
      assert_equal %w[3352 9009 29447], idx["asns"].keys
      assert_equal 3, idx["asn_count"]
      assert_equal 5, idx["entry_count"]
      assert_nil idx["data_repo_commit"], "a non-git directory has no commit"
      assert_nil idx["line_url_template"]
    end

    def test_the_line_url_template_pins_the_commit
      commit = "d6887bc1d0f2279b3fd83a7c8f4add40d5ebd719"
      idx = Tools::EvidenceIndex.build(repo: @repo, commit: commit)

      assert_equal commit, idx["data_repo_commit"]
      assert_equal "https://github.com/openasn/openasn/blob/#{commit}/{file}#L{line}", idx["line_url_template"]
    end

    def test_git_head_reads_a_checkout_and_is_nil_elsewhere
      assert_match(/\A\h{40}\z/, Tools::EvidenceIndex.git_head(ROOT))
      assert_nil Tools::EvidenceIndex.git_head(@repo)
    end

    def test_a_tree_the_build_would_reject_produces_no_index
      write("vpn_provider.txt", "AS64500    # no source here\n")

      assert_raises(StageFailure) { index }
    end

    def test_write_emits_the_same_index_as_json
      out = File.join(@repo, "evidence.json")
      written = Tools::EvidenceIndex.write(out, repo: @repo)

      assert_equal written, JSON.parse(File.read(out))
    end
  end
end
