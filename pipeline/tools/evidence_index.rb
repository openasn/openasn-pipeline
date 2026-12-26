# frozen_string_literal: true

# Evidence index: for every ASN that a line in `data/overrides/` touches,
# the exact line, what it does to the build, its source URLs and its date.
#
# Why this exists. Every verdict that an OpenASN client explains with an
# ASN-level rule (`asn_vpn_provider`, `asn_enterprise_gw`,
# `asn_mobile_carrier`, `asn_hosting_extra`, `asn_cdn`, and `asn_category`
# where our corrections or eyeball pins set the category) rests on one
# sourced line in the data repo. The artifact carries the resulting flag
# bits, not the line. This index is the join from (ASN, rule) back to the
# line, its source URL and its date, so a page or an API can show the
# evidence for a verdict instead of only the verdict.
#
# Operator tooling, never part of the nightly and never a release asset.
# It reads the data repo checkout (`OPENASN_DATA_REPO` or the sibling
# `../openasn`, exactly like the build) and validates it with the same
# loader the build uses (Overrides.load), so an index can only be written
# for a tree the build itself would accept.
#
#   ruby pipeline/tools/evidence_index.rb OUT.json
#   rake 'evidence:index[OUT.json]'

require "json"
require "open3"
require "yaml"
require_relative "../lib/env"
require_relative "../lib/overrides"

module OpenASNPipeline
  module Tools
    module EvidenceIndex
      SCHEMA = "openasn-evidence-index/0"

      # file => [effect, the client rule(s) the effect can surface as]
      ASN_FILES = {
        "vpn_provider.txt" => ["flag:vpn_provider", %w[asn_vpn_provider]],
        "enterprise_gateway.txt" => ["flag:enterprise_gw", %w[asn_enterprise_gw]],
        "hosting_extra.txt" => ["flag:hosting_extra", %w[asn_hosting_extra]],
        "cdn.txt" => ["flag:cdn", %w[asn_cdn]],
        "mobile_carrier.txt" => ["flag:mobile_carrier", %w[asn_mobile_carrier]],
        "eyeball_confirm.txt" => ["category:isp/access_provider", %w[asn_category]],
        "org_names.txt" => ["org_name", []],
        "asn_country.txt" => ["country", []]
      }.freeze
      CORRECTIONS_FILE = "corrections.yml"
      URL = %r{https?://[^\s)"'<>]+}
      DATE = /\b(\d{4}-\d{2}-\d{2})\b/
      LINE = /\AAS(\d+)\s+(?:(.*?)\s+)?#\s*(.*)\z/

      module_function

      # -> the index Hash. `repo` is a data repo checkout; `commit` defaults
      # to its HEAD (nil outside a git checkout).
      def build(repo: Env.data_repo, commit: git_head(repo))
        dir = File.join(repo, "data", "overrides")
        Overrides.load(dir) # same validation as the build; raises on a tree it would reject

        asns = Hash.new { |h, k| h[k] = [] }
        ASN_FILES.each do |file, (effect, rules)|
          path = File.join(dir, file)
          next unless File.file?(path)

          each_asn_line(path) do |asn, value, comment, lineno|
            entry = { "file" => "data/overrides/#{file}", "line" => lineno, "effect" => effect }
            entry["value"] = value if value
            entry["rules"] = rules unless rules.empty?
            entry.merge!(evidence(comment))
            entry["comment"] = comment
            asns[asn] << entry
          end
        end
        corrections(dir).each { |asn, entry| asns[asn] << entry }

        {
          "schema" => SCHEMA,
          "data_repo_commit" => commit,
          "line_url_template" => ("https://github.com/openasn/openasn/blob/#{commit}/{file}#L{line}" if commit),
          "asn_count" => asns.size,
          "entry_count" => asns.sum { |_, entries| entries.size },
          "asns" => asns.keys.sort.to_h { |asn| [asn.to_s, asns[asn].sort_by { |e| [e["file"], e["line"]] }] }
        }
      end

      def write(path, repo: Env.data_repo)
        index = build(repo: repo)
        File.write(path, "#{JSON.generate(index)}\n")
        index
      end

      # Yields asn, value (the name or country code, nil for flag files),
      # the comment after `#`, and the 1-based line number.
      def each_asn_line(path)
        File.foreach(path).with_index(1) do |line, lineno|
          stripped = line.strip
          next if stripped.empty? || stripped.start_with?("#")
          next unless (m = stripped.match(LINE))

          value = m[2]&.strip
          yield m[1].to_i, (value.nil? || value.empty? ? nil : value), m[3].strip, lineno
        end
      end

      def evidence(text)
        out = { "sources" => text.scan(URL).map { |u| u.sub(/[.,;:]+\z/, "") }.uniq }
        dates = text.scan(DATE).flatten
        out["date"] = dates.last if dates.any?
        out
      end

      # corrections.yml: one entry per ASN, with its own reason, source_url
      # and date fields; the line is where the `<asn>:` key sits.
      def corrections(dir)
        path = File.join(dir, CORRECTIONS_FILE)
        return {} unless File.file?(path)

        key_lines = {}
        File.foreach(path).with_index(1) do |line, lineno|
          key_lines[Regexp.last_match(1).to_i] ||= lineno if line =~ /\A(\d+):\s*\z/
        end
        raw = YAML.safe_load_file(path, permitted_classes: [Date]) || {}
        raw.to_h do |asn, fields|
          set = %w[category network_role].filter_map { |k| "#{k}:#{fields[k]}" if fields[k] }
          [asn, {
            "file" => "data/overrides/#{CORRECTIONS_FILE}",
            "line" => key_lines[asn],
            "effect" => set.join(" "),
            "rules" => %w[asn_category],
            "sources" => [fields["source_url"].to_s],
            "date" => fields["date"].to_s,
            "comment" => fields["reason"].to_s
          }]
        end
      end

      def git_head(repo)
        out, status = Open3.capture2("git", "-C", repo, "rev-parse", "HEAD", err: File::NULL)
        status.success? ? out.strip : nil
      rescue SystemCallError
        nil
      end
    end
  end
end

if $PROGRAM_NAME == __FILE__
  unless ARGV.length == 1
    warn "usage: ruby pipeline/tools/evidence_index.rb OUT.json"
    exit 2
  end
  index = OpenASNPipeline::Tools::EvidenceIndex.write(ARGV[0])
  puts "#{index['asn_count']} ASNs, #{index['entry_count']} entries -> #{ARGV[0]} " \
       "(data repo #{index['data_repo_commit'] || 'not a git checkout'})"
end
