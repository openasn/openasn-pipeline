# frozen_string_literal: true

# G10 compares the catalog on disk with the two address tables, the name
# sidecar and the manifest. A writer can lose rows and still report a
# matching CSV count, as in the 2026-12-26T10:52:06Z release.
#
# During publication also check each field against the compiled evidence.
# A flag on an unrouted ASN has no other record in the distributed files.
# Every count is taken from the file it describes, independently of the
# reported totals. Failures name AS numbers and counts only. No cell content is
# printed, because a broken row can hold anything.

require "csv"
require "json"
require_relative "env"
require_relative "asn"
require_relative "asjson"
require_relative "binary"
require_relative "orgs"
require_relative "../export/inputs"

module OpenASNPipeline
  module CatalogGate
    HEADER = %w[asn org country category network_role openasn_flags].freeze
    BASES = { "openasn-ipv4.bin" => :ipv4, "openasn-ipv6.bin" => :ipv6 }.freeze
    # Decode the six published names independently of the CSV writer.
    FLAG_BITS = {
      "bad_asn" => Binary::FLAG_BAD_ASN, "vpn_provider" => Binary::FLAG_VPN_PROVIDER,
      "mobile_carrier" => Binary::FLAG_MOBILE, "enterprise_gw" => Binary::FLAG_ENTERPRISE_GW,
      "cdn" => Binary::FLAG_CDN, "hosting_extra" => Binary::FLAG_HOSTING_EXTRA
    }.freeze
    SAMPLES = 5

    module_function

    def run!(dir:, compiled: nil)
      manifest = JSON.parse(File.read(File.join(dir, "manifest.json")))
      names = Export::Inputs.read_orgs(File.join(dir, "openasn-orgs.bin")).to_h
      origins = Hash.new { |hash, asn| hash[asn] = [] }
      base_records = BASES.to_h do |name, family|
        artifact = Binary::Artifact.new(File.join(dir, name))
        Env.fail_stage!("G10: wrong address family for #{name}") unless artifact.family == family
        artifact.each_base do |_, _, asn, word|
          seen = origins[asn]
          seen << word unless seen.include?(word)
        end
        [name, artifact.counts[:base]]
      end

      rows = CSV.foreach(File.join(dir, "asn-categories.csv"), encoding: "UTF-8")
      found = problems(table: rows, names: names, origins: origins, base_records: base_records,
                       manifest: manifest, compiled: compiled)
      unless found.empty?
        Env.fail_stage!("G10: asn-categories.csv does not agree with the release it ships in:\n  - " \
                        "#{found.join("\n  - ")}")
      end
      Env.log("G10: catalog complete - #{origins.size} routed origins and #{names.size} names all have " \
              "their row, counts match manifest.json")
    rescue CSV::MalformedCSVError => e
      Env.fail_stage!("G10: asn-categories.csv is not parseable CSV at line #{e.line_number}")
    end

    # A release downloaded for inspection lacks the in-memory compiled
    # evidence. It can still be checked against its own artifacts.
    def problems(table:, names:, origins:, base_records:, manifest:, compiled: nil)
      found = Hash.new { |hash, label| hash[label] = [] }
      words = {}
      orgs = {}
      countries = {}
      previous = 0
      rows = nil
      table.each do |cells|
        if rows.nil?
          return ["the header is not #{HEADER.join(',')}"] unless cells == HEADER

          rows = 0
          next
        end
        rows += 1
        number, org, country, category, role, flags = cells.map { |cell| cell unless cell.to_s.empty? }
        unless cells.length == HEADER.length && number&.match?(/\A[1-9][0-9]{0,9}\z/)
          found["rows without six cells and a plain decimal AS number"] << "line #{rows + 1}"
          next
        end

        asn = number.to_i
        label = "AS#{asn}"
        found["rows out of ascending order or repeated"] << label if asn <= previous
        previous = asn
        found["rows outside the public AS number namespace"] << label unless Asn.public_number?(asn)
        word = flags_word(category, role, flags)
        found["rows with a category, role or flag outside the format"] << label unless word
        found["rows whose country is not two capital letters"] << label unless country.nil? || country.match?(/\A[A-Z]{2}\z/)
        found["rows whose org is not valid UTF-8"] << label unless org.nil? || org.valid_encoding?
        unless origins.key?(asn) || org || country || word != 0
          found["rows for an ASN that is not routed and carries no field"] << label
        end
        words[asn] = word
        orgs[asn] = org if org
        countries[asn] = country if country
      end
      return ["the header is missing"] unless rows

      origins.each do |asn, seen|
        label = "AS#{asn}"
        found["routed origins outside the public AS number namespace"] << label unless Asn.public_number?(asn)
        if !words.key?(asn)
          found["routed origins with no row"] << label
        elsif seen.uniq != [words[asn]]
          found["rows whose category, role or flags differ from the address tables"] << label
        end
      end

      names.each do |asn, name|
        label = "AS#{asn}"
        found["sidecar names outside the public AS number namespace"] << label unless Asn.public_number?(asn)
        if !orgs.key?(asn)
          found["sidecar names with no org in the catalog"] << label
        elsif orgs[asn].valid_encoding? && name != orgs[asn].byteslice(0, Orgs::MAX_NAME).scrub("")
          found["rows whose org is not the sidecar name"] << label
        end
      end
      (orgs.keys - names.keys).each { |asn| found["rows whose org is missing from the sidecar"] << "AS#{asn}" }

      if compiled
        compare_fields(found, "org", orgs, compiled.fetch(:org_names).transform_values { |v| v.fetch("name") })
        compare_fields(found, "country", countries, compiled.fetch(:countries).transform_values { |v| v.fetch("cc") })
        compare_fields(found, "category, role or flags", words.reject { |_, v| v == 0 },
                       compiled.fetch(:flags_by_asn).reject { |_, v| v == 0 })
      end

      lines = found.map do |label, where|
        "#{where.length} #{label}: #{where.first(SAMPLES).join(', ')}#{where.length > SAMPLES ? ', …' : ''}"
      end
      lines + count_problems(manifest, base_records.merge("asn-categories.csv" => rows,
                                                           "openasn-orgs.bin" => names.size),
                             "org_names" => names.size, "countries" => countries.size)
    end

    def compare_fields(found, field, actual, expected)
      label = "rows whose #{field} differ from compiled evidence"
      actual.each do |asn, value|
        found[label] << "AS#{asn}" unless expected.key?(asn) && expected[asn] == value
      end
      expected.each_key { |asn| found[label] << "AS#{asn}" unless actual.key?(asn) }
    end

    # nil when a cell is not in the vocabulary, so 0 stays "nothing known".
    def flags_word(category, role, flags)
      bits = flags.to_s.split("|", -1).map { |name| FLAG_BITS[name] }
      category_code = AsJson::CATEGORY_CODES[category]
      role_code = AsJson::ROLE_CODES[role]
      return nil if category_code.nil? || role_code.nil? || bits.include?(nil) || bits.uniq != bits

      category_code | (role_code << Binary::ROLE_SHIFT) | bits.sum
    end

    def count_label(value)
      value.nil? || value.is_a?(Integer) ? value.inspect : "not an integer"
    end

    def count_problems(manifest, records, stats)
      declared = manifest.fetch("files").to_h { |entry| [entry["name"], entry["records"]] }
      lines = records.filter_map do |name, actual|
        "manifest.json records #{count_label(declared[name])} for #{name}, the file holds #{actual}" unless declared[name].eql?(actual)
      end
      lines + stats.filter_map do |key, actual|
        said = manifest.dig("stats", key)
        "manifest.json stats.#{key} is #{count_label(said)}, the release holds #{actual}" unless said.eql?(actual)
      end
    end
  end
end
