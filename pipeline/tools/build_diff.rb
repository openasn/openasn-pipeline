# frozen_string_literal: true

# Build-to-build change report: which address ranges changed verdict or
# origin ASN between two OpenASN builds.
#
# Operator tooling, never part of the nightly and never a release asset: it
# reads two directories that each hold one build's native artifacts
# (`openasn-ipv4.bin`, `openasn-ipv6.bin`, `openasn-orgs.bin`, and
# optionally `manifest.json`) and writes a CSV of changed ranges plus a JSON
# summary. It downloads nothing and uploads nothing; fetch the two builds
# yourself, e.g. `gh release download v2026.10.18 -R openasn/openasn`.
#
# Both builds go through the SAME projection the portable exports use
# (Export::Inputs + Export::Project), so a "verdict" here is exactly the
# `core_verdict` a SQLite/CSV/MMDB consumer reads for that address:
# Tier A only, profile core-v1. Tier B (relay, Tor, cloud and VPN provider
# lists) is applied by clients at runtime and is not in either build, so it
# cannot appear in this report.
#
# A range is reported when its verdict or its origin ASN differs between
# the builds. An address that is in no record of a build (unannounced and
# not in an overlay) has no verdict and no ASN in that build; it appears
# with empty old_* or new_* columns when the other build covers it.
# Adjacent changed segments with identical before/after values are
# coalesced, so a row is a maximal range with one story.
#
#   ruby pipeline/tools/build_diff.rb OLD_DIR NEW_DIR OUT_DIR
#   rake 'diff[OLD_DIR,NEW_DIR,OUT_DIR]'

require "csv"
require "fileutils"
require "ipaddr"
require "json"
require "socket"
require "zlib"
require_relative "../lib/env"
require_relative "../export/inputs"
require_relative "../export/project"

module OpenASNPipeline
  module Tools
    module BuildDiff
      FAMILIES = %i[ipv4 ipv6].freeze
      CSV_HEADER = %w[ip_version start_ip end_ip addresses change
                      old_asn old_verdict old_sources new_asn new_verdict new_sources].freeze

      # One side of a changed range: nil when the build has no record there.
      Side = Struct.new(:asn, :verdict, :sources) do
        def key = [asn, verdict]
      end

      Change = Struct.new(:family, :start, :end, :old, :new) do
        def addresses = self.end - start + 1

        def kind
          kinds = []
          kinds << "verdict" if old&.verdict != new&.verdict
          kinds << "asn" if old&.asn != new&.asn
          kinds.join("+")
        end
      end

      module_function

      # -> summary Hash. Writes OUT_DIR/changes.csv.gz and OUT_DIR/summary.json.
      def call(old_dir:, new_dir:, output:)
        old_snapshot = load_build(old_dir)
        new_snapshot = load_build(new_dir)
        FileUtils.mkdir_p(output)

        summary = {
          "old" => identity(old_dir, old_snapshot),
          "new" => identity(new_dir, new_snapshot),
          "scope" => "tier_a core_verdict (classification profile core-v1); Tier B is not in either build",
          "families" => {}
        }

        Zlib::GzipWriter.open(File.join(output, "changes.csv.gz")) do |gz|
          gz.write(CSV.generate_line(CSV_HEADER))
          FAMILIES.each do |family|
            stats = new_family_stats
            each_change(records(old_snapshot, family), records(new_snapshot, family)) do |change|
              change.family = family
              tally(stats, change)
              gz.write(CSV.generate_line(csv_row(change)))
            end
            summary["families"][family.to_s] = finish(stats)
          end
        end

        File.write(File.join(output, "summary.json"), "#{JSON.pretty_generate(summary)}\n")
        summary
      end

      def load_build(dir)
        Export::Inputs.load(v4_path: File.join(dir, "openasn-ipv4.bin"),
                            v6_path: File.join(dir, "openasn-ipv6.bin"),
                            orgs_path: File.join(dir, "openasn-orgs.bin"))
      end

      def identity(dir, snapshot)
        manifest_path = File.join(dir, "manifest.json")
        build_id = (JSON.parse(File.read(manifest_path))["build_id"] if File.file?(manifest_path))
        { "build_id" => build_id || Time.at(snapshot.build_ts).utc.strftime("%Y-%m-%dT%H:%M:%SZ"),
          "build_unix_ts" => snapshot.build_ts }
      end

      def records(snapshot, family) = Export::Project.each(snapshot, family: family).to_a

      # Sweep two sorted, disjoint interval lists over the union of their
      # boundaries. Every record start and every end+1 is a boundary, so each
      # elementary segment lies entirely inside or entirely outside any one
      # record, and one forward-moving pointer per side finds it.
      def each_change(old_records, new_records)
        return enum_for(:each_change, old_records, new_records) unless block_given?

        bounds = []
        [old_records, new_records].each do |list|
          list.each do |r|
            bounds << r.start
            bounds << r.end + 1
          end
        end
        bounds.sort!
        bounds.uniq!

        i = j = 0
        pending = nil
        bounds.each_cons(2) do |seg_start, next_start|
          i += 1 while i < old_records.length && old_records[i].end < seg_start
          j += 1 while j < new_records.length && new_records[j].end < seg_start
          old_side = side(old_records[i], seg_start)
          new_side = side(new_records[j], seg_start)
          next if old_side.nil? && new_side.nil?
          next if old_side && new_side && old_side.key == new_side.key

          seg_end = next_start - 1
          if pending && pending.end + 1 == seg_start && pending.old == old_side && pending.new == new_side
            pending.end = seg_end
          else
            yield pending if pending
            pending = Change.new(nil, seg_start, seg_end, old_side, new_side)
          end
        end
        yield pending if pending
      end

      def side(record, position)
        return nil if record.nil? || record.start > position

        payload = record.payload
        Side.new(payload.asn, payload.core_verdict, payload.core_sources)
      end

      def new_family_stats
        { ranges: 0, addresses: 0, by_kind: Hash.new(0), transitions: Hash.new { |h, k| h[k] = [0, 0] } }
      end

      def tally(stats, change)
        stats[:ranges] += 1
        stats[:addresses] += change.addresses
        stats[:by_kind][change.kind] += change.addresses
        key = "#{change.old&.verdict || '(none)'} -> #{change.new&.verdict || '(none)'}"
        stats[:transitions][key][0] += 1
        stats[:transitions][key][1] += change.addresses
      end

      # Address counts stay exact Integers; IPv6 counts exceed 2**64, so they
      # are written as decimal strings to survive JSON readers that use doubles.
      def finish(stats)
        {
          "changed_ranges" => stats[:ranges],
          "changed_addresses" => stats[:addresses].to_s,
          "changed_addresses_by_kind" => stats[:by_kind].sort.to_h.transform_values(&:to_s),
          "verdict_transitions" => stats[:transitions]
            .sort_by { |_, (_, addresses)| -addresses }
            .map { |k, (ranges, addresses)| { "transition" => k, "ranges" => ranges, "addresses" => addresses.to_s } }
        }
      end

      def csv_row(change)
        [change.family == :ipv4 ? 4 : 6, ip(change.start, change.family), ip(change.end, change.family),
         change.addresses, change.kind,
         change.old&.asn, change.old&.verdict, change.old && JSON.generate(change.old.sources),
         change.new&.asn, change.new&.verdict, change.new && JSON.generate(change.new.sources)]
      end

      def ip(int, family) = IPAddr.new(int, family == :ipv4 ? Socket::AF_INET : Socket::AF_INET6).to_s
    end
  end
end

if $PROGRAM_NAME == __FILE__
  unless ARGV.length == 3
    warn "usage: ruby pipeline/tools/build_diff.rb OLD_DIR NEW_DIR OUT_DIR"
    exit 2
  end
  summary = OpenASNPipeline::Tools::BuildDiff.call(old_dir: ARGV[0], new_dir: ARGV[1], output: ARGV[2])
  puts JSON.pretty_generate(summary)
end
