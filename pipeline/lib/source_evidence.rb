# frozen_string_literal: true

# What a build can prove about each upstream input, and the shape that proof
# takes in manifest.json `sources[]`.
#
# WHY THIS EXISTS. `fetched_at` records the last full download (HTTP 200) of a
# cached file and keeps that date for as long as upstream answers 304. A file
# that has not changed since July therefore reads "July" in every manifest,
# although the build asked upstream about it that same night. And when the
# request failed and the build carried on from its cache, the manifest said
# nothing at all. `fetched_at` keeps its meaning. Three fields are ADDED next
# to it on every source:
#
#   checked_at    The oldest "last successful HTTP check" (200 or 304) among
#                 the source's inputs, or null unless every input has one on
#                 record. Read it as: every input of this source was confirmed
#                 with upstream at or after this instant. It can come from an
#                 EARLIER build (see cache_status), and it is never the build
#                 time, never `fetched_at`, never a guess.
#   cache_status  What THIS build did to obtain the source. One value:
#                   downloaded   every input was downloaded in full (200)
#                   revalidated  every input was confirmed by this build, at
#                                least one of them unchanged (304)
#                   fallback     at least one input is a cached copy used
#                                AFTER this build's request for it failed
#                   offline      the build ran offline, nothing was requested
#                   local        not an HTTP input: read from the data repo
#                                checkout (openasn-overrides)
#                   unknown      the build holds no record of how at least one
#                                input was obtained, or no files were used
#                                (e.g. no ipverse gap-fills)
#                 When inputs differ, the first that applies wins, in the
#                 order fallback, unknown, offline, revalidated, downloaded.
#                 Only `downloaded` and `revalidated` mean "this build reached
#                 upstream for everything".
#   inputs        One object per cached file the build read for the source,
#                 sorted by `key`:
#                   key           the cache key, a relative name such as
#                                 "x4bnet/input-vpn-ASN.txt"
#                   fetched_at    last full download of that file, or null
#                   checked_at    last successful check of that file, or null
#                   sha256        SHA-256 of the bytes the build read, or null
#                                 when it did not observe them (`unknown`)
#                   cache_status  as above, without `local`
#
# WHAT IS DELIBERATELY NOT HERE. No URL (a redirect target can be signed), no
# ETag, no error text, no host path, no content. `validate!` enforces that by
# allowing exactly the keys above and a strict pattern for every value, and
# the candidate gate (G7) runs it on the manifest it is about to upload.
#
# Everything is additive. A source without these fields (every manifest
# published before them, and the synthetic CI fixture's first entry) is valid.

require "time"
require_relative "env"

module OpenASNPipeline
  module SourceEvidence
    DOWNLOADED  = "downloaded"
    REVALIDATED = "revalidated"
    FALLBACK    = "fallback"
    OFFLINE     = "offline"
    LOCAL       = "local"
    UNKNOWN     = "unknown"

    # Precedence for a source whose inputs differ: the weakest claim wins.
    INPUT_STATUSES = [FALLBACK, UNKNOWN, OFFLINE, REVALIDATED, DOWNLOADED].freeze
    STATUSES       = (INPUT_STATUSES + [LOCAL]).freeze

    SOURCE_KEYS = %w[checked_at cache_status inputs].freeze
    INPUT_KEYS  = %w[key fetched_at checked_at sha256 cache_status].freeze

    # ISO-8601 UTC to the second, the only form the pipeline writes
    # (Time#iso8601 of a UTC time). Equal-length strings in this form sort
    # chronologically, which is what String#min relies on below.
    TIMESTAMP = /\A\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z\z/
    SHA256    = /\A[0-9a-f]{64}\z/
    # A cache key: slash-separated segments of [A-Za-z0-9._-], none starting
    # with a dot. That leaves no way to spell an absolute path, a parent
    # directory, a URL, a query string or whitespace.
    KEY       = %r{\A[A-Za-z0-9][A-Za-z0-9._-]*(?:/[A-Za-z0-9][A-Za-z0-9._-]*)*\z}
    MAX_KEY_LENGTH = 200

    module_function

    def input(key:, cache_status:, fetched_at: nil, checked_at: nil, sha256: nil)
      { key: key, fetched_at: fetched_at, checked_at: checked_at, sha256: sha256, cache_status: cache_status }
    end

    # The three manifest fields for a source read from these inputs.
    def summarize(inputs)
      inputs = inputs.uniq { |record| record[:key] }.sort_by { |record| record[:key] }
      { checked_at: oldest_complete(inputs.map { |record| record[:checked_at] }),
        cache_status: overall(inputs.map { |record| record[:cache_status] }),
        inputs: inputs }
    end

    # A source that never goes through the HTTP cache.
    def local
      { checked_at: nil, cache_status: LOCAL, inputs: [] }
    end

    # The oldest value, but only when none is missing: one input without a
    # check on record means no bound can be stated for the source.
    def oldest_complete(values)
      return nil if values.empty? || values.any?(&:nil?)

      values.min
    end

    def overall(statuses)
      INPUT_STATUSES.find { |status| statuses.include?(status) } || UNKNOWN
    end

    # Fails the stage unless every source is either free of these fields or
    # carries all of them, well formed, internally consistent, and with
    # nothing else beside them in `inputs`.
    def validate!(sources)
      Env.fail_stage!("sources is #{sources.class}, not an array") unless sources.is_a?(Array)

      sources.each_with_index do |source, index|
        fail!(index, nil, "is #{source.class}, not an object") unless source.is_a?(Hash)

        entry = source.transform_keys(&:to_s)
        present = SOURCE_KEYS & entry.keys
        next if present.empty?

        label = entry["id"].is_a?(String) && entry["id"].match?(/\A[A-Za-z0-9._-]{1,64}\z/) ? entry["id"] : nil
        missing = SOURCE_KEYS - present
        fail!(index, label, "carries #{present.join(', ')} without #{missing.join(', ')}") unless missing.empty?

        validate_source!(entry, index, label)
      end
      sources
    end

    def validate_source!(entry, index, label)
      status = entry["cache_status"]
      fail!(index, label, "cache_status is not one of #{STATUSES.join(', ')}") unless STATUSES.include?(status)
      timestamp!(entry["checked_at"], index, label, "checked_at")
      fail!(index, label, "inputs is #{entry['inputs'].class}, not an array") unless entry["inputs"].is_a?(Array)

      inputs = entry["inputs"].each_with_index.map { |record, at| validate_input!(record, index, label, at) }
      keys = inputs.map { |record| record["key"] }
      fail!(index, label, "inputs are not sorted by key, or repeat one") unless keys == keys.uniq.sort

      if status == LOCAL
        fail!(index, label, "is local but lists inputs or a checked_at") unless inputs.empty? && entry["checked_at"].nil?
        return
      end

      expected = overall(inputs.map { |record| record["cache_status"] })
      unless status == expected
        fail!(index, label, "cache_status is #{status}, its inputs add up to #{expected}")
      end
      oldest = oldest_complete(inputs.map { |record| record["checked_at"] })
      return if entry["checked_at"] == oldest

      fail!(index, label, "checked_at is #{entry['checked_at'].inspect}, its inputs give #{oldest.inspect}")
    end

    def validate_input!(record, index, label, at)
      where = "inputs[#{at}]"
      fail!(index, label, "#{where} is #{record.class}, not an object") unless record.is_a?(Hash)

      record = record.transform_keys(&:to_s)
      unless record.keys.sort == INPUT_KEYS.sort
        fail!(index, label, "#{where} must have exactly the keys #{INPUT_KEYS.join(', ')}, so that no URL, " \
                            "error text or path can ride along")
      end

      key = record["key"]
      unless key.is_a?(String) && key.length <= MAX_KEY_LENGTH && key.match?(KEY)
        fail!(index, label, "#{where} key is not a relative cache key")
      end
      status = record["cache_status"]
      unless INPUT_STATUSES.include?(status)
        fail!(index, label, "#{where} cache_status is not one of #{INPUT_STATUSES.join(', ')}")
      end
      timestamp!(record["fetched_at"], index, label, "#{where} fetched_at")
      timestamp!(record["checked_at"], index, label, "#{where} checked_at")
      sha = record["sha256"]
      fail!(index, label, "#{where} sha256 is not 64 lowercase hex digits") unless sha.nil? || (sha.is_a?(String) && sha.match?(SHA256))

      validate_claim!(record, index, label, where)
      record
    end

    # What each status is allowed to say. The point of the field is that a
    # reader can trust it, so a combination that could only come from a bug
    # (a download with no hash, an unobserved input with a check date) stops
    # the build instead of being published.
    def validate_claim!(record, index, label, where)
      status = record["cache_status"]
      checked = record["checked_at"]
      sha = record["sha256"]

      case status
      when DOWNLOADED
        unless sha && checked && record["fetched_at"] == checked
          fail!(index, label, "#{where} is downloaded without a hash and one instant for fetched_at and checked_at")
        end
      when REVALIDATED
        fail!(index, label, "#{where} is revalidated without a hash and a checked_at") unless sha && checked
      when FALLBACK, OFFLINE
        fail!(index, label, "#{where} is #{status} without the hash of the bytes that were read") unless sha
      when UNKNOWN
        fail!(index, label, "#{where} is unknown but claims a checked_at or a hash") unless checked.nil? && sha.nil?
      end
    end

    def valid_time?(value)
      value.is_a?(String) && value.match?(TIMESTAMP) && Time.iso8601(value).utc.iso8601 == value
    rescue ArgumentError
      false
    end

    def timestamp!(value, index, label, name)
      return if value.nil? || valid_time?(value)

      fail!(index, label, "#{name} is not null or an ISO-8601 UTC timestamp")
    end

    # Never echoes the offending value: this message reaches a public build
    # log, and the value is by definition something that should not be there.
    def fail!(index, label, problem)
      Env.fail_stage!("manifest sources[#{index}]#{label ? " (#{label})" : ''} #{problem}")
    end
  end
end
