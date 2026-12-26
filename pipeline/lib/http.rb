# frozen_string_literal: true

# Conditional-GET HTTP client with an on-disk cache and keep-last-good
# semantics. Every upstream fetch in the pipeline goes through this.
#
# Behavior contract ("keep last-good on failure"):
#   * 200        -> body written atomically to cache, ETag/Last-Modified saved
#   * 304        -> cached copy reused ("not modified")
#   * error/5xx  -> if a cached copy exists: WARN and reuse it (stale-ok)
#                   if not: raise (a first build with a dead source must fail)
#
# What is remembered, and where (the manifest's source provenance is built
# from exactly this, lib/source_evidence.rb):
#   * http-state.json   per key: etag, last_modified, fetched_at, sha256.
#     Written on a 200 only, so `fetched_at` is the last FULL DOWNLOAD and
#     keeps its date through any number of 304s. Format unchanged since the
#     first build.
#   * http-checks.json  per key: checked_at, sha256. Written on every
#     successful check, 200 or 304: the last time upstream CONFIRMED the body
#     with that hash. It is a separate file because an older pipeline revision
#     rejects an http-state.json entry with a key it does not know, and the
#     cache directory outlives a rollback. A check is believed only while it
#     names the body the state names and is not older than its download, so a
#     check file left behind by a run of older code is ignored, never trusted.
#   * in memory, per instance: what THIS run did for each key it resolved
#     (downloaded, revalidated, fell back, read offline). Another instance, or
#     a later run, sees the two files above and none of this: an earlier
#     run's successful check is never reported as this run's.
#
# A cached file is only ever vouched for by hash. Before a conditional GET,
# an offline read or a fallback, the file is hashed and compared with the
# state. If the state names different bytes, the copy is not used: online it
# is downloaded again in full (the same path a missing file takes), and if
# that fails, or offline, the stage fails instead of building from bytes
# nobody can account for.
#
# Gotchas encoded here (each observed during research, see README):
#   * GitHub release-asset downloads redirect to objects.githubusercontent.com /
#     release-assets.githubusercontent.com - we must follow cross-host redirects.
#   * Some endpoints 403 UA-less clients - we always send USER_AGENT.
#   * api.github.com unauthenticated is limited to 60 req/hr/IP - the pipeline
#     therefore never calls api.github.com; everything comes from
#     raw.githubusercontent.com or releases/download/ URLs.

require "net/http"
require "uri"
require "digest"
require_relative "env"
require_relative "source_evidence"

module OpenASNPipeline
  class Http
    MAX_REDIRECTS = 5
    OPEN_TIMEOUT  = 15
    READ_TIMEOUT  = 120 # origin-asn-ipv4.csv is ~26MB, as.json ~70MB
    RETRIES       = 3

    StateEntry = Struct.new(:etag, :last_modified, :fetched_at, :sha256, keyword_init: true)

    def initialize(cache_dir: CACHE_DIR)
      @cache_dir   = cache_dir
      @state_path  = File.join(cache_dir, "http-state.json")
      @checks_path = File.join(cache_dir, "http-checks.json")
      @lock_path   = File.join(cache_dir, "http-state.lock")
      @state       = load_state
      @checks      = load_checks
      @observed    = {}
      # #fetch may run on several threads (RouteViews pulls its RIBs in
      # parallel); the state hashes and their JSON files are the shared parts.
      @state_lock = Mutex.new
    end

    # Fetch `url` into the cache under `key` (a relative filename like
    # "sapics/origin-asn-ipv4-num.csv"). Returns the absolute cached path.
    #
    # offline: true skips the network entirely and requires a cached copy
    # (used by `rake build OFFLINE=1` for fast local iteration and tests).
    def fetch(url, key, offline: false)
      path = cache_path(key)
      if offline
        Env.fail_stage!("offline mode but no cached copy of #{key}") unless File.exist?(path)
        return use_cached(key, offline: true)
      end

      verdict, held, entry = File.exist?(path) ? inspect_cached(key, path) : [:absent, nil, nil]
      if verdict == :diverged
        Env.warn("fetch #{key}: the cached copy does not match the SHA-256 recorded when it was downloaded; " \
                 "downloading it again in full")
      end
      headers = { "User-Agent" => USER_AGENT, "Accept-Encoding" => "identity" }
      # Conditional GET: only when we still hold the previous body, and can
      # show it by hash. A 304 answers "the body with this ETag is current";
      # sent for a file that is not that body it would revalidate nothing.
      if verdict == :verified
        headers["If-None-Match"] = entry.etag if entry.etag
        headers["If-Modified-Since"] = entry.last_modified if entry.last_modified
      end
      conditional = headers.key?("If-None-Match") || headers.key?("If-Modified-Since")

      attempt = 0
      begin
        attempt += 1
        response = get_following_redirects(url, headers)
        case response
        when Net::HTTPNotModified
          # Unsolicited, it says nothing about a body we may not even hold.
          raise "HTTP 304 for #{url} without a conditional request" unless conditional

          now = timestamp
          record_check(key, held, now)
          observe(key, SourceEvidence::REVALIDATED, fetched_at: entry.fetched_at, checked_at: now, sha256: held)
          Env.log("fetch #{key}: 304 not modified (cached #{format_age(entry&.fetched_at)})")
          path
        when Net::HTTPOK
          save_download(key, path, response)
        else
          raise "HTTP #{response.code} for #{url}"
        end
      rescue StandardError => e
        if attempt < RETRIES
          sleep(2**attempt) # 2s, 4s backoff; upstreams are third parties, be gentle
          retry
        end
        # Keep-last-good: a transient upstream failure must not kill the
        # nightly build if we still have yesterday's data.
        if File.exist?(path)
          fall_back(key, path, e)
        else
          Env.fail_stage!("fetch #{key}: FAILED with no cached fallback: #{e.message}")
        end
      end
    end

    # The cached copy of `key` exactly as it is, with no request made for it.
    # Two callers: offline mode (above), and RouteViews standing an older RIB
    # in for a slot it could not fetch (lib/routeviews.rb). Recorded as
    # `offline` or `fallback`, with the dates the state holds for these bytes
    # and their hash. Fails when the state names different bytes.
    def use_cached(key, offline: false)
      path = path_for(key)
      Env.fail_stage!("no cached copy of #{key}") unless File.exist?(path)

      verdict, held, entry = inspect_cached(key, path)
      if verdict == :diverged
        Env.fail_stage!("the cached copy of #{key} does not match the SHA-256 recorded when it was downloaded, " \
                        "so nothing on record describes it. Delete it from the cache; an online run downloads it again.")
      end
      observe_cached(key, held, entry, offline ? SourceEvidence::OFFLINE : SourceEvidence::FALLBACK)
      path
    end

    # Plain GET returning the body string (no cache). For small probe files
    # like upstream LICENSE files where we always want the live copy.
    def get!(url)
      # A transient outage must not change the license decision. Always
      # verify a live response, never the stale fallback used by #fetch.
      RETRIES.times do |attempt|
        begin
          response = get_following_redirects(url, { "User-Agent" => USER_AGENT })
          return response.body if response.is_a?(Net::HTTPOK)

          transient = response.is_a?(Net::HTTPServerError) || %w[408 429].include?(response.code)
          raise "HTTP #{response.code} for #{url}" unless transient && attempt + 1 < RETRIES
        rescue Net::OpenTimeout, Net::ReadTimeout, Errno::ECONNRESET, EOFError
          raise if attempt + 1 == RETRIES
        end
        sleep(2**(attempt + 1))
      end
    end

    # Optional ipverse prefixes are fetched only to fill gaps in the backbone.
    # An explicit 404 supersedes an old body even if the next run is offline.
    # Leave the marker in place after seven days until a new 200 replaces it:
    # an unsuccessful retry can't bring back withdrawn prefixes.
    def fetch_optional(url, key, offline: false)
      path = cache_path(key)
      sentinel = "#{path}.404"
      negative = File.exist?(sentinel)
      return nil if negative && (offline || Time.now - File.mtime(sentinel) <= 7 * 86_400)
      return optional_cache(key, path, offline: true) if offline

      begin
        response = get_following_redirects(url, { "User-Agent" => USER_AGENT, "Accept-Encoding" => "identity" })
      rescue StandardError
        return nil if negative
        return optional_cache(key, path, offline: false)
      end

      case response
      when Net::HTTPOK
        save_download(key, path, response)
        File.delete(sentinel) if negative
        path
      when Net::HTTPNotFound
        File.write(sentinel, timestamp)
        nil
      else
        optional_cache(key, path, offline: false) unless negative
      end
    end

    # List only actual files used by this build, not 404s or unrelated keys.
    def as_block_inputs
      @state_lock.synchronize do
        @observed.filter_map { |key, record| record if key.match?(%r{\Aasblocks/[0-9]+-ipv[46]\.txt\z}) }
      end
    end

    # Where `key` lives in the cache (no fetch, no mkdir).
    def path_for(key) = File.join(@cache_dir, key)

    # Drops a cached file and its conditional-GET state (RouteViews keeps one
    # RIB per slot and prunes the rest, lib/routeviews.rb).
    def forget(key)
      FileUtils.rm_f(path_for(key))
      @state_lock.synchronize { @observed.delete(key) }
      return unless @state.key?(key) || @checks.key?(key)

      persist do |state, checks|
        state.delete(key)
        checks.delete(key)
      end
    end

    def fetched_at(key) = @state[key]&.fetched_at
    def sha256(key)     = @state[key]&.sha256

    # What this instance can say about `key` for the manifest: the record of
    # what it did for that key in this run, or, when it resolved nothing for
    # it, `unknown` with the state's `fetched_at` and no other claim.
    def input_evidence(key)
      @state_lock.synchronize { @observed[key] } ||
        SourceEvidence.input(key: key, cache_status: SourceEvidence::UNKNOWN, fetched_at: fetched_at(key))
    end

    private

    def get_following_redirects(url, headers, limit = MAX_REDIRECTS)
      raise "too many redirects" if limit.zero?

      uri  = URI(url)
      http = Net::HTTP.new(uri.host, uri.port)
      http.use_ssl = uri.scheme == "https"
      http.open_timeout = OPEN_TIMEOUT
      http.read_timeout = READ_TIMEOUT
      # Don't cache a truncated 200 as a full download.
      http.ignore_eof = false if http.respond_to?(:ignore_eof=)

      response = http.request(Net::HTTP::Get.new(uri, headers))
      if response.is_a?(Net::HTTPNotModified) && !(headers.key?("If-None-Match") || headers.key?("If-Modified-Since"))
        raise "HTTP 304 on an unconditional request"
      end
      # Net::HTTPNotModified is a 3xx class in Ruby's hierarchy, but it is
      # not a redirect and legitimately has no Location header. Let callers
      # handle 304 as cache-fresh instead of misreporting it as a broken
      # redirect.
      if response.is_a?(Net::HTTPRedirection) && !response.is_a?(Net::HTTPNotModified)
        # Cross-host redirect is the NORM for GitHub release assets
        # (-> objects.githubusercontent.com); drop conditional headers on the
        # hop, the redirect target is a one-off signed URL.
        location = response["location"]
        # Seen in the wild: a 3xx with no Location header (transient edge
        # weirdness). Raise something diagnosable instead of NoMethodError -
        # the retry/keep-last-good layers above handle it.
        raise "HTTP #{response.code} redirect without Location" if location.nil?

        location = URI.join(url, location).to_s unless location.start_with?("http")
        return get_following_redirects(location, headers.slice("User-Agent", "Accept-Encoding"), limit - 1)
      end
      response
    end

    def cache_path(key)
      File.join(@cache_dir, key).tap { |p| FileUtils.mkdir_p(File.dirname(p)) }
    end

    def optional_cache(key, path, offline:)
      use_cached(key, offline: offline) if File.exist?(path)
    rescue StageFailure
      Env.warn("fetch #{key}: skipping unverifiable optional cache")
      nil
    end

    def save_download(key, path, response)
      write_atomically(path, response.body)
      now = timestamp
      entry = StateEntry.new(
        etag: response["etag"], last_modified: response["last-modified"],
        fetched_at: now, sha256: Digest::SHA256.hexdigest(response.body)
      )
      record_download(key, entry)
      observe(key, SourceEvidence::DOWNLOADED, fetched_at: now, checked_at: now, sha256: entry.sha256)
      Env.log("fetch #{key}: 200 (#{human_size(response.body.bytesize)})")
      path
    end

    def write_atomically(path, body)
      tmp = "#{path}.tmp"
      File.binwrite(tmp, body)
      File.rename(tmp, path) # atomic on POSIX; readers never see a torn file
    end

    def timestamp = Time.now.utc.iso8601

    # The cached file's SHA-256, and whether the state accounts for it:
    #   :verified   the state describes exactly these bytes
    #   :untracked  the state holds no hash for this key (state file lost or
    #               reset, or a file placed in the cache by hand or by a test)
    #   :diverged   the state holds a hash, and these are not those bytes
    # Returns [verdict, sha256, entry]: the state entry only when it is the
    # one that vouches for the file, so no caller can quote a date from an
    # entry that describes other bytes.
    def inspect_cached(key, path)
      entry = @state[key]
      held = Digest::SHA256.file(path).hexdigest
      recorded = entry&.sha256
      verdict = if recorded.nil? then :untracked
                elsif recorded == held then :verified
                else :diverged
                end
      [verdict, held, verdict == :verified ? entry : nil]
    end

    # The request failed for good. A cached copy the state accounts for (or
    # holds no record of at all) stands in, as it always has; one the state
    # contradicts does not.
    def fall_back(key, path, error)
      verdict, held, entry = inspect_cached(key, path)
      if verdict == :diverged
        Env.fail_stage!("fetch #{key}: FAILED (#{error.message}) and the cached copy does not match the SHA-256 " \
                        "recorded when it was downloaded, so it cannot stand in. Delete it from the cache, or " \
                        "re-run when the source answers: a successful download replaces it.")
      end
      observe_cached(key, held, entry, SourceEvidence::FALLBACK)
      Env.warn("fetch #{key}: FAILED (#{error.message}); using stale cache from #{entry&.fetched_at || 'unknown time'}")
      path
    end

    # Dates are stated only for bytes the state accounts for (`entry`). An
    # untracked file gets its hash and nothing else: no date on record is
    # about it.
    def observe_cached(key, held, entry, status)
      observe(key, status, fetched_at: entry&.fetched_at, checked_at: recorded_check(key, entry), sha256: held)
    end

    def observe(key, status, fetched_at:, checked_at:, sha256:)
      record = SourceEvidence.input(key: key, cache_status: status, fetched_at: fetched_at,
                                    checked_at: checked_at, sha256: sha256).freeze
      @state_lock.synchronize { @observed[key] = record }
    end

    # The last successful check on record for the body `entry` describes, or
    # nil. A check that names another body, or predates the download of this
    # one, was written before a run of older code replaced the body without
    # touching http-checks.json; it says nothing about what we hold now.
    def recorded_check(key, entry)
      check = @checks[key]
      return nil unless entry && check && check["sha256"] == entry.sha256
      return nil if entry.fetched_at && check["checked_at"] < entry.fetched_at

      check["checked_at"]
    end

    def record_download(key, entry)
      persist do |state, checks|
        state[key] = entry
        checks[key] = { "checked_at" => entry.fetched_at, "sha256" => entry.sha256 }
      end
    end

    def record_check(key, sha256, checked_at)
      persist { |_state, checks| checks[key] = { "checked_at" => checked_at, "sha256" => sha256 } }
    end

    # One read-modify-write of both files, under an exclusive file lock.
    # The cache directory is shared by every Http instance pointed at it (a
    # stage run on its own, an operator tool, a second process), so a save
    # re-reads what is on disk and applies only this change to it: dumping
    # this instance's memory would undo whatever another one saved since this
    # one loaded. Writes are atomic, and a file whose content did not change
    # is left alone, so a 304 never touches http-state.json.
    #
    # If the files cannot be read or written, the change is kept in memory
    # and the run goes on. Bookkeeping must never turn a finished download
    # into a failure or a second request: what this run observed is still
    # true, and the next run finds a state that does not match the cached
    # file and downloads it again.
    def persist(&change)
      @state_lock.synchronize do
        FileUtils.mkdir_p(@cache_dir)
        File.open(@lock_path, File::RDWR | File::CREAT, 0o644) do |lock|
          lock.flock(File::LOCK_EX)
          state = load_state
          checks = load_checks
          change.call(state, checks)
          # A check outlives its body only by accident (see recorded_check).
          checks.select! { |key, check| state[key]&.sha256 == check["sha256"] }
          write_json(@state_path, state.transform_values(&:to_h))
          write_json(@checks_path, checks)
          @state = state
          @checks = checks
        end
      rescue StandardError => e
        change.call(@state, @checks)
        Env.warn("http cache: could not save the cache state (#{e.class}: #{e.message.lines.first&.strip}); " \
                 "continuing with it in memory")
      end
    end

    def write_json(path, data)
      text = JSON.pretty_generate(data)
      return if File.exist?(path) && File.read(path) == text

      tmp = "#{path}.tmp" # one writer at a time: the caller holds the file lock
      File.write(tmp, text)
      File.rename(tmp, path)
    end

    def load_state
      return {} unless File.exist?(@state_path)

      JSON.parse(File.read(@state_path)).transform_values do |h|
        StateEntry.new(**h.transform_keys(&:to_sym))
      end
    rescue JSON::ParserError
      {} # corrupt state file is not fatal; we just refetch everything
    end

    # Unreadable or malformed entries are dropped, not repaired: a missing
    # check costs one null `checked_at` until the next successful request.
    def load_checks
      return {} unless File.exist?(@checks_path)

      parsed = JSON.parse(File.read(@checks_path))
      return {} unless parsed.is_a?(Hash)

      parsed.select do |_key, check|
        check.is_a?(Hash) && SourceEvidence.valid_time?(check["checked_at"]) &&
          check["sha256"].is_a?(String) && check["sha256"].match?(SourceEvidence::SHA256)
      end.transform_values { |check| check.slice("checked_at", "sha256") }
    rescue JSON::ParserError
      {}
    end

    def human_size(bytes)
      bytes > 1_000_000 ? "#{(bytes / 1_000_000.0).round(1)}MB" : "#{(bytes / 1000.0).round(1)}KB"
    end

    def format_age(iso)
      return "age unknown" unless iso

      hours = ((Time.now.utc - Time.parse(iso)) / 3600).round(1)
      "#{hours}h ago"
    end
  end
end
