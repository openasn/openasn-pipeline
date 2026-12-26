# frozen_string_literal: true

# What manifest.json may say about when an upstream input was last checked,
# and how this build obtained it (lib/source_evidence.rb, lib/http.rb).
#
# The rules under test are the ones a reader relies on:
#
#   * `fetched_at` still means the last full download and nothing else;
#   * `checked_at` is a successful request (200 or 304) that really happened,
#     and is null when none is on record - never the build time;
#   * `cache_status` describes THIS run: a cached copy used after a failed
#     request says `fallback`, an offline read says `offline`, and an input
#     this process did not resolve says `unknown`, whatever an earlier run
#     managed;
#   * a cached file the state contradicts is never passed off as checked;
#   * nothing but cache keys, timestamps, hashes and statuses is published.
#
# No test here opens a socket: the network is a script of canned responses
# handed to a subclass, and every cache lives in a temporary directory.

require_relative "test_helper"
require "digest"
require "json"
require "tmpdir"
require_relative "../pipeline/lib/http"
require_relative "../pipeline/lib/source_evidence"
require_relative "../pipeline/lib/routeviews"
require_relative "../pipeline/lib/build_context"
require_relative "../pipeline/export/metadata"
require_relative "../pipeline/export/mode"
require_relative "../pipeline/publish"
require_relative "../pipeline/validate"
require_relative "../pipeline/tools/export_ci"

module OpenASNPipeline
  module SourceEvidenceTestSupport
    T0 = "2026-07-04T21:58:31Z"
    T1 = "2026-10-02T19:53:10Z"
    T2 = "2026-12-12T15:44:35Z"
    T3 = "2026-12-26T05:18:36Z"
    T4 = "2026-12-27T03:17:02Z"

    URL = "https://upstream.test/list.txt"
    KEY = "upstream/list.txt"

    # An Http whose network is a script: a list of replies consumed in order,
    # or a block called with (url, headers). An exception in the script is
    # raised, as a timeout would be. Nothing reaches a socket.
    class ScriptedHttp < Http
      attr_reader :requests
      attr_accessor :now

      def initialize(cache_dir:, script: [], now: T1, &responder)
        super(cache_dir: cache_dir)
        @script = responder || script
        @requests = []
        @now = now
      end

      def headers_sent = @requests.map(&:last)

      private

      def sleep(_seconds) = nil
      def timestamp = @now

      def get_following_redirects(url, headers, *)
        @requests << [url, headers.dup]
        reply = @script.respond_to?(:call) ? @script.call(url, headers) : @script.shift
        raise "unexpected request for #{url}" if reply.nil?
        raise reply if reply.is_a?(Exception)

        reply
      end
    end

    def ok(body, etag: %("etag-#{Digest::SHA256.hexdigest(body)[0, 8]}"))
      response = Net::HTTPOK.new("1.1", "200", "OK")
      response["etag"] = etag if etag
      response.define_singleton_method(:body) { body }
      response
    end

    def not_modified = Net::HTTPNotModified.new("1.1", "304", "Not Modified")
    def unavailable  = Net::HTTPServiceUnavailable.new("1.1", "503", "Service Unavailable")
    def down         = [unavailable, unavailable, unavailable] # one fetch = Http::RETRIES attempts

    def sha(body) = Digest::SHA256.hexdigest(body)

    def http(dir, script = [], now: T1, &responder)
      ScriptedHttp.new(cache_dir: dir, script: script, now: now, &responder)
    end

    def state_path(dir)  = File.join(dir, "http-state.json")
    def checks_path(dir) = File.join(dir, "http-checks.json")
    def read_json(path)  = JSON.parse(File.read(path))

    # A cache exactly as a pipeline revision from before http-checks.json
    # left it: the body, and an http-state.json entry with the four keys that
    # file has always had.
    def seed_legacy(dir, key, body, fetched_at:, etag: %("legacy"))
      path = File.join(dir, key)
      FileUtils.mkdir_p(File.dirname(path))
      File.binwrite(path, body)
      state = File.exist?(state_path(dir)) ? read_json(state_path(dir)) : {}
      state[key] = { "etag" => etag, "last_modified" => nil, "fetched_at" => fetched_at, "sha256" => sha(body) }
      File.write(state_path(dir), JSON.pretty_generate(state))
      path
    end

    # A file put in the cache by hand or by a test, with no state at all.
    def seed_untracked(dir, key, body)
      path = File.join(dir, key)
      FileUtils.mkdir_p(File.dirname(path))
      File.binwrite(path, body)
      path
    end

    # Fetch outcomes are logged at INFO and WARN; the assertions read the
    # recorded evidence, so the suite's output stays the dots.
    def before_setup
      super
      @logger_level = Env.logger.level
      Env.logger.level = Logger::FATAL
    end

    def after_teardown
      Env.logger.level = @logger_level
      super
    end

    def with_stub(target, name, implementation)
      original = target.method(name)
      target.define_singleton_method(name) { |*args, **kwargs| implementation.call(*args, **kwargs) }
      yield
    ensure
      target.define_singleton_method(name, original)
    end
  end

  # --- the cache client: what one run may claim about one key --------------
  class HttpCheckEvidenceTest < Minitest::Test
    include SourceEvidenceTestSupport

    def test_a_first_download_is_one_instant_for_fetched_and_checked
      Dir.mktmpdir do |dir|
        client = http(dir, [ok("v1")], now: T1)
        path = client.fetch(URL, KEY)

        assert_equal "v1", File.read(path)
        assert_equal({ key: KEY, fetched_at: T1, checked_at: T1, sha256: sha("v1"), cache_status: "downloaded" },
                     client.input_evidence(KEY))
        assert_equal T1, client.fetched_at(KEY)
        assert_equal({ KEY => { "checked_at" => T1, "sha256" => sha("v1") } }, read_json(checks_path(dir)))
        refute client.headers_sent.first.key?("If-None-Match"), "nothing to revalidate on a first fetch"
      end
    end

    def test_a_304_moves_checked_at_and_leaves_fetched_at_and_the_state_file_alone
      Dir.mktmpdir do |dir|
        http(dir, [ok("v1", etag: %("abc"))], now: T1).fetch(URL, KEY)
        state_before = File.binread(state_path(dir))

        client = http(dir, [not_modified], now: T3)
        client.fetch(URL, KEY)

        assert_equal %("abc"), client.headers_sent.first["If-None-Match"]
        assert_equal({ key: KEY, fetched_at: T1, checked_at: T3, sha256: sha("v1"), cache_status: "revalidated" },
                     client.input_evidence(KEY))
        # The existing meaning of fetched_at: the last full download.
        assert_equal T1, client.fetched_at(KEY)
        assert_equal state_before, File.binread(state_path(dir)), "a 304 must not rewrite http-state.json"
        assert_equal T3, read_json(checks_path(dir)).dig(KEY, "checked_at")
      end
    end

    def test_a_changed_body_is_a_new_download_with_a_new_fetched_at
      Dir.mktmpdir do |dir|
        http(dir, [ok("v1")], now: T1).fetch(URL, KEY)
        client = http(dir, [ok("v2")], now: T2)
        client.fetch(URL, KEY)

        assert_equal({ key: KEY, fetched_at: T2, checked_at: T2, sha256: sha("v2"), cache_status: "downloaded" },
                     client.input_evidence(KEY))
        assert_equal sha("v2"), read_json(state_path(dir)).dig(KEY, "sha256")
      end
    end

    def test_a_failed_request_falls_back_and_never_claims_this_runs_check
      Dir.mktmpdir do |dir|
        http(dir, [ok("v1")], now: T1).fetch(URL, KEY)
        http(dir, [not_modified], now: T2).fetch(URL, KEY)
        checks_before = File.binread(checks_path(dir))

        client = http(dir, down, now: T3)
        path = client.fetch(URL, KEY)

        assert_equal "v1", File.read(path), "keep-last-good is unchanged"
        assert_equal 3, client.requests.size
        # checked_at is the last request that succeeded (an earlier run's),
        # and the status says this run's did not.
        assert_equal({ key: KEY, fetched_at: T1, checked_at: T2, sha256: sha("v1"), cache_status: "fallback" },
                     client.input_evidence(KEY))
        assert_equal checks_before, File.binread(checks_path(dir)), "a failed request records no check"

        # And it stays that way however many nights the source is down.
        again = http(dir, down, now: T4)
        again.fetch(URL, KEY)
        assert_equal T2, again.input_evidence(KEY)[:checked_at]
        assert_equal "fallback", again.input_evidence(KEY)[:cache_status]
      end
    end

    def test_a_failed_request_with_no_cached_copy_fails_and_observes_nothing
      Dir.mktmpdir do |dir|
        client = http(dir, down, now: T1)
        error = assert_raises(StageFailure) { client.fetch(URL, KEY) }

        assert_match(/FAILED with no cached fallback/, error.message)
        assert_equal({ key: KEY, fetched_at: nil, checked_at: nil, sha256: nil, cache_status: "unknown" },
                     client.input_evidence(KEY))
        refute File.exist?(checks_path(dir))
      end
    end

    # The cache of every build before this change: a download date and no
    # record of the nightly 304s that followed it.
    def test_state_from_before_checks_were_recorded_has_no_checked_at_to_report
      Dir.mktmpdir do |dir|
        seed_legacy(dir, KEY, "v1", fetched_at: T0)

        failing = http(dir, down, now: T3)
        failing.fetch(URL, KEY)
        assert_equal({ key: KEY, fetched_at: T0, checked_at: nil, sha256: sha("v1"), cache_status: "fallback" },
                     failing.input_evidence(KEY))
        refute File.exist?(checks_path(dir)), "no check is invented for a failed request"

        # The first successful request under the new code is the first check
        # on record; the download date is still the old one.
        state_before = File.binread(state_path(dir))
        client = http(dir, [not_modified], now: T4)
        client.fetch(URL, KEY)
        assert_equal %("legacy"), client.headers_sent.first["If-None-Match"]
        assert_equal({ key: KEY, fetched_at: T0, checked_at: T4, sha256: sha("v1"), cache_status: "revalidated" },
                     client.input_evidence(KEY))
        assert_equal state_before, File.binread(state_path(dir))
      end
    end

    def test_offline_reads_report_offline_with_the_dates_on_record
      Dir.mktmpdir do |dir|
        http(dir, [ok("v1")], now: T1).fetch(URL, KEY)
        http(dir, [not_modified], now: T2).fetch(URL, KEY)

        client = http(dir, [], now: T3) # an empty script: any request raises
        path = client.fetch(URL, KEY, offline: true)

        assert_equal "v1", File.read(path)
        assert_empty client.requests
        assert_equal({ key: KEY, fetched_at: T1, checked_at: T2, sha256: sha("v1"), cache_status: "offline" },
                     client.input_evidence(KEY))
      end
    end

    def test_offline_without_a_cached_copy_still_fails
      Dir.mktmpdir do |dir|
        error = assert_raises(StageFailure) { http(dir).fetch(URL, KEY, offline: true) }
        assert_equal "offline mode but no cached copy of #{KEY}", error.message
      end
    end

    # A test fixture, or a cache whose state file was lost: the file is used
    # as before, its hash is reported, and no date is made up for it.
    def test_a_cached_file_with_no_state_gets_a_hash_and_no_dates
      Dir.mktmpdir do |dir|
        seed_untracked(dir, KEY, "seeded")

        offline = http(dir, [], now: T3)
        offline.fetch(URL, KEY, offline: true)
        assert_equal({ key: KEY, fetched_at: nil, checked_at: nil, sha256: sha("seeded"), cache_status: "offline" },
                     offline.input_evidence(KEY))

        failing = http(dir, down, now: T3)
        failing.fetch(URL, KEY)
        assert_equal({ key: KEY, fetched_at: nil, checked_at: nil, sha256: sha("seeded"), cache_status: "fallback" },
                     failing.input_evidence(KEY))
        refute failing.headers_sent.first.key?("If-None-Match")
      end
    end

    # --- bytes the state contradicts ----------------------------------------

    def test_divergent_bytes_are_downloaded_again_instead_of_revalidated
      Dir.mktmpdir do |dir|
        path = http(dir, [ok("v1", etag: %("abc"))], now: T1).fetch(URL, KEY)
        File.binwrite(path, "tampered")

        # The recovery path is the one a missing file takes: a full download.
        client = http(dir, [ok("v1", etag: %("abc"))], now: T3)
        client.fetch(URL, KEY)

        refute client.headers_sent.first.key?("If-None-Match"),
               "an ETag must not be sent for a file that is not the body it names"
        refute client.headers_sent.first.key?("If-Modified-Since")
        assert_equal "v1", File.read(path)
        assert_equal({ key: KEY, fetched_at: T3, checked_at: T3, sha256: sha("v1"), cache_status: "downloaded" },
                     client.input_evidence(KEY))
      end
    end

    def test_divergent_bytes_fail_the_stage_when_the_download_fails_too
      Dir.mktmpdir do |dir|
        path = http(dir, [ok("v1")], now: T1).fetch(URL, KEY)
        File.binwrite(path, "tampered")

        client = http(dir, down, now: T3)
        error = assert_raises(StageFailure) { client.fetch(URL, KEY) }

        assert_match(/does not match the SHA-256 recorded/, error.message)
        assert_equal "unknown", client.input_evidence(KEY)[:cache_status]
        assert_equal "tampered", File.read(path), "the file is left for the operator to inspect"

        # The next run that reaches upstream repairs the cache on its own.
        repaired = http(dir, [ok("v1")], now: T4)
        repaired.fetch(URL, KEY)
        assert_equal "downloaded", repaired.input_evidence(KEY)[:cache_status]
        assert_equal "v1", File.read(path)
      end
    end

    def test_divergent_bytes_fail_offline
      Dir.mktmpdir do |dir|
        path = http(dir, [ok("v1")], now: T1).fetch(URL, KEY)
        File.binwrite(path, "tampered")

        client = http(dir)
        error = assert_raises(StageFailure) { client.fetch(URL, KEY, offline: true) }
        assert_match(/does not match the SHA-256 recorded/, error.message)
        assert_equal "unknown", client.input_evidence(KEY)[:cache_status]
      end
    end

    def test_a_redirect_does_not_pass_validators_or_let_the_second_host_confirm_the_first_hosts_content
      Dir.mktmpdir do |dir|
        redirect = Net::HTTPFound.new("1.1", "302", "Found")
        redirect["Location"] = "https://cdn.example.test/list"
        replies = [redirect, not_modified]
        requests = []
        stub = Struct.new(:use_ssl, :open_timeout, :read_timeout, :ignore_eof).new
        stub.define_singleton_method(:request) { |request| requests << request; replies.shift }
        with_stub(Net::HTTP, :new, ->(*) { stub }) do
          client = Http.new(cache_dir: dir)
          assert_raises(RuntimeError) { client.send(:get_following_redirects, URL, { "If-None-Match" => "etag", "Accept-Encoding" => "identity" }) }
        end
        assert_equal 2, requests.length
        assert_nil requests.last["If-None-Match"]
        assert_equal "identity", requests.last["Accept-Encoding"]
        assert_equal false, stub.ignore_eof
      end
    end

    def test_a_partial_response_cannot_replace_the_last_full_download
      Dir.mktmpdir do |dir|
        http(dir, [ok("complete")], now: T0).fetch(URL, KEY)
        partial = Net::HTTPPartialContent.new("1.1", "206", "Partial Content")
        def partial.body = "comp"
        client = http(dir, [partial] * Http::RETRIES, now: T3)
        assert_equal "complete", File.binread(client.fetch(URL, KEY))
        assert_equal ["fallback", T0, sha("complete")], client.input_evidence(KEY).values_at(:cache_status, :checked_at, :sha256)
      end
    end

    def test_optional_source_tracks_only_the_files_used
      Dir.mktmpdir do |dir|
        v4 = "asblocks/15169-ipv4.txt"
        v6 = "asblocks/15169-ipv6.txt"
        client = http(dir, [ok("route"), Net::HTTPNotFound.new("1.1", "404", "Not Found")], now: T1)
        path = client.fetch_optional(URL, v4)
        assert_nil client.fetch_optional(URL, v6)
        evidence = Publish.source_evidence("ipverse-as-ip-blocks", client)
        assert_equal "downloaded", evidence[:cache_status]
        assert_equal [v4], evidence[:inputs].map { |input| input[:key] }
        assert_equal sha("route"), evidence[:inputs].first[:sha256]
        assert_equal T1, evidence[:checked_at]
        SourceEvidence.validate!([evidence])

        [[true, [], "offline"], [false, [unavailable], "fallback"], [false, [EOFError.new], "fallback"]].each do |offline, replies, status|
          later = http(dir, replies, now: T2)
          assert_equal path, later.fetch_optional(URL, v4, offline: offline)
          assert_equal [status, T1], Publish.source_evidence("ipverse-as-ip-blocks", later).values_at(:cache_status, :checked_at)
        end
        File.binwrite(path, "changed")
        invalid = http(dir, [unavailable], now: T3)
        assert_nil invalid.fetch_optional(URL, v4)
        assert_empty invalid.as_block_inputs
      end
    end

    def test_a_withdrawn_prefix_does_not_reappear_on_a_cache_hit_or_a_failed_retry
      Dir.mktmpdir do |dir|
        key = "asblocks/15169-ipv6.txt"
        path = http(dir, [ok("old")], now: T0).fetch_optional(URL, key)
        missing = Net::HTTPNotFound.new("1.1", "404", "Not Found")
        assert_nil http(dir, [missing], now: T1).fetch_optional(URL, key)
        replay = http(dir, [], now: T2)
        assert_nil replay.fetch_optional(URL, key, offline: true)
        assert_nil replay.fetch_optional(URL, key)
        assert_empty replay.requests

        before = Time.now - 8 * 86_400
        File.utime(before, before, "#{path}.404")
        assert_nil http(dir, [unavailable], now: T3).fetch_optional(URL, key)
        assert_nil http(dir).fetch_optional(URL, key, offline: true)
        assert_equal "new", File.binread(http(dir, [ok("new")], now: T4).fetch_optional(URL, key))
        assert_equal "new", File.binread(http(dir).fetch_optional(URL, key, offline: true))
      end
    end

    def test_an_impossible_check_date_cannot_be_published
      invalid = SourceEvidence.input(key: KEY, cache_status: "revalidated", checked_at: "2026-02-31T12:15:00Z", sha256: sha("v1"))
      assert_raises(StageFailure) { SourceEvidence.validate!([SourceEvidence.summarize([invalid])]) }
    end

    def test_a_304_nobody_asked_for_is_not_a_check
      Dir.mktmpdir do |dir|
        seed_untracked(dir, KEY, "seeded")
        client = http(dir, [not_modified, not_modified, not_modified], now: T3)
        client.fetch(URL, KEY)

        assert_equal "fallback", client.input_evidence(KEY)[:cache_status]
        assert_nil client.input_evidence(KEY)[:checked_at]
        refute File.exist?(checks_path(dir))
      end
    end

    # --- other instances, other processes, other revisions -------------------

    # A stage run on its own, or a second client in the same build: it can
    # read what the cache state says, and it did none of the work.
    def test_a_new_instance_reports_unknown_for_what_it_did_not_resolve
      Dir.mktmpdir do |dir|
        http(dir, [ok("v1")], now: T1).fetch(URL, KEY)
        http(dir, [not_modified], now: T3).fetch(URL, KEY)

        later = http(dir, [], now: T4)
        assert_equal({ key: KEY, fetched_at: T1, checked_at: nil, sha256: nil, cache_status: "unknown" },
                     later.input_evidence(KEY))
        assert_empty later.requests
      end
    end

    def test_the_state_file_keeps_the_layout_older_code_reads
      Dir.mktmpdir do |dir|
        http(dir, [ok("v1")], now: T1).fetch(URL, KEY)
        http(dir, [not_modified], now: T2).fetch(URL, KEY)
        http(dir, [ok("v2")], now: T3).fetch(URL, KEY)

        state = read_json(state_path(dir))
        assert_equal [%w[etag last_modified fetched_at sha256]], state.values.map(&:keys).uniq
        # The loader as it stood before this change: an unknown key raises.
        before = Struct.new(:etag, :last_modified, :fetched_at, :sha256, keyword_init: true)
        state.each_value { |entry| before.new(**entry.transform_keys(&:to_sym)) }
        assert_equal T3, state.dig(KEY, "fetched_at")
      end
    end

    # Older code replaces a body and its state entry without knowing about
    # http-checks.json. The check it leaves behind describes the old body.
    def test_a_check_left_behind_by_older_code_is_not_believed
      Dir.mktmpdir do |dir|
        http(dir, [ok("v1")], now: T1).fetch(URL, KEY)
        http(dir, [not_modified], now: T2).fetch(URL, KEY)
        seed_legacy(dir, KEY, "v2", fetched_at: T3) # what a run of older code writes

        client = http(dir, down, now: T4)
        client.fetch(URL, KEY)
        assert_equal({ key: KEY, fetched_at: T3, checked_at: nil, sha256: sha("v2"), cache_status: "fallback" },
                     client.input_evidence(KEY))

        # The same bytes downloaded again by older code: the check predates
        # the download it would be describing.
        seed_legacy(dir, KEY, "v1", fetched_at: T3)
        again = http(dir, down, now: T4)
        again.fetch(URL, KEY)
        assert_nil again.input_evidence(KEY)[:checked_at]
        assert_equal T3, again.input_evidence(KEY)[:fetched_at]
      end
    end

    def test_a_corrupt_checks_file_costs_only_the_checked_at
      Dir.mktmpdir do |dir|
        http(dir, [ok("v1")], now: T1).fetch(URL, KEY)

        ["{ not json", "[]", JSON.generate(KEY => "yesterday"),
         JSON.generate(KEY => { "checked_at" => "last Tuesday", "sha256" => sha("v1") })].each do |garbage|
          File.write(checks_path(dir), garbage)
          client = http(dir, down, now: T3)
          client.fetch(URL, KEY)
          assert_equal({ key: KEY, fetched_at: T1, checked_at: nil, sha256: sha("v1"), cache_status: "fallback" },
                       client.input_evidence(KEY))
        end
      end
    end

    def test_two_instances_do_not_undo_each_others_saves
      Dir.mktmpdir do |dir|
        first = http(dir, [ok("one")], now: T1)
        second = http(dir, [ok("two"), not_modified], now: T2) # both loaded an empty state
        first.fetch(URL, "a/one.txt")
        second.fetch(URL, "b/two.txt")

        assert_equal %w[a/one.txt b/two.txt], read_json(state_path(dir)).keys.sort
        assert_equal %w[a/one.txt b/two.txt], read_json(checks_path(dir)).keys.sort
        # The second instance picked the first one's entry up when it saved,
        # so it can revalidate a body it did not download itself.
        second.fetch(URL, "a/one.txt")
        assert_equal "revalidated", second.input_evidence("a/one.txt")[:cache_status]
        assert_equal T1, second.input_evidence("a/one.txt")[:fetched_at]
      end
    end

    def test_parallel_fetches_record_every_key
      Dir.mktmpdir do |dir|
        keys = Array.new(24) { |i| "parallel/file-#{i}.txt" }
        client = http(dir, now: T1) { |url, _headers| ok("body of #{url}") }
        keys.each_slice(6).map do |slice|
          Thread.new { slice.each { |key| client.fetch("https://upstream.test/#{key}", key) } }
        end.each(&:join)

        assert_equal keys.sort, read_json(state_path(dir)).keys.sort
        assert_equal keys.sort, read_json(checks_path(dir)).keys.sort
        keys.each do |key|
          evidence = client.input_evidence(key)
          assert_equal "downloaded", evidence[:cache_status]
          assert_equal sha("body of https://upstream.test/#{key}"), evidence[:sha256]
        end
      end
    end

    def test_forget_drops_the_file_the_state_the_check_and_the_observation
      Dir.mktmpdir do |dir|
        client = http(dir, [ok("one"), ok("two")], now: T1)
        path = client.fetch(URL, "a/one.txt")
        client.fetch(URL, "b/two.txt")
        client.forget("a/one.txt")

        refute File.exist?(path)
        assert_equal ["b/two.txt"], read_json(state_path(dir)).keys
        assert_equal ["b/two.txt"], read_json(checks_path(dir)).keys
        assert_equal "unknown", client.input_evidence("a/one.txt")[:cache_status]
        assert_nil client.input_evidence("a/one.txt")[:fetched_at]
      end
    end

    # Bookkeeping that cannot be saved must not turn a finished download into
    # a failure, a retry, or a different claim about this run.
    def test_a_state_that_cannot_be_saved_does_not_undo_a_finished_download
      Dir.mktmpdir do |dir|
        FileUtils.mkdir_p(File.join(dir, "http-state.lock")) # the lock file cannot be opened
        client = http(dir, [ok("v1")], now: T1)
        path = client.fetch(URL, KEY)

        assert_equal "v1", File.read(path)
        assert_equal 1, client.requests.size
        assert_equal({ key: KEY, fetched_at: T1, checked_at: T1, sha256: sha("v1"), cache_status: "downloaded" },
                     client.input_evidence(KEY))
        assert_equal T1, client.fetched_at(KEY)
        refute File.exist?(state_path(dir))
      end
    end
  end

  # --- the publisher: manifest.json `sources[]` ----------------------------
  class SourceProvenanceEvidenceTest < Minitest::Test
    include SourceEvidenceTestSupport

    X4B = %i[x4b_vpn_asn x4b_dc_asn x4b_vpn_manual x4b_dc_manual].to_h { |name| [name, Fetch::KEYS.fetch(name)] }.freeze
    BAD_ASN = Fetch::KEYS.fetch(:bad_asn)
    BUILD_ID = "2026-12-26T05:19:11Z"

    def setup
      @saved_backbone = ENV.delete("OPENASN_BACKBONE")
    end

    def teardown
      ENV["OPENASN_BACKBONE"] = @saved_backbone if @saved_backbone
    end

    # One night's fetch of a set of keys: `plan` maps key => :ok, :changed,
    # :unchanged or :down.
    def night(dir, now, plan)
      client = http(dir, now: now) do |url, _headers|
        key = url.delete_prefix("https://upstream.test/")
        case plan.fetch(key)
        when :ok, :changed then ok("#{key} as of #{now}")
        when :unchanged then not_modified
        when :down then unavailable
        end
      end
      plan.each_key { |key| client.fetch("https://upstream.test/#{key}", key) }
      client
    end

    def provenance(client, used_ribs: [])
      with_stub(LicenseGate, :load_pins, -> { { "x4bnet-lists_vpn" => { "sha256" => "ab" * 32 } } }) do
        with_stub(RouteViews, :used_keys, -> { used_ribs }) do
          Publish.source_provenance(BUILD_ID, client)
        end
      end
    end

    def source(sources, id) = sources.find { |entry| entry[:id] == id }

    # The build of 2026-12-26 as the research note found it: two X4BNet ASN
    # lists downloaded on 12 December, two Manual.txt files unchanged since
    # October, and a 503 on one of the ASN lists that night.
    def x4b_nights(dir)
      night(dir, T1, X4B.values.to_h { |key| [key, :ok] })
      night(dir, T2, X4B[:x4b_vpn_asn] => :changed, X4B[:x4b_dc_asn] => :changed,
                     X4B[:x4b_vpn_manual] => :unchanged, X4B[:x4b_dc_manual] => :unchanged)
      night(dir, T3, X4B[:x4b_vpn_asn] => :unchanged, X4B[:x4b_dc_asn] => :down,
                     X4B[:x4b_vpn_manual] => :unchanged, X4B[:x4b_dc_manual] => :unchanged)
    end

    def test_a_multi_file_source_reports_its_weakest_status_and_oldest_complete_check
      Dir.mktmpdir do |dir|
        x4b = source(provenance(x4b_nights(dir)), "x4bnet-lists_vpn")

        # Unchanged: the oldest full download among the four files.
        assert_equal T1, x4b[:fetched_at]
        # New: one file was not reachable, so the source as a whole was last
        # confirmed when that file last was, and this build fell back.
        assert_equal "fallback", x4b[:cache_status]
        assert_equal T2, x4b[:checked_at]
        assert_equal(
          [{ key: "x4bnet/input-datacenter-ASN.txt", fetched_at: T2, checked_at: T2,
             sha256: sha("x4bnet/input-datacenter-ASN.txt as of #{T2}"), cache_status: "fallback" },
           { key: "x4bnet/input-datacenter-ips-Manual.txt", fetched_at: T1, checked_at: T3,
             sha256: sha("x4bnet/input-datacenter-ips-Manual.txt as of #{T1}"), cache_status: "revalidated" },
           { key: "x4bnet/input-vpn-ASN.txt", fetched_at: T2, checked_at: T3,
             sha256: sha("x4bnet/input-vpn-ASN.txt as of #{T2}"), cache_status: "revalidated" },
           { key: "x4bnet/input-vpn-ips-Manual.txt", fetched_at: T1, checked_at: T3,
             sha256: sha("x4bnet/input-vpn-ips-Manual.txt as of #{T1}"), cache_status: "revalidated" }],
          x4b[:inputs]
        )
      end
    end

    def test_every_input_confirmed_reports_the_oldest_of_this_builds_checks
      Dir.mktmpdir do |dir|
        night(dir, T1, X4B.values.to_h { |key| [key, :ok] })
        clean = night(dir, T3, X4B.values.to_h { |key| [key, :unchanged] })
        x4b = source(provenance(clean), "x4bnet-lists_vpn")
        assert_equal [T1, T3, "revalidated"], x4b.values_at(:fetched_at, :checked_at, :cache_status)

        first = Dir.mktmpdir do |fresh|
          source(provenance(night(fresh, T3, X4B.values.to_h { |key| [key, :ok] })), "x4bnet-lists_vpn")
        end
        assert_equal [T3, T3, "downloaded"], first.values_at(:fetched_at, :checked_at, :cache_status)
      end
    end

    def test_one_input_without_a_check_on_record_leaves_the_source_without_one
      Dir.mktmpdir do |dir|
        seed_legacy(dir, BAD_ASN, "ASN,Entity\n", fetched_at: T0) # pre-change cache: no check on record
        bad_asn = source(provenance(night(dir, T3, BAD_ASN => :down)), "brianhama-bad-asn-list")

        assert_equal T0, bad_asn[:fetched_at]
        assert_nil bad_asn[:checked_at], "the failed request is not a check, and no older one is on record"
        assert_equal "fallback", bad_asn[:cache_status]
        assert_equal [{ key: BAD_ASN, fetched_at: T0, checked_at: nil, sha256: sha("ASN,Entity\n"),
                        cache_status: "fallback" }], bad_asn[:inputs]

        # Three of four inputs confirmed tonight is still not "the source was checked".
        night(dir, T1, X4B.values.to_h { |key| [key, :ok] })
        seed_legacy(dir, X4B[:x4b_dc_asn], "legacy dc list", fetched_at: T0)
        mixed = night(dir, T3, X4B.values.to_h { |key| [key, key == X4B[:x4b_dc_asn] ? :down : :unchanged] })
        x4b = source(provenance(mixed), "x4bnet-lists_vpn")
        assert_nil x4b[:checked_at]
        assert_equal "fallback", x4b[:cache_status]
      end
    end

    def test_the_existing_keys_keep_their_order_and_meaning
      Dir.mktmpdir do |dir|
        client = x4b_nights(dir)
        sources = provenance(client)

        assert_equal Sources::CATALOG.map { |entry| entry[:id] }, sources.map { |entry| entry[:id] }
        sources.each do |entry|
          assert_equal %i[id url license license_sha256 fetched_at checked_at cache_status inputs], entry.keys
          legacy = with_stub(RouteViews, :used_keys, -> { [] }) { Publish.fetched_at_for(entry[:id], client, BUILD_ID) }
          if legacy.nil?
            assert_nil entry[:fetched_at], entry[:id]
          else
            assert_equal legacy, entry[:fetched_at], entry[:id]
          end
        end
        assert_equal "ab" * 32, source(sources, "x4bnet-lists_vpn")[:license_sha256]
        SourceEvidence.validate!(sources)
      end
    end

    def test_sources_that_are_not_cached_downloads_say_so
      Dir.mktmpdir do |dir|
        sources = provenance(http(dir))

        overrides = source(sources, "openasn-overrides")
        assert_equal BUILD_ID, overrides[:fetched_at], "unchanged: the checkout is made at build time"
        assert_equal [nil, "local", []], overrides.values_at(:checked_at, :cache_status, :inputs)

        # This build did not need any per-ASN files.
        blocks = source(sources, "ipverse-as-ip-blocks")
        assert_equal [nil, nil, "unknown", []], blocks.values_at(:fetched_at, :checked_at, :cache_status, :inputs)

        assert_equal({ checked_at: nil, cache_status: "unknown", inputs: [] },
                     Publish.source_evidence("some-future-source", http(dir)))
        SourceEvidence.validate!(sources)
      end
    end

    # A publisher handed a client that did not do the fetching (a stage run
    # on its own, a second instance) must not inherit the fetcher's success.
    def test_another_instances_successful_night_is_not_reported_as_this_builds
      Dir.mktmpdir do |dir|
        night(dir, T3, X4B.values.to_h { |key| [key, :ok] })
        x4b = source(provenance(http(dir, now: T4)), "x4bnet-lists_vpn")

        assert_equal T3, x4b[:fetched_at], "fetched_at keeps reading the cache state, as it always has"
        assert_equal [nil, "unknown"], x4b.values_at(:checked_at, :cache_status)
        x4b[:inputs].each do |input|
          assert_equal [T3, nil, nil, "unknown"], input.values_at(:fetched_at, :checked_at, :sha256, :cache_status)
        end
        SourceEvidence.validate!([x4b])
      end
    end

    def test_an_offline_build_says_offline_for_every_input_it_read
      Dir.mktmpdir do |dir|
        night(dir, T1, X4B.values.to_h { |key| [key, :ok] })
        night(dir, T2, X4B.values.to_h { |key| [key, :unchanged] })

        offline = http(dir, [], now: T4)
        X4B.each_value { |key| offline.fetch("https://upstream.test/#{key}", key, offline: true) }
        x4b = source(provenance(offline), "x4bnet-lists_vpn")

        assert_empty offline.requests
        assert_equal [T1, T2, "offline"], x4b.values_at(:fetched_at, :checked_at, :cache_status)
        assert_equal ["offline"], x4b[:inputs].map { |input| input[:cache_status] }.uniq
        SourceEvidence.validate!([x4b])
      end
    end

    def test_routeviews_lists_the_ribs_the_build_used
      Dir.mktmpdir do |dir|
        today = RouteViews.cache_key("route-views2", "20261226.0200")
        yesterday = RouteViews.cache_key("route-views6", "20261225.0200")
        night(dir, T2, yesterday => :ok)
        client = night(dir, T3, today => :ok)
        client.use_cached(yesterday) # what RouteViews does when a collector's slot is missing

        rv = source(provenance(client, used_ribs: [today, yesterday]), "routeviews")
        assert_equal [T2, T2, "fallback"], rv.values_at(:fetched_at, :checked_at, :cache_status)
        assert_equal [[today, "downloaded"], [yesterday, "fallback"]].sort,
                     rv[:inputs].map { |input| input.values_at(:key, :cache_status) }
        SourceEvidence.validate!([rv])
      end
    end

    # Tripwire, in the spirit of publish_test's catalog walk: the candidate
    # gate refuses an input key that is not a plain relative name, so a cache
    # key added later must clear that pattern here, in a unit test, and not
    # for the first time on a publish night. Both backbones, every collector.
    def test_every_cache_key_the_pipeline_uses_is_publishable
      keys = Fetch::KEYS.values +
             Sources::ROUTEVIEWS_COLLECTORS.map { |collector| RouteViews.cache_key(collector, "20261226.0200") }
      keys.each { |key| assert_match SourceEvidence::KEY, key }

      Dir.mktmpdir do |dir|
        client = http(dir)
        [nil, "sapics"].each do |backbone|
          ENV["OPENASN_BACKBONE"] = backbone
          sources = provenance(client, used_ribs: keys.last(2))
          assert_equal Sources.catalog.map { |entry| entry[:id] }, sources.map { |entry| entry[:id] }
          SourceEvidence.validate!(sources)
          mapped = sources.flat_map { |entry| entry[:inputs].map { |input| input[:key] } }
          assert_empty mapped - keys
        end
      ensure
        ENV.delete("OPENASN_BACKBONE")
      end
      assert_equal Publish::SOURCE_FETCH_KEYS.values.flatten.sort, (Publish::SOURCE_FETCH_KEYS.values.flatten & Fetch::KEYS.keys).sort
    end

    def test_the_fallback_is_named_in_the_build_log
      Dir.mktmpdir do |dir|
        sources = provenance(x4b_nights(dir))
        lines = []
        with_stub(Env, :log, ->(message) { lines << [:info, message] }) do
          with_stub(Env, :warn, ->(message) { lines << [:warn, message] }) do
            Publish.report_source_evidence(sources)
            Publish.report_source_evidence([]) # a stubbed or empty catalogue logs nothing
            Publish.report_source_evidence([{ id: "legacy", fetched_at: T1 }])
          end
        end

        assert_equal 2, lines.size
        assert_match(/x4bnet-lists_vpn fallback/, lines.dig(0, 1))
        assert_equal :warn, lines.dig(1, 0)
        assert_match(%r{x4bnet-lists_vpn .*x4bnet/input-datacenter-ASN\.txt.*cache_status=fallback}, lines.dig(1, 1))
      end
    end

    # --- what must never be in a published manifest --------------------------

    def test_the_manifest_carries_no_path_url_error_or_validator
      Dir.mktmpdir do |dir|
        signed = "https://objects.upstream.test/asset?X-Signature=s3cr3t-token"
        first = http(dir, now: T1) { |_url, _headers| ok("v1", etag: %(W/"private-etag")) }
        X4B.each_value { |key| first.fetch("#{signed}&file=#{key}", key) }
        client = http(dir, now: T3) { |_url, _headers| unavailable } # errors quote the URL they failed on
        X4B.each_value { |key| client.fetch("#{signed}&file=#{key}", key) }

        sources = provenance(client)
        evidence = JSON.generate(sources.map { |entry| entry.slice(:checked_at, :cache_status, :inputs) })
        [dir, File.basename(dir), "s3cr3t", "X-Signature", "objects.upstream.test", "://", "private-etag",
         "503", "FAILED", "http-state", Dir.home].each do |leak|
          refute_includes evidence, leak
        end

        sources.each do |entry|
          entry[:inputs].each do |input|
            assert_equal %i[key fetched_at checked_at sha256 cache_status], input.keys
            assert_match SourceEvidence::KEY, input[:key]
            refute input[:key].start_with?("/")
          end
        end
        SourceEvidence.validate!(sources)
      end
    end

    # SQLite's meta.sources is this same array as canonical JSON text.
    def test_the_fields_survive_the_export_metadata_encoding
      Dir.mktmpdir do |dir|
        sources = provenance(x4b_nights(dir))
        text = Export::Metadata.canonical_json(sources)
        decoded = JSON.parse(text)

        assert_equal text, Export::Metadata.canonical_json(decoded), "canonical JSON is a fixed point"
        assert_equal JSON.parse(JSON.generate(sources)), decoded
        SourceEvidence.validate!(decoded)
        assert decoded.any? { |entry| entry["inputs"].any? { |input| input["checked_at"].nil? || input["sha256"] } }
      end
    end
  end

  # --- RouteViews: an older RIB standing in for a missing slot --------------
  class RouteViewsFallbackEvidenceTest < Minitest::Test
    include SourceEvidenceTestSupport

    YESTERDAY = "20261225.0200"
    TODAY     = "20261226.0200"
    DEAD      = "route-views6"

    def collectors = Sources::ROUTEVIEWS_COLLECTORS

    # Every collector answers for `slot` except `dead`, which 404s.
    def archive(dir, now, slot, dead: [])
      http(dir, now: now) do |url, _headers|
        missing = dead.any? { |collector| url.include?("/#{collector}/") }
        missing || !url.include?("rib.#{slot}.bz2") ? Net::HTTPNotFound.new("1.1", "404", "Not Found") : ok("RIB #{url}")
      end
    end

    def test_a_stand_in_rib_is_recorded_as_a_fallback_with_its_own_dates
      Dir.mktmpdir do |dir|
        RouteViews.resolve_ribs(http: archive(dir, T2, YESTERDAY), offline: false, slot: YESTERDAY)

        client = archive(dir, T3, TODAY, dead: [DEAD])
        ribs = RouteViews.resolve_ribs(http: client, offline: false, slot: TODAY)

        assert_equal collectors, ribs.keys
        assert_equal YESTERDAY, ribs.dig(DEAD, :slot)
        stand_in = client.input_evidence(ribs.dig(DEAD, :key))
        assert_equal [T2, T2, "fallback"], stand_in.values_at(:fetched_at, :checked_at, :cache_status)
        assert_equal Digest::SHA256.file(ribs.dig(DEAD, :path)).hexdigest, stand_in[:sha256]

        fresh = client.input_evidence(ribs.dig("route-views2", :key))
        assert_equal [T3, T3, "downloaded"], fresh.values_at(:fetched_at, :checked_at, :cache_status)
        # Pruning took yesterday's other RIBs and their records with them.
        assert_equal collectors.size, read_json(state_path(dir)).size
        assert_equal read_json(state_path(dir)).keys.sort, read_json(checks_path(dir)).keys.sort
      end
    end

    def test_a_stand_in_rib_the_state_contradicts_does_not_vote
      Dir.mktmpdir do |dir|
        before = RouteViews.resolve_ribs(http: archive(dir, T2, YESTERDAY), offline: false, slot: YESTERDAY)
        File.binwrite(before.dig(DEAD, :path), "not the RIB that was downloaded")

        ribs = RouteViews.resolve_ribs(http: archive(dir, T3, TODAY, dead: [DEAD]), offline: false, slot: TODAY)
        refute ribs.key?(DEAD)
        assert_equal collectors.size - 1, ribs.size
      end
    end

    def test_an_offline_build_records_each_rib_it_read_as_offline
      Dir.mktmpdir do |dir|
        collectors.each { |collector| seed_untracked(dir, RouteViews.cache_key(collector, YESTERDAY), "RIB #{collector}") }

        client = http(dir, [], now: T3)
        ribs = RouteViews.resolve_ribs(http: client, offline: true, slot: TODAY)

        assert_equal collectors, ribs.keys
        assert_empty client.requests
        ribs.each_value do |rib|
          assert_equal YESTERDAY, rib[:slot]
          evidence = client.input_evidence(rib[:key])
          assert_equal [nil, nil, "offline"], evidence.values_at(:fetched_at, :checked_at, :cache_status)
          assert_equal Digest::SHA256.file(rib[:path]).hexdigest, evidence[:sha256]
        end
      end
    end
  end

  # --- the shape, and the gate that enforces it before upload ---------------
  class SourceEvidenceValidationTest < Minitest::Test
    include SourceEvidenceTestSupport

    HASH = "ab" * 32

    def input(overrides = {})
      { "key" => "x4bnet/input-vpn-ASN.txt", "fetched_at" => T1, "checked_at" => T3, "sha256" => HASH,
        "cache_status" => "revalidated" }.merge(overrides)
    end

    def entry(inputs: [input], **overrides)
      summary = SourceEvidence.summarize(inputs.map { |record| record.transform_keys(&:to_sym) })
      { "id" => "x4bnet-lists_vpn", "url" => "https://github.com/X4BNet/lists_vpn", "license" => "MIT",
        "license_sha256" => HASH, "fetched_at" => T1, "checked_at" => summary[:checked_at],
        "cache_status" => summary[:cache_status], "inputs" => inputs }.merge(overrides.transform_keys(&:to_s))
    end

    def refused(sources)
      assert_raises(StageFailure) { SourceEvidence.validate!(sources) }.message
    end

    def test_manifests_from_before_these_fields_are_valid
      legacy = [{ "id" => "sapics-origin-asn", "url" => "https://example.invalid", "license" => "PDDL-1.0",
                  "license_sha256" => HASH, "fetched_at" => "2026-09-01T00:00:00Z" },
                { id: "ipverse-as-ip-blocks", url: "https://example.invalid", license: "CC0-1.0", fetched_at: nil }]
      assert_same legacy, SourceEvidence.validate!(legacy)
      assert_empty SourceEvidence.validate!([])
    end

    def test_a_well_formed_source_passes_with_string_or_symbol_keys
      SourceEvidence.validate!([entry])
      SourceEvidence.validate!([entry.transform_keys(&:to_sym)])
      SourceEvidence.validate!([entry(inputs: [])]) # unknown, nothing tracked
      SourceEvidence.validate!([entry(inputs: [], cache_status: "local")])
    end

    def test_the_synthetic_ci_catalogue_carries_both_shapes
      sources = Tools::ExportCI::SOURCES
      SourceEvidence.validate!(sources)
      assert(sources.any? { |source| (SourceEvidence::SOURCE_KEYS & source.keys).empty? }, "a pre-change entry")
      modern = sources.select { |source| source.key?("inputs") }
      refute_empty modern
      assert_equal SourceEvidence::INPUT_STATUSES.sort,
                   modern.flat_map { |source| source["inputs"].map { |record| record["cache_status"] } }.uniq.sort
    end

    def test_the_three_fields_travel_together
      %w[checked_at cache_status inputs].each do |dropped|
        assert_match(/without #{dropped}/, refused([entry.reject { |key, _| key == dropped }]))
      end
    end

    def test_nothing_but_the_five_input_keys_is_accepted
      { "url" => "https://raw.githubusercontent.com/x/y", "error" => "HTTP 503 for https://x.test/y",
        "path" => "/home/runner/work/build/cache/x", "etag" => %("abc"), "last_modified" => "yesterday" }
        .each do |extra, value|
        message = refused([entry(inputs: [input(extra => value)])])
        assert_match(/exactly the keys key, fetched_at, checked_at, sha256, cache_status/, message)
        refute_includes message, value, "the offending value is not repeated into a public log"
      end
      assert_match(/exactly the keys/, refused([entry(inputs: [input.reject { |key, _| key == "sha256" }])]))
    end

    def test_a_key_is_a_relative_cache_key_and_nothing_else
      ["/srv/openasn/build/cache/x4bnet/input-vpn-ASN.txt", "../../etc/passwd",
       "x4bnet/../secrets.txt", "x4bnet/.hidden", "https://raw.githubusercontent.com/X4BNet/lists_vpn/main/x",
       "x4bnet/list.txt?token=abc", "x4bnet\\list.txt", "x4bnet/list name.txt", "x4bnet//list.txt",
       "x4bnet/list.txt/", "", "a" * 201, nil, 7].each do |key|
        message = refused([entry(inputs: [input("key" => key)])])
        assert_match(/key is not a relative cache key/, message, key.inspect)
        refute_includes message, key if key.is_a?(String) && key.length > 3
      end
      SourceEvidence.validate!([entry(inputs: [input("key" => "routeviews/route-views.linx/rib.20261226.0200.bz2")])])
    end

    def test_values_are_timestamps_hashes_and_known_statuses
      ["2026-12-26", "2026-12-26T05:18:36+00:00", "2026-12-26T05:18:36.123Z", "2026-12-26 05:18:36Z", 1_798_262_316]
        .each do |stamp|
        assert_match(/checked_at is not null or an ISO-8601 UTC timestamp/,
                     refused([entry(inputs: [input("checked_at" => stamp)])]))
        assert_match(/fetched_at is not null or an ISO-8601 UTC timestamp/,
                     refused([entry(inputs: [input("fetched_at" => stamp)])]))
      end
      [HASH.upcase, HASH[0, 40], "sha256:#{HASH}", 12].each do |digest|
        assert_match(/sha256 is not 64 lowercase hex digits/, refused([entry(inputs: [input("sha256" => digest)])]))
      end
      assert_match(/cache_status is not one of/, refused([entry(inputs: [input("cache_status" => "fresh")])]))
      assert_match(/cache_status is not one of/, refused([entry(inputs: [input("cache_status" => "local")])]))
      assert_match(/cache_status is not one of/, refused([entry(cache_status: "ok")]))
      assert_match(/inputs is Hash, not an array/, refused([entry(inputs: [input]).merge("inputs" => {})]))
      assert_match(/is String, not an object/, refused(["x4bnet-lists_vpn"]))
      assert_match(/sources is NilClass/, refused(nil))
    end

    def test_a_status_cannot_claim_more_than_it_observed
      assert_match(/downloaded without a hash and one instant/,
                   refused([entry(inputs: [input("cache_status" => "downloaded")])])) # fetched T1, checked T3
      SourceEvidence.validate!([entry(inputs: [input("cache_status" => "downloaded", "fetched_at" => T3)])])
      assert_match(/revalidated without a hash and a checked_at/,
                   refused([entry(inputs: [input("checked_at" => nil)])]))
      assert_match(/revalidated without a hash and a checked_at/, refused([entry(inputs: [input("sha256" => nil)])]))
      %w[fallback offline].each do |status|
        assert_match(/#{status} without the hash of the bytes that were read/,
                     refused([entry(inputs: [input("cache_status" => status, "sha256" => nil)])]))
        SourceEvidence.validate!([entry(inputs: [input("cache_status" => status, "checked_at" => nil,
                                                       "fetched_at" => nil)])])
      end
      assert_match(/unknown but claims a checked_at or a hash/,
                   refused([entry(inputs: [input("cache_status" => "unknown")])]))
      SourceEvidence.validate!([entry(inputs: [input("cache_status" => "unknown", "checked_at" => nil,
                                                     "sha256" => nil)])])
    end

    def test_the_source_line_has_to_follow_from_its_inputs
      stale = input("key" => "x4bnet/input-datacenter-ASN.txt", "cache_status" => "fallback", "checked_at" => T2)
      honest = entry(inputs: [stale, input])
      assert_equal ["fallback", T2], honest.values_at("cache_status", "checked_at")
      SourceEvidence.validate!([honest])

      assert_match(/cache_status is revalidated, its inputs add up to fallback/,
                   refused([honest.merge("cache_status" => "revalidated")]))
      assert_match(/checked_at is "#{T3}", its inputs give "#{T2}"/, refused([honest.merge("checked_at" => T3)]))
      assert_match(/checked_at is "#{T2}", its inputs give nil/,
                   refused([entry(inputs: [stale.merge("checked_at" => nil), input]).merge("checked_at" => T2)]))
      assert_match(/not sorted by key, or repeat one/, refused([honest.merge("inputs" => [input, stale])]))
      assert_match(/not sorted by key, or repeat one/, refused([honest.merge("inputs" => [input, input])]))
      assert_match(/is local but lists inputs or a checked_at/, refused([entry(cache_status: "local")]))
      assert_match(/cache_status is downloaded, its inputs add up to unknown/,
                   refused([entry(inputs: [], cache_status: "downloaded")]))
    end

    def test_summaries_put_the_weakest_claim_first
      status = ->(*statuses) { SourceEvidence.overall(statuses) }
      assert_equal "downloaded", status.call("downloaded", "downloaded")
      assert_equal "revalidated", status.call("downloaded", "revalidated")
      assert_equal "offline", status.call("offline", "revalidated")
      assert_equal "unknown", status.call("unknown", "offline", "downloaded")
      assert_equal "fallback", status.call("revalidated", "unknown", "fallback")
      assert_equal "unknown", status.call
      assert_nil SourceEvidence.oldest_complete([])
      assert_nil SourceEvidence.oldest_complete([T1, nil])
      assert_equal T1, SourceEvidence.oldest_complete([T3, T1, T2])
    end

    # --- G7: the candidate gate reads the manifest it is about to upload -----

    FakeArtifact = Struct.new(:counts)
    ARTIFACTS = { ipv4: FakeArtifact.new({ base: 10, vpn: 2, dc: 3 }), ipv6: FakeArtifact.new({ base: 4 }) }.freeze
    BUILD_TS = 1_798_262_351

    def candidate(sources)
      Dir.mktmpdir do |dir|
        File.binwrite(File.join(dir, "openasn-ipv4.bin"), "OASN ipv4 payload".b)
        File.binwrite(File.join(dir, "openasn-ipv6.bin"), "OASN ipv6 payload".b)
        File.binwrite(File.join(dir, "openasn-orgs.bin"), "OORG".b + [1, 0, 0].pack("CCn") + [3, 9].pack("NN"))
        File.write(File.join(dir, "asn-categories.csv"), "asn,org,country,category,network_role,openasn_flags\n")
        File.write(File.join(dir, "fetch-manifest.json"), %({"version":1}\n))
        File.write(File.join(dir, "ATTRIBUTION.md"), "Attribution\n")

        mode = Export::Mode::Resolved.new(selected: "none", required: "none", config_path: "(test)", assets: [])
        context = BuildContext.new(build_ts: BUILD_TS, mode: mode, candidate_dir: dir,
                                   export_dir: File.join(dir, "export"), data_repo_commit: "a" * 40,
                                   pipeline_repo_commit: "b" * 40, working_tree_dirty: false)
        context.sources = sources
        manifest, registry = Publish.assemble(context: context, compiled: {}, artifacts: ARTIFACTS,
                                              crosscheck_stats: {})
        yield manifest, registry, mode, dir
      end
    end

    def test_the_candidate_gate_passes_old_and_new_source_shapes
      legacy = { id: "sapics-origin-asn", url: "https://example.invalid", license: "PDDL-1.0",
                 license_sha256: HASH, fetched_at: T1 }
      candidate([legacy, entry.transform_keys(&:to_sym)]) do |manifest, registry, mode, dir|
        Validate.candidate!(registry: registry, manifest: manifest, mode: mode, dir: dir)

        published = read_json(File.join(dir, "manifest.json")).fetch("sources")
        assert_equal %w[id url license license_sha256 fetched_at], published[0].keys
        assert_equal %w[id url license license_sha256 fetched_at checked_at cache_status inputs], published[1].keys
        # What a client that predates the fields reads is what it always read.
        assert_equal({ "url" => "https://github.com/X4BNet/lists_vpn", "license" => "MIT", "fetched_at" => T1 },
                     published[1].slice("url", "license", "fetched_at"))
      end
    end

    def test_the_candidate_gate_stops_a_manifest_that_would_publish_a_path_or_an_error
      [input("key" => "/home/runner/work/openasn/pipeline-repo/build/cache/x4bnet/input-vpn-ASN.txt"),
       input("error" => "HTTP 503 for https://raw.githubusercontent.com/X4BNet/lists_vpn/main/input/vpn/ASN.txt")]
        .each do |leaky|
        candidate([entry(inputs: [leaky]).transform_keys(&:to_sym)]) do |manifest, registry, mode, dir|
          error = assert_raises(StageFailure) do
            Validate.candidate!(registry: registry, manifest: manifest, mode: mode, dir: dir)
          end
          assert_match(/\AG7: manifest sources\[0\] \(x4bnet-lists_vpn\) inputs\[0\]/, error.message)
        end
      end
    end
  end
end
