# frozen_string_literal: true

require_relative "test_helper"
require_relative "../pipeline/lib/http"

class HttpProbeTest < Minitest::Test
  URL = "https://example.test/LICENSE"

  class Probe < OpenASNPipeline::Http
    attr_reader :delays

    def initialize(*replies)
      @replies = replies
      @delays = []
    end

    private

    def sleep(seconds) = @delays << seconds

    def get_following_redirects(*)
      reply = @replies.shift or raise "unexpected request"
      raise reply if reply.is_a?(Exception)

      reply
    end
  end

  def success
    response = Net::HTTPOK.new("1.1", "200", "OK")
    def response.body = "live text"
    response
  end

  def unavailable = Net::HTTPServiceUnavailable.new("1.1", "503", "Unavailable")

  def test_probe_retries_transient_failures_and_requires_live_text
    probe = Probe.new(unavailable, Net::ReadTimeout.new, success)
    assert_equal "live text", probe.get!(URL)
    assert_equal [2, 4], probe.delays
  end

  def test_persistent_failure_never_uses_cache
    probe = Probe.new(unavailable, unavailable, unavailable)
    error = assert_raises(RuntimeError) { probe.get!(URL) }
    assert_match(/503/, error.message)
    assert_equal [2, 4], probe.delays
  end

  def test_missing_license_fails_immediately
    probe = Probe.new(Net::HTTPNotFound.new("1.1", "404", "Not Found"))
    assert_match(/404/, assert_raises(RuntimeError) { probe.get!(URL) }.message)
    assert_empty probe.delays
  end
end
