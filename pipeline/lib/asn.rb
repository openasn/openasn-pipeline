# frozen_string_literal: true

module OpenASNPipeline
  module Asn
    module_function

    # These numbers cannot identify one public operator. Keep this in step
    # with originRejectReason in tools/rib2origin/filters.go and the IANA table:
    # https://www.iana.org/assignments/as-numbers/as-numbers.xhtml
    # Exclude AS_TRANS and the documentation, private-use and reserved ranges.
    # This tests the namespace only. It makes no claim about assignment.
    def public_number?(number)
      number.is_a?(Integer) && number.between?(1, 4_199_999_999) &&
        number != 23_456 && !(64_496..131_071).cover?(number)
    end
  end
end
