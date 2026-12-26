# frozen_string_literal: true

module OpenASNPipeline
  module Asn
    module_function

    # These numbers cannot identify one public operator. Keep this in step
    # with originRejectReason in tools/rib2origin/filters.go and the IANA table:
    # https://www.iana.org/assignments/as-numbers/as-numbers.xhtml
    # This tests the namespace only. It makes no claim about assignment.
    def public_number?(number)
      return false unless number.is_a?(Integer) && number.between?(1, 0xFFFF_FFFF)

      case number
      when 23_456                                   # AS_TRANS
        false
      when 64_496..131_071                          # documentation, private use and reserved
        false
      when 4_200_000_000..0xFFFF_FFFF              # private use and the final reserved ASN
        false
      else
        true
      end
    end
  end
end
