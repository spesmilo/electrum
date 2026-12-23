# Python Jade Library

This is a slightly modified version of the official [Jade](https://github.com/Blockstream/Jade) python library.

This modified version was made from tag [1.0.41](https://github.com/Blockstream/Jade/releases/tag/1.0.41).

## Changes

- _http_request() function removed, so cannot be used as unintentional fallback
- cbor2's CBORDecodeEOF wrapped in EOFError instead of exposed as self.EOFError
  (cbor2 >= 6 no longer derives it from EOFError, see upstream commits 9857bed93a and 91cc2edb02)
- libjade module (jade_sw.py) left out, as it loads libjade.so when imported
