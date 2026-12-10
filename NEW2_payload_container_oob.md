# [Bug / Security] Heap-Buffer-Overflow in `PayloadContainer::Decode` (Multiple Payloads Branch) Due to Missing Bounds Check and Signed-to-Unsigned Underflow

**Component:** `oai-cn5g-amf`
**Affected Version:** `v2.2.0-72` (observed in local testbed build)
**Affected File & Lines:**
- `src/common-src/nas/ies/PayloadContainer.cpp:203-236` (`oai::nas::PayloadContainer::Decode`, crash at line `225`)

**CWE:** CWE-125 (Out-of-bounds Read), CWE-191 (Integer Underflow), CWE-195 (Signed to Unsigned Conversion Error), CWE-20 (Improper Input Validation)
**Impact:** Denial of Service (AMF process termination under ASan/Debug builds) / Heap memory over-read in Release builds via a crafted `UL NAS Transport` message in `5GMM` protected/registered states.

---

## Summary

When a `UL NAS Transport` message carries a `Payload Container Type` indicating **Multiple Payloads** (`0x0F`), `oai::nas::PayloadContainer::Decode()` enters the multiple-payload parsing loop at `PayloadContainer.cpp:203`.

Inside the nested `while (num_entries)` and `while (num_optional)` loops, the decoder reads attacker-controlled `num_entries`, `length_entry`, `num_optional`, `value.ie_type`, and `value.ie_len` bytes via `DECODE_U8` without checking whether `decoded_size` has exceeded the available buffer length `len`. At line `225`, `decode_bstring()` is called with `len - decoded_size`: once `decoded_size > len`, the negative signed `int` value implicitly converts to a large unsigned length inside `decode_bstring()`, bypassing the remaining-buffer guard and triggering a `memcpy` heap-buffer-overflow read past the end of the NAS PDU allocation.

Additionally, line `235` contains a secondary logic defect: `contents_ = std::optional<std::vector<PayloadContainerEntry>>(contents_);` self-assigns `contents_` instead of storing the parsed `CONTENT_tmp` vector.

---

## Vulnerable Code (`src/common-src/nas/ies/PayloadContainer.cpp:203-236`)

```cpp
  // Multiple payloads
  uint8_t num_entries  = {};
  uint8_t num_optional = {};
  std::vector<PayloadContainerEntry> CONTENT_tmp;

  PayloadContainerEntry payloadcontainerentry = {};
  DECODE_U8(buf + decoded_size, num_entries, decoded_size);

  while (num_entries) {
    uint8_t length_entry = 0;
    DECODE_U8(buf + decoded_size, length_entry, decoded_size);
    uint8_t octet = 0;
    DECODE_U8(buf + decoded_size, octet, decoded_size);
    payloadcontainerentry.payloadContainerType = octet & 0x0f;
    num_optional                               = (octet & 0xf0) >> 4;

    IE_t value;
    while (num_optional) {
      DECODE_U8(buf + decoded_size, value.ie_type, decoded_size);
      DECODE_U8(buf + decoded_size, value.ie_len, decoded_size);

      decode_bstring(
          &value.ie_value, value.ie_len, (buf + decoded_size),
          len - decoded_size); // <-- len - decoded_size underflows when decoded_size > len
      decoded_size += value.ie_len;
      payloadcontainerentry.optionalIE.insert(
          payloadcontainerentry.optionalIE.end(), value);
      num_optional--;
    }
    CONTENT_tmp.insert(CONTENT_tmp.end(), payloadcontainerentry);
    num_entries--;
  }
  contents_ = std::optional<std::vector<PayloadContainerEntry>>(contents_);
```

---

## Observed Stack Trace Summary

Reproduced cleanly (`clean_replay_confirmed=True`) in an isolated local OAI-CN-5G testbed during automated stateful testing (`UL NAS Transport` at state `s3`):

```text
ERROR: AddressSanitizer: heap-buffer-overflow on address 0x60200029fd40
  #0 __interceptor_memcpy
  #1 blk2bstr (src/common-src/utils/bstr/bstrlib.c:306)
  #2 decode_bstring (src/common-src/nas/utils/TLVDecoder.c:25)
  #3 oai::nas::PayloadContainer::Decode(unsigned char const*, int, bool, unsigned char)
     src/common-src/nas/ies/PayloadContainer.cpp:225
```

---

## Recommended Fix

1. Validate remaining buffer bounds before every `DECODE_U8` and `decode_bstring` call in both loops, returning a decode error immediately if `decoded_size + needed > len`:

```cpp
if (decoded_size + 1 > len) return TLV_BUFFER_TOO_SHORT;
DECODE_U8(buf + decoded_size, num_entries, decoded_size);

while (num_entries) {
  if (decoded_size + 2 > len) return TLV_BUFFER_TOO_SHORT;
  ...
  while (num_optional) {
    if (decoded_size + 2 > len) return TLV_BUFFER_TOO_SHORT;
    DECODE_U8(buf + decoded_size, value.ie_type, decoded_size);
    DECODE_U8(buf + decoded_size, value.ie_len, decoded_size);
    if (decoded_size + value.ie_len > len) return TLV_BUFFER_TOO_SHORT;
    if (decode_bstring(&value.ie_value, value.ie_len, buf + decoded_size,
                       len - decoded_size) < 0) {
      return TLV_VALUE_DOESNT_MATCH;
    }
    decoded_size += value.ie_len;
    ...
  }
}
```

2. Fix line `235` to assign `CONTENT_tmp` instead of self-assigning `contents_`.
