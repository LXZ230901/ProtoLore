# [Bug / Security] Pre-Auth Infinite Loop & Log-Flooding DoS in `_5gsMobileIdentity::Decode` (`default: return 0`)

**Component:** `oai-cn5g-amf`
**Affected Version:** `v2.2.0-72` (observed in local testbed build)
**Affected Files & Lines:**
- `src/common-src/nas/ies/_5gsMobileIdentity.cpp:111-114` (`_5gsMobileIdentity::Decode`)
- Callers in optional-IE decode loops:
  - `src/common-src/nas/5gmm-msgs/RegistrationRequest.cpp:993-1003` (`kIei5gGuti` / `ie_additional_guti_`, IEI `0x77`) — **pre-authentication**
  - `src/common-src/nas/5gmm-msgs/SecurityModeComplete.cpp:153-175` (`ie_imeisv_` / `ie_non_imeisvpei_`)

**CWE:** CWE-835 (Loop with Unreachable Exit Condition / Infinite Loop)
**Impact:** Unauthenticated / Pre-authentication Denial of Service — 100% single-core CPU exhaustion, permanent AMF NAS worker freeze (affecting all UEs in both Debug/ASan and Release builds), and rapid disk exhaustion via unbounded debug log flooding (~330 MB/min; observed 19 GB written to `amf.log` in ~57 minutes).

---

## Summary

In `_5gsMobileIdentity::Decode()`, the `switch (octet & 0x07)` block handling the 3-bit *Type of Identity* field returns `0` in its `default:` branch instead of `KEncodeDecodeError` (`-1`):

```cpp
// src/common-src/nas/ies/_5gsMobileIdentity.cpp:89-115
switch (octet & 0x07) {
  case kSuci: { ... } break;
  case k5gGuti: { ... } break;
  case k5gSTmsi: { ... } break;
  // TODO: IMEI
  case kImeisv: { ... } break;
  // TODO: MAC Address
  default: {
    // TODO:
    return 0;  // <-- BUG: does not return KEncodeDecodeError (-1)
  }
}
```

When `_5gsMobileIdentity::Decode()` is invoked from an optional-IE `while (decoded_size < len)` loop (such as `RegistrationRequest::Decode()` for `kIei5gGuti` / `0x77` at lines 993–1003), the caller checks only `== KEncodeDecodeError` (`-1`). Because `0 != -1`, the caller treats decoding as successful, adds `0` to `decoded_size`, and re-reads the exact same IEI byte (`0x77`) on every iteration forever.

---

## Observed Failure Evidence

- Discovered during black-box testing (`live_oai_12h_v5_hunt`, Round 321) when a `RegistrationRequest` containing optional IE `Additional 5G-GUTI` (IEI `0x77`) carried an unsupported Type of Identity value (`octet & 0x07 == 0`; any unsupported value `0`, `3`, `6`, `7` triggers the same `default:` branch).
- `oai_amf` NAS worker thread entered a permanent 100% CPU loop (`Rsl` state), repeating indefinitely in `amf.log`:
  ```text
  [nas] [debug] Decoding IEI 0x77
  [nas] [debug] Decoding 5GSMobilityIdentity
  [nas] [debug] Decoded 5GSMobilityIdentity IE length 6
  [nas] [debug] Next IEI 0x77
  [nas] [debug] IEI 0x77
  ```
- All subsequent UE registrations and NAS messages timed out until `oai_amf` was forcefully terminated; `amf.log` grew to 19 GB in ~57 minutes.

---

## Suggested Defensive Fix

1. **Return `KEncodeDecodeError` on unsupported identity types** in `src/common-src/nas/ies/_5gsMobileIdentity.cpp:111-114`:
   ```cpp
   default: {
     oai::logger::logger_common::nas().warn(
         "Unsupported 5GS Mobile Identity type: 0x%x", octet & 0x07);
     return KEncodeDecodeError;
   }
   ```
2. **Defense-in-depth loop progress guard** in `NasHelper::Decode` / optional-IE `while` loops (`RegistrationRequest.cpp`, `SecurityModeComplete.cpp`, etc.): reject any IE decoder call that returns `<= 0` (`decoded_ie_size <= 0`) rather than only `== KEncodeDecodeError`, guaranteeing strict forward progress on every iteration.
