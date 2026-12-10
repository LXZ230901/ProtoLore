# [Bug / Security] NULL Pointer Dereference in `amf_n1::uplink_nas_msg_handle` via `complete_common_procedure(*nc)` Causes AMF Crash

**Component:** `oai-cn5g-amf`
**Affected Version:** `v2.2.0-72` (observed in local testbed build)
**Affected Files & Lines:**
- `src/amf-app/nas_procedure_manager.cpp:47` (`nas_procedure_manager::complete_common_procedure(nas_context&) const`)
- `src/amf-app/amf_n1.cpp:687, 698, 710, 720, 737, 748` (`amf_application::amf_n1::uplink_nas_msg_handle`)

**CWE:** CWE-476 (NULL Pointer Dereference)
**Impact:** Unauthenticated / Pre-authentication Denial of Service (AMF process termination via `SIGSEGV`, affecting both Debug/ASan and Release builds)

---

## Summary

In `amf_application::amf_n1::uplink_nas_msg_handle()`, several 5GMM uplink NAS message handlers execute an error-handling path that unconditionally dereferences `nc` (`std::shared_ptr<nas_context>`) when calling `nas_procedure_manager_.complete_common_procedure(*nc)`.

When an uplink NAS message arrives for a UE that does not yet have an initialized `nas_context` (`nc == nullptr`), the corresponding `*_handle()` function detects the missing context and returns `false`. The caller then enters the error branch and dereferences `*nc` without checking `if (nc != nullptr)`, resulting in an immediate `SIGSEGV` at offset `0x39` (`nc.procedure_ctx.common_procedure`) and terminating the `oai_amf` process.

---

## Affected Code Paths

In `src/amf-app/amf_n1.cpp`, all six message branches below share the same missing null-check pattern on their error path:

1. `kAuthenticationResponse` (`amf_n1.cpp:687`)
2. `kAuthenticationFailure` (`amf_n1.cpp:698`)
3. `kSecurityModeComplete` (`amf_n1.cpp:710`)
4. `kSecurityModeReject` (`amf_n1.cpp:720`)
5. `kDeregistrationRequestUeOriginating` (`amf_n1.cpp:737`)
6. `kIdentityResponse` (`amf_n1.cpp:748`)

Example excerpt (`amf_n1.cpp:681-689`):

```cpp
case kAuthenticationResponse: {
  if (!authentication_response_handle(
          ran_ue_ngap_id, amf_ue_ngap_id, plain_msg, security_header_type,
          cause)) {
    send_authentication_reject_msg(ran_ue_ngap_id, amf_ue_ngap_id, cause);
    nas_procedure_manager_.complete_common_procedure(*nc); // nc can be nullptr
  }
  break;
}
```

Crash location (`src/amf-app/nas_procedure_manager.cpp:45-50`):

```cpp
nas_procedure_type_e nas_procedure_manager::complete_common_procedure(
    nas_context& nc) const {
  const nas_procedure_type_e prev   = nc.procedure_ctx.common_procedure; // SEGV at 0x39 when &nc == nullptr
  nc.procedure_ctx.common_procedure = nas_procedure_type_e::NONE;
  return prev;
}
```

---

## Observed Stack Trace Summary

Observed repeatedly during automated black-box stateful protocol testing in an isolated local testbed across multiple message types (`AuthenticationResponse`, `DeregistrationRequest`, `IdentityResponse`):

```text
ERROR: AddressSanitizer: SEGV on unknown address 0x000000000039
  #0 nas_procedure_manager::complete_common_procedure(nas_context&) const
     src/amf-app/nas_procedure_manager.cpp:47
  #1 amf_application::amf_n1::uplink_nas_msg_handle(...)
     src/amf-app/amf_n1.cpp:687   (also observed at :737 and :747)
  #2 amf_application::amf_n1::handle_itti_message(itti_uplink_nas_data_ind&)
     src/amf-app/amf_n1.cpp:556
  #3 amf_n1_task(void*)
     src/amf-app/amf_n1.cpp:89
```

---

## Recommended Fix

Guard every dereference of `nc` in `uplink_nas_msg_handle()` (or accept `const std::shared_ptr<nas_context>&` / nullable pointer inside `nas_procedure_manager::complete_common_procedure`) before accessing `nc->procedure_ctx`:

```cpp
if (nc) {
  nas_procedure_manager_.complete_common_procedure(*nc);
}
```

Applying this null-check across all six branches (`amf_n1.cpp:687, 698, 710, 720, 737, 748`) prevents the crash while preserving normal rejection signaling (`send_authentication_reject_msg`, etc.) when no UE NAS context exists.
