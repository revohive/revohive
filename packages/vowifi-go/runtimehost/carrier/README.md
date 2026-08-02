# Carrier profiles

Every PLMN starts from the same carrier-neutral SWu and IMS defaults. A preset is
only a set of proven differences; it is never a complete device or operator
template.

## Admission rule

1. Run the new carrier with no built-in preset.
2. Record a deterministic failure signature.
3. Change one candidate value in `config/carrier_overrides.yaml`.
4. Verify that the change fixes the failure and that reverting it reproduces the
   failure. Repeat the fixed arm when network conditions are noisy.
5. Promote only that value to `presets.yaml`, together with tests and the
   real-network evidence reference.

Binary-extracted values and values that merely appeared in a successful run are
investigation inputs, not evidence. Do not add PLMN conditionals outside this
package.

## Defaults and overrides

The common SWu profile uses the standard 3GPP ePDG and IMS domains, APN `ims`,
dual-stack CP requests, the common IKE/ESP proposal sets, minimal EAP-AKA
challenge behavior, and the negotiated/default eight-hour SA lifetime policy.

The common IMS profile is returned by `ims.DefaultSIPMessageConfig`. It uses one
hour registration, standard WLAN Contact parameters, the common IMS service
identifiers and Security-Client offers, authenticated-phase PANI, registrar
routing, and strict matching of Security-Server against the advertised client
offers.

Runtime experiments use this shape:

```yaml
carrier_overrides:
  "001/001":
    ip_stack: ipv4
```

Override decoding is strict: unknown fields, mismatched PLMN keys, duplicate
presets, and the wrong root shape are errors. Values are presence-aware, so
`false`, `0`, and `[]` can explicitly undo an earlier built-in difference.
Preset `id` is diagnostic metadata only and cannot select hidden defaults.
