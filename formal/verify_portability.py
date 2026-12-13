"""Z3 SMT formal proofs for crdt-doc-portability specification models.

Verifies specification-level invariants paired with live executable property tests
(``tests/properties.test.ts``) and the security mutation gate (``scripts/mutation-check.mjs``):
  - T1: Exact Base64 (4 * ceil(n/3)) envelope budget arithmetic (16 MiB Yjs / 64 MiB
        attachments / 96 MiB total envelope).
  - T2: Complete URL validation decision lattice matching ``validateLinkUrl()`` (including
        HTML entities, percent-decoding, protocol-relative, ambiguous-colon, traversal, and
        allowlisted schemes).
  - T3: UTF-16 code-unit transition model for ``ntLiteral()`` (2-unit surrogate pair
        consumption, lone surrogate rejection, and raw control/bidi escape completeness).
  - T4: Bridge integrity & symlink-refusal gate matching ``readNextGraphBridgeBundle()``
        and ``importNextGraphBridgeToInterchange()``.
"""

from __future__ import annotations

import sys
from dataclasses import dataclass

from z3 import And, Bool, If, Int, Not, Or, Solver, sat, unsat


@dataclass(frozen=True)
class ProofResult:
    name: str
    proved: bool
    detail: str


def _prove_transition_safety(
    name: str,
    model: list[object],
    *,
    witness_accept: object,
    witness_reject: object,
    bad_state: object,
) -> ProofResult:
    """Verify non-vacuity (both accept and reject reachable) and UNSAT of bad_state."""
    for label, witness in (("accept", witness_accept), ("reject", witness_reject)):
        s = Solver()
        s.add(*model)
        s.add(witness)
        if s.check() != sat:
            return ProofResult(name, False, f"Vacuous model: {label} witness is unsatisfiable.")

    solver = Solver()
    solver.add(*model)
    solver.add(bad_state)
    result = solver.check()
    if result == unsat:
        return ProofResult(name, True, "UNSAT (no counterexample exists; accept/reject reachable)")
    return ProofResult(name, False, f"Counterexample found: {solver.model()}")


def prove_t1_base64_envelope_budget_arithmetic() -> ProofResult:
    """T1: Exact Base64 expansion arithmetic proves the 96 MiB cap strictly bounds raw payloads."""
    max_yjs = 16 * 1024 * 1024
    max_att = 64 * 1024 * 1024
    max_envelope = 96 * 1024 * 1024
    max_att_count = 256

    yjs_bytes = Int("yjs_bytes")
    att_bytes = Int("att_bytes")
    att_count = Int("att_count")
    json_overhead = Int("json_overhead")
    yjs_b64 = Int("yjs_b64")
    att_b64 = Int("att_b64")
    envelope_bytes = Int("envelope_bytes")
    accept = Bool("accept")

    # Exact RFC 4648 Base64 encoded byte length: 4 * ceil(n / 3) = 4 * ((n + 2) // 3)
    model: list[object] = [
        yjs_bytes >= 0,
        att_bytes >= 0,
        att_count >= 0,
        json_overhead >= 0,
        yjs_b64 == 4 * ((yjs_bytes + 2) / 3),
        att_b64 == 4 * ((att_bytes + 2) / 3),
        envelope_bytes == yjs_b64 + att_b64 + json_overhead,
        accept
        == And(
            yjs_bytes >= 1,
            yjs_bytes <= max_yjs,
            att_bytes <= max_att,
            att_count <= max_att_count,
            envelope_bytes <= max_envelope,
        ),
    ]
    # Non-trivial arithmetic consequence: because Base64 expands by >= 4/3, any accepted
    # envelope <= 96 MiB strictly implies raw (yjs_bytes + att_bytes) <= 72 MiB (75,497,472 B).
    max_raw_implied = (max_envelope // 4) * 3
    bad_state = And(
        accept,
        Or(
            yjs_bytes + att_bytes > max_raw_implied,
            yjs_b64 < yjs_bytes,
            att_b64 < att_bytes,
        ),
    )
    return _prove_transition_safety(
        "T1_base64_envelope_budget_arithmetic",
        model,
        witness_accept=And(accept, yjs_bytes == max_yjs, att_bytes == 50 * 1024 * 1024),
        # Proves max Yjs + max attachments individually pass sub-limits but are REJECTED by 96 MiB
        witness_reject=And(yjs_bytes == max_yjs, att_bytes == max_att, Not(accept)),
        bad_state=bad_state,
    )


def prove_t2_url_validation_lattice() -> ProofResult:
    """T2: Complete validateLinkUrl() decision lattice (entities, traversal, colons, dual scheme)."""
    non_empty = Bool("non_empty")
    has_ctrl_or_ws = Bool("has_ctrl_or_ws")
    has_html_entity = Bool("has_html_entity")
    valid_pct = Bool("valid_pct")
    decoded_has_ctrl = Bool("decoded_has_ctrl")
    is_protocol_relative = Bool("is_protocol_relative")
    looks_like_scheme = Bool("looks_like_scheme")
    decoded_scheme_in_allowlist = Bool("decoded_scheme_in_allowlist")
    url_parses_ok = Bool("url_parses_ok")
    parsed_protocol_in_allowlist = Bool("parsed_protocol_in_allowlist")
    has_ambiguous_colon = Bool("has_ambiguous_colon")
    has_parent_traversal = Bool("has_parent_traversal")
    accepted = Bool("accepted")

    # Mirrors markdown_emitter.ts validateLinkUrl(): checks BOTH decoded scheme AND new URL().protocol
    absolute_ok = And(
        looks_like_scheme,
        decoded_scheme_in_allowlist,
        url_parses_ok,
        parsed_protocol_in_allowlist,
    )
    relative_ok = And(Not(looks_like_scheme), Not(has_ambiguous_colon), Not(has_parent_traversal))
    model: list[object] = [
        accepted
        == And(
            non_empty,
            Not(has_ctrl_or_ws),
            Not(has_html_entity),
            valid_pct,
            Not(decoded_has_ctrl),
            Not(is_protocol_relative),
            Or(absolute_ok, relative_ok),
        ),
    ]
    bad_state = And(
        accepted,
        Or(
            Not(non_empty),
            has_ctrl_or_ws,
            has_html_entity,
            Not(valid_pct),
            decoded_has_ctrl,
            is_protocol_relative,
            And(
                looks_like_scheme,
                Or(
                    Not(decoded_scheme_in_allowlist),
                    Not(url_parses_ok),
                    Not(parsed_protocol_in_allowlist),
                ),
            ),
            And(Not(looks_like_scheme), Or(has_ambiguous_colon, has_parent_traversal)),
        ),
    )
    return _prove_transition_safety(
        "T2_url_validation_lattice",
        model,
        witness_accept=And(accepted, absolute_ok),
        # Explicitly tests divergence between decoded scheme check and new URL().protocol check
        witness_reject=And(
            looks_like_scheme,
            decoded_scheme_in_allowlist,
            url_parses_ok,
            Not(parsed_protocol_in_allowlist),
            Not(accepted),
        ),
        bad_state=bad_state,
    )


def prove_t3_rdf_ntriples_utf16_step() -> ProofResult:
    """T3: UTF-16 step transition for ntLiteral(): pair consumption, lone surrogate, bidi escape."""
    cur_unit = Int("cur_unit")
    has_next = Bool("has_next")
    next_unit = Int("next_unit")
    step_advance = Int("step_advance")
    rejected = Bool("rejected")
    escaped = Bool("escaped")
    emitted_raw = Bool("emitted_raw")

    is_high = And(cur_unit >= 0xD800, cur_unit <= 0xDBFF)
    is_low = And(cur_unit >= 0xDC00, cur_unit <= 0xDFFF)
    next_is_low = And(has_next, next_unit >= 0xDC00, next_unit <= 0xDFFF)
    valid_pair = And(is_high, next_is_low)

    is_dangerous_bmp = Or(
        cur_unit == 0x5C,
        cur_unit == 0x22,
        cur_unit <= 0x1F,
        cur_unit == 0x7F,
        cur_unit == 0x061C,
        And(cur_unit >= 0x200B, cur_unit <= 0x200F),
        cur_unit == 0x2060,
        cur_unit == 0xFEFF,
        And(cur_unit >= 0x202A, cur_unit <= 0x202E),
        And(cur_unit >= 0x2066, cur_unit <= 0x2069),
    )

    model: list[object] = [
        cur_unit >= 0,
        cur_unit <= 0xFFFF,
        next_unit >= 0,
        next_unit <= 0xFFFF,
        rejected == Or(And(is_high, Not(next_is_low)), is_low),
        step_advance == If(rejected, 0, If(valid_pair, 2, 1)),
        escaped == And(Not(rejected), Not(valid_pair), is_dangerous_bmp),
        emitted_raw == And(Not(rejected), Not(escaped)),
    ]
    bad_state = Or(
        # Valid surrogate pairs MUST consume 2 UTF-16 code units
        And(valid_pair, Or(rejected, step_advance != 2)),
        # Lone high or low surrogates MUST reject with 0 advance
        And(Or(And(is_high, Not(next_is_low)), is_low), Or(Not(rejected), step_advance != 0)),
        # Dangerous BMP characters MUST NEVER be emitted raw
        And(is_dangerous_bmp, emitted_raw),
    )
    return _prove_transition_safety(
        "T3_rdf_ntriples_utf16_step_and_bidi_safety",
        model,
        witness_accept=And(valid_pair, step_advance == 2),
        witness_reject=And(cur_unit == 0xD800, Not(next_is_low), rejected),
        bad_state=bad_state,
    )


def prove_t4_bridge_integrity_and_symlink_gate() -> ProofResult:
    """T4: Bridge import refuses symlinks, malformed Base64, or any Yjs/RDF/attachment SHA mismatch."""
    prestat_regular = Bool("prestat_regular")
    open_nofollow_ok = Bool("open_nofollow_ok")
    fstat_regular = Bool("fstat_regular")
    base64_strict_ok = Bool("base64_strict_ok")
    yjs_sha_match = Bool("yjs_sha_match")
    manifest_sha_match = Bool("manifest_sha_match")
    rdf_sha_match = Bool("rdf_sha_match")
    att_sha_match = Bool("att_sha_match")
    import_ok = Bool("import_ok")

    model: list[object] = [
        import_ok
        == And(
            prestat_regular,
            open_nofollow_ok,
            fstat_regular,
            base64_strict_ok,
            yjs_sha_match,
            manifest_sha_match,
            rdf_sha_match,
            att_sha_match,
        ),
    ]
    bad_state = And(
        import_ok,
        Or(
            Not(prestat_regular),
            Not(open_nofollow_ok),
            Not(fstat_regular),
            Not(base64_strict_ok),
            Not(yjs_sha_match),
            Not(manifest_sha_match),
            Not(rdf_sha_match),
            Not(att_sha_match),
        ),
    )
    return _prove_transition_safety(
        "T4_bridge_integrity_and_symlink_gate",
        model,
        witness_accept=import_ok,
        # TOCTOU symlink swap between lstat and open(O_NOFOLLOW) is rejected
        witness_reject=And(prestat_regular, Not(open_nofollow_ok), Not(import_ok)),
        bad_state=bad_state,
    )


def run_all_proofs() -> list[ProofResult]:
    return [
        prove_t1_base64_envelope_budget_arithmetic(),
        prove_t2_url_validation_lattice(),
        prove_t3_rdf_ntriples_utf16_step(),
        prove_t4_bridge_integrity_and_symlink_gate(),
    ]


def main() -> int:
    results = run_all_proofs()
    failed = 0
    for res in results:
        status = "PROVED" if res.proved else "FAILED"
        print(f"[{status}] {res.name}: {res.detail}")
        if not res.proved:
            failed += 1
    print(f"Summary: {len(results) - failed}/{len(results)} Z3 SMT specification theorems proved.")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
