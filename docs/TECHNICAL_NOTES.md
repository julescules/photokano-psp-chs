# Technical Notes

## Main Lessons

PhotoKano PSP uses several text/UI ownership layers. A visible Japanese string can come from DATA1 resources, EBOOT/BOOT runtime strings, or image-baked UI. The final pass treated these independently.

This project is an AI-assisted Chinese localization. AI was used for translation drafting, batch consistency checks, terminology review, and residual-Japanese audits. Human review focused on terminology, fixed-slot constraints, rendered UI behavior, and user-tested corrections.

## DATA1 Pipeline

1. Start from clean `DATA1.ORIGINAL.DNS`.
2. Build a target list from translated and verified resources.
3. Rebuild DATA1.
4. Verify that all changed bytes are inside declared ranges.
5. Replace DATA1 in the ISO and verify that bytes outside the file extent do not change.

## Fixed Slot Text

Many strings are fixed-size CP932-compatible slots. The project used a translation ledger and slot encoder instead of free-length replacement. Short UI decisions such as `是` and `否` were preferred because they are stable in constrained slots.

## Runtime Text

Some confirmation prompts and system notices are not static button images. They require EBOOT/BOOT text auditing, byte-length checks, control-code preservation, and font-map compatibility.

## Font And Display Mapping

A patched binary may still contain Japanese-looking bytes because Chinese glyphs are displayed through remapped CP932 slots. Therefore completion must be checked through both semantic source ledgers and rendered/runtime QA.

## Image UI

Image atlas work should preserve backgrounds, decorations, alpha, palette/index mode, and geometry. If localized labels damage readability or cover icon art, keep the original art and finish the runtime text layer instead.

## Finalization

The final accepted build was packaged as a canonical release directory with ISO, SHA-256, manifest, selected screenshots, and small evidence files. Large test candidates, probes, and intermediate builds were cleaned after retaining a final evidence bundle.
