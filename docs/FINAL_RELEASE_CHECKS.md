# Final Release Checks

## Final Package

- Final ISO name: `PhotoKano_FULL_FINAL_CHS_20260702.iso`
- Final ISO SHA-256: `965ECD955938621C8C5CB7870BE3916198B3A6F7901D20EB91DC6FB36EFB4D2D`
- Original ISO SHA-256: `535DF0446168F3B2A11C0DC0309AA030719E9AEE34E7C3C9CA58FC79AC82F075`
- Final DATA1 SHA-256: `C6AB54705B3D840280037825EC11DE56E0FEC8016D71E737BA1A7FFBD3AD3B9F`

## Static Validation

- DATA1 rebuild source: clean `DATA1.ORIGINAL.DNS`.
- DATA1 validation: `PASS_COMBINED_DATA1_STATIC`.
- DATA1 changed bytes outside declared ranges: `0`.
- ISO validation: `PASS_ISO_FILE_REPLACEMENT`.
- ISO changed bytes outside declared replacement extent: `0`.

## Text Validation

- Residual Japanese audit: `PASS_BM_FINAL_TEXT_RESIDUAL_AUDIT`.
- Contextual nickname audit: `PASS_BM_DARLING_DATCHAN_CONTEXT_AUDIT`.
- `ダーリン` remains `达令` when the source actually says darling.
- `だっつん / だっつ～ん` remains `达仔`.
- PARAM.SFO title audit: `PASS_BM_ISO_SYSTEM_AUDIT`.

## User-Tested Focus Points

- Settings left buttons, especially `系统` alignment.
- Name/personality confirmation dialogs and `是 / 否` cleanup.
- Runtime story text residual Japanese pass.
- Photo interaction image labels reverted/kept original where localized image text harmed readability.
- Photo mode no longer stalls at install-data notice in the tested build.
