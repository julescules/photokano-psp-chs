# Cleanup Policy

## Keep

- Original legally held source package.
- Clean original DATA files used as rebuild inputs.
- Final ISO and SHA-256.
- Final manifest and validation reports.
- Final DATA1 candidate and verify JSON in the private workspace.
- Source tools and translation master ledgers.
- Operation logs.

## Delete After Final Validation

- Old failed/test ISO candidates.
- Old DATA1 candidates superseded by the final candidate.
- Probe directories, preview screenshots, crop/debug images.
- Regenerated compressed entry folders.
- Python `__pycache__` folders.
- Replay/checkpoint TSVs superseded by named final master files.

## Move Instead Of Delete

One-off helper scripts may contain translation context. Move them into an ignored `legacy_loose_scripts_*` folder unless they are clearly empty or duplicated.

## Log Requirements

Every cleanup should write an operation log with:

- date and root path;
- deletion plan path;
- deleted count and bytes;
- before/after free space;
- preserved original/final artifacts;
- any files moved rather than deleted;
- remaining large directories intentionally kept.
