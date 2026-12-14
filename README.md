# nas-ransom-triage

Read-only Python script (standard library only) that scans a mounted NAS share after a suspected ransomware attack. It estimates how many files look encrypted, gives the modification-time window of the damage and flags ransom note file names. It never writes, renames or deletes anything.

```
python3 nas_ransom_triage.py /mnt/nas_share
```

The time window tells you which snapshot to restore: take the last one made before the first suspect date.

## Limits

- Entropy on the first 4 KiB only. Partial encryption deeper in a file is missed.
- Compressed formats without a known signature can be false positives.
- A hint, not a verdict. Do not run it from the NAS itself, mount the share read-only from another machine.

## Tests

`python3 -c "import test_triage as x; x.test_detects_encrypted_and_skips_normal(); x.test_clean_dir()"` passes on synthetic files (random bytes as encrypted data).

## What to do next

Step-by-step recovery for Synology and QNAP (snapshots, Hyper Backup, what to do without a backup): [Synology and QNAP NAS ransomware recovery guide](https://www.save-my-disk.com/en/blog/ransomware-nas-synology-qnap-attack)

MIT licence.
