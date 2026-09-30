"""Turn a CleanResult into a stored run row, so effectiveness can be charted over time."""
from yuma.cleaner import CleanResult
from yuma.store import Store


def record_clean(store: Store, result: CleanResult, *, workers: int, source: str, dry_run: bool,
                 quarantine_run: str | None = None, ts: float | None = None) -> None:
    fields = dict(
        source=source, target=result.target, dry_run=dry_run, duration_s=result.duration_s, workers=workers,
        scanned=result.scanned, files=result.deleted, bytes_freed=result.bytes_freed,
        bytes_expected=result.bytes_expected, locked=result.skipped_locked, locked_bytes=result.locked_bytes,
        errors=len(result.errors), skipped_age=result.skipped_age, skipped_links=result.skipped_links,
        skipped_excluded=result.skipped_excluded, quarantine_run=quarantine_run, locked_top=result.locked_top)
    if ts is not None:
        fields["ts"] = ts
    store.add_run(**fields)
