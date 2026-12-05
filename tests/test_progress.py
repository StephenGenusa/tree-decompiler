"""Tests for ETA estimation (two-term startup + byte-rate + LPT makespan) and progress UI."""
import io
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import progress  # noqa: E402


def test_format_helpers():
    assert progress.format_duration(0) == '0s'
    assert progress.format_duration(45) == '45s'
    assert progress.format_duration(125) == '2m05s'
    assert progress.format_duration(3725) == '1h02m'

    assert progress.format_bytes(512) == '512 B'
    assert progress.format_bytes(1536) == '1.5 KB'
    assert progress.format_bytes(2 * 1024 * 1024) == '2.0 MB'
    assert progress.format_bytes(3 * 1024 * 1024 * 1024) == '3.00 GB'


def test_lpt_makespan_respects_single_giant_outlier():
    # 1 giant 40 MB binary + 10 tiny 20 KB binaries across 5 workers:
    # The single 40 MB binary dominates the makespan (cannot be split across 5 workers).
    sizes = [40 * 1024 * 1024] + [20 * 1024] * 10
    lo, hi = progress.estimate_initial_ghidra_range(sizes, jobs=5)
    # Single 40 MB binary alone takes at least ~4s + 40 * 6s = 244s (low) and ~10s + 40 * 25s = 1010s (high)
    assert lo >= 200
    assert hi > lo
    assert hi >= 900


def test_initial_range_empty_queue():
    assert progress.estimate_initial_ghidra_range([], jobs=4) == (0.0, 0.0)


def test_eta_model_calibrates_for_largest_first_workload():
    # Suppose true machine cost is ~5s startup + 20s/MB.
    # Largest-first: first 2 finished binaries are 10 MB (205s) and 5 MB (105s).
    # Remaining queue: 20 tiny 100 KB binaries (each ~7s) across 4 workers -> ~35s remaining!
    # A naive file-count ETA would predict (310/2)*20 / 4 = 775s (way too high!).
    model = progress.EtaModel(jobs=4)
    assert model.estimate_remaining([], []) is None  # calibrating when 0 done

    model.record(10 * 1024 * 1024, 205.0)
    assert model.estimate_remaining([100 * 1024] * 20, []) is None  # still calibrating (<2 samples)

    model.record(5 * 1024 * 1024, 105.0)
    eta = model.estimate_remaining(
        remaining_sizes=[100 * 1024] * 20,
        active_jobs=[],
    )
    assert eta is not None
    # True remaining wall time across 4 workers is ~35s; should be well under 120s (not 775s!)
    assert 15.0 <= eta <= 120.0


def test_eta_model_subtracts_active_elapsed_time():
    model = progress.EtaModel(jobs=2)
    model.record(2 * 1024 * 1024, 45.0)
    model.record(4 * 1024 * 1024, 85.0)
    # One active 4 MB job already ran for 70s (est ~85s -> ~15s left), no queued jobs
    eta_late = model.estimate_remaining(remaining_sizes=[], active_jobs=[(4 * 1024 * 1024, 70.0)])
    eta_fresh = model.estimate_remaining(remaining_sizes=[], active_jobs=[(4 * 1024 * 1024, 0.0)])
    assert eta_late is not None and eta_fresh is not None
    assert eta_late < eta_fresh
    assert eta_late <= 30.0


def test_progress_ui_tty_and_non_tty_rendering():
    # Non-TTY mode must NEVER emit ANSI escape codes or carriage returns
    buf_plain = io.StringIO()
    ui_plain = progress.ProgressUI(stream=buf_plain, is_tty=False, width=100)
    ui_plain.update_bar('Ghidra', done=1, total=5, ok=1, fail=0, done_bytes=1024 * 1024, total_bytes=4 * 1024 * 1024, elapsed=10.0, eta=30.0)
    ui_plain.log_line('  ✓ foo.elf (1.0 MB) — 10 fns in 10s')
    ui_plain.finish()
    out_plain = buf_plain.getvalue()
    assert '\x1b[' not in out_plain
    assert '\r' not in out_plain
    assert '✓ foo.elf' in out_plain

    # TTY mode emits pinned bar + active worker line and truncates long lines to width
    buf_tty = io.StringIO()
    ui_tty = progress.ProgressUI(stream=buf_tty, is_tty=True, width=70)
    ui_tty.update_bar(
        'Ghidra',
        done=2,
        total=10,
        ok=2,
        fail=0,
        done_bytes=5 * 1024 * 1024,
        total_bytes=10 * 1024 * 1024,
        elapsed=60.0,
        eta=45.0,
        active=[('very_long_binary_name_one.so', 42.0), ('very_long_binary_name_two.dll', 15.0)],
    )
    ui_tty.log_line('  ✓ done.elf (1.0 MB) — 5 fns in 3s')
    ui_tty.finish()
    out_tty = buf_tty.getvalue()
    assert 'Ghidra [' in out_tty
    assert 'Active (2):' in out_tty
    assert '✓ done.elf' in out_tty
