#!/usr/bin/env python3
"""Progress bar UI (stdlib-only TTY + clean non-TTY fallback) and two-term LPT ETA estimator."""
import heapq
import shutil
import sys

MB = 1024.0 * 1024.0


def format_duration(seconds):
    """Format seconds into a compact human-readable duration (e.g. 45s, 2m05s, 1h02m)."""
    sec = max(0, int(round(seconds)))
    if sec < 60:
        return f'{sec}s'
    mins, rem_s = divmod(sec, 60)
    if mins < 60:
        return f'{mins}m{rem_s:02d}s'
    hrs, rem_m = divmod(mins, 60)
    return f'{hrs}h{rem_m:02d}m'


def format_bytes(num_bytes):
    """Format byte counts into human-readable units."""
    n = max(0, int(num_bytes))
    if n < 1024:
        return f'{n} B'
    if n < 1024 * 1024:
        return f'{n / 1024.0:.1f} KB'
    if n < 1024 * 1024 * 1024:
        return f'{n / (1024.0 * 1024.0):.1f} MB'
    return f'{n / (1024.0 * 1024.0 * 1024.0):.2f} GB'


def simulate_makespan(durations, jobs, initial_worker_loads=()):
    """Greedy LPT makespan simulation across `jobs` parallel workers."""
    n_workers = max(1, int(jobs))
    heap = [max(0.0, float(x)) for x in initial_worker_loads]
    while len(heap) < n_workers:
        heap.append(0.0)
    heapq.heapify(heap)
    for dur in sorted((max(0.0, float(d)) for d in durations), reverse=True):
        load = heapq.heappop(heap)
        heapq.heappush(heap, load + dur)
    return max(heap) if heap else 0.0


def estimate_initial_ghidra_range(sizes, jobs):
    """Pre-analysis coarse Ghidra runtime range (lo_sec, hi_sec) using startup + byte-rate priors."""
    if not sizes:
        return (0.0, 0.0)
    lo_durs = [4.0 + 6.0 * (s / MB) for s in sizes]
    hi_durs = [10.0 + 25.0 * (s / MB) for s in sizes]
    return (
        simulate_makespan(lo_durs, jobs),
        simulate_makespan(hi_durs, jobs),
    )


def estimate_initial_fast_seconds(counts_by_kind):
    """Rough pre-analysis runtime estimate in seconds for fast non-Ghidra backends."""
    priors = {
        'managed': 1.5,
        'mixed': 1.5,
        'jvm': 2.5,
        'android': 4.0,
        'wasm': 0.3,
        'pyc': 0.2,
        'lua': 0.2,
        'asar': 0.3,
        'macho_fat': 0.2,
        'archive': 0.2,
    }
    return sum(priors.get(k, 0.5) * c for k, c in counts_by_kind.items())


class EtaModel:
    """Two-term Ghidra ETA model: T(size) = startup_sec + rate_sec_per_mb * size_mb.

    Accounts for largest-first scheduling via LPT makespan simulation and subtracts
    already-elapsed time from currently active workers.
    """

    def __init__(self, jobs=1):
        self.jobs = max(1, int(jobs))
        self.samples = []  # list of (size_mb, duration_sec)

    def record(self, size_bytes, duration_sec):
        self.samples.append((max(0.0, size_bytes) / MB, max(0.1, float(duration_sec))))

    def _fit(self):
        n = len(self.samples)
        if n < 2:
            return None
        # Focus on the most recent 64 samples so estimates stay responsive
        recent = self.samples[-64:]
        n = len(recent)
        xs = [p[0] for p in recent]
        ys = [p[1] for p in recent]
        mean_x = sum(xs) / n
        mean_y = sum(ys) / n
        var_x = sum((x - mean_x) ** 2 for x in xs)

        if var_x > 1e-4:
            cov = sum((x - mean_x) * (y - mean_y) for x, y in zip(xs, ys))
            slope = cov / var_x
            intercept = mean_y - slope * mean_x
            if 0.5 <= slope <= 300.0 and 0.5 <= intercept <= 25.0:
                return (intercept, slope)
            intercept = min(20.0, max(1.0, intercept))
            slope = (sum(ys) - n * intercept) / max(sum(xs), 0.01)
            slope = min(300.0, max(0.5, slope))
            return (intercept, slope)

        intercept = min(6.0, max(0.5, mean_y * 0.4))
        slope = (mean_y - intercept) / max(mean_x, 0.01)
        slope = min(300.0, max(0.5, slope))
        return (intercept, slope)

    def predict_one(self, size_bytes):
        params = self._fit()
        if params is None:
            return None
        startup, rate = params
        return startup + rate * (max(0.0, size_bytes) / MB)

    def estimate_remaining(self, remaining_sizes, active_jobs):
        """Return estimated remaining wall-clock seconds, or None while calibrating."""
        params = self._fit()
        if params is None:
            return None
        startup, rate = params
        active_loads = [
            max(1.5, (startup + rate * (max(0.0, sz) / MB)) - max(0.0, elapsed))
            for sz, elapsed in active_jobs
        ]
        queued_durs = [startup + rate * (max(0.0, sz) / MB) for sz in remaining_sizes]
        if not active_loads and not queued_durs:
            return 0.0
        return simulate_makespan(queued_durs, self.jobs, initial_worker_loads=active_loads)


def _truncate(text, width):
    if width <= 4:
        return text[:max(1, width)]
    if len(text) <= width:
        return text
    return text[:width - 1] + '…'


def _render_bar_blocks(fraction, bar_width=20):
    frac = min(1.0, max(0.0, float(fraction)))
    filled = int(round(frac * bar_width))
    return '█' * filled + '░' * (bar_width - filled)


class ProgressUI:
    """Pinned TTY progress bar + active-workers display, degrading cleanly when not a TTY."""

    def __init__(self, stream=None, is_tty=None, width=None):
        self.stream = sys.stderr if stream is None else stream
        if is_tty is None:
            self.is_tty = bool(getattr(self.stream, 'isatty', lambda: False)())
        else:
            self.is_tty = bool(is_tty)
        self._fixed_width = width
        self._pinned = []

    def _width(self):
        if self._fixed_width is not None:
            return self._fixed_width
        return shutil.get_terminal_size((100, 24)).columns

    def _clear_pinned(self):
        if not self.is_tty or not self._pinned:
            return
        n = len(self._pinned)
        if n > 1:
            self.stream.write(f'\x1b[{n - 1}A')
        self.stream.write('\r\x1b[J')
        self.stream.flush()

    def _draw_pinned(self, lines):
        if not self.is_tty:
            return
        w = max(20, self._width() - 1)
        clipped = [_truncate(line, w) for line in lines]
        self._clear_pinned()
        self._pinned = clipped
        if clipped:
            self.stream.write('\n'.join(clipped))
            self.stream.flush()

    def update_scan(self, files_seen, binaries_found, elapsed):
        if not self.is_tty:
            return
        spin = '|/-\\'[int(elapsed * 4) % 4]
        line = f'{spin} Scanning... {files_seen:,} files inspected, {binaries_found:,} binaries found ({format_duration(elapsed)})'
        self._draw_pinned([line])

    def update_bar(
        self,
        label,
        done,
        total,
        ok=0,
        fail=0,
        done_bytes=None,
        total_bytes=None,
        elapsed=0.0,
        eta=None,
        eta_label=None,
        current_item=None,
        active=None,
    ):
        if not self.is_tty:
            return
        if total_bytes and total_bytes > 0 and done_bytes is not None:
            frac = done_bytes / total_bytes
            pct = min(100.0, max(0.0, frac * 100.0))
            metric = f'{done}/{total} files | {format_bytes(done_bytes)}/{format_bytes(total_bytes)} ({pct:.0f}%)'
        else:
            frac = (done / total) if total > 0 else 1.0
            pct = min(100.0, max(0.0, frac * 100.0))
            metric = f'{done}/{total} ({pct:.0f}%)'

        if eta_label is not None:
            eta_str = eta_label
        elif eta is None:
            eta_str = 'ETA calibrating…'
        else:
            eta_str = f'ETA ~{format_duration(eta)}'

        bar = _render_bar_blocks(frac, bar_width=18)
        line1 = f'{label} [{bar}] {metric} | {format_duration(elapsed)} | {eta_str} | ok:{ok} fail:{fail}'
        if current_item:
            line1 += f' | {current_item}'

        lines = [line1]
        if active:
            parts = [f'{name} ({format_duration(dur)})' for name, dur in active]
            lines.append(f'Active ({len(active)}): ' + ', '.join(parts))

        self._draw_pinned(lines)

    def log_line(self, text):
        if self.is_tty:
            saved = list(self._pinned)
            self._clear_pinned()
            self._pinned = []
            self.stream.write(text + '\n')
            self.stream.flush()
            if saved:
                self._draw_pinned(saved)
        else:
            self.stream.write(text + '\n')
            self.stream.flush()

    def finish(self):
        if self.is_tty and self._pinned:
            self._clear_pinned()
            self._pinned = []
