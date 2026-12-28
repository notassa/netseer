"""One-page vector PDF report renderer for network reports."""

from __future__ import annotations

WHITE = (1.0, 1.0, 1.0)
NAVY = (0.0784, 0.1529, 0.2588)
TEAL = (0.2627, 0.7686, 0.7569)
PALE = (0.8784, 0.9255, 0.9843)
INK = (0.13, 0.18, 0.25)
MUTED = (0.38, 0.44, 0.52)
LINE = (0.82, 0.87, 0.92)
CARD = (0.925, 0.955, 0.988)
CHART_BG = (0.972, 0.980, 0.992)
BAR_BG = (0.90, 0.93, 0.96)
MISSING = (0.72, 0.75, 0.79)
AMBER = (0.72, 0.42, 0.06)
WARN_BG = (1.0, 0.965, 0.87)
OTHER = (0.45, 0.55, 0.68)


def _clean(value: object) -> str:
    text = str(value).replace("→", ">")
    return text.encode("cp1252", "replace").decode("cp1252")


def _tw(text: str, size: float, bold: bool = False) -> float:
    total = 0.0
    for ch in text:
        if ch == " ":
            w = 0.28
        elif ch in "ilI.,:;'|!`":
            w = 0.34
        elif ch in "WM@%mw":
            w = 0.97 if bold else 0.95
        elif ord(ch) > 126:
            w = 0.86
        elif ch.isupper():
            w = 0.82 if bold else 0.78
        elif ch.isdigit():
            w = 0.68 if bold else 0.65
        else:
            w = 0.63 if bold else 0.60
        total += w
    return total * size


def _fit(text: str, max_w: float, size: float, min_size: float, bold: bool) -> tuple[str, float]:
    text = _clean(text)
    width = _tw(text, size, bold)
    if width > max_w and width:
        size = max(min_size, size * max_w / width * 0.995)
    if _tw(text, size, bold) <= max_w:
        return text, size
    ell = "..."
    if _tw(ell, size, bold) > max_w:
        return "", size
    lo, hi = 0, len(text)
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if _tw(text[:mid].rstrip() + ell, size, bold) <= max_w:
            lo = mid
        else:
            hi = mid - 1
    return text[:lo].rstrip() + ell, size


def _esc(text: str) -> bytes:
    escaped = {0x5C: b"\\\\", 0x28: b"\\(", 0x29: b"\\)", 0x0A: b"\\n",
               0x0D: b"\\r", 0x09: b"\\t", 0x08: b"\\b", 0x0C: b"\\f"}
    out = bytearray()
    for byte in _clean(text).encode("cp1252", "replace"):
        if byte in escaped:
            out += escaped[byte]
        elif byte < 32 or byte == 127:
            out += ("\\%03o" % byte).encode()
        else:
            out.append(byte)
    return bytes(out)


def _color(rgb: tuple[float, float, float], stroke: bool = False) -> bytes:
    return ("%.4f %.4f %.4f %s" % (*rgb, "RG" if stroke else "rg")).encode()


def _text(x: float, y: float, value: object, size: float = 8, bold: bool = False,
          color: tuple[float, float, float] = INK, max_w: float | None = None,
          min_size: float = 5.5, align: str = "left", tc: float = 0.0) -> bytes:
    text = _clean(value)
    if max_w is not None:
        text, size = _fit(text, max_w, size, min_size, bold)
    width = _tw(text, size, bold)
    if align == "right":
        x -= width
    elif align == "center":
        x -= width / 2
    font = b"F2" if bold else b"F1"
    return (_color(color) + b" BT /" + font + f" {size:.2f} Tf {tc:.2f} Tc 1 0 0 1 "
            f"{x:.2f} {y:.2f}".encode() + b" Tm (" + _esc(text) + b") Tj ET")


def _rect(x: float, y: float, w: float, h: float, fill: tuple[float, float, float]) -> bytes:
    return _color(fill) + f" {x:.2f} {y:.2f} {w:.2f} {h:.2f} re f".encode()


def _line(x1: float, y1: float, x2: float, y2: float, color: tuple[float, float, float],
          width: float = 0.5, dash: bool = False) -> bytes:
    pre, post = (b"[2 2] 0 d ", b" [] 0 d") if dash else (b"", b"")
    return (pre + _color(color, True) + f" {width:.2f} w ".encode()
            + f"{x1:.2f} {y1:.2f} m {x2:.2f} {y2:.2f} l S".encode() + post)


def _frame(x: float, y: float, w: float, h: float, color: tuple[float, float, float],
           width: float = 0.5, dash: bool = False) -> bytes:
    pre, post = (b"[2 2] 0 d ", b" [] 0 d") if dash else (b"", b"")
    return (pre + _color(color, True) + f" {width:.2f} w ".encode()
            + f"{x:.2f} {y:.2f} {w:.2f} {h:.2f} re S".encode() + post)


def _wrap(text: str, max_w: float, size: float, max_lines: int) -> list[str]:
    lines: list[str] = []
    current = ""
    for word in _clean(text).replace("\r", " ").replace("\n", " ").split():
        test = (current + " " + word).strip()
        if not current or _tw(test, size) <= max_w:
            current = test
        else:
            lines.append(current)
            current = word
    if current:
        lines.append(current)
    if len(lines) > max_lines:
        lines = lines[:max_lines]
        lines[-1] = _fit(lines[-1] + " ...", max_w, size, 5.2, False)[0]
    return [_fit(line, max_w, size, 5.2, False)[0] for line in lines]


def _protocol_rows(protocols: list[tuple[str, int]]) -> tuple[list[tuple[str, int, tuple[float, float, float]]], int]:
    named: dict[str, int] = {}
    other_total = unknown_total = total = 0
    has_other = has_unknown = False
    for raw_name, raw_bytes in protocols:
        name = _clean(raw_name).strip()
        try:
            count = max(0, int(raw_bytes))
        except (TypeError, ValueError):
            count = 0
        total += count
        key = name.casefold()
        if key in ("", "unknown", "unknown protocol", "unidentified"):
            unknown_total += count
            has_unknown = True
        elif key == "other":
            other_total += count
            has_other = True
        else:
            named[name] = named.get(name, 0) + count
    ranked = sorted(named.items(), key=lambda item: (-item[1], item[0].casefold()))
    rows = [(name, count, TEAL) for name, count in ranked[:3]]
    if len(ranked) > 3:
        other_total += sum(count for _, count in ranked[3:])
        has_other = True
    if has_other:
        rows.append(("Other", other_total, OTHER))
    if has_unknown:
        rows.append(("Unknown", unknown_total, MUTED))
    return rows, total


def _compact_bytes(value: int) -> str:
    units = ("B", "KB", "MB", "GB", "TB", "PB")
    scaled, index = float(value), 0
    while scaled >= 1000 and index < len(units) - 1:
        scaled, index = scaled / 1000, index + 1
    if index == 0:
        return f"{int(value)} B"
    return f"{scaled:.1f} {units[index]}" if scaled < 100 else f"{scaled:.0f} {units[index]}"


def _axis_scale(peak: int) -> tuple[float, str, int]:
    units = ("B", "KB", "MB", "GB", "TB")
    scaled, index = float(peak), 0
    while scaled >= 1000 and index < len(units) - 1:
        scaled, index = scaled / 1000, index + 1
    decimals = 0 if index == 0 else (2 if scaled < 10 else (1 if scaled < 100 else 0))
    return 1000.0 ** index, units[index], decimals


def render_report(
    name: str,
    mode: str,
    status: str,
    period: str,
    exported: str,
    metrics: list[tuple[str, str]],
    traffic: list[tuple[str, int | None]],
    warning: str,
    devices: list[tuple[str, str, str, str, str]],
    cases: list[tuple[str, str, str, str, str, str]],
    protocols: list[tuple[str, int]],
    apps: list[tuple[str, int]],
    first_check: str = "",
    evidence_limit: str = "",
) -> bytes:
    """Render the report fields as one-page A4 PDF bytes."""
    ops: list[bytes] = []

    # Header block (layout sampled from docs/network-report-template.pdf).
    ops.append(_rect(0, 724.89, 595.28, 117, NAVY))
    ops.append(_rect(0, 837.89, 595.28, 4, TEAL))
    ops.append(_text(561, 815.89, f"{mode} / {status}", 7.5, True, PALE,
                     max_w=180, min_size=5.5, align="right", tc=0.4))
    ops.append(_text(34, 789.89, "Network Report", 28, True, WHITE))
    ops.append(_line(34, 779.89, 561, 779.89, (0.2863, 0.3843, 0.4941), 0.65))
    ops.append(_text(34, 766.89, "REPORTING PERIOD (UTC)", 7, True, PALE, tc=0.55))
    ops.append(_text(410, 766.89, "EXPORT GENERATED (UTC)", 7, True, PALE, tc=0.55))
    ops.append(_text(34, 752.89, period, 9.5, False, WHITE, max_w=360, min_size=6.5))
    ops.append(_text(561, 752.89, exported, 9.5, False, WHITE, max_w=148,
                     min_size=6.5, align="right"))
    ops.append(_text(34, 736.89, f"Analysis  {name}", 8.5, False, PALE,
                     max_w=527, min_size=6.0))

    # Summary heading and uniform cards: 4-card row then 3-card row.
    ops.append(_text(34, 711, "Summary", 11, True, NAVY))
    for row, count, top in ((0, 4, 697), (1, 3, 649)):
        card_w = (527 - (count - 1) * 8) / count
        for col in range(count):
            index = row * 4 + col
            x = 34 + col * (card_w + 8)
            label, value = metrics[index] if index < len(metrics) else ("", "")
            ops.append(_rect(x, top - 42, card_w, 42, CARD))
            ops.append(_rect(x, top - 42, 3, 42, TEAL))
            ops.append(_text(x + 9, top - 13, label, 7, False, MUTED,
                             max_w=card_w - 16, min_size=5.0))
            ops.append(_text(x + 9, top - 30, value, 14, True, NAVY,
                             max_w=card_w - 16, min_size=7.5))

    # Traffic chart.
    ops.append(_text(34, 594, "Traffic Volume", 11, True, NAVY))
    ops.append(_text(561, 594, "UTC / recorded bytes", 7, False, MUTED, align="right"))
    ops.append(_rect(34, 505, 527, 82, CHART_BG))
    ops.append(_frame(34, 505, 527, 82, LINE, 0.5))
    bins = list(traffic)[:12]
    plot_l, plot_r, plot_b, plot_t = 84.0, 553.0, 526.0, 580.0
    if not bins:
        ops.append(_text(297.64, 550, "No traffic data for this period.", 8, False,
                         MUTED, max_w=480, min_size=6.0, align="center"))
    else:
        values = [max(0, int(value)) for _, value in bins if value is not None]
        peak = max(values) if values else 0
        denom = max(peak, 1)
        divisor, unit, decimals = _axis_scale(peak)
        mid_y = (plot_b + plot_t) / 2
        slot = (plot_r - plot_l) / len(bins)
        ops.append(_line(plot_l, plot_b, plot_r, plot_b, LINE, 0.6))
        ops.append(_line(plot_l, plot_b, plot_l, plot_t, LINE, 0.5))
        ops.append(_line(plot_l, mid_y, plot_r, mid_y, BAR_BG, 0.4))
        for tick_y, tick_value in ((plot_b, 0.0), (mid_y, peak / 2), (plot_t, float(peak))):
            label = f"{tick_value / divisor:.{decimals}f} {unit}"
            ops.append(_text(78, tick_y - 1.8, label, 5.5, False, MUTED,
                             max_w=42, min_size=4.2, align="right"))
        for index, (label, raw_value) in enumerate(bins):
            cx = plot_l + slot * (index + 0.5)
            bar_w = min(slot * 0.56, 28.0)
            if raw_value is None:
                x0 = cx - bar_w / 2
                ops.append(_frame(x0, plot_b, bar_w, plot_t - plot_b, MISSING, 0.6, True))
                ops.append(_line(x0, plot_b, x0 + bar_w, plot_t, MISSING, 0.5))
                ops.append(_line(x0, plot_t, x0 + bar_w, plot_b, MISSING, 0.5))
                ops.append(_text(cx, mid_y - 2, "N/A", 5.5, True,
                                 MUTED, max_w=bar_w - 2, min_size=4.2, align="center"))
            else:
                value = max(0, int(raw_value))
                bar_h = (value / denom) * (plot_t - plot_b)
                if bar_h > 0:
                    ops.append(_rect(cx - bar_w / 2, plot_b, bar_w, bar_h, TEAL))
            ops.append(_text(cx, 514.5, label, 6, False, MUTED,
                             max_w=max(8.0, slot - 3), min_size=4.4, align="center"))

    if warning and str(warning).strip():
        warn_lines = _wrap(warning, 511, 7, 2)
        ops.append(_rect(34, 478, 527, 22, WARN_BG))
        ops.append(_rect(34, 478, 2.5, 22, AMBER))
        for index, line in enumerate(warn_lines):
            ops.append(_text(42, 492.5 - index * 9, line, 7, False, AMBER,
                             max_w=511, min_size=5.2))

    # Top 5 devices.
    ops.append(_text(34, 464, "Top 5 Devices at Risk", 11, True, NAVY))
    dev_cols = [(34, 115, "DEVICE", "left"), (154, 118, "IP ADDRESS", "left"),
                (278, 80, "TYPE", "left"), (364, 42, "LEVEL", "left"),
                (412, 149, "RISK", "right")]
    for x, width, label, align in dev_cols:
        anchor = x + width if align == "right" else x
        ops.append(_text(anchor, 449, label, 6.5, True, MUTED,
                         max_w=width, min_size=5.0, align=align, tc=0.35))
    ops.append(_line(34, 443, 561, 443, LINE, 0.5))
    dev_rows = list(devices)[:5]
    if not dev_rows:
        ops.append(_text(34, 430, "No device risk data for this period.", 8, False, MUTED))
    else:
        for row_index, row in enumerate(dev_rows):
            baseline = 430 - row_index * 16
            values = list(row) + [""] * (5 - len(row))
            for col_index, (x, width, _label, align) in enumerate(dev_cols):
                size, bold, min_size = [(8, True, 6.0), (7.5, False, 5.2),
                                        (7.5, False, 6.0), (7.5, False, 6.0),
                                        (8, True, 6.4)][col_index]
                anchor = x + width if align == "right" else x
                ops.append(_text(anchor, baseline, values[col_index], size, bold,
                                 NAVY if col_index in (0, 4) else INK, max_w=width,
                                 min_size=min_size, align=align))
            ops.append(_line(34, baseline - 4, 561, baseline - 4, BAR_BG, 0.4))

    # Top 5 cases.
    ops.append(_text(34, 344, "Top 5 Cases", 11, True, NAVY))
    if first_check:
        ops.append(_text(140, 344, f"First check: {first_check}", 8, False, INK,
                         max_w=410, min_size=5.5))
    case_cols = [(34, 52, "CASE ID", "left"), (92, 174, "TITLE", "left"),
                 (274, 66, "BAND", "left"), (350, 38, "SCORE", "left"),
                 (398, 46, "ALERTS", "left"), (454, 107, "LAST SEEN (UTC)", "left")]
    for x, width, label, align in case_cols:
        ops.append(_text(x, 329, label, 6.5, True, MUTED,
                         max_w=width, min_size=5.0, align=align, tc=0.35))
    ops.append(_line(34, 323, 561, 323, LINE, 0.5))
    case_rows = list(cases)[:5]
    if not case_rows:
        ops.append(_text(34, 310, "No cases recorded for this period.", 8, False, MUTED))
    else:
        for row_index, row in enumerate(case_rows):
            baseline = 310 - row_index * 16
            values = list(row) + [""] * (6 - len(row))
            for col_index, (x, width, _label, align) in enumerate(case_cols):
                min_size = 5.2 if col_index in (0, 5) else 5.8
                ops.append(_text(x, baseline, values[col_index], 7.5, False, INK,
                                 max_w=width, min_size=min_size, align=align))
            ops.append(_line(34, baseline - 4, 561, baseline - 4, BAR_BG, 0.4))

    # Protocols: separate IP and application columns with bars and byte shares.
    ops.append(_text(34, 224, "Protocols", 11, True, NAVY))
    ops.append(_text(561, 224, "Share of bytes in flows with a LAN endpoint", 7, False, MUTED,
                     align="right"))
    proto_cols = (("IP Protocol", _protocol_rows(list(protocols))),
                  ("Application Protocol", _protocol_rows(list(apps))))
    for col_index, (title, (proto_rows, total_bytes)) in enumerate(proto_cols):
        x = 34 + col_index * 272
        ops.append(_text(x, 210, title, 7.5, True, NAVY, max_w=255, min_size=6.0))
        if not proto_rows:
            ops.append(_text(x, 193, "No data recorded for this period.", 7, False,
                             MUTED, max_w=255, min_size=5.5))
            continue
        for row_index, (proto_name, byte_count, fill) in enumerate(proto_rows):
            baseline = 193 - row_index * 30
            share = byte_count / total_bytes if total_bytes else 0.0
            ops.append(_text(x, baseline, proto_name, 7.5, True, NAVY,
                             max_w=140, min_size=5.5))
            compact = f"{_compact_bytes(byte_count)} / {share * 100:.1f}%"
            ops.append(_text(x + 255, baseline, compact, 6.5, False, MUTED,
                             max_w=105, min_size=5.2, align="right"))
            ops.append(_rect(x, baseline - 10, 255, 5, BAR_BG))
            fill_w = 255 * min(1.0, share)
            if fill_w > 0:
                ops.append(_rect(x, baseline - 10, fill_w, 5, fill))

    # Footer.
    ops.append(_line(34, 42, 561, 42, LINE, 0.5))
    if evidence_limit:
        ops.append(_text(34, 28, evidence_limit, 7.5, False, MUTED,
                         max_w=400, min_size=5.5))
    ops.append(_text(561, 28, "Page 1 of 1", 7.5, False, MUTED,
                     max_w=100, min_size=6.0, align="right"))

    content = b"\n".join(ops) + b"\n"
    objects = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595.28 841.89] "
        b"/Resources << /Font << /F1 4 0 R /F2 5 0 R >> >> /Contents 6 0 R >>",
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>",
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>",
        f"<< /Length {len(content)} >>\nstream\n".encode() + content + b"endstream",
    ]
    out = bytearray(b"%PDF-1.4\n")
    offsets = [0]
    for number, body in enumerate(objects, 1):
        offsets.append(len(out))
        out += f"{number} 0 obj\n".encode() + body + b"\nendobj\n"
    xref = len(out)
    out += b"xref\n0 7\n0000000000 65535 f \n"
    for offset in offsets[1:]:
        out += f"{offset:010d} 00000 n \n".encode()
    out += (b"trailer\n<< /Size 7 /Root 1 0 R >>\nstartxref\n"
            + str(xref).encode() + b"\n%%EOF\n")
    return bytes(out)
