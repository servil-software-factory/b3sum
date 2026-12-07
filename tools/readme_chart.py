#!/usr/bin/env python3
"""Regenerate docs/images/b3sum-epyc-1000-files.svg from measured tree results.

Usage: python3 tools/readme_chart.py docs/images/b3sum-epyc-1000-files.json
The JSON maps tool labels to {"GBps": float}. Bars use a log scale (labelled).
"""
import json, math, sys
rows = [("b3sums (all cores)", "#7c3aed"), ("b3sums (1 thread)", "#a78bfa"), ("sha256sum", "#4a6fa5"), ("sha1sum", "#7d9bbd"), ("md5sum", "#b6c5d6")]
def main():
    data = json.load(open(sys.argv[1]))
    x0, x1, top, rh, gap = 190, 640, 84, 30, 14
    lo, hi = math.log10(0.5), math.log10(100.0)
    def X(v): return x0 + (math.log10(v) - lo) / (hi - lo) * (x1 - x0)
    out = ['<svg xmlns="http://www.w3.org/2000/svg" width="720" height="336" viewBox="0 0 720 336" font-family="-apple-system, BlinkMacSystemFont, \'Segoe UI\', Helvetica, Arial, sans-serif">',
           '<rect width="720" height="336" fill="#ffffff"/>',
           '<text x="190" y="30" font-size="17" font-weight="600" fill="#111827">Hashing a tree of 1000 files (1 MiB each)</text>',
           '<text x="190" y="52" font-size="13" fill="#4b5563">GB/s, log scale, faster &#8594;</text>']
    y = top
    for label, color in rows:
        v = data[label]["GBps"]
        out.append(f'<text x="180" y="{y+20}" font-size="13" fill="#111827" text-anchor="end" font-weight="600">{label}</text>')
        out.append(f'<rect x="{x0}" y="{y}" width="{X(v)-x0:.1f}" height="{rh}" rx="3" fill="{color}"/>')
        out.append(f'<text x="{X(v)+8:.1f}" y="{y+20}" font-size="13" fill="#111827">{v:g} GB/s</text>')
        y += rh + gap
    for tick in (0.5, 1, 2, 5, 10, 20, 50, 100):
        out.append(f'<text x="{X(tick):.1f}" y="{y+6}" font-size="10" fill="#6b7280" text-anchor="middle">{tick:g}</text>')
    out.append('<text x="190" y="318" font-size="10.5" fill="#6b7280">b3sum 2ab7cca (blake3-servil 0.16.0), AMD EPYC 9255, tmpfs warm cache, median of 15 interleaved rounds, 2026-12-07.</text>')
    out.append('</svg>')
    open("docs/images/b3sum-epyc-1000-files.svg", "w").write("\n".join(out) + "\n")
    print("wrote docs/images/b3sum-epyc-1000-files.svg")
if __name__ == "__main__": main()
