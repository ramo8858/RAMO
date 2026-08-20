"""
Platform interaction detectors (V6).

Moved from RAMO_V5.py:
  - find_raw_sql_concat_hits
  - find_webview_js_interface_hits
"""

from __future__ import annotations

import re
from typing import Sequence

from ramo.models import Evidence
from ramo.core.layout import path_source_type
from ramo.core.decision import has_safe_sql_marker
from ramo.search.filters import (
    dedupe_evidences,
    is_probably_test_or_sample_path,
)
from ramo.search.text import (
    read_text_lines_cached,
    truncate_text,
)
from ramo.search.correlation import (
    block_text,
    iter_logical_blocks,
    window_for_line,
)
from ramo.rules.detectors_shared import line_at


def find_raw_sql_concat_hits(paths: Sequence[str]) -> list[Evidence]:
    sink_re = re.compile(r"(?i)\.(?:rawQuery|execSQL)\s*\(")
    concat_re = re.compile(r"\+|String\.format\s*\(|appendWhere\s*\(")
    tainted_name_re = re.compile(r"(?i)(?:intent|extra|param|input|query|selection|where|uri|getStringExtra|getQueryParameter)")
    results: list[Evidence] = []
    for path in paths:
        if is_probably_test_or_sample_path(path):
            continue
        for start, _, block_lines in iter_logical_blocks(path):
            text = block_text(block_lines)
            if not sink_re.search(text):
                continue
            for offset, line in enumerate(block_lines, start=start):
                if not sink_re.search(line):
                    continue
                statement = block_text(window_for_line(list(read_text_lines_cached(path)), offset, before=1, after=2))
                if not concat_re.search(statement):
                    continue
                # Use the shared safe-marker helper to allow the decision layer
                # to see the same logic via the "safe_marker" negative group.
                if has_safe_sql_marker(statement):
                    continue
                if not tainted_name_re.search(statement):
                    continue
                ev = Evidence(path=path, line_no=offset, snippet=truncate_text(statement),
                              source_type=path_source_type(path), group="sql_sink")
                results.append(ev)
    return dedupe_evidences(results)


def find_webview_js_interface_hits(paths: Sequence[str]) -> list[Evidence]:
    """Return evidences for WebView JavaScript interface exposure.

    Each evidence is tagged with one of these groups:
      - js_enabled         : the line that enabled JavaScript on the WebView
      - interface_added    : the line that called addJavascriptInterface
      - remote_loader      : a nearby loadUrl/loadData call with an HTTP source
    The decision profile uses these groups to elevate to Confirmed only when
    both js_enabled and interface_added are present in the same block.
    """
    enable_receiver_re = re.compile(
        r"(?i)(?:(?P<obj1>[A-Za-z_][A-Za-z0-9_]*)\.getSettings\s*\(\)\.setJavaScriptEnabled\s*\(\s*true\s*\)|(?P<obj2>[A-Za-z_][A-Za-z0-9_]*)\.setJavaScriptEnabled\s*\(\s*true\s*\))"
    )
    interface_receiver_re = re.compile(r"(?i)(?P<obj>[A-Za-z_][A-Za-z0-9_]*)\.addJavascriptInterface\s*\(")
    annotation_re = re.compile(r"@JavascriptInterface")
    remote_loader_re = re.compile(r"(?i)\.(?:loadUrl|loadData|loadDataWithBaseURL)\s*\(\s*[\"']https?://")
    results: list[Evidence] = []
    for path in paths:
        if is_probably_test_or_sample_path(path):
            continue
        lines = list(read_text_lines_cached(path))
        if not lines:
            continue
        file_text = "\n".join(lines)
        file_has_annotation = bool(annotation_re.search(file_text))
        for start, _, block_lines in iter_logical_blocks(path):
            block = block_text(block_lines)
            if "addJavascriptInterface" not in block:
                continue
            enable_matches = list(enable_receiver_re.finditer(block))
            iface_matches = list(interface_receiver_re.finditer(block))
            if not enable_matches or not iface_matches:
                continue
            found = False
            for em in enable_matches:
                enable_obj = em.group("obj1") or em.group("obj2") or ""
                for im in iface_matches:
                    iface_obj = im.group("obj") or ""
                    same_receiver = bool(enable_obj and iface_obj and enable_obj == iface_obj)
                    if not same_receiver and not file_has_annotation:
                        continue
                    enable_line = start + block[: em.start()].count("\n")
                    iface_line = start + block[: im.start()].count("\n")
                    results.append(Evidence(path=path, line_no=enable_line,
                                            snippet=truncate_text(line_at(lines, enable_line)),
                                            source_type=path_source_type(path),
                                            group="js_enabled"))
                    results.append(Evidence(path=path, line_no=iface_line,
                                            snippet=truncate_text(line_at(lines, iface_line)),
                                            source_type=path_source_type(path),
                                            group="interface_added"))
                    found = True
                    break
                if found:
                    break
            # Look for a nearby remote loader in the same block.
            for offset, line in enumerate(block_lines, start=start):
                if remote_loader_re.search(line):
                    results.append(Evidence(path=path, line_no=offset,
                                            snippet=truncate_text(line),
                                            source_type=path_source_type(path),
                                            group="remote_loader"))
                    break
    return dedupe_evidences(results)
