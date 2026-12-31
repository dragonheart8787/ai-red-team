"""The findings report (D69-REPORT, plan items 317, 319 and 320): what the committed evidence of one
engagement shows, by fixed rules and in fixed sentences.

``gate`` reads and says which evidence counts, ``rules`` turns it into findings, ``render`` writes
the JSON and the Markdown made from it. It reads one engagement in a read-only transaction. It
starts nothing, asks no model, opens no network and writes no database row; it imports no harness,
model, sandbox, adapter, dispatch or shadow code (``tests/test_findings_report_structure.py``).
"""
