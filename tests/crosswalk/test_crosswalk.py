import io
import json
import zipfile
from xml.sax.saxutils import escape

from cra.crosswalk import Crosswalk, build, normalize, parse_csf_xlsx, parse_iso_xlsx

MAIN = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
W = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"


def _xlsx(rows: list[list[str]]) -> bytes:
    """A minimal workbook; strings are shared, and the first cell's id is split into runs
    the way bold text is stored in NIST's file."""
    strings: list[str] = []
    sheet_rows = []
    for r, row in enumerate(rows, 1):
        cells = []
        for c, value in enumerate(row):
            if value == "":
                continue
            strings.append(value)
            ref = f"{chr(65 + c)}{r}"
            cells.append(f'<c r="{ref}" t="s"><v>{len(strings) - 1}</v></c>')
        sheet_rows.append(f'<row r="{r}">{"".join(cells)}</row>')

    def si(s: str) -> str:
        if ":" in s[:12]:
            head, tail = s.split(":", 1)
            second = f'<r><t xml:space="preserve">:{escape(tail)}</t></r>'
            return f"<si><r><t>{escape(head)}</t></r>{second}</si>"
        return f"<si><t>{escape(s)}</t></si>"

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr(
            "xl/sharedStrings.xml", f'<sst xmlns="{MAIN}">{"".join(si(s) for s in strings)}</sst>'
        )
        z.writestr(
            "xl/worksheets/sheet1.xml",
            f'<worksheet xmlns="{MAIN}"><sheetData>{"".join(sheet_rows)}</sheetData></worksheet>',
        )
    return buf.getvalue()


CSF = _xlsx(
    [
        [
            "Function",
            "Category",
            "Subcategory",
            "Implementation Examples",
            "Informative References",
        ],
        ["PROTECT (PR): Safeguards to manage risks", "", "", "", ""],
        ["", "Identity Management (PR.AA): Access is limited", "", "", ""],
        [
            "",
            "",
            "PR.AA-05: Access permissions are managed",
            "Ex1: Review access",
            "CIS Controls v8.1: 6.8\nSP 800-53 Rev 5.1.1: AC-02, AC-03\n"
            "SP 800-53 Rev 5.1.1: AC-06(01)\n"
            "ISO/IEC 27001:2022: Mandatory Clause: 6.1",
        ],
        ["", "", "", "", "SP 800-53 Rev 5.1.1: AC-24"],  # continues the subcategory above
        ["", "", "PR.AA-06: Physical access is managed", "", "SP 800-53 Rev 5.1.1: PE-02"],
        ["", "Access Control (PR.AC): [Withdrawn: Incorporated into PR.AA]", "", "", ""],
        [
            "",
            "",
            "PR.AC-01: [Withdrawn: Incorporated into PR.AA-01]",
            "",
            "SP 800-53 Rev 5.1.1: IA-02",
        ],
    ]
)
HEAD = [
    "Focal Document\nElement",
    "Focal Document Element Description",
    "Security Control Baseline",
    "Reference Document Element",
    "Reference Document\nElement Description\n(Optional)",
    "Comments (optional)",
    "Strength of Relationship (optional)",
]
ISO = _xlsx(
    [
        HEAD,
        ["AC-01", "a. Develop...", "Low", "5.2", "", "", ""],
        ["AC-01", "a. Develop...", "Low", "10.199999999999999", "", "", ""],  # a number cell
        ["AC-01", "a. Develop...", "Low", "7.5.1", "", "", ""],
        ["AC-01", "a. Develop...", "Low", "A.5.15", "", "", ""],
        ["AC-02", "Account management", "Low", "A.5.16", "", "", ""],
        ["AC-02", "Account management", "Low", "A.5.18", "", "", ""],
        ["AC-02(01)", "Automated", "Moderate", "", "", "", ""],
        ["AC-06", "Least privilege", "Moderate", "A.8.2", "", "", ""],
        ["AC-06", "Least privilege", "Moderate", "A.8.18", "", "", ""],
        ["AC-07", "Logon attempts", "Low", "A.8.5", "", "not related to", ""],
        HEAD,  # the next family's sheet
        ["SC-07", "Boundary protection", "Low", "A.8.20", "", "", ""],
    ]
)


def test_normalize_drops_leading_zeros_and_keeps_enhancements():
    assert normalize("AC-06") == "AC-6"
    assert normalize("ac-2(01)") == "AC-2(1)"
    assert normalize("SC-7 (5)") == "SC-7(5)"
    assert normalize("PCI 1.3.1") is None


def test_csf_references_keep_only_sp_800_53_and_skip_withdrawn_rows():
    mapped = parse_csf_xlsx(CSF)
    assert mapped == {
        "AC-2": {"PR.AA-05"},
        "AC-3": {"PR.AA-05"},
        "AC-6(1)": {"PR.AA-05"},
        "AC-24": {"PR.AA-05"},
        "PE-2": {"PR.AA-06"},
    }


def test_iso_mapping_reads_the_olir_workbook():
    mapped = parse_iso_xlsx(ISO)
    assert mapped["AC-2"] == ["A.5.16", "A.5.18"]
    assert mapped["AC-1"] == ["clause 5.2", "clause 10.2", "clause 7.5.1", "A.5.15"]
    assert mapped["SC-7"] == ["A.8.20"]
    assert "AC-2(1)" not in mapped and "AC-7" not in mapped  # empty and 'not related to'


def test_lookup_falls_back_to_the_base_control(tmp_path):
    path = tmp_path / "crosswalk.json"
    path.write_text(json.dumps(build(CSF, ISO, generated="2026-12-14")))
    cw = Crosswalk(path)
    assert cw.lookup("AC-6") == {
        "control": "AC-6",
        "csf": [],
        "iso": ["A.8.2", "A.8.18"],
        "via": None,
    }
    entry = cw.lookup("AC-2(1)")
    assert entry["via"] == "AC-2" and entry["iso"] == ["A.5.16", "A.5.18"]
    assert cw.lookup("AC-6(1)")["csf"] == ["PR.AA-05"]  # its own CSF mapping, ISO via AC-6
    assert cw.lookup("ZZ-9") is None
    assert cw.lookup("PCI 7.2.1") is None


def test_missing_file_means_no_crosswalk(tmp_path):
    assert Crosswalk(tmp_path / "none.json").lookup("AC-2") is None


def _web(files: dict[str, bytes]):
    def get(url):
        if url not in files:
            raise OSError(f"404 {url}")
        return files[url]

    return get


def test_refresh_keeps_the_old_file_when_the_download_looks_wrong(tmp_path):
    import pytest

    from cra import crosswalk

    path = tmp_path / "crosswalk.json"
    path.write_text('{"controls": {"AC-2": {"csf": ["X"], "iso": []}}}')
    get = _web({crosswalk.CSF_URL: CSF, crosswalk.ISO_URL: ISO})  # too few controls
    with pytest.raises(ValueError, match="no usable csf_2_0 file"):
        crosswalk.refresh(path, get, "2026-12-14", get_text=lambda url: "")
    assert "X" in path.read_text()


OLIR_PAGE = (
    "https://csrc.nist.gov/projects/olir/informative-reference-catalog/details?referenceId=155#/"
)


def test_refresh_finds_a_moved_file_on_nists_pages_and_remembers_it(tmp_path, monkeypatch):
    from cra import crosswalk

    monkeypatch.setattr(crosswalk, "MIN_CONTROLS", 2)
    moved = "https://csrc.nist.gov/media/olir/sp800-53r5-to-iso-27001-NEW.xlsx"
    pages = {
        "https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final": (
            '<a href="https://csrc.nist.gov/projects/olir/informative-reference-catalog/'
            'details?referenceId=155#/">Crosswalk: 800-53 Rev. 5 to ISO/IEC 27001:2022</a>'
            '<a href="https://evil.example/27001.xlsx">x</a>'
        ),
        OLIR_PAGE: f'<a href="{moved}">27001 download</a>',
    }
    files = {crosswalk.CSF_URL: CSF, moved: ISO}  # the known ISO URL is gone (404)
    path = tmp_path / "crosswalk.json"
    stats = crosswalk.refresh(path, _web(files), "2026-12-14", get_text=pages.__getitem__)
    assert stats["sources"]["iso_27001_2022"] == moved and stats["moved"] == ["iso_27001_2022"]
    assert Crosswalk(path).lookup("AC-2")["csf"] == ["PR.AA-05"]
    # next week: the remembered URL is tried first, no page scan needed
    stats = crosswalk.refresh(path, _web(files), "2026-12-21", get_text=lambda url: 1 / 0)
    assert stats["sources"]["iso_27001_2022"] == moved
