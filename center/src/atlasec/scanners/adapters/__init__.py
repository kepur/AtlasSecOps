"""Scanner adapter facade.

Active sandboxed adapters are only exposed through ``sandbox_runner`` plans.
Import-only adapters parse external reports into sanitized findings.
"""

from atlasec.scanners import importer

IMPORT_ENGINES = ("nuclei", "zap")
METADATA_ENGINES = (
    "wapiti",
    "nikto",
    "ffuf",
    "wfuzz",
    "sqlmap",
    "nessus",
    "openvas",
    "burp",
    "metasploit",
    "beef",
    "arachni",
    "w3af",
    "vega",
    "grabber",
    "golismero",
    "xsspy",
    "xenotix",
    "jsky",
    "safe3wvs",
    "acunetix",
)


def supports_import(engine):
    return engine in IMPORT_ENGINES


def import_report(db, actor, engine, content):
    if engine not in IMPORT_ENGINES:
        raise ValueError(f"引擎 {engine} 暂不支持直接报告导入")
    return importer.ingest(db, actor, engine, content)


def adapter_info(engine):
    return {
        "engine": engine,
        "import_supported": supports_import(engine),
        "known": engine in IMPORT_ENGINES or engine in METADATA_ENGINES,
    }
