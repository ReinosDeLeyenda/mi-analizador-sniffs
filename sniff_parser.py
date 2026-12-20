import tempfile
import os
import re
import json
import sqlite3
import struct
import zipfile
import gzip
import tarfile
from tkinter import messagebox

try:
    import py7zr
    HAS_7Z = True
except ImportError:
    HAS_7Z = False

BUILD_REGEX = re.compile(r"(?<!\d)(\d{4,5})(?!\d)")
PATCH_REGEX = re.compile(r"(?<!\d)(\d{1,2}\.\d{1,2}(?:\.\d{1,2}[a-z]?)?)(?!\d)", re.IGNORECASE)
WPP_BUILD_REGEX = re.compile(
    r"(?:#\s*(?:Detected build|Client build|Build)\s*:\s*(?:V\d+_\d+_\d+[a-z]?_)?|for build\s+)(\d{4,5})",
    re.IGNORECASE,
)
WPP_FILENAME_REGEX = re.compile(r"#\s*File name:\s*.*?(\d{1,2})\.(\d{1,2})\.(\d{1,2}[a-z]?)\.(\d{4,5})", re.IGNORECASE)

VALID_SNIFF_EXTS = (
    ".pkt", ".bin", ".txt", ".sql", ".sqlite", ".sqlite3", ".db",
    ".zip", ".gz", ".tar", ".tgz", ".7z",
)
BINARY_SNIFF_EXTS = (".pkt", ".bin", ".sqlite", ".sqlite3", ".db")
TEXT_SNIFF_EXTS = (".txt", ".sql")
INNER_SNIFF_EXTS = BINARY_SNIFF_EXTS + TEXT_SNIFF_EXTS


def load_version_config(config_file: str) -> dict:
    if not os.path.exists(config_file):
        messagebox.showerror(
            "Archivo no encontrado",
            f"No se encontró el archivo de configuración:\n{config_file}\n\n"
            "Asegúrate de tener 'wow_versions.json' en la misma carpeta.",
        )
        return {"expansion_tree": {}, "exact_builds": {}, "fallback_ranges": []}
    try:
        with open(config_file, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception as e:
        messagebox.showerror("Error en JSON", f"Error leyendo wow_versions.json:\n{e}")
        return {"expansion_tree": {}, "exact_builds": {}, "fallback_ranges": []}


def get_version_info_from_build(build: int, config: dict) -> tuple:
    build_str = str(build)
    exact_builds = config.get("exact_builds", {})
    if build_str in exact_builds:
        return tuple(exact_builds[build_str])

    for rule in config.get("fallback_ranges", []):
        if build <= rule["max_build"]:
            return (rule["major"], rule["path"])

    return ("0", "Desconocido")


def parse_pkt_bytes(header: bytes):
    if not header or len(header) < 12 or header[0:3] != b"PKT":
        return None
    pkt_version = struct.unpack("<H", header[3:5])[0]
    if pkt_version == 0x0301:
        build = struct.unpack("<I", header[6:10])[0]
    elif pkt_version in (0x0300, 0x0201, 0x0202):
        build = struct.unpack("<H", header[5:7])[0]
    else:
        build = struct.unpack("<I", header[6:10])[0]

    if 1000 <= build <= 200000:
        return build
    return None


TEXT_VER_BUILD_REGEX = re.compile(r"(?<!\d)(\d{1,2})\.(\d{1,2})\.(\d{1,2}[a-z]?)[._](\d{4,5})(?!\d)", re.IGNORECASE)
UNIX_TIME_MS_REGEX = re.compile(r"Time(?:Stamp)?\s*[:=]\s*(\d{10,13})", re.IGNORECASE)
LINE_START_BUILD_REGEX = re.compile(r"^(\d{4,5})_20\d{2}-", re.MULTILINE)

def estimate_build_from_unix_ts(ts_raw: str):
    """Estima el build aproximado cuando un sniff Time:...;OpcodeType:... no incluye cabecera."""
    val = int(ts_raw)
    if val > 10_000_000_000:
        val //= 1000
    # Rangos aproximados por fecha de lanzamiento de expansiones/parches
    if val < 1168905600:    # < Ene 2007 (Vanilla 1.12.1)
        return 5875
    elif val < 1226534400:  # < Nov 2008 (TBC 2.4.3)
        return 8606
    elif val < 1291680000:  # < Dic 2010 (WotLK 3.3.5a)
        return 12340
    elif val < 1348531200:  # < Sep 2012 (Cata 4.3.4)
        return 15595
    elif val < 1415836800:  # < Nov 2014 (MoP 5.4.8)
        return 18414
    elif val < 1472515200:  # < Ago 2016 (WoD 6.2.4)
        return 21742
    elif val < 1534204800:  # < Ago 2018 (Legion 7.3.5)
        return 26972
    elif val < 1606089600:  # < 23 Nov 2020 (BfA 8.3.7)
        return 35662
    elif val < 1669593600:  # < 28 Nov 2022 (Shadowlands 9.2.7)
        return 45114
    elif val < 1724630400:  # < 26 Ago 2024 (Dragonflight 10.2.7)
        return 54596
    elif val < 1770000000:  # TWW 11.x
        return 58187
    return None

def parse_wpp_text_header(raw_bytes: bytes):
    if not raw_bytes:
        return None
    try:
        text_head = raw_bytes[:2048].decode("utf-8", errors="ignore")
    except Exception:
        return None

    m = WPP_BUILD_REGEX.search(text_head)
    if m:
        build = int(m.group(1))
        if 1000 <= build <= 200000:
            return build

    m2 = WPP_FILENAME_REGEX.search(text_head)
    if m2:
        build = int(m2.group(4))
        if 1000 <= build <= 200000:
            return build

    m3 = TEXT_VER_BUILD_REGEX.search(text_head)
    if m3:
        build = int(m3.group(4))
        if 1000 <= build <= 200000:
            return build

    m_lb = LINE_START_BUILD_REGEX.search(text_head)
    if m_lb:
        b_lb = int(m_lb.group(1))
        if 4000 <= b_lb <= 150000:
            return b_lb

    m_ts = UNIX_TIME_MS_REGEX.search(text_head)
    if m_ts:
        return estimate_build_from_unix_ts(m_ts.group(1))

    return None


def parse_sqlite_sniff(filepath: str):
    try:
        uri = f"file:{filepath}?mode=ro"
        conn = sqlite3.connect(uri, uri=True, timeout=1.0)
        cur = conn.cursor()
        cur.execute("SELECT name FROM sqlite_master WHERE type='table'")
        tables = [r[0] for r in cur.fetchall()]

        for tbl in tables:
            cur.execute(f"PRAGMA table_info([{tbl}])")
            cols = [c[1].lower() for c in cur.fetchall()]
            for candidate in ("build", "clientbuild", "client_build", "version"):
                if candidate in cols:
                    cur.execute(f"SELECT [{candidate}] FROM [{tbl}] WHERE [{candidate}] IS NOT NULL LIMIT 1")
                    row = cur.fetchone()
                    if row and str(row[0]).isdigit():
                        b = int(row[0])
                        if 1000 <= b <= 200000:
                            conn.close()
                            return b
        conn.close()
    except Exception:
        pass
    return None


def read_initial_stream_bytes(filepath: str, num_bytes: int = 65536) -> bytes:
    lower = filepath.lower()
    try:
        if lower.endswith((".pkt", ".bin", ".txt", ".sql")):
            with open(filepath, "rb") as f:
                return f.read(num_bytes)

        elif lower.endswith(".zip"):
            with zipfile.ZipFile(filepath, "r") as zf:
                for info in zf.infolist():
                    if not info.is_dir() and info.filename.lower().endswith(INNER_SNIFF_EXTS):
                        with zf.open(info) as f:
                            return f.read(num_bytes)

        elif lower.endswith(".gz") and not lower.endswith(".tar.gz"):
            with gzip.open(filepath, "rb") as f:
                return f.read(num_bytes)

        elif lower.endswith((".tar.gz", ".tgz", ".tar")):
            with tarfile.open(filepath, "r:*") as tf:
                for member in tf:
                    if member.isfile() and member.name.lower().endswith(INNER_SNIFF_EXTS):
                        f = tf.extractfile(member)
                        if f:
                            return f.read(num_bytes)

        elif lower.endswith(".7z") and HAS_7Z:
            with py7zr.SevenZipFile(filepath, mode="r") as z:
                names = [info.filename for info in z.list() if not info.is_directory]
                targets = [n for n in names if n.lower().endswith(BINARY_SNIFF_EXTS)] + [n for n in names if n.lower().endswith(TEXT_SNIFF_EXTS)] or names
                if targets:
                    target = targets[0]
                    # Si el nombre interno dentro del .7z ya trae X.Y.Z.BUILD, devolverlo sin extraer a disco
                    m_inner = re.search(r"(?<!\d)\d{1,2}\.\d{1,2}\.\d{1,2}[a-z]?[._](\d{4,5})(?!\d)", target, re.IGNORECASE)
                    if m_inner:
                        b_in = int(m_inner.group(1))
                        if 1000 <= b_in <= 200000:
                            return f"PKT_NAME_BUILD:{b_in}".encode("utf-8")
                    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmpdir:
                        z.extract(path=tmpdir, targets=[target])
                        extracted_path = os.path.join(tmpdir, *target.replace("\\", "/").split("/"))
                        if os.path.isfile(extracted_path):
                            if extracted_path.lower().endswith((".sqlite", ".sqlite3", ".db")):
                                b_sql = parse_sqlite_sniff(extracted_path)
                                if b_sql:
                                    return f"PKT_NAME_BUILD:{b_sql}".encode("utf-8")
                            with open(extracted_path, "rb") as ef:
                                return ef.read(num_bytes)
    except Exception:
                        z.reset()
                        extracted = z.readall()
    except Exception:
        return b""
    return b""


def extract_build_from_any_file(filepath: str, config: dict = None):
    # Si el nombre ya tiene formato wow_VER_BUILD_...
    m_wow = re.match(r"^wow_\d+_(\d{4,5})_", os.path.basename(filepath), re.IGNORECASE)
    if m_wow:
        b_w = int(m_wow.group(1))
        if 1000 <= b_w <= 200000:
            return b_w
    lower = filepath.lower()

    if lower.endswith((".sqlite", ".sqlite3", ".db")):
        b = parse_sqlite_sniff(filepath)
        if b:
            return b

    raw_bytes = read_initial_stream_bytes(filepath, 65536)

    if raw_bytes:
        if raw_bytes.startswith(b"PKT_NAME_BUILD:"):
            return int(raw_bytes.split(b":", 1)[1])
        build = parse_pkt_bytes(raw_bytes[:16])
        if build:
            return build

        build = parse_wpp_text_header(raw_bytes)
        if build:
            return build

        if len(raw_bytes) >= 12 and raw_bytes[0:4] == b"\xec\x01\x00\x00":
            ts_val = struct.unpack("<I", raw_bytes[8:12])[0]
            if 1100000000 <= ts_val <= 1800000000:
                b_est = estimate_build_from_unix_ts(str(ts_val))
                if b_est:
                    return b_est

        idx = raw_bytes.find(b"PKT", 1)
        while idx != -1 and idx + 12 <= len(raw_bytes):
            build = parse_pkt_bytes(raw_bytes[idx:idx + 16])
            if build:
                return build
            idx = raw_bytes.find(b"PKT", idx + 1)

    if config:
        fname = os.path.basename(filepath)
        exact_builds = config.get("exact_builds", {})

        # 1. Buscar patrón X.Y.Z.BUILD en el nombre del archivo (ej: 9.0.2.36839_...7z)
        m_full = re.search(r"(?<!\d)(\d{1,2})\.(\d{1,2})\.(\d{1,2}[a-z]?)\.(\d{4,5})(?!\d)", fname, re.IGNORECASE)
        if m_full:
            b_val = int(m_full.group(4))
            if 1000 <= b_val <= 200000:
                return b_val

        # 2. Buscar build al principio o separado por _ o - (ej: 24461_2017-07-25...7z)
        if re.match(r"^2007-12-\d{2}", fname):
            return 7561

        # 3. Deducir build si la carpeta padre tiene formato V*_X_Y_BUILD (ej: V4_3_0a_15050, V5_4_2_17688)
        parent_folder = os.path.basename(os.path.dirname(filepath))
        m_dir_build = re.search(r"V\d+_\d+_\d+[a-z]?_(\d{4,5})$", parent_folder, re.IGNORECASE)
        if m_dir_build:
            b_dir = int(m_dir_build.group(1))
            if 1000 <= b_dir <= 200000:
                return b_dir

        # 4. Deducir build si la carpeta padre es solo el parche V*_X_Y (ej: V4_4_0, V7_3_5, V9_0_5)
        m_dir_patch = re.match(r"^V(\d+_\d+_\d+[a-z]?)$", parent_folder, re.IGNORECASE)
        if m_dir_patch:
            prefix_target = f"V{m_dir_patch.group(1)}_".lower()
            for b_str, (_, sug_path) in exact_builds.items():
                if sug_path.split("/")[-1].lower().startswith(prefix_target):
                    return int(b_str)

        m_unix_name = re.match(r"^(\d{10})(?:[-_])", fname)
        if m_unix_name:
            ts_n = int(m_unix_name.group(1))
            if 1100000000 <= ts_n <= 1800000000:
                b_est = estimate_build_from_unix_ts(str(ts_n))
                if b_est:
                    return b_est

        for m_b in BUILD_REGEX.finditer(fname):
            b_val = int(m_b.group(1))
            # Evitar años como 2017, 2020, 2021
            if 1995 <= b_val <= 2035:
                continue
            if str(b_val) in exact_builds or (4000 <= b_val <= 150000):
                return b_val

    return None


FULL_VER_IN_NAME_REGEX = re.compile(r"(?<!\d)(\d{1,2})\.(\d{1,2})\.(\d{1,2}[a-z]?)(?:\.(\d{4,5}(?:\.\d)?))?(?!\d)", re.IGNORECASE)

def infer_patch_from_known_builds(build: int, config: dict):
    """Deduce el parche X_Y_Z buscando el build conocido inmediatamente anterior en exact_builds."""
    exact_builds = config.get("exact_builds", {})
    candidates = []
    for b_str, (maj, path) in exact_builds.items():
        if b_str.isdigit() and "/" in path:
            b_num = int(b_str)
            folder = path.split("/")[-1]
            # Extraer V9_1_0 de V9_1_0_39185
            parts = folder.split("_")
            if len(parts) >= 4:
                patch_prefix = "_".join(parts[:3])  # ej: V9_1_0
                candidates.append((b_num, maj, patch_prefix))

    candidates.sort(key=lambda x: x[0])
    chosen = None
    for b_num, maj, patch_prefix in candidates:
        if b_num <= build:
            chosen = (maj, patch_prefix)
        else:
            break

    if chosen:
        maj, patch_prefix = chosen
        return (maj, f"V{maj}/{patch_prefix}_{build}")
    return None

def get_version_info_from_build_and_name(build: int, filename: str, config: dict, current_dir: str = "") -> tuple:
    build_str = str(build)
    exact_builds = config.get("exact_builds", {})
    if build_str in exact_builds:
        return tuple(exact_builds[build_str])

    # 1. Si el nombre del archivo trae X.Y.Z explícito (ej: 9.1.0.40000 o 12.0.1.6652.7)
    if filename:
        for m in FULL_VER_IN_NAME_REGEX.finditer(filename):
            maj, mino, pat, _ = m.groups()
            return (maj, f"V{maj}/V{maj}_{mino}_{pat}_{build}")

    # 2. Deducir el parche real por rango de build (ej: 40000 está entre 39185 y 40871 -> V9_1_0_40000)
    inferred = infer_patch_from_known_builds(build, config)
    if inferred:
        return inferred

    # 3. Fallback general
    for rule in config.get("fallback_ranges", []):
        if build <= rule["max_build"]:
            return (rule["major"], rule["path"])

    return ("0", "Desconocido")
