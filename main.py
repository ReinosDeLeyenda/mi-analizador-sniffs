import os
import shutil
import threading
import queue
import re
import tkinter as tk
from tkinter import ttk, filedialog, messagebox, simpledialog

try:
    from tkinterdnd2 import DND_FILES, TkinterDnD
    HAS_DND = True
except ImportError:
    HAS_DND = False

from cache_manager import CacheManager
from sniff_parser import (
    HAS_7Z,
    VALID_SNIFF_EXTS,
    load_version_config,
    get_version_info_from_build,
    get_version_info_from_build_and_name,
    extract_build_from_any_file,
)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
CONFIG_FILE = os.path.join(BASE_DIR, "wow_versions.json")
CACHE_DB_FILE = os.path.join(BASE_DIR, "sniffs_cache.db")


class SniffOrganizerApp:
    def __init__(self, root):
        self.root = root
        self.root.title("WoW Sniff Analyzer & Organizer (PKT / WPP TXT / SQLite / Comprimidos)")
        self.root.geometry("1480x730")

        self.cache = CacheManager(CACHE_DB_FILE)
        self.config = load_version_config(CONFIG_FILE)

        self.source_dir = self.cache.get_state("last_source_dir", "")
        self.base_dest_dir = self.cache.get_state("last_dest_dir", "")

        self.all_scanned_items = []
        self.sniffs_data = {}
        self.dragged_item = None
        self.sort_reverse = {}
        self.selected_expansion_key = "Todas"

        self.scan_thread = None
        self.cancel_event = threading.Event()
        self.ui_queue = queue.Queue()
        self.render_job = None

        self._setup_ui()
        self._refresh_expansion_combo()
        self.populate_dest_tree()

        if self.source_dir and os.path.isdir(self.source_dir):
            self.lbl_source.config(text=self.source_dir, foreground="black")
        else:
            self.source_dir = ""

        if self.base_dest_dir and os.path.isdir(self.base_dest_dir):
            self.lbl_dest.config(text=self.base_dest_dir, foreground="black")
            self.populate_dest_tree()
        else:
            self.base_dest_dir = ""

        if self.source_dir:
            self.root.after(150, self.start_scan_thread)

        self.root.protocol("WM_DELETE_WINDOW", self.on_close)

    def _setup_ui(self):
        top_frame = ttk.Frame(self.root, padding=10)
        top_frame.pack(fill=tk.X)

        self.btn_source = ttk.Button(top_frame, text="1. Carpeta Raíz Origen", command=self.select_source_dir)
        self.btn_source.pack(side=tk.LEFT, padx=5)
        self.lbl_source = ttk.Label(top_frame, text="No seleccionada", foreground="gray")
        self.lbl_source.pack(side=tk.LEFT, padx=5)

        ttk.Button(top_frame, text="2. Carpeta Base Destino", command=self.select_dest_dir).pack(side=tk.LEFT, padx=(15, 5))
        self.lbl_dest = ttk.Label(top_frame, text="No seleccionada", foreground="gray")
        self.lbl_dest.pack(side=tk.LEFT, padx=5)

        ttk.Button(top_frame, text="🔄 Recargar JSON", command=self.reload_json).pack(side=tk.RIGHT, padx=4)
        ttk.Button(top_frame, text="🗑️ Limpiar Caché", command=self.clear_cache_action).pack(side=tk.RIGHT, padx=4)
        self.btn_cancel = ttk.Button(top_frame, text="⏹ Cancelar Escaneo", command=self.cancel_scan, state=tk.DISABLED)
        self.btn_cancel.pack(side=tk.RIGHT, padx=4)

        filter_frame = ttk.Frame(self.root, padding=(10, 0, 10, 5))
        filter_frame.pack(fill=tk.X)

        ttk.Label(filter_frame, text="Expansión:").pack(side=tk.LEFT, padx=(0, 5))
        self.var_expansion = tk.StringVar(value="Todas (0)")
        self.combo_expansion = ttk.Combobox(
            filter_frame,
            textvariable=self.var_expansion,
            values=["Todas (0)"],
            width=24,
            state="readonly",
        )
        self.combo_expansion.pack(side=tk.LEFT, padx=(0, 8))
        self.combo_expansion.bind("<<ComboboxSelected>>", self._on_expansion_selected)

        self.var_only_unorganized = tk.BooleanVar(value=True)
        ttk.Checkbutton(
            filter_frame,
            text="Ocultar ya organizados",
            variable=self.var_only_unorganized,
            command=self.apply_filters,
        ).pack(side=tk.LEFT)

        self.var_hide_same_folder = tk.BooleanVar(value=False)
        ttk.Checkbutton(
            filter_frame,
            text="Ocultar si ya está en su ruta",
            variable=self.var_hide_same_folder,
            command=self.apply_filters,
        ).pack(side=tk.LEFT, padx=(8, 0))

        saved_ignore_unknown = self.cache.get_state("ignore_unknown", "0") == "1"
        self.var_ignore_unknown = tk.BooleanVar(value=saved_ignore_unknown)
        ttk.Checkbutton(
            filter_frame,
            text="Ignorar desconocida",
            variable=self.var_ignore_unknown,
            command=self._on_toggle_ignore_unknown,
        ).pack(side=tk.LEFT, padx=(8, 0))

        ttk.Label(filter_frame, text="Buscar:").pack(side=tk.LEFT, padx=(10, 4))
        self.var_search = tk.StringVar()
        self.search_after_id = None
        self.var_search.trace_add("write", self._on_search_debounced)
        ttk.Entry(filter_frame, textvariable=self.var_search, width=18).pack(side=tk.LEFT)

        ttk.Label(filter_frame, text="Máx:").pack(side=tk.LEFT, padx=(8, 4))
        self.var_max_rows = tk.StringVar(value="2000")
        combo_limit = ttk.Combobox(
            filter_frame,
            textvariable=self.var_max_rows,
            values=["500", "2000", "5000", "Todos"],
            width=6,
            state="readonly",
        )
        combo_limit.pack(side=tk.LEFT)
        combo_limit.bind("<<ComboboxSelected>>", lambda e: self.apply_filters())

        ttk.Button(
            filter_frame,
            text="☑️ Seleccionar Visibles",
            command=self.select_all_visible,
        ).pack(side=tk.RIGHT, padx=2)

        ttk.Button(
            filter_frame,
            text="🎯 Seleccionar Build",
            command=self.select_same_build,
        ).pack(side=tk.RIGHT, padx=2)

        paned = ttk.PanedWindow(self.root, orient=tk.HORIZONTAL)
        paned.pack(fill=tk.BOTH, expand=True, padx=10, pady=5)

        left_frame = ttk.Labelframe(
            paned,
            text="Sniffs Detectados (Ctrl+A para seleccionar visibles | Arrastra hacia la derecha)",
            padding=5,
        )
        paned.add(left_frame, weight=3)

        columns = ("estado", "carpeta_actual", "original", "version", "build", "sugerido", "nuevo_nombre")
        self.tree_sniffs = ttk.Treeview(left_frame, columns=columns, show="headings", selectmode="extended")

        headers = {
            "estado": ("Estado", 130),
            "carpeta_actual": ("Carpeta Actual", 145),
            "original": ("Archivo Original", 170),
            "version": ("WoW", 50),
            "build": ("Build", 55),
            "sugerido": ("Ruta Sugerida", 155),
            "nuevo_nombre": ("Nuevo Nombre (wow_v_build_nombre)", 230),
        }

        for col, (text, width) in headers.items():
            self.tree_sniffs.heading(col, text=text, command=lambda c=col: self.sort_column(c))
            anchor = tk.CENTER if col in ("version", "build") else tk.W
            self.tree_sniffs.column(col, width=width, anchor=anchor)

        scrollbar_left = ttk.Scrollbar(left_frame, orient=tk.VERTICAL, command=self.tree_sniffs.yview)
        self.tree_sniffs.configure(yscroll=scrollbar_left.set)

        self.tree_sniffs.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        scrollbar_left.pack(side=tk.RIGHT, fill=tk.Y)

        self.tree_sniffs.bind("<ButtonPress-1>", self.on_drag_start)
        self.tree_sniffs.bind("<B1-Motion>", self.on_drag_motion)
        self.tree_sniffs.bind("<ButtonRelease-1>", self.on_drag_release)
        self.tree_sniffs.bind("<Control-a>", lambda e: self.select_all_visible())
        self.tree_sniffs.bind("<Control-A>", lambda e: self.select_all_visible())
        self.tree_sniffs.bind("<Control-b>", lambda e: self.select_same_build())
        self.tree_sniffs.bind("<Control-B>", lambda e: self.select_same_build())
        self.tree_sniffs.bind("<Button-3>", self.on_right_click_sniff)
        if HAS_DND:
            self.root.drop_target_register(DND_FILES)
            self.root.dnd_bind("<<Drop>>", self.on_external_file_drop)

        right_frame = ttk.Labelframe(paned, text="Directorios Destino", padding=5)
        paned.add(right_frame, weight=1)

        tree_container = ttk.Frame(right_frame)
        tree_container.pack(fill=tk.BOTH, expand=True, pady=(0, 5))

        self.tree_dirs = ttk.Treeview(tree_container, show="tree", selectmode="browse")
        if HAS_DND:
            self.tree_dirs.drop_target_register(DND_FILES)
            self.tree_dirs.dnd_bind("<<Drop>>", self.on_external_drop_to_dir)
        scrollbar_right = ttk.Scrollbar(tree_container, orient=tk.VERTICAL, command=self.tree_dirs.yview)
        self.tree_dirs.configure(yscroll=scrollbar_right.set)

        self.tree_dirs.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        scrollbar_right.pack(side=tk.RIGHT, fill=tk.Y)

        btn_row = ttk.Frame(right_frame)
        btn_row.pack(fill=tk.X, pady=2)
        ttk.Button(btn_row, text="Expandir Todo", command=lambda: self.toggle_all_nodes(True)).pack(
            side=tk.LEFT, expand=True, fill=tk.X, padx=(0, 2)
        )
        ttk.Button(btn_row, text="Contraer Todo", command=lambda: self.toggle_all_nodes(False)).pack(
            side=tk.LEFT, expand=True, fill=tk.X, padx=(2, 0)
        )

        ttk.Button(
            right_frame,
            text="✏️ Renombrar Seleccionados (en su carpeta)",
            command=self.rename_selected_in_place,
        ).pack(fill=tk.X, pady=2)

        ttk.Button(
            right_frame,
            text="⚡ Mover y Renombrar a su Sugerida",
            command=self.move_to_suggested,
        ).pack(fill=tk.X, pady=2)

        ttk.Button(
            right_frame,
            text="+ Crear Subcarpeta en Selección",
            command=self.create_custom_subfolder,
        ).pack(fill=tk.X, pady=2)

        ttk.Button(
            right_frame,
            text="🧹 Eliminar Carpetas Vacías",
            command=self.remove_empty_folders,
        ).pack(fill=tk.X, pady=2)

        bottom_bar = ttk.Frame(self.root, relief=tk.SUNKEN)
        bottom_bar.pack(fill=tk.X)

        msg_7z = " (.7z activo)" if HAS_7Z else ""
        self.status_var = tk.StringVar(
            value=f"Listo. Soporta .pkt, .txt (WPP), .sql, .sqlite y comprimidos.{msg_7z}"
        )
        ttk.Label(bottom_bar, textvariable=self.status_var, anchor=tk.W, padding=5).pack(
            side=tk.LEFT, fill=tk.X, expand=True
        )

        self.progress = ttk.Progressbar(bottom_bar, mode="indeterminate", length=180)
        self.progress.pack(side=tk.RIGHT, padx=8, pady=4)
    def select_all_visible(self):
        all_rows = self.tree_sniffs.get_children()
        if all_rows:
            self.tree_sniffs.selection_set(all_rows)
            self.tree_sniffs.focus_set()
            self.status_var.set(f"{len(all_rows)} sniffs visibles seleccionados.")
        return "break"

    def select_same_build(self):
        all_rows = self.tree_sniffs.get_children()
        if not all_rows:
            return "break"

        selected = self.tree_sniffs.selection()
        if selected:
            target_build = self.tree_sniffs.set(selected[0], "build")
            matching = [r for r in all_rows if self.tree_sniffs.set(r, "build") == target_build]
            self.tree_sniffs.selection_set(matching)
            self.tree_sniffs.focus_set()
            self.status_var.set(f"{len(matching)} sniffs visibles del build {target_build} seleccionados.")
            return "break"

        builds = sorted({self.tree_sniffs.set(r, "build") for r in all_rows}, key=lambda b: int(b) if b.isdigit() else 0)
        dialog = tk.Toplevel(self.root)
        dialog.title("Seleccionar Build")
        dialog.geometry("260x120")
        ttk.Label(dialog, text="Elige un build visible:").pack(pady=(10, 4))
        var_b = tk.StringVar(value=builds[0])
        combo = ttk.Combobox(dialog, textvariable=var_b, values=builds, state="readonly", width=18)
        combo.pack(pady=4)

        def confirm():
            tb = var_b.get()
            matching = [r for r in all_rows if self.tree_sniffs.set(r, "build") == tb]
            self.tree_sniffs.selection_set(matching)
            self.tree_sniffs.focus_set()
            self.status_var.set(f"{len(matching)} sniffs visibles del build {tb} seleccionados.")
            dialog.destroy()

        ttk.Button(dialog, text="Seleccionar", command=confirm).pack(pady=6)
        return "break"

    def remove_empty_folders(self):
        if not self.base_dest_dir or not os.path.isdir(self.base_dest_dir):
            messagebox.showwarning("Aviso", "Selecciona primero una Carpeta Base Destino.")
            return

        removed = 0
        for root_dir, dirs, files in os.walk(self.base_dest_dir, topdown=False):
            if os.path.normpath(root_dir) == os.path.normpath(self.base_dest_dir):
                continue
            try:
                if not os.listdir(root_dir):
                    os.rmdir(root_dir)
                    removed += 1
            except OSError:
                pass

        self.populate_dest_tree()
        self.status_var.set(f"Limpieza completada: {removed} carpeta(s) vacía(s) eliminada(s).")

    def _refresh_expansion_combo(self):
        only_unorganized = self.var_only_unorganized.get()
        hide_same_folder = self.var_hide_same_folder.get()
        ignore_unknown = self.var_ignore_unknown.get()

        counts = {}
        total_eligible = 0
        for item in self.all_scanned_items:
            if only_unorganized and item["is_ok"]:
                continue
            if hide_same_folder and item["in_target_folder"]:
                continue
            if ignore_unknown and item["is_unknown"]:
                continue
            grp = item["expansion_group"]
            counts[grp] = counts.get(grp, 0) + 1
            total_eligible += 1

        expansions = list(self.config.get("expansion_tree", {}).keys())
        all_keys = ["Todas"] + expansions + ["Desconocido"]

        if self.selected_expansion_key not in all_keys:
            self.selected_expansion_key = "Todas"

        formatted_options = []
        selected_label = ""
        for key in all_keys:
            cnt = total_eligible if key == "Todas" else counts.get(key, 0)
            label = f"{key} ({cnt})"
            formatted_options.append(label)
            if key == self.selected_expansion_key:
                selected_label = label

        self.combo_expansion["values"] = formatted_options
        self.var_expansion.set(selected_label)

    def _on_expansion_selected(self, event=None):
        raw_val = self.var_expansion.get()
        self.selected_expansion_key = raw_val.rsplit(" (", 1)[0] if " (" in raw_val else raw_val

        if self.selected_expansion_key not in ("Todas", "Desconocido") and self.tree_dirs.exists(self.selected_expansion_key):
            self.tree_dirs.item(self.selected_expansion_key, open=True)
            self.tree_dirs.see(self.selected_expansion_key)

        self.apply_filters()

    def _on_toggle_ignore_unknown(self):
        self.cache.set_state("ignore_unknown", "1" if self.var_ignore_unknown.get() else "0")
        self.apply_filters()

    def _on_search_debounced(self, *args):
        if self.search_after_id:
            self.root.after_cancel(self.search_after_id)
        self.search_after_id = self.root.after(250, self.apply_filters)

    def clear_cache_action(self):
        if messagebox.askyesno("Limpiar Caché", "¿Borrar la caché de archivos escaneados y volver a analizar desde cero?"):
            self.cache.clear_sniff_cache()
            if self.source_dir:
                self.start_scan_thread()
            else:
                self.status_var.set("Caché SQLite vaciada.")

    def reload_json(self):
        self.config = load_version_config(CONFIG_FILE)
        self._refresh_expansion_combo()
        self.populate_dest_tree()
        if self.source_dir:
            self.start_scan_thread()
        self.status_var.set("wow_versions.json recargado.")

    def populate_dest_tree(self):
        self.tree_dirs.delete(*self.tree_dirs.get_children())
        expansion_tree = self.config.get("expansion_tree", {})

        for expansion_name, subversions in expansion_tree.items():
            parent_id = expansion_name
            self.tree_dirs.insert("", tk.END, iid=parent_id, text=f"📁 {expansion_name}", open=False)
            for sub in subversions:
                child_rel_path = f"{expansion_name}/{sub}"
                self.tree_dirs.insert(parent_id, tk.END, iid=child_rel_path, text=f"📂 {sub}")

        if self.base_dest_dir and os.path.exists(self.base_dest_dir):
            for entry in sorted(os.listdir(self.base_dest_dir)):
                full_entry = os.path.join(self.base_dest_dir, entry)
                if os.path.isdir(full_entry):
                    if not self.tree_dirs.exists(entry):
                        self.tree_dirs.insert("", tk.END, iid=entry, text=f"📁 {entry}", open=False)
                    for sub_entry in sorted(os.listdir(full_entry)):
                        if os.path.isdir(os.path.join(full_entry, sub_entry)):
                            rel_sub = f"{entry}/{sub_entry}"
                            if not self.tree_dirs.exists(rel_sub):
                                self.tree_dirs.insert(entry, tk.END, iid=rel_sub, text=f"📂 {sub_entry}")

    def toggle_all_nodes(self, expand: bool):
        for item in self.tree_dirs.get_children():
            self.tree_dirs.item(item, open=expand)

    def select_source_dir(self):
        folder = filedialog.askdirectory(title="Selecciona la carpeta raíz con los sniffs")
        if folder:
            self.source_dir = folder
            self.lbl_source.config(text=folder, foreground="black")
            self.cache.set_state("last_source_dir", folder)
            if not self.base_dest_dir:
                self.base_dest_dir = folder
                self.lbl_dest.config(text=folder, foreground="black")
                self.cache.set_state("last_dest_dir", folder)
            self.populate_dest_tree()
            self.start_scan_thread()

    def select_dest_dir(self):
        folder = filedialog.askdirectory(title="Selecciona la carpeta base destino")
        if folder:
            self.base_dest_dir = folder
            self.lbl_dest.config(text=folder, foreground="black")
            self.cache.set_state("last_dest_dir", folder)
            self.populate_dest_tree()
            self.apply_filters()

    def cancel_scan(self):
        self.cancel_event.set()
        self.status_var.set("Cancelando escaneo...")

    def start_scan_thread(self):
        if self.scan_thread and self.scan_thread.is_alive():
            self.cancel_event.set()
            self.scan_thread.join(timeout=0.5)

        if self.render_job:
            self.root.after_cancel(self.render_job)
            self.render_job = None

        self.cancel_event.clear()
        self.all_scanned_items.clear()
        self.tree_sniffs.delete(*self.tree_sniffs.get_children())
        self.sniffs_data.clear()

        self.btn_source.config(state=tk.DISABLED)
        self.btn_cancel.config(state=tk.NORMAL)
        self.progress.start(12)
        self.status_var.set("Cargando caché y recorriendo subdirectorios...")

        self.scan_thread = threading.Thread(
            target=self._worker_scan,
            args=(self.source_dir, self.base_dest_dir, self.config),
            daemon=True,
        )
        self.scan_thread.start()
        self.root.after(100, self._poll_scan_queue)

    def _compute_item_status(self, item: dict):
        same_root = bool(self.base_dest_dir) and (
            os.path.normpath(self.source_dir) == os.path.normpath(self.base_dest_dir)
        )
        in_target_folder = same_root and (item["current_dir"].replace("\\", "/").strip("/").lower() == item["suggested_path"].replace("\\", "/").strip("/").lower())
        name_ok = item["original_name"].lower() == item["new_name"].lower()
        is_already_ok = in_target_folder and name_ok

        if item["is_unknown"]:
            status_label = "❓ Desconocido"
        elif is_already_ok:
            status_label = "✅ OK"
        elif in_target_folder and not name_ok:
            status_label = "✏️ Falta renombrar"
        elif not in_target_folder and name_ok:
            status_label = "📦 Falta mover"
        else:
            status_label = "📦✏️ Mover y renombrar"

        item["in_target_folder"] = in_target_folder
        item["name_ok"] = name_ok
        item["is_ok"] = is_already_ok
        item["status_label"] = status_label
    def _worker_scan(self, source_dir: str, base_dest_dir: str, config: dict):
        cache_map = self.cache.load_all_cache_map()
        cache_db_norm = os.path.normpath(CACHE_DB_FILE)

        pending_db_upserts = []
        scanned_list = []
        expansions_to_open = set()
        cache_hits = 0
        disk_reads = 0

        for root_dir, _, files in os.walk(source_dir):
            if self.cancel_event.is_set():
                break

            for filename in files:
                if self.cancel_event.is_set():
                    break
                if not filename.lower().endswith(VALID_SNIFF_EXTS):
                    continue

                filepath = os.path.join(root_dir, filename)
                norm_path = os.path.normpath(filepath)

                if norm_path == cache_db_norm:
                    continue

                try:
                    st = os.stat(filepath)
                except OSError:
                    continue

                rel_current_dir = os.path.relpath(root_dir, source_dir).replace("\\", "/")
                if rel_current_dir == ".":
                    rel_current_dir = "(Raíz)"

                cached = cache_map.get(norm_path)
                if cached and cached[0] == st.st_size and abs(cached[1] - st.st_mtime) < 0.001:
                    build = cached[2]
                    cache_hits += 1
                else:
                    build = extract_build_from_any_file(filepath, config)
                    pending_db_upserts.append((norm_path, st.st_size, st.st_mtime, build))
                    disk_reads += 1

                if len(pending_db_upserts) >= 200:
                    self.cache.upsert_batch(pending_db_upserts)
                    pending_db_upserts.clear()

                if build:
                    major_ver, suggested_rel_path = get_version_info_from_build_and_name(build, filename, config, rel_current_dir)
                    suggested_rel_path = suggested_rel_path.replace("\\", "/")
                    expansion_group = suggested_rel_path.split("/")[0]
                    expansions_to_open.add(expansion_group)
                    is_unknown = major_ver == "0" or suggested_rel_path == "Desconocido"
                else:
                    build = "0"
                    major_ver = "0"
                    suggested_rel_path = "Desconocido"
                    expansion_group = "Desconocido"
                    is_unknown = True

                expected_prefix = f"wow_{major_ver}_{build}_"
                if filename.lower().startswith(expected_prefix.lower()):
                    new_name = filename
                else:
                    base_name = filename[4:] if filename.lower().startswith("wow_") else filename
                    new_name = f"{expected_prefix}{base_name}"

                item = {
                    "filepath": filepath,
                    "current_dir": rel_current_dir,
                    "original_name": filename,
                    "version": major_ver,
                    "build": str(build),
                    "expansion_group": expansion_group,
                    "suggested_path": suggested_rel_path,
                    "new_name": new_name,
                    "is_unknown": is_unknown,
                }
                self._compute_item_status(item)
                scanned_list.append(item)

                if (cache_hits + disk_reads) % 250 == 0:
                    self.ui_queue.put(("progress", cache_hits + disk_reads, cache_hits, disk_reads))

        if pending_db_upserts:
            self.cache.upsert_batch(pending_db_upserts)

        if not self.cancel_event.is_set():
            self.cache.prune_missing_under(source_dir)

        self.ui_queue.put(("done", scanned_list, expansions_to_open, cache_hits, disk_reads, self.cancel_event.is_set()))

    def _poll_scan_queue(self):
        try:
            while True:
                msg = self.ui_queue.get_nowait()
                kind = msg[0]
                if kind == "progress":
                    _, total_now, hits, reads = msg
                    self.status_var.set(f"Escaneando... {total_now} archivos procesados (Caché: {hits} | Disco: {reads})")
                elif kind == "done":
                    _, scanned_list, expansions_to_open, hits, reads, cancelled = msg
                    self.progress.stop()
                    self.btn_source.config(state=tk.NORMAL)
                    self.btn_cancel.config(state=tk.DISABLED)

                    self.all_scanned_items = scanned_list
                    self.toggle_all_nodes(False)
                    for exp in expansions_to_open:
                        if self.tree_dirs.exists(exp):
                            self.tree_dirs.item(exp, open=True)

                    state_txt = "Escaneo cancelado. " if cancelled else ""
                    self.apply_filters(extra_info=f"{state_txt}Caché: {hits} | Disco: {reads}")
                    return
        except queue.Empty:
            pass

        self.root.after(100, self._poll_scan_queue)
    def apply_filters(self, extra_info: str = ""):
        if self.render_job:
            self.root.after_cancel(self.render_job)
            self.render_job = None

        self._refresh_expansion_combo()

        self.tree_sniffs.delete(*self.tree_sniffs.get_children())
        self.sniffs_data.clear()

        selected_exp = self.selected_expansion_key
        only_unorganized = self.var_only_unorganized.get()
        hide_same_folder = self.var_hide_same_folder.get()
        ignore_unknown = self.var_ignore_unknown.get()
        search_term = self.var_search.get().strip().lower()
        max_val = self.var_max_rows.get()
        max_rows = None if max_val == "Todos" else int(max_val)

        filtered = []
        for item in self.all_scanned_items:
            if selected_exp != "Todas" and item["expansion_group"] != selected_exp:
                continue
            if only_unorganized and item["is_ok"]:
                continue
            if hide_same_folder and item["in_target_folder"]:
                continue
            if ignore_unknown and item["is_unknown"]:
                continue
            if search_term:
                haystack = f"{item['status_label']} {item['current_dir']} {item['original_name']} {item['build']} {item['suggested_path']}".lower()
                if search_term not in haystack:
                    continue
            filtered.append(item)

        total_filtered = len(filtered)
        to_render = filtered[:max_rows] if max_rows else filtered

        def insert_batch(start_idx=0):
            batch_size = 250
            end_idx = min(start_idx + batch_size, len(to_render))
            for i in range(start_idx, end_idx):
                item = to_render[i]
                item_id = self.tree_sniffs.insert(
                    "",
                    tk.END,
                    values=(
                        item["status_label"],
                        item["current_dir"],
                        item["original_name"],
                        f"WoW {item['version']}",
                        item["build"],
                        item["suggested_path"],
                        item["new_name"],
                    ),
                )
                self.sniffs_data[item_id] = item

            if end_idx < len(to_render):
                self.render_job = self.root.after(15, insert_batch, end_idx)
            else:
                self.render_job = None
                total_all = len(self.all_scanned_items)
                limit_note = f" [limitado a {len(to_render)} de {total_filtered} filtrados]" if len(to_render) < total_filtered else ""
                suffix = f" ({extra_info})" if extra_info else ""
                self.status_var.set(f"Mostrando {len(to_render)} de {total_all} sniffs.{limit_note}{suffix}")

        insert_batch(0)

    def sort_column(self, col):
        reverse = self.sort_reverse.get(col, False)
        items = [(self.tree_sniffs.set(k, col), k) for k in self.tree_sniffs.get_children("")]
        items.sort(key=lambda t: int(t[0]) if col == "build" and t[0].isdigit() else t[0].lower(), reverse=reverse)

        for index, (_, k) in enumerate(items):
            self.tree_sniffs.move(k, "", index)
        self.sort_reverse[col] = not reverse

    def create_custom_subfolder(self):
        if not self.base_dest_dir:
            messagebox.showwarning("Aviso", "Primero selecciona una Carpeta Base Destino.")
            return

        selected_node = self.tree_dirs.selection()
        parent_rel = selected_node[0] if selected_node else ""

        dialog = tk.Toplevel(self.root)
        dialog.title("Nueva Subcarpeta")
        dialog.geometry("320x130")
        lbl_txt = f"Dentro de: {parent_rel or 'Raíz Destino'}"
        ttk.Label(dialog, text=lbl_txt, foreground="blue").pack(pady=(8, 2))
        ttk.Label(dialog, text="Nombre de la nueva carpeta:").pack(pady=2)
        entry = ttk.Entry(dialog, width=30)
        entry.pack(pady=5)
        entry.focus()

        def confirm():
            name = entry.get().strip()
            if name:
                target_path = (
                    os.path.join(self.base_dest_dir, parent_rel, name)
                    if parent_rel
                    else os.path.join(self.base_dest_dir, name)
                )
                os.makedirs(target_path, exist_ok=True)
                self.populate_dest_tree()
                if parent_rel and self.tree_dirs.exists(parent_rel):
                    self.tree_dirs.item(parent_rel, open=True)
            dialog.destroy()

        ttk.Button(dialog, text="Crear", command=confirm).pack(pady=5)

    def on_drag_start(self, event):
        if self.tree_sniffs.identify_region(event.x, event.y) == "heading":
            return
        item = self.tree_sniffs.identify_row(event.y)
        if item:
            if item not in self.tree_sniffs.selection():
                self.tree_sniffs.selection_set(item)
            self.dragged_item = self.tree_sniffs.selection()

    def on_drag_motion(self, event):
        if not self.dragged_item:
            return
        self.root.config(cursor="hand2")

        x_root, y_root = event.x_root, event.y_root
        widget_under = self.root.winfo_containing(x_root, y_root)
        if widget_under == self.tree_dirs:
            rel_y = y_root - self.tree_dirs.winfo_rooty()
            target_iid = self.tree_dirs.identify_row(rel_y)
            if target_iid:
                self.tree_dirs.selection_set(target_iid)

    def on_drag_release(self, event):
        self.root.config(cursor="")
        if not self.dragged_item:
            return

        x_root, y_root = event.x_root, event.y_root
        widget_under = self.root.winfo_containing(x_root, y_root)

        if widget_under == self.tree_dirs:
            rel_y = y_root - self.tree_dirs.winfo_rooty()
            target_iid = self.tree_dirs.identify_row(rel_y)
            if target_iid:
                self.process_move(self.dragged_item, target_iid)

        self.dragged_item = None
    def rename_selected_in_place(self):
        selected = self.tree_sniffs.selection()
        if not selected:
            messagebox.showinfo("Info", "Selecciona uno o más sniffs de la lista izquierda.")
            return

        renamed_count = 0
        for item_id in selected:
            info = self.sniffs_data.get(item_id)
            if not info or info["original_name"] == info["new_name"]:
                continue

            current_folder = os.path.dirname(info["filepath"])
            dest_path = os.path.join(current_folder, info["new_name"])

            if os.path.abspath(info["filepath"]) == os.path.abspath(dest_path):
                continue

            if os.path.exists(dest_path):
                base, ext = os.path.splitext(info["new_name"])
                dest_path = os.path.join(current_folder, f"{base}_dup{ext}")

            try:
                old_path = info["filepath"]
                os.rename(old_path, dest_path)
                self.cache.move_entry(old_path, dest_path)

                info["filepath"] = dest_path
                info["original_name"] = os.path.basename(dest_path)
                info["new_name"] = info["original_name"]
                self._compute_item_status(info)

                if self.var_only_unorganized.get() and info["is_ok"]:
                    self.tree_sniffs.delete(item_id)
                    del self.sniffs_data[item_id]
                else:
                    self.tree_sniffs.item(
                        item_id,
                        values=(
                            info["status_label"],
                            info["current_dir"],
                            info["original_name"],
                            f"WoW {info['version']}",
                            info["build"],
                            info["suggested_path"],
                            info["new_name"],
                        ),
                    )
                renamed_count += 1
            except Exception as e:
                messagebox.showerror("Error al renombrar", f"No se pudo renombrar {info['original_name']}:\n{e}")

        self._refresh_expansion_combo()
        self.status_var.set(f"Renombrados {renamed_count} archivo(s) en su carpeta actual.")

    def move_to_suggested(self):
        selected = self.tree_sniffs.selection()
        if not selected:
            messagebox.showinfo("Info", "Selecciona uno o más sniffs de la lista izquierda.")
            return
        if not self.base_dest_dir:
            messagebox.showwarning("Aviso", "Selecciona primero una Carpeta Base Destino.")
            return

        moved_count = 0
        for item_id in selected:
            info = self.sniffs_data.get(item_id)
            if info and self._move_single_file(item_id, info["suggested_path"]):
                moved_count += 1

        self._refresh_expansion_combo()
        self.status_var.set(f"Movidos / renombrados {moved_count} archivo(s) a su ruta sugerida.")

    def process_move(self, item_ids, target_rel_path):
        if not self.base_dest_dir:
            messagebox.showwarning("Aviso", "Selecciona primero una Carpeta Base Destino antes de arrastrar.")
            return

        moved_count = 0
        for item_id in item_ids:
            if self._move_single_file(item_id, target_rel_path):
                moved_count += 1

        self._refresh_expansion_combo()
        self.status_var.set(f"Movidos / renombrados {moved_count} archivo(s) a '{target_rel_path}'.")

    def _infer_build_from_target_folder(self, target_rel_path: str):
        m = re.search(r"V(\d+)[_/].*?_(\d{4,5})$", target_rel_path.replace("\\", "/"), re.IGNORECASE)
        if m:
            return m.group(1), m.group(2)
        m_exp = re.match(r"^V(\d+)(?:/|$)", target_rel_path.replace("\\", "/"), re.IGNORECASE)
        if m_exp:
            return m_exp.group(1), "0"
        return None, None

    def _move_single_file(self, item_id, target_rel_path):
        info = self.sniffs_data.get(item_id)
        if not info:
            return False

        if info.get("is_unknown") or str(info.get("build")) == "0":
            maj, bld = self._infer_build_from_target_folder(target_rel_path)
            if maj:
                info["version"] = maj
                if bld and bld != "0":
                    info["build"] = bld
                    try:
                        st = os.stat(info["filepath"])
                        self.cache.upsert_batch([(os.path.normpath(info["filepath"]), st.st_size, st.st_mtime, int(bld))])
                    except Exception:
                        pass
                base_name = info["original_name"][4:] if info["original_name"].lower().startswith("wow_") else info["original_name"]
                info["new_name"] = f"wow_{info['version']}_{info['build']}_{base_name}"

        parts = target_rel_path.split("/")
        dest_dir = os.path.join(self.base_dest_dir, *parts)
        os.makedirs(dest_dir, exist_ok=True)

        dest_path = os.path.join(dest_dir, info["new_name"])
        if os.path.abspath(info["filepath"]) == os.path.abspath(dest_path):
            return False

        if os.path.exists(dest_path):
            base, ext = os.path.splitext(info["new_name"])
            dest_path = os.path.join(dest_dir, f"{base}_dup{ext}")

        try:
            old_path = info["filepath"]
            shutil.move(old_path, dest_path)
            self.cache.move_entry(old_path, dest_path)

            if info in self.all_scanned_items:
                self.all_scanned_items.remove(info)
            self.tree_sniffs.delete(item_id)
            del self.sniffs_data[item_id]
            return True
        except Exception as e:
            messagebox.showerror("Error al mover", f"No se pudo mover {info['original_name']}:\n{e}")
            return False


    def on_right_click_sniff(self, event):
        row = self.tree_sniffs.identify_row(event.y)
        if row and row not in self.tree_sniffs.selection():
            self.tree_sniffs.selection_set(row)
        if not self.tree_sniffs.selection():
            return
        menu = tk.Menu(self.root, tearoff=0)
        menu.add_command(label="🔧 Forzar Build manualmente...", command=self.force_build_selected)
        menu.tk_popup(event.x_root, event.y_root)

    def force_build_selected(self):
        selected = self.tree_sniffs.selection()
        if not selected:
            return
        raw_build = simpledialog.askstring("Forzar Build", "Introduce el número de Build (ej. 6898, 12340, 24015):", parent=self.root)
        if not raw_build or not raw_build.strip().isdigit():
            return
        build_num = int(raw_build.strip())
        from sniff_parser import get_version_info_from_build_and_name

        updated = 0
        for item_id in selected:
            info = self.sniffs_data.get(item_id)
            if not info:
                continue
            maj, sug_path = get_version_info_from_build_and_name(build_num, info["original_name"], self.config, info["current_dir"])
            sug_path = sug_path.replace("\\", "/")
            info["version"] = maj
            info["build"] = str(build_num)
            info["expansion_group"] = sug_path.split("/")[0]
            info["suggested_path"] = sug_path
            info["is_unknown"] = (maj == "0" or sug_path == "Desconocido")

            base_name = info["original_name"][4:] if info["original_name"].lower().startswith("wow_") else info["original_name"]
            info["new_name"] = f"wow_{maj}_{build_num}_{base_name}"
            self._compute_item_status(info)

            try:
                st = os.stat(info["filepath"])
                self.cache.upsert_batch([(os.path.normpath(info["filepath"]), st.st_size, st.st_mtime, build_num)])
            except Exception:
                pass

            self.tree_sniffs.item(
                item_id,
                values=(
                    info["status_label"],
                    info["current_dir"],
                    info["original_name"],
                    f"WoW {info['version']}",
                    info["build"],
                    info["suggested_path"],
                    info["new_name"],
                ),
            )
            updated += 1

        self._refresh_expansion_combo()
        self.status_var.set(f"Build {build_num} forzado y guardado en caché para {updated} archivo(s).")

    def _parse_dnd_paths(self, data: str) -> list:
        paths = []
        for match in re.finditer(r"\{([^}]+)\}|(\S+)", data):
            p = match.group(1) or match.group(2)
            if p and os.path.exists(p):
                paths.append(p)
        return paths

    def on_external_file_drop(self, event):
        paths = self._parse_dnd_paths(event.data)
        if not paths:
            return
        from sniff_parser import extract_build_from_any_file, get_version_info_from_build_and_name

        added = 0
        for p in paths:
            if not os.path.isfile(p):
                continue
            fname = os.path.basename(p)
            build = extract_build_from_any_file(p, self.config)
            if build:
                maj, sug_path = get_version_info_from_build_and_name(build, fname, self.config, "")
                sug_path = sug_path.replace("\\", "/")
                exp_grp = sug_path.split("/")[0]
                is_unk = (maj == "0" or sug_path == "Desconocido")
            else:
                build, maj, sug_path, exp_grp, is_unk = "0", "0", "Desconocido", "Desconocido", True

            base_name = fname[4:] if fname.lower().startswith("wow_") else fname
            new_name = f"wow_{maj}_{build}_{base_name}"
            rel_dir = os.path.relpath(os.path.dirname(p), self.source_dir).replace("\\", "/") if self.source_dir else os.path.dirname(p)

            item = {
                "filepath": p,
                "current_dir": rel_dir,
                "original_name": fname,
                "version": maj,
                "build": str(build),
                "expansion_group": exp_grp,
                "suggested_path": sug_path,
                "new_name": new_name,
                "is_unknown": is_unk,
            }
            self._compute_item_status(item)
            self.all_scanned_items.append(item)
            item_id = self.tree_sniffs.insert(
                "", 0,
                values=(item["status_label"], item["current_dir"], item["original_name"], f"WoW {item['version']}", item["build"], item["suggested_path"], item["new_name"])
            )
            self.sniffs_data[item_id] = item
            self.tree_sniffs.selection_add(item_id)
            added += 1

        self._refresh_expansion_combo()
        self.status_var.set(f"{added} archivo(s) externo(s) añadidos mediante Drag & Drop.")

    def on_external_drop_to_dir(self, event):
        paths = self._parse_dnd_paths(event.data)
        if not paths or not self.base_dest_dir:
            return
        rel_y = event.y_root - self.tree_dirs.winfo_rooty()
        target_iid = self.tree_dirs.identify_row(rel_y)
        if not target_iid:
            return

        maj, bld = self._infer_build_from_target_folder(target_iid)
        dest_dir = os.path.join(self.base_dest_dir, *target_iid.split("/"))
        os.makedirs(dest_dir, exist_ok=True)

        moved = 0
        for p in paths:
            if not os.path.isfile(p):
                continue
            fname = os.path.basename(p)
            base_name = fname[4:] if fname.lower().startswith("wow_") else fname
            new_name = f"wow_{maj or '0'}_{bld or '0'}_{base_name}" if maj else fname
            dest_path = os.path.join(dest_dir, new_name)
            if os.path.exists(dest_path):
                b, ext = os.path.splitext(new_name)
                dest_path = os.path.join(dest_dir, f"{b}_dup{ext}")
            try:
                shutil.move(p, dest_path)
                if bld and bld != "0":
                    st = os.stat(dest_path)
                    self.cache.upsert_batch([(os.path.normpath(dest_path), st.st_size, st.st_mtime, int(bld))])
                moved += 1
            except Exception as e:
                messagebox.showerror("Error al mover", f"No se pudo mover {fname}:\n{e}")

        self.status_var.set(f"{moved} archivo(s) arrastrados desde Windows asignados y movidos a '{target_iid}'.")

    def on_close(self):
        self.cancel_event.set()
        self.cache.close()
        self.root.destroy()


if __name__ == "__main__":
    root = TkinterDnD.Tk() if HAS_DND else tk.Tk()
    style = ttk.Style()
    if "vista" in style.theme_names():
        style.theme_use("vista")
    elif "clam" in style.theme_names():
        style.theme_use("clam")

    app = SniffOrganizerApp(root)
    root.mainloop()
