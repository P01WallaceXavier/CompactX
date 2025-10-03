# compactX_final.py
import os
import tarfile
import hashlib
import tempfile
import zipfile
import tkinter as tk
from tkinter import ttk, filedialog, messagebox, simpledialog
import shutil
import threading
import time
import zstandard as zstd
import patoolib
import subprocess

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend

# Tentativa de usar pyzipper para ZIP AES - se não disponível, faremos fallback.
try:
    import pyzipper
    HAS_PYZIPPER = True
except Exception:
    HAS_PYZIPPER = False

# --------------------------
# Helpers criptografia / hash
# --------------------------
def derive_key(password: str, salt: bytes) -> bytes:
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=500000,
        backend=default_backend()
    )
    return kdf.derive(password.encode())

def encrypt_bytes_aes(data: bytes, password: str) -> bytes:
    salt = os.urandom(16)
    iv = os.urandom(16)
    key = derive_key(password, salt)
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
    encryptor = cipher.encryptor()
    pad_len = 16 - (len(data) % 16)
    data += bytes([pad_len]) * pad_len
    encrypted = encryptor.update(data) + encryptor.finalize()
    return salt + iv + encrypted

def decrypt_bytes_aes(data: bytes, password: str) -> bytes:
    salt = data[:16]
    iv = data[16:32]
    encrypted = data[32:]
    key = derive_key(password, salt)
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
    decryptor = cipher.decryptor()
    decrypted = decryptor.update(encrypted) + decryptor.finalize()
    pad_len = decrypted[-1]
    return decrypted[:-pad_len]

def sha256_hex(s: str) -> str:
    return hashlib.sha256(s.encode()).hexdigest()

# --------------------------
# Segurança ao extrair TAR (evita path traversal)
# --------------------------
def safe_extract(tar_obj: tarfile.TarFile, path=".", members=None):
    for member in tar_obj.getmembers():
        member_path = os.path.join(path, member.name)
        abs_path = os.path.abspath(path)
        abs_member = os.path.abspath(member_path)
        if not abs_member.startswith(abs_path + os.sep) and abs_member != abs_path:
            raise Exception("Arquivo TAR contém caminho inválido (path traversal) - extração abortada.")
    tar_obj.extractall(path=path, members=members)

# --------------------------
# Utilitários para progresso / listagem
# --------------------------
def count_files_in_path(path):
    if os.path.isfile(path):
        return 1
    total = 0
    for _, _, files in os.walk(path):
        total += len(files)
    return max(total, 1)

def list_files_in_path(path):
    if os.path.isfile(path):
        return [path]
    files = []
    for dirpath, _, filenames in os.walk(path):
        for f in filenames:
            files.append(os.path.join(dirpath, f))
    return files

# --------------------------
# Compressão / Descompressão por formato
# --------------------------
def compress_to_zip(input_path, output_path, password=None, progress_callback=None):
    files = list_files_in_path(input_path)
    total = len(files)
    os.makedirs(os.path.dirname(output_path) or ".", exist_ok=True)
    if password and HAS_PYZIPPER:
        with pyzipper.AESZipFile(output_path, 'w', compression=pyzipper.ZIP_DEFLATED, encryption=pyzipper.WZ_AES) as zf:
            zf.setpassword(password.encode())
            for i, file in enumerate(files, 1):
                arcname = os.path.relpath(file, os.path.dirname(input_path))
                zf.write(file, arcname)
                if progress_callback:
                    progress_callback(i, total)
    else:
        # Fallback: zipfile (não AES) - ainda aceitamos criar ZIP normal; se password foi pedido, avisamos no chamador.
        with zipfile.ZipFile(output_path, 'w', zipfile.ZIP_DEFLATED) as zf:
            for i, file in enumerate(files, 1):
                arcname = os.path.relpath(file, os.path.dirname(input_path))
                zf.write(file, arcname)
                if progress_callback:
                    progress_callback(i, total)

def decompress_from_zip(input_path, output_dir, password=None, progress_callback=None):
    os.makedirs(output_dir, exist_ok=True)
    # Tenta pyzipper se disponível e senha fornecida (para AES)
    if password and HAS_PYZIPPER:
        with pyzipper.AESZipFile(input_path) as zf:
            zf.setpassword(password.encode())
            namelist = zf.namelist()
            for i, name in enumerate(namelist, 1):
                zf.extract(name, path=output_dir)
                if progress_callback:
                    progress_callback(i, len(namelist))
    else:
        with zipfile.ZipFile(input_path, 'r') as zf:
            namelist = zf.namelist()
            for i, name in enumerate(namelist, 1):
                zf.extract(name, path=output_dir, pwd=password.encode() if password else None)
                if progress_callback:
                    progress_callback(i, len(namelist))

def compress_to_tar(input_path, output_path, password=None, progress_callback=None):
    # Gera tar temporário, se password -> criptografa internamente com header PWSH + hash
    tmp = tempfile.NamedTemporaryFile(delete=False)
    tmp.close()
    try:
        with tarfile.open(tmp.name, "w") as tarf:
            tarf.add(input_path, arcname=os.path.basename(input_path))
        with open(tmp.name, "rb") as f:
            data = f.read()
        os.makedirs(os.path.dirname(output_path) or ".", exist_ok=True)
        if password:
            enc = encrypt_bytes_aes(data, password)
            with open(output_path, "wb") as out:
                out.write(b"PWSH")
                out.write(sha256_hex(password).encode())
                out.write(enc)
        else:
            shutil.copyfile(tmp.name, output_path)
        if progress_callback:
            progress_callback(1, 1)
    finally:
        try:
            os.remove(tmp.name)
        except Exception:
            pass

def decompress_tar_like_with_possible_header(input_path, output_dir, password=None, progress_callback=None):
    os.makedirs(output_dir, exist_ok=True)
    with open(input_path, "rb") as f:
        header = f.read(4)
        f.seek(0)
        if header == b"PWSH":
            f.read(4)
            pw_hash = f.read(64).decode()
            encrypted_data = f.read()
            if not password or sha256_hex(password) != pw_hash:
                raise Exception("Senha incorreta para TAR encriptado.")
            data = decrypt_bytes_aes(encrypted_data, password)
            tmp = tempfile.NamedTemporaryFile(delete=False)
            tmp.write(data)
            tmp.close()
            try:
                with tarfile.open(tmp.name) as tar:
                    safe_extract(tar, path=output_dir)
            finally:
                try:
                    os.remove(tmp.name)
                except Exception:
                    pass
            if progress_callback:
                progress_callback(1, 1)
        else:
            # Assume tar normal
            with tarfile.open(input_path) as tar:
                safe_extract(tar, path=output_dir)
            if progress_callback:
                progress_callback(1, 1)

def compress_to_rar(input_path, output_path, password=None, progress_callback=None):
    # Tenta usar binário rar/winrar com -hp para criar rar protegido
    rar_bin = shutil.which("rar") or shutil.which("winrar")
    os.makedirs(os.path.dirname(output_path) or ".", exist_ok=True)
    if password and rar_bin:
        cmd = [rar_bin, "a", "-ep1", f"-hp{password}", output_path, input_path]
        proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        if proc.returncode != 0:
            raise Exception(f"Erro ao criar RAR com rar binary: {proc.stderr.decode(errors='ignore')}")
    else:
        # fallback para patoolib; pode não suportar senha
        patoolib.create_archive(output_path, [input_path], program="rar")
    if progress_callback:
        progress_callback(1, 1)

def decompress_from_rar(input_path, output_dir, password=None, progress_callback=None):
    unrar_bin = shutil.which("unrar") or shutil.which("rar")
    os.makedirs(output_dir, exist_ok=True)
    if password and unrar_bin:
        cmd = [unrar_bin, "x", f"-p{password}", input_path, output_dir]
        proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        if proc.returncode != 0:
            raise Exception(f"Erro ao extrair RAR com unrar/rar: {proc.stderr.decode(errors='ignore')}")
    else:
        patoolib.extract_archive(input_path, outdir=output_dir)
    if progress_callback:
        progress_callback(1, 1)

# CPX (formato próprio: tar -> zstd -> maybe AES)
def create_cpx(input_path, output_path, password=None, progress_callback=None):
    tmp = tempfile.NamedTemporaryFile(delete=False)
    tmp.close()
    try:
        with tarfile.open(tmp.name, "w") as tar:
            tar.add(input_path, arcname=os.path.basename(input_path))
        with open(tmp.name, "rb") as f:
            tar_content = f.read()
        cctx = zstd.ZstdCompressor(level=22, threads=-1)
        compressed = cctx.compress(tar_content)
        os.makedirs(os.path.dirname(output_path) or ".", exist_ok=True)
        if password:
            encrypted = encrypt_bytes_aes(compressed, password)
            with open(output_path, "wb") as dst:
                dst.write(b"PWSH")
                dst.write(sha256_hex(password).encode())
                dst.write(encrypted)
        else:
            with open(output_path, "wb") as dst:
                dst.write(b"NOPS")
                dst.write(compressed)
        if progress_callback:
            progress_callback(1, 1)
    finally:
        try:
            os.remove(tmp.name)
        except Exception:
            pass

def extract_cpx(input_path, output_dir, password=None, progress_callback=None):
    os.makedirs(output_dir, exist_ok=True)
    with open(input_path, "rb") as f:
        header = f.read(4)
        if header == b"PWSH":
            pw_hash = f.read(64).decode()
            encrypted_data = f.read()
            if not password or sha256_hex(password) != pw_hash:
                raise Exception("Senha incorreta para CPX.")
            decompressed = decrypt_bytes_aes(encrypted_data, password)
            dctx = zstd.ZstdDecompressor()
            tar_data = dctx.decompress(decompressed)
        elif header == b"NOPS":
            comp = f.read()
            dctx = zstd.ZstdDecompressor()
            tar_data = dctx.decompress(comp)
        else:
            raise Exception("Formato CPX inválido.")
    tmp = tempfile.NamedTemporaryFile(delete=False)
    tmp.write(tar_data)
    tmp.close()
    try:
        with tarfile.open(tmp.name) as tar:
            safe_extract(tar, path=output_dir)
        if progress_callback:
            progress_callback(1, 1)
    finally:
        try:
            os.remove(tmp.name)
        except Exception:
            pass

# --------------------------
# NOVA CLASSE: PasswordDialog
# --------------------------
class PasswordDialog(tk.Toplevel):
    def __init__(self, parent, title=None, prompt=""):
        super().__init__(parent)
        self.transient(parent)
        if title:
            self.title(title)

        self.parent = parent
        self.result_password = None
        self.result_remember = tk.BooleanVar()

        body = ttk.Frame(self)
        self.initial_focus = self.body(body, prompt)
        body.pack(padx=15, pady=15)

        self.buttonbox()

        self.grab_set()

        if not self.initial_focus:
            self.initial_focus = self

        self.protocol("WM_DELETE_WINDOW", self.cancel)
        self.geometry(f"+{parent.winfo_rootx()+50}+{parent.winfo_rooty()+50}")
        self.initial_focus.focus_set()
        self.wait_window(self)

    def body(self, master, prompt):
        ttk.Label(master, text=prompt).grid(row=0, columnspan=2, sticky=tk.W, pady=(0, 10))
        self.entry = ttk.Entry(master, show="*", width=40)
        self.entry.grid(row=1, columnspan=2, sticky=tk.EW)
        self.remember_cb = ttk.Checkbutton(master, text="Tentar esta senha para todos os arquivos seguintes", variable=self.result_remember)
        self.remember_cb.grid(row=2, columnspan=2, sticky=tk.W, pady=(10, 0))
        return self.entry

    def buttonbox(self):
        box = ttk.Frame(self)
        ttk.Button(box, text="OK", width=10, command=self.ok, default=tk.ACTIVE).pack(side=tk.LEFT, padx=5, pady=5)
        ttk.Button(box, text="Cancelar", width=10, command=self.cancel).pack(side=tk.LEFT, padx=5, pady=5)
        self.bind("<Return>", self.ok)
        self.bind("<Escape>", self.cancel)
        box.pack()

    def ok(self, event=None):
        self.result_password = self.entry.get()
        self.parent.focus_set()
        self.destroy()

    def cancel(self, event=None):
        self.result_password = None
        self.parent.focus_set()
        self.destroy()

# --------------------------
# GUI
# --------------------------
class CompactXGUI:
    def __init__(self, root):
        self.root = root
        self.root.title("CompactX - Ferramenta de Compressão Avançada")
        self.root.geometry("980x720")

        self.style = ttk.Style()
        try:
            self.style.theme_use('clam')
        except Exception:
            pass
        self.style.configure('Accent.TButton', foreground='white', background='#2c3e50')

        self.create_widgets()

    def create_widgets(self):
        main_frame = ttk.Frame(self.root, padding="14")
        main_frame.pack(fill=tk.BOTH, expand=True)

        banner = ttk.Label(main_frame,
                           text="CompactX - Ferramenta de Compressão Avançada",
                           font=('Helvetica', 16, 'bold'),
                           foreground='#2c3e50')
        banner.pack(pady=6)

        notebook = ttk.Notebook(main_frame)
        notebook.pack(fill=tk.BOTH, expand=True)

        # Compactar
        compress_frame = ttk.Frame(notebook, padding="10")
        self.create_compress_tab(compress_frame)
        notebook.add(compress_frame, text="Compactar")

        # Descompactar
        decompress_frame = ttk.Frame(notebook, padding="10")
        self.create_decompress_tab(decompress_frame)
        notebook.add(decompress_frame, text="Descompactar")

        # Visualizar
        view_frame = ttk.Frame(notebook, padding="10")
        self.create_view_tab(view_frame)
        notebook.add(view_frame, text="Visualizar (.cpx)")

        # Lote
        batch_frame = ttk.Frame(notebook, padding="10")
        self.create_batch_frame(batch_frame)
        notebook.add(batch_frame, text="Modo Lote")

        # Progress bar
        progress_frame = ttk.Frame(main_frame)
        progress_frame.pack(fill=tk.X, pady=(8, 2))
        self.progress = ttk.Progressbar(progress_frame, orient="horizontal", length=820, mode="determinate")
        self.progress.pack(side=tk.LEFT, padx=6, fill=tk.X, expand=True)
        self.progress_label = ttk.Label(progress_frame, text="Pronto")
        self.progress_label.pack(side=tk.LEFT, padx=6)

        # Status bar
        self.status_var = tk.StringVar(value="Pronto")
        status_bar = ttk.Label(self.root,
                               textvariable=self.status_var,
                               relief=tk.SUNKEN,
                               anchor=tk.W,
                               font=('Helvetica', 9))
        status_bar.pack(side=tk.BOTTOM, fill=tk.X)

    # --------------------------
    # Tabs creation
    # --------------------------
    def create_compress_tab(self, frame):
        frame.grid_columnconfigure(1, weight=1)

        ttk.Label(frame, text="Arquivo/Pasta para compactar:").grid(row=0, column=0, sticky=tk.W, pady=5)
        self.compress_input_entry = ttk.Entry(frame, width=70)
        self.compress_input_entry.grid(row=0, column=1, padx=5, pady=5, sticky=tk.EW)
        ttk.Button(frame, text="Procurar...", command=self.browse_compress_input).grid(row=0, column=2, pady=5)

        ttk.Label(frame, text="Arquivo de saída:").grid(row=1, column=0, sticky=tk.W, pady=5)
        self.compress_output_entry = ttk.Entry(frame, width=70)
        self.compress_output_entry.grid(row=1, column=1, padx=5, pady=5, sticky=tk.EW)
        ttk.Button(frame, text="Salvar em...", command=self.browse_compress_output).grid(row=1, column=2, pady=5)

        ttk.Label(frame, text="Formato:").grid(row=2, column=0, sticky=tk.W, pady=5)
        format_frame = ttk.Frame(frame)
        format_frame.grid(row=2, column=1, sticky=tk.W)
        self.format_var = tk.StringVar(value="cpx")
        formats = [("CPX (CompactX)", "cpx"), ("ZIP", "zip"), ("TAR", "tar"), ("RAR", "rar")]
        for i, (text, val) in enumerate(formats):
            ttk.Radiobutton(format_frame, text=text, variable=self.format_var, value=val).pack(side=tk.LEFT, padx=6)

        self.password_var = tk.BooleanVar(value=False)
        ttk.Checkbutton(frame, text="Usar senha", variable=self.password_var,
                         command=self.toggle_password).grid(row=3, column=0, sticky=tk.W, pady=5)
        self.password_entry = ttk.Entry(frame, width=24, show="*")
        self.password_entry.grid(row=3, column=1, sticky=tk.W, padx=5, pady=5)
        self.password_entry.config(state=tk.DISABLED)
        ttk.Label(frame, text="(mínimo 3 caracteres; recomendado 6+)").grid(row=3, column=2, sticky=tk.W, pady=5)

        ttk.Button(frame, text="Compactar", command=self.start_compress_thread,
                   style='Accent.TButton').grid(row=4, column=0, columnspan=3, pady=12)

        # Compression info display (like before)
        self.compression_info = tk.Text(frame, height=8, width=100, state=tk.DISABLED, wrap=tk.WORD)
        self.compression_info.grid(row=5, column=0, columnspan=3, pady=8, sticky=tk.EW)
        scrollbar = ttk.Scrollbar(frame, orient=tk.VERTICAL, command=self.compression_info.yview)
        scrollbar.grid(row=5, column=3, sticky=tk.NS)
        self.compression_info.config(yscrollcommand=scrollbar.set)

    def create_decompress_tab(self, frame):
        frame.grid_columnconfigure(1, weight=1)

        ttk.Label(frame, text="Arquivo compactado:").grid(row=0, column=0, sticky=tk.W, pady=5)
        self.decompress_input_entry = ttk.Entry(frame, width=70)
        self.decompress_input_entry.grid(row=0, column=1, padx=5, pady=5, sticky=tk.EW)
        ttk.Button(frame, text="Procurar...", command=self.browse_decompress_input).grid(row=0, column=2, pady=5)

        ttk.Label(frame, text="Pasta de destino:").grid(row=1, column=0, sticky=tk.W, pady=5)
        self.decompress_output_entry = ttk.Entry(frame, width=70)
        self.decompress_output_entry.grid(row=1, column=1, padx=5, pady=5, sticky=tk.EW)
        ttk.Button(frame, text="Procurar...", command=self.browse_decompress_output).grid(row=1, column=2, pady=5)

        # Password field (optional)
        self.decompress_password_frame = ttk.Frame(frame)
        ttk.Label(self.decompress_password_frame, text="Senha:").pack(side=tk.LEFT, padx=5)
        self.decompress_password_entry = ttk.Entry(self.decompress_password_frame, width=24, show="*")
        self.decompress_password_entry.pack(side=tk.LEFT, padx=5)
        self.decompress_password_frame.grid(row=2, column=1, sticky=tk.W)

        ttk.Button(frame, text="Descompactar", command=self.start_decompress_thread,
                   style='Accent.TButton').grid(row=3, column=0, columnspan=3, pady=12)

    def create_view_tab(self, frame):
        frame.grid_columnconfigure(1, weight=1)

        ttk.Label(frame, text="Arquivo .cpx para visualizar:").grid(row=0, column=0, sticky=tk.W, pady=5)
        self.view_input_entry = ttk.Entry(frame, width=70)
        self.view_input_entry.grid(row=0, column=1, padx=5, pady=5, sticky=tk.EW)
        ttk.Button(frame, text="Procurar...", command=self.browse_view_input).grid(row=0, column=2, pady=5)

        self.view_password_frame = ttk.Frame(frame)
        ttk.Label(self.view_password_frame, text="Senha:").pack(side=tk.LEFT, padx=5)
        self.view_password_entry = ttk.Entry(self.view_password_frame, width=24, show="*")
        self.view_password_entry.pack(side=tk.LEFT, padx=5)
        self.view_password_frame.grid(row=1, column=1, sticky=tk.W)

        ttk.Button(frame, text="Visualizar Conteúdo", command=self.view_file_contents,
                   style='Accent.TButton').grid(row=2, column=0, columnspan=3, pady=12)

        # Content tree
        self.content_tree = ttk.Treeview(frame, columns=('size'), height=18)
        self.content_tree.heading('#0', text='Arquivo', anchor=tk.W)
        self.content_tree.heading('size', text='Tamanho', anchor=tk.E)
        self.content_tree.column('#0', width=520, stretch=tk.YES)
        self.content_tree.column('size', width=120, anchor=tk.E)
        self.content_tree.grid(row=3, column=0, columnspan=3, pady=8, sticky=tk.NSEW)
        scrollbar = ttk.Scrollbar(frame, orient=tk.VERTICAL, command=self.content_tree.yview)
        scrollbar.grid(row=3, column=3, sticky=tk.NS)
        self.content_tree.configure(yscrollcommand=scrollbar.set)

    def create_batch_frame(self, frame):
        frame.grid_columnconfigure(1, weight=1)

        # Batch compress
        batch_compress_frame = ttk.LabelFrame(frame, text="Compactação em Lote", padding="10")
        batch_compress_frame.grid(row=0, column=0, columnspan=3, pady=6, sticky=tk.EW)
        batch_compress_frame.grid_columnconfigure(1, weight=1)

        ttk.Label(batch_compress_frame, text="Pasta para compactar:").grid(row=0, column=0, sticky=tk.W, pady=5)
        self.batch_compress_input_entry = ttk.Entry(batch_compress_frame, width=70)
        self.batch_compress_input_entry.grid(row=0, column=1, padx=5, pady=5, sticky=tk.EW)
        ttk.Button(batch_compress_frame, text="Procurar...", command=self.browse_batch_compress_input).grid(row=0, column=2, pady=5)

        options_frame = ttk.Frame(batch_compress_frame)
        options_frame.grid(row=1, column=0, columnspan=3, pady=5, sticky=tk.W)

        ttk.Label(options_frame, text="Formato:").pack(side=tk.LEFT, padx=5)
        self.batch_format_var = tk.StringVar(value="cpx")
        ttk.Combobox(options_frame, textvariable=self.batch_format_var, values=["cpx", "zip", "tar", "rar"], width=8, state="readonly").pack(side=tk.LEFT, padx=5)

        self.batch_password_var = tk.BooleanVar(value=False)
        ttk.Checkbutton(options_frame, text="Usar senha", variable=self.batch_password_var,
                       command=self.toggle_batch_password).pack(side=tk.LEFT, padx=10)
        self.batch_password_entry = ttk.Entry(options_frame, width=24, show="*")
        self.batch_password_entry.pack(side=tk.LEFT, padx=5)
        self.batch_password_entry.config(state=tk.DISABLED)

        ttk.Button(batch_compress_frame, text="Compactar Tudo na Pasta", command=self.start_batch_compress_thread,
                   style='Accent.TButton').grid(row=2, column=0, columnspan=3, pady=10)

        # Batch decompress
        batch_decompress_frame = ttk.LabelFrame(frame, text="Descompactação em Lote", padding="10")
        batch_decompress_frame.grid(row=1, column=0, columnspan=3, pady=6, sticky=tk.EW)
        batch_decompress_frame.grid_columnconfigure(1, weight=1)

        ttk.Label(batch_decompress_frame, text="Pasta com arquivos compactados:").grid(row=0, column=0, sticky=tk.W, pady=5)
        self.batch_decompress_input_entry = ttk.Entry(batch_decompress_frame, width=70)
        self.batch_decompress_input_entry.grid(row=0, column=1, padx=5, pady=5, sticky=tk.EW)
        ttk.Button(batch_decompress_frame, text="Procurar...", command=self.browse_batch_decompress_input).grid(row=0, column=2, pady=5)

        ttk.Label(batch_decompress_frame, text="Pasta de destino:").grid(row=1, column=0, sticky=tk.W, pady=5)
        self.batch_decompress_output_entry = ttk.Entry(batch_decompress_frame, width=70)
        self.batch_decompress_output_entry.grid(row=1, column=1, padx=5, pady=5, sticky=tk.EW)
        ttk.Button(batch_decompress_frame, text="Procurar...", command=self.browse_batch_decompress_output).grid(row=1, column=2, pady=5)

        ttk.Button(batch_decompress_frame, text="Descompactar Tudo", command=self.start_batch_decompress_thread,
                   style='Accent.TButton').grid(row=2, column=0, columnspan=3, pady=10)

    # --------------------------
    # Browsers (com correção para salvar na pasta da entrada quando não houver saída escolhida)
    # --------------------------
    def browse_compress_input(self):
        path = filedialog.askopenfilename()
        if not path:
            path = filedialog.askdirectory()
        if path:
            self.compress_input_entry.delete(0, tk.END)
            self.compress_input_entry.insert(0, path)
            # Se usuário não selecionou saída, sugerir arquivo de saída na mesma pasta da entrada
            if not self.compress_output_entry.get():
                base = os.path.splitext(os.path.basename(path))[0]
                # salve com extensão escolhida e na mesma pasta da entrada
                suggested = os.path.join(os.path.dirname(path), f"{base}.{self.format_var.get()}")
                self.compress_output_entry.insert(0, os.path.abspath(suggested))

    def browse_compress_output(self):
        initial_file = self.compress_output_entry.get() or f"arquivo.{self.format_var.get()}"
        path = filedialog.asksaveasfilename(
            initialfile=initial_file,
            defaultextension="." + self.format_var.get(),
            filetypes=[(f"Arquivo {self.format_var.get().upper()}", f"*.{self.format_var.get()}")]
        )
        if path:
            # garante caminho absoluto e extensão correta
            if not path.lower().endswith(f".{self.format_var.get()}"):
                path = f"{os.path.splitext(path)[0]}.{self.format_var.get()}"
            self.compress_output_entry.delete(0, tk.END)
            self.compress_output_entry.insert(0, os.path.abspath(path))

    def browse_decompress_input(self):
        path = filedialog.askopenfilename(filetypes=[("Arquivos compactados", "*.cpx;*.zip;*.tar;*.rar;*.*")])
        if path:
            self.decompress_input_entry.delete(0, tk.END)
            self.decompress_input_entry.insert(0, path)
            # sugere pasta de saída na mesma pasta do arquivo se não existir
            if not self.decompress_output_entry.get():
                base = os.path.splitext(os.path.basename(path))[0]
                suggested = os.path.join(os.path.dirname(path), base)
                self.decompress_output_entry.insert(0, os.path.abspath(suggested))

    def browse_decompress_output(self):
        path = filedialog.askdirectory()
        if path:
            self.decompress_output_entry.delete(0, tk.END)
            self.decompress_output_entry.insert(0, os.path.abspath(path))

    def browse_view_input(self):
        path = filedialog.askopenfilename(filetypes=[("Arquivo CPX", "*.cpx"), ("Todos os arquivos", "*.*")])
        if path:
            self.view_input_entry.delete(0, tk.END)
            self.view_input_entry.insert(0, path)

    def browse_batch_compress_input(self):
        path = filedialog.askdirectory()
        if path:
            self.batch_compress_input_entry.delete(0, tk.END)
            self.batch_compress_input_entry.insert(0, path)

    def browse_batch_decompress_input(self):
        path = filedialog.askdirectory()
        if path:
            self.batch_decompress_input_entry.delete(0, tk.END)
            self.batch_decompress_input_entry.insert(0, path)

    def browse_batch_decompress_output(self):
        path = filedialog.askdirectory()
        if path:
            self.batch_decompress_output_entry.delete(0, tk.END)
            self.batch_decompress_output_entry.insert(0, path)

    # --------------------------
    # Toggle senha
    # --------------------------
    def toggle_password(self):
        if self.password_var.get():
            self.password_entry.config(state=tk.NORMAL)
        else:
            self.password_entry.config(state=tk.DISABLED)

    def toggle_batch_password(self):
        if self.batch_password_var.get():
            self.batch_password_entry.config(state=tk.NORMAL)
        else:
            self.batch_password_entry.config(state=tk.DISABLED)

    # --------------------------
    # Progress helpers
    # --------------------------
    def set_progress(self, value, maximum=None, label=None):
        try:
            if maximum is not None:
                self.progress['maximum'] = maximum
            # protect against invalid values
            if value is None:
                value = 0
            self.progress['value'] = min(value, self.progress['maximum'] if self.progress['maximum'] else value)
            if label is not None:
                self.progress_label.config(text=label)
            self.root.update_idletasks()
        except Exception:
            pass

    # --------------------------
    # Info de compactação
    # --------------------------
    def show_compression_info(self, original_size, destination, format, elapsed_seconds=None):
        try:
            compressed_size = os.path.getsize(destination)
            info_text = f"📊 Dados da Compactação:\n"
            info_text += f"📁 Tamanho Original: {original_size / 1024:.2f} KB\n"
            info_text += f"📦 Tamanho Final: {compressed_size / 1024:.2f} KB\n"
            if original_size > 0 and format != "tar":
                ratio = (1 - (compressed_size / original_size)) * 100
                info_text += f"🔻 Taxa de Compressão: {ratio:.2f}%\n"
            elif format == "tar":
                info_text += "ℹ️ Formato TAR: se com senha, o TAR foi encriptado internamente.\n"
            if elapsed_seconds is not None:
                info_text += f"⏱ Tempo gasto: {elapsed_seconds:.2f}s\n"
            self.compression_info.config(state=tk.NORMAL)
            self.compression_info.delete(1.0, tk.END)
            self.compression_info.insert(tk.END, info_text)
            self.compression_info.config(state=tk.DISABLED)
        except Exception as e:
            messagebox.showerror("Erro", f"Erro ao calcular dados da compactação: {e}")

    # --------------------------
    # Thread wrappers
    # --------------------------
    def start_compress_thread(self):
        t = threading.Thread(target=self.compress_file, daemon=True)
        t.start()

    def start_decompress_thread(self):
        t = threading.Thread(target=self.decompress_file, daemon=True)
        t.start()

    def start_batch_compress_thread(self):
        t = threading.Thread(target=self.batch_compress, daemon=True)
        t.start()

    def start_batch_decompress_thread(self):
        t = threading.Thread(target=self.batch_decompress, daemon=True)
        t.start()

    # --------------------------
    # Principais: compress / decompress / view / batch
    # --------------------------
    def compress_file(self):
        input_path = self.compress_input_entry.get().strip()
        output_path = self.compress_output_entry.get().strip()
        fmt = self.format_var.get()
        use_password = self.password_var.get()
        password = self.password_entry.get() if use_password else None

        if not input_path or not os.path.exists(input_path):
            messagebox.showerror("Erro", "Arquivo ou pasta de entrada inválido.")
            return

        # determine default output if missing (same folder as input)
        if not output_path:
            base = os.path.splitext(os.path.basename(input_path))[0]
            output_path = os.path.join(os.path.dirname(input_path), f"{base}.{fmt}")

        # ensure extension and absolute path
        if not output_path.lower().endswith(f".{fmt}"):
            output_path = f"{os.path.splitext(output_path)[0]}.{fmt}"
        output_path = os.path.abspath(output_path)
        os.makedirs(os.path.dirname(output_path) or ".", exist_ok=True)

        if use_password and password and len(password) < 3:
            messagebox.showerror("Erro", "Senha muito curta (mínimo 3 caracteres). Recomendado 6+.")
            return

        # progress callback
        def progress_cb(done, total):
            try:
                self.set_progress(done, maximum=total, label=f"{done}/{total} arquivos")
            except Exception:
                pass

        try:
            self.status_var.set("Compactando...")
            self.set_progress(0, maximum=1, label="Iniciando...")
            self.root.update()

            # compute original size
            if os.path.isfile(input_path):
                original_size = os.path.getsize(input_path)
            else:
                original_size = sum(os.path.getsize(os.path.join(dp, f)) for dp, _, files in os.walk(input_path) for f in files)

            start_time = time.time()
            # perform compression per format
            if fmt == "zip":
                if use_password and not HAS_PYZIPPER:
                    messagebox.showwarning("Aviso", "pyzipper não encontrado: ZIP com senha será gerado sem AES forte (fazer 'pip install pyzipper' recomendado).")
                compress_to_zip(input_path, output_path, password=password if use_password else None, progress_callback=progress_cb)
            elif fmt == "tar":
                compress_to_tar(input_path, output_path, password=password if use_password else None, progress_callback=progress_cb)
            elif fmt == "rar":
                try:
                    compress_to_rar(input_path, output_path, password=password if use_password else None, progress_callback=progress_cb)
                except Exception as e:
                    # fallback: tentar criar sem senha via patoolib e avisar
                    try:
                        patoolib.create_archive(output_path, [input_path], program="rar")
                        messagebox.showwarning("Aviso", f"Não foi possível criar RAR com senha: {e}\nCriado RAR sem senha via patoolib.")
                    except Exception as e2:
                        messagebox.showerror("Erro", f"Falha ao criar RAR: {e2}")
                        return
            else:  # cpx
                create_cpx(input_path, output_path, password=password if use_password else None, progress_callback=progress_cb)

            elapsed = time.time() - start_time
            self.show_compression_info(original_size, output_path, fmt, elapsed_seconds=elapsed)
            messagebox.showinfo("Sucesso", f"Arquivo compactado com sucesso: {output_path}")
        except Exception as e:
            messagebox.showerror("Erro", f"Erro durante a compactação: {e}")
        finally:
            self.status_var.set("Pronto")
            self.set_progress(0, maximum=1, label="Pronto")

    def decompress_file(self):
        input_path = self.decompress_input_entry.get().strip()
        output_path = self.decompress_output_entry.get().strip()
        password = self.decompress_password_entry.get().strip() if hasattr(self, 'decompress_password_entry') else None

        if not input_path or not os.path.exists(input_path):
            messagebox.showerror("Erro", "Arquivo de entrada inválido ou não encontrado.")
            return
        if not output_path:
            # default to folder next to input
            base = os.path.splitext(os.path.basename(input_path))[0]
            output_path = os.path.join(os.path.dirname(input_path), base)
        output_path = os.path.abspath(output_path)
        os.makedirs(output_path, exist_ok=True)

        def progress_cb(done, total):
            try:
                self.set_progress(done, maximum=total, label=f"{done}/{total}")
            except Exception:
                pass

        try:
            self.status_var.set("Descompactando...")
            self.set_progress(0, maximum=1, label="Iniciando...")
            self.root.update()

            # detect header for CPX/TAR protected
            with open(input_path, "rb") as f:
                header = f.read(4)

            if header in (b"PWSH", b"NOPS"):
                # try CPX first
                try:
                    extract_cpx(input_path, output_path, password=password if password else None, progress_callback=progress_cb)
                    messagebox.showinfo("Sucesso", "Arquivo CPX descompactado com sucesso!")
                except Exception:
                    # try tar-like (maybe tar encrypted)
                    try:
                        decompress_tar_like_with_possible_header(input_path, output_path, password=password if password else None, progress_callback=progress_cb)
                        messagebox.showinfo("Sucesso", "Arquivo TAR encriptado/normal descompactado com sucesso!")
                    except Exception as e2:
                        raise Exception(f"Não foi possível descompactar o arquivo encriptado: {e2}")
            else:
                ext = os.path.splitext(input_path)[1].lower()
                if ext == ".zip":
                    if not password:
                        pw = simpledialog.askstring("Senha (opcional)", "Digite a senha (deixe vazio se não houver):", show='*')
                        password = pw if pw else None
                    decompress_from_zip(input_path, output_path, password=password, progress_callback=progress_cb)
                    messagebox.showinfo("Sucesso", "ZIP descompactado com sucesso!")
                elif ext == ".rar":
                    if not password:
                        pw = simpledialog.askstring("Senha (opcional)", "Digite a senha (deixe vazio se não houver):", show='*')
                        password = pw if pw else None
                    decompress_from_rar(input_path, output_path, password=password, progress_callback=progress_cb)
                    messagebox.showinfo("Sucesso", "RAR descompactado com sucesso!")
                elif ext == ".tar":
                    if not password:
                        pw = simpledialog.askstring("Senha (opcional)", "Digite a senha (deixe vazio se não houver):", show='*')
                        password = pw if pw else None
                    decompress_tar_like_with_possible_header(input_path, output_path, password=password, progress_callback=progress_cb)
                    messagebox.showinfo("Sucesso", "TAR descompactado com sucesso!")
                else:
                    # fallback universal
                    patoolib.extract_archive(input_path, outdir=output_path)
                    messagebox.showinfo("Sucesso", "Arquivo descompactado com sucesso (Universal).")
        except Exception as e:
            messagebox.showerror("Erro", f"Erro durante a descompactação: {e}")
        finally:
            self.status_var.set("Pronto")
            self.set_progress(0, maximum=1, label="Pronto")

    def view_file_contents(self):
        input_path = self.view_input_entry.get().strip()
        password = self.view_password_entry.get().strip() if hasattr(self, 'view_password_entry') else None

        if not input_path or not os.path.exists(input_path):
            messagebox.showerror("Erro", "Arquivo inválido ou não encontrado.")
            return

        try:
            self.status_var.set("Lendo arquivo...")
            self.set_progress(0, maximum=1, label="Lendo...")
            self.root.update()

            with open(input_path, "rb") as f:
                header = f.read(4)
            if header not in (b"PWSH", b"NOPS"):
                messagebox.showerror("Erro", "Arquivo não é do formato CPX/NOPS/PWSH suportado para visualização.")
                return

            # Extract tar content to temp and display members in treeview
            if header == b"PWSH":
                with open(input_path, "rb") as f:
                    f.read(4)
                    pw_hash = f.read(64).decode()
                    if not password:
                        pw = simpledialog.askstring("Senha", "Digite a senha (se aplicável):", show='*')
                        password = pw
                    if not password or sha256_hex(password) != pw_hash:
                        messagebox.showerror("Erro", "Senha incorreta ou não fornecida.")
                        return
                    encrypted_data = f.read()
                    decrypted = decrypt_bytes_aes(encrypted_data, password)
                    dctx = zstd.ZstdDecompressor()
                    tar_data = dctx.decompress(decrypted)
            else:  # NOPS
                with open(input_path, "rb") as f:
                    f.read(4)
                    comp = f.read()
                    dctx = zstd.ZstdDecompressor()
                    tar_data = dctx.decompress(comp)

            tmp = tempfile.NamedTemporaryFile(delete=False)
            tmp.write(tar_data)
            tmp.close()
            try:
                self.content_tree.delete(*self.content_tree.get_children())
                with tarfile.open(tmp.name) as tar:
                    for member in tar.getmembers():
                        size = f"{member.size / 1024:.2f} KB" if member.isfile() else ""
                        self.content_tree.insert("", tk.END, text=member.name, values=(size))
                messagebox.showinfo("Sucesso", "Conteúdo exibido com sucesso.")
            finally:
                try:
                    os.remove(tmp.name)
                except Exception:
                    pass
        except Exception as e:
            messagebox.showerror("Erro", f"Erro ao visualizar arquivos: {e}")
        finally:
            self.status_var.set("Pronto")
            self.set_progress(0, maximum=1, label="Pronto")

    # --------------------------
    # Batch operations
    # --------------------------
    def batch_compress(self):
        input_dir = self.batch_compress_input_entry.get().strip()
        fmt = self.batch_format_var.get()
        use_password = self.batch_password_var.get()
        password = self.batch_password_entry.get() if use_password else None

        if not input_dir or not os.path.isdir(input_dir):
            messagebox.showerror("Erro", "Pasta de entrada inválida.")
            return
        if use_password and password and len(password) < 3:
            messagebox.showerror("Erro", "Senha muito curta (mínimo 3 caracteres). Recomendado 6+.")
            return

        try:
            self.status_var.set("Compactando em lote...")
            items = [it for it in os.listdir(input_dir) if os.path.isfile(os.path.join(input_dir, it)) or os.path.isdir(os.path.join(input_dir, it))]
            total_items = len(items)
            if total_items == 0:
                messagebox.showinfo("Aviso", "Pasta vazia.")
                return

            success_count = 0
            failed_items = []

            for idx, item in enumerate(items, 1):
                item_path = os.path.join(input_dir, item)
                base = os.path.splitext(item)[0]
                output_path = os.path.join(input_dir, f"{base}.{fmt}")

                # progress callback for inner compress
                def progress_cb(done, total):
                    self.set_progress(done, maximum=total, label=f"{idx}/{total_items} — {done}/{total}")

                try:
                    if fmt == "zip":
                        if use_password and not HAS_PYZIPPER:
                            messagebox.showwarning("Aviso", "pyzipper não encontrado; ZIP com senha será gerado sem AES forte.")
                        compress_to_zip(item_path, output_path, password=password if use_password else None, progress_callback=progress_cb)
                    elif fmt == "tar":
                        compress_to_tar(item_path, output_path, password=password if use_password else None, progress_callback=progress_cb)
                    elif fmt == "rar":
                        try:
                            compress_to_rar(item_path, output_path, password=password if use_password else None, progress_callback=progress_cb)
                        except Exception:
                            # fallback sem senha
                            try:
                                patoolib.create_archive(output_path, [item_path], program="rar")
                            except Exception as e:
                                raise e
                    else:  # cpx
                        create_cpx(item_path, output_path, password=password if use_password else None, progress_callback=progress_cb)

                    success_count += 1
                except Exception as e:
                    failed_items.append(f"{item}: {e}")

                self.set_progress(idx, maximum=total_items, label=f"{idx}/{total_items} itens processados")

            result_message = f"✅ Compactação em lote finalizada!\n\nTotal de itens: {total_items}\nSucesso: {success_count}\nFalhas: {len(failed_items)}\nFormato: {fmt.upper()}\n"
            if failed_items:
                result_message += "\nItens com falha:\n- " + "\n- ".join(failed_items)
            messagebox.showinfo("Resultado", result_message)
        except Exception as e:
            messagebox.showerror("Erro", f"Erro durante a compactação em lote: {e}")
        finally:
            self.status_var.set("Pronto")
            self.set_progress(0, maximum=1, label="Pronto")

    def batch_decompress(self):
        input_dir = self.batch_decompress_input_entry.get().strip()
        output_dir = self.batch_decompress_output_entry.get().strip()

        if not input_dir or not os.path.isdir(input_dir):
            messagebox.showerror("Erro", "Pasta de entrada inválida.")
            return
        if not output_dir:
            messagebox.showerror("Erro", "Por favor, especifique uma pasta de destino.")
            return
        os.makedirs(output_dir, exist_ok=True)

        try:
            self.status_var.set("Descompactando em lote...")
            files = [f for f in os.listdir(input_dir) if f.lower().endswith(('.cpx', '.zip', '.tar', '.rar'))]
            total = len(files)
            if total == 0:
                messagebox.showinfo("Aviso", "Nenhum arquivo suportado encontrado na pasta.")
                return

            success_count = 0
            failed_files = []
            
            # --- INÍCIO DAS MUDANÇAS ---
            remembered_password = None
            remember_choice = False

            for i, fname in enumerate(files, 1):
                in_path = os.path.join(input_dir, fname)
                item_out = os.path.join(output_dir, os.path.splitext(fname)[0])
                os.makedirs(item_out, exist_ok=True)
                
                pw = None
                needs_password = False

                try:
                    # Tenta extrair sem senha primeiro para ver se é necessário
                    # (isso é uma simplificação, idealmente checaríamos o header do arquivo)
                    # Para essa implementação, vamos assumir que pode precisar de senha e otimizar o fluxo
                    
                    # Checagem se precisa de senha (simplificada, mas cobre os casos)
                    ext = os.path.splitext(fname)[1].lower()
                    with open(in_path, "rb") as f:
                        header = f.read(4)

                    if header == b"PWSH" or ext in (".zip", ".rar"):
                        needs_password = True

                    # Lógica principal de descompactação
                    if needs_password:
                        attempt_pw = None
                        if remember_choice and remembered_password is not None:
                            attempt_pw = remembered_password
                        
                        try:
                            # Tenta com a senha lembrada (se houver)
                            if attempt_pw is not None:
                                self._decompress_single_file(in_path, item_out, header, ext, attempt_pw)
                                success_count += 1
                            else: # Se não há senha lembrada, falha para forçar o pedido
                                raise Exception("Sem senha lembrada")
                        except Exception:
                            # Se falhou com a senha lembrada ou não havia uma, pede ao usuário
                            dialog = PasswordDialog(self.root, title="Senha Necessária", prompt=f"Digite a senha para:\n{fname}")
                            pw = dialog.result_password
                            
                            if pw is None: # Usuário cancelou
                                failed_files.append(f"{fname}: Extração cancelada pelo usuário.")
                                continue # Pula para o próximo arquivo
                            
                            if dialog.result_remember.get():
                                remember_choice = True
                                remembered_password = pw
                            else: # Se desmarcou, reseta a escolha
                                remember_choice = False
                                remembered_password = None
                            
                            try:
                                self._decompress_single_file(in_path, item_out, header, ext, pw)
                                success_count += 1
                            except Exception as e:
                                failed_files.append(f"{fname}: {e}")
                                # Se falhou, reseta a senha lembrada, pois está errada
                                remembered_password = None 
                                remember_choice = False

                    else: # Não precisa de senha
                        self._decompress_single_file(in_path, item_out, header, ext, None)
                        success_count += 1

                except Exception as e:
                    failed_files.append(f"{fname}: {e}")

                self.set_progress(i, maximum=total, label=f"{i}/{total} arquivos")
            # --- FIM DAS MUDANÇAS ---

            result_message = f"✅ Descompactação em lote finalizada!\n\nTotal: {total}\nSucesso: {success_count}\nFalhas: {len(failed_files)}"
            if failed_files:
                result_message += "\n\nArquivos com falha:\n- " + "\n- ".join(failed_files)
            messagebox.showinfo("Resultado", result_message)
        except Exception as e:
            messagebox.showerror("Erro", f"Erro durante a descompactação em lote: {e}")
        finally:
            self.status_var.set("Pronto")
            self.set_progress(0, maximum=1, label="Pronto")

    # --- NOVO MÉTODO HELPER PARA ORGANIZAR O CÓDIGO ---
    def _decompress_single_file(self, in_path, item_out, header, ext, pw):
        if header in (b"PWSH", b"NOPS"):
            try:
                extract_cpx(in_path, item_out, password=pw)
            except Exception:
                decompress_tar_like_with_possible_header(in_path, item_out, password=pw)
        elif ext == ".zip":
            decompress_from_zip(in_path, item_out, password=pw)
        elif ext == ".rar":
            decompress_from_rar(in_path, item_out, password=pw)
        elif ext == ".tar":
            decompress_tar_like_with_possible_header(in_path, item_out, password=pw)
        else:
            patoolib.extract_archive(in_path, outdir=item_out)


# --------------------------
# Run
# --------------------------
if __name__ == "__main__":
    root = tk.Tk()
    app = CompactXGUI(root)
    root.mainloop()