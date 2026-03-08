"""
gui.py - Tkinter Desktop GUI
SecureVault: Secure File Transfer System
Module: ST5062CEM Programming and Algorithm 2

Provides a form-based Tkinter GUI with:
- Encrypt tab: file selection, passphrase, strength meter, encrypt button
- Decrypt tab: vault file selection, passphrase, decrypt button
- History tab: displays LinkedList transfer history
- About tab: algorithm information
"""

import tkinter as tk
from tkinter import ttk, filedialog, messagebox
import os
import datetime
import threading

from crypto_engine import AESCipher, PasswordStrengthChecker
from data_structures import TransferHistory


class SecureVaultApp:
    """
    Main Tkinter application class for SecureVault.

    Encapsulates the entire GUI and wires it to the
    AESCipher engine and TransferHistory data structure.
    """

    # ── Colour palette ──────────────────────────────────────
    BG        = "#0f1117"
    SURFACE   = "#1a1d26"
    SURFACE2  = "#22263a"
    ACCENT    = "#00d4ff"
    ACCENT2   = "#7c3aed"
    SUCCESS   = "#10b981"
    DANGER    = "#ef4444"
    WARN      = "#f59e0b"
    TEXT      = "#e8eaf0"
    MUTED     = "#8892a4"
    BORDER    = "#2d3148"
    WHITE     = "#ffffff"

    def __init__(self, root: tk.Tk):
        self.root    = root
        self.cipher  = AESCipher()
        self.history = TransferHistory()

        self._setup_window()
        self._build_ui()

    # ── Window setup ────────────────────────────────────────

    def _setup_window(self):
        """Configure the main window."""
        self.root.title("🔐 SecureVault — Secure File Transfer System")
        self.root.geometry("920x680")
        self.root.minsize(820, 600)
        self.root.configure(bg=self.BG)

        # Centre on screen
        self.root.update_idletasks()
        x = (self.root.winfo_screenwidth()  // 2) - 460
        y = (self.root.winfo_screenheight() // 2) - 340
        self.root.geometry(f"+{x}+{y}")

        # Configure ttk styles
        self._configure_styles()

    def _configure_styles(self):
        """Set up custom ttk widget styles."""
        style = ttk.Style()
        style.theme_use("clam")

        # Notebook (tabs)
        style.configure("Custom.TNotebook",
            background=self.BG, borderwidth=0)
        style.configure("Custom.TNotebook.Tab",
            background=self.SURFACE2, foreground=self.MUTED,
            padding=[20, 10], font=("Segoe UI", 10, "bold"))
        style.map("Custom.TNotebook.Tab",
            background=[("selected", self.ACCENT2)],
            foreground=[("selected", self.WHITE)])

        # Progressbar (strength meter)
        style.configure("Strength.Horizontal.TProgressbar",
            background=self.ACCENT, troughcolor=self.SURFACE2,
            borderwidth=0, thickness=8)

        # Scrollbar
        style.configure("Custom.Vertical.TScrollbar",
            background=self.SURFACE2, troughcolor=self.BG,
            arrowcolor=self.MUTED, borderwidth=0)

    # ── UI Construction ─────────────────────────────────────

    def _build_ui(self):
        """Build the full UI layout."""
        self._build_header()
        self._build_notebook()
        self._build_status_bar()

    def _build_header(self):
        """Top header bar with logo and session info."""
        header = tk.Frame(self.root, bg=self.SURFACE, height=64)
        header.pack(fill="x", side="top")
        header.pack_propagate(False)

        # Logo
        tk.Label(header, text="🔐  SecureVault",
            font=("Segoe UI", 16, "bold"),
            bg=self.SURFACE, fg=self.ACCENT
        ).pack(side="left", padx=24, pady=16)

        # Subtitle
        tk.Label(header, text="AES-256-CBC | PBKDF2-SHA256 | HMAC Integrity",
            font=("Consolas", 9),
            bg=self.SURFACE, fg=self.MUTED
        ).pack(side="left", padx=8)

        # Stats on right
        self.stat_label = tk.Label(header,
            text="Encrypted: 0  |  Decrypted: 0",
            font=("Consolas", 9),
            bg=self.SURFACE, fg=self.MUTED)
        self.stat_label.pack(side="right", padx=24)

    def _build_notebook(self):
        """Build the tabbed notebook."""
        self.notebook = ttk.Notebook(self.root, style="Custom.TNotebook")
        self.notebook.pack(fill="both", expand=True, padx=16, pady=(12, 4))

        # Create tab frames
        self.tab_encrypt = tk.Frame(self.notebook, bg=self.BG)
        self.tab_decrypt = tk.Frame(self.notebook, bg=self.BG)
        self.tab_history = tk.Frame(self.notebook, bg=self.BG)
        self.tab_about   = tk.Frame(self.notebook, bg=self.BG)

        self.notebook.add(self.tab_encrypt, text="  🔒 Encrypt  ")
        self.notebook.add(self.tab_decrypt, text="  🔓 Decrypt  ")
        self.notebook.add(self.tab_history, text="  📋 History  ")
        self.notebook.add(self.tab_about,   text="  ℹ️  About   ")

        self._build_encrypt_tab()
        self._build_decrypt_tab()
        self._build_history_tab()
        self._build_about_tab()

    def _build_status_bar(self):
        """Bottom status bar."""
        bar = tk.Frame(self.root, bg=self.SURFACE, height=28)
        bar.pack(fill="x", side="bottom")
        bar.pack_propagate(False)

        self.status_var = tk.StringVar(value="✅  Ready — Select a file to begin")
        tk.Label(bar, textvariable=self.status_var,
            font=("Consolas", 9), bg=self.SURFACE, fg=self.MUTED,
            anchor="w"
        ).pack(side="left", padx=16, pady=5)

    # ── ENCRYPT TAB ─────────────────────────────────────────

    def _build_encrypt_tab(self):
        """Build the Encrypt tab layout."""
        frame = self.tab_encrypt
        self._section_label(frame, "📤  Encrypt a File").pack(fill="x", padx=20, pady=(16, 0))

        # ── File selection ──
        card = self._card(frame)
        card.pack(fill="x", padx=20, pady=8)

        self._label(card, "Select File to Encrypt").pack(anchor="w", padx=16, pady=(12, 4))
        file_row = tk.Frame(card, bg=self.SURFACE)
        file_row.pack(fill="x", padx=16, pady=(0, 12))

        self.enc_file_var = tk.StringVar(value="No file selected")
        tk.Entry(file_row, textvariable=self.enc_file_var,
            font=("Consolas", 9), bg=self.SURFACE2,
            fg=self.MUTED, relief="flat",
            readonlybackground=self.SURFACE2,
            state="readonly", bd=0
        ).pack(side="left", fill="x", expand=True,
               ipady=8, padx=(0, 8))

        self._btn(file_row, "Browse...", self._browse_encrypt_file,
            color=self.ACCENT2).pack(side="right")

        # ── Passphrase ──
        card2 = self._card(frame)
        card2.pack(fill="x", padx=20, pady=8)

        self._label(card2, "Passphrase").pack(anchor="w", padx=16, pady=(12, 4))
        self.enc_pass_var = tk.StringVar()
        pass_entry = tk.Entry(card2, textvariable=self.enc_pass_var,
            show="•", font=("Consolas", 11),
            bg=self.SURFACE2, fg=self.TEXT,
            relief="flat", bd=0, insertbackground=self.ACCENT)
        pass_entry.pack(fill="x", padx=16, ipady=10)
        pass_entry.bind("<KeyRelease>", self._update_strength)

        # Strength meter
        strength_frame = tk.Frame(card2, bg=self.SURFACE)
        strength_frame.pack(fill="x", padx=16, pady=(6, 0))

        self.strength_bar = ttk.Progressbar(strength_frame,
            style="Strength.Horizontal.TProgressbar",
            orient="horizontal", length=300, mode="determinate")
        self.strength_bar.pack(side="left", fill="x", expand=True)

        self.strength_label = tk.Label(strength_frame,
            text="Enter passphrase", font=("Consolas", 9),
            bg=self.SURFACE, fg=self.MUTED, width=14, anchor="e")
        self.strength_label.pack(side="right")

        # Show/hide toggle
        self.enc_show_pass = tk.BooleanVar(value=False)
        tk.Checkbutton(card2, text="Show passphrase",
            variable=self.enc_show_pass,
            command=lambda: pass_entry.config(
                show="" if self.enc_show_pass.get() else "•"),
            bg=self.SURFACE, fg=self.MUTED,
            selectcolor=self.SURFACE2,
            activebackground=self.SURFACE,
            font=("Segoe UI", 9)
        ).pack(anchor="w", padx=16, pady=(4, 12))

        # ── Output name ──
        card3 = self._card(frame)
        card3.pack(fill="x", padx=20, pady=8)

        self._label(card3, "Output Filename (optional — .vault will be appended)").pack(
            anchor="w", padx=16, pady=(12, 4))
        self.enc_outname_var = tk.StringVar()
        tk.Entry(card3, textvariable=self.enc_outname_var,
            font=("Consolas", 10), bg=self.SURFACE2,
            fg=self.TEXT, relief="flat", bd=0,
            insertbackground=self.ACCENT
        ).pack(fill="x", padx=16, ipady=8, pady=(0, 12))

        # ── Encrypt button ──
        self._btn(frame, "🔒  Encrypt File", self._do_encrypt,
            color=self.ACCENT, text_color="#000000",
            font=("Segoe UI", 11, "bold"), pady=14
        ).pack(fill="x", padx=20, pady=12)

        # ── Result area ──
        self.enc_result_var = tk.StringVar(value="")
        self.enc_result_label = tk.Label(frame,
            textvariable=self.enc_result_var,
            font=("Consolas", 9), bg=self.BG,
            fg=self.MUTED, justify="left", wraplength=820)
        self.enc_result_label.pack(anchor="w", padx=20)

    # ── DECRYPT TAB ─────────────────────────────────────────

    def _build_decrypt_tab(self):
        """Build the Decrypt tab layout."""
        frame = self.tab_decrypt
        self._section_label(frame, "🔓  Decrypt a .vault File").pack(
            fill="x", padx=20, pady=(16, 0))

        # ── File selection ──
        card = self._card(frame)
        card.pack(fill="x", padx=20, pady=8)

        self._label(card, "Select .vault File").pack(anchor="w", padx=16, pady=(12, 4))
        file_row = tk.Frame(card, bg=self.SURFACE)
        file_row.pack(fill="x", padx=16, pady=(0, 12))

        self.dec_file_var = tk.StringVar(value="No file selected")
        tk.Entry(file_row, textvariable=self.dec_file_var,
            font=("Consolas", 9), bg=self.SURFACE2,
            fg=self.MUTED, relief="flat",
            readonlybackground=self.SURFACE2,
            state="readonly", bd=0
        ).pack(side="left", fill="x", expand=True, ipady=8, padx=(0, 8))

        self._btn(file_row, "Browse...", self._browse_decrypt_file,
            color=self.ACCENT2).pack(side="right")

        # ── Passphrase ──
        card2 = self._card(frame)
        card2.pack(fill="x", padx=20, pady=8)

        self._label(card2, "Passphrase").pack(anchor="w", padx=16, pady=(12, 4))
        self.dec_pass_var = tk.StringVar()
        dec_entry = tk.Entry(card2, textvariable=self.dec_pass_var,
            show="•", font=("Consolas", 11),
            bg=self.SURFACE2, fg=self.TEXT,
            relief="flat", bd=0, insertbackground=self.ACCENT)
        dec_entry.pack(fill="x", padx=16, ipady=10)

        self.dec_show_pass = tk.BooleanVar(value=False)
        tk.Checkbutton(card2, text="Show passphrase",
            variable=self.dec_show_pass,
            command=lambda: dec_entry.config(
                show="" if self.dec_show_pass.get() else "•"),
            bg=self.SURFACE, fg=self.MUTED,
            selectcolor=self.SURFACE2,
            activebackground=self.SURFACE,
            font=("Segoe UI", 9)
        ).pack(anchor="w", padx=16, pady=(4, 12))

        # ── Decrypt button ──
        self._btn(frame, "🔓  Decrypt File", self._do_decrypt,
            color=self.SUCCESS, text_color="#000000",
            font=("Segoe UI", 11, "bold"), pady=14
        ).pack(fill="x", padx=20, pady=12)

        # ── Result ──
        self.dec_result_var = tk.StringVar(value="")
        tk.Label(frame, textvariable=self.dec_result_var,
            font=("Consolas", 9), bg=self.BG,
            fg=self.MUTED, justify="left", wraplength=820
        ).pack(anchor="w", padx=20)

        # ── Info box ──
        info_card = self._card(frame)
        info_card.pack(fill="x", padx=20, pady=8)
        info_text = (
            "ℹ️  How to decrypt:\n"
            "  1. Select the .vault file created by SecureVault\n"
            "  2. Enter the exact passphrase used during encryption\n"
            "  3. Click 'Decrypt File' to recover your original file\n\n"
            "⚠️  Wrong passphrase or tampered file → authentication failure"
        )
        tk.Label(info_card, text=info_text,
            font=("Consolas", 9), bg=self.SURFACE,
            fg=self.MUTED, justify="left"
        ).pack(padx=16, pady=12, anchor="w")

    # ── HISTORY TAB ─────────────────────────────────────────

    def _build_history_tab(self):
        """Build the History tab showing the LinkedList contents."""
        frame = self.tab_history

        header_row = tk.Frame(frame, bg=self.BG)
        header_row.pack(fill="x", padx=20, pady=(16, 8))

        self._section_label(header_row, "📋  Transfer History (Linked List)").pack(
            side="left")
        self._btn(header_row, "Clear All", self._clear_history,
            color=self.DANGER, font=("Segoe UI", 9)).pack(side="right")

        # Treeview for history
        cols = ("Time", "Operation", "Filename", "Size", "Status")
        tree_frame = tk.Frame(frame, bg=self.BG)
        tree_frame.pack(fill="both", expand=True, padx=20, pady=4)

        style = ttk.Style()
        style.configure("History.Treeview",
            background=self.SURFACE, foreground=self.TEXT,
            fieldbackground=self.SURFACE, rowheight=28,
            font=("Consolas", 9))
        style.configure("History.Treeview.Heading",
            background=self.SURFACE2, foreground=self.ACCENT,
            font=("Segoe UI", 9, "bold"), relief="flat")
        style.map("History.Treeview",
            background=[("selected", self.ACCENT2)])

        self.history_tree = ttk.Treeview(tree_frame,
            columns=cols, show="headings",
            style="History.Treeview")

        # Column widths
        widths = {"Time": 130, "Operation": 90, "Filename": 260, "Size": 90, "Status": 80}
        for col in cols:
            self.history_tree.heading(col, text=col)
            self.history_tree.column(col, width=widths[col], anchor="center")

        scrollbar = ttk.Scrollbar(tree_frame,
            orient="vertical", command=self.history_tree.yview,
            style="Custom.Vertical.TScrollbar")
        self.history_tree.configure(yscrollcommand=scrollbar.set)

        self.history_tree.pack(side="left", fill="both", expand=True)
        scrollbar.pack(side="right", fill="y")

        # Size counter
        self.history_size_var = tk.StringVar(value="Total records: 0")
        tk.Label(frame, textvariable=self.history_size_var,
            font=("Consolas", 9), bg=self.BG, fg=self.MUTED
        ).pack(anchor="w", padx=20, pady=4)

    # ── ABOUT TAB ───────────────────────────────────────────

    def _build_about_tab(self):
        """Build the About tab with algorithm info."""
        frame = self.tab_about

        self._section_label(frame, "ℹ️  Algorithm & Security Details").pack(
            fill="x", padx=20, pady=(16, 8))

        info = """
  ENCRYPTION ALGORITHM
  ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
  Algorithm        :  AES-256-CBC (Advanced Encryption Standard)
  Key Size         :  256 bits (32 bytes)
  Block Size       :  128 bits (16 bytes)
  Mode             :  CBC (Cipher Block Chaining)
  Padding          :  PKCS7

  KEY DERIVATION
  ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
  Function         :  PBKDF2-SHA256
  Iterations       :  310,000  (OWASP 2023 recommendation)
  Salt             :  128-bit random (per file)
  Output           :  512 bits → 256-bit AES key + 256-bit HMAC key

  INTEGRITY PROTECTION
  ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
  Method           :  HMAC-SHA256 (Encrypt-then-MAC)
  Purpose          :  Detects tampering and wrong passphrase
  Verification     :  Uses constant-time comparison (hmac.compare_digest)

  FILE FORMAT  (.vault)
  ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
  Offset  0-15   :  Random salt     (16 bytes)
  Offset  16-31  :  Random IV       (16 bytes)
  Offset  32-63  :  HMAC-SHA256     (32 bytes)
  Offset  64+    :  AES ciphertext  (variable)

  DATA STRUCTURE
  ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
  Type             :  Custom Singly Linked List
  Insert           :  O(1) — head insertion
  Search           :  O(n) — linear traversal
  Delete           :  O(n) — pointer manipulation
  Purpose          :  Stores transfer history without Python list

  MODULE  :  ST5062CEM Programming and Algorithm 2
  TOPIC   :  Secure File Transfer System
  COLLEGE :  Softwarica College of IT & E-Commerce
        """

        text_frame = self._card(frame)
        text_frame.pack(fill="both", expand=True, padx=20, pady=4)

        tk.Label(text_frame, text=info,
            font=("Consolas", 9), bg=self.SURFACE,
            fg=self.TEXT, justify="left", anchor="nw"
        ).pack(fill="both", expand=True, padx=12, pady=12)

    # ── ACTIONS ─────────────────────────────────────────────

    def _do_encrypt(self):
        """Handle encrypt button click — runs in separate thread."""
        filepath   = getattr(self, "_enc_filepath", None)
        passphrase = self.enc_pass_var.get().strip()
        outname    = self.enc_outname_var.get().strip()

        if not filepath:
            messagebox.showerror("Error", "Please select a file to encrypt.")
            return
        if not passphrase:
            messagebox.showerror("Error", "Please enter a passphrase.")
            return
        if len(passphrase) < 6:
            messagebox.showerror("Error", "Passphrase must be at least 6 characters.")
            return

        # Run in thread so GUI doesn't freeze
        threading.Thread(
            target=self._encrypt_thread,
            args=(filepath, passphrase, outname),
            daemon=True
        ).start()

    def _encrypt_thread(self, filepath, passphrase, outname):
        """Background thread for encryption."""
        try:
            self._set_status("⏳  Encrypting — please wait...")

            # Read input file
            with open(filepath, "rb") as f:
                plaintext = f.read()

            # Encrypt
            vault_data = self.cipher.encrypt(plaintext, passphrase)

            # Determine output path
            base = outname if outname else os.path.splitext(os.path.basename(filepath))[0]
            out_dir  = os.path.dirname(filepath)
            out_path = os.path.join(out_dir, base + ".vault")

            # Save .vault file
            with open(out_path, "wb") as f:
                f.write(vault_data)

            # Update history (LinkedList insert)
            timestamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            self.history.insert(
                filename  = os.path.basename(filepath),
                operation = "ENCRYPT",
                size      = len(plaintext),
                timestamp = timestamp,
                status    = "SUCCESS"
            )

            # Update UI on main thread
            self.root.after(0, lambda: self._on_encrypt_success(
                filepath, out_path, len(plaintext), len(vault_data)))

        except Exception as e:
            self.root.after(0, lambda: self._on_operation_error("Encryption", str(e)))

    def _on_encrypt_success(self, in_path, out_path, in_size, out_size):
        """Called on main thread after successful encryption."""
        filename = os.path.basename(in_path)
        outname  = os.path.basename(out_path)
        msg = (
            f"✅  Encrypted successfully!\n"
            f"    Input  : {filename}  ({self._fmt_size(in_size)})\n"
            f"    Output : {outname}  ({self._fmt_size(out_size)})\n"
            f"    Saved  : {out_path}"
        )
        self.enc_result_label.config(fg=self.SUCCESS)
        self.enc_result_var.set(msg)
        self._set_status(f"✅  Encrypted: {outname}")
        self._update_stats()
        self._refresh_history()
        messagebox.showinfo("Success", f"File encrypted!\nSaved as: {outname}")

    def _do_decrypt(self):
        """Handle decrypt button click."""
        filepath   = getattr(self, "_dec_filepath", None)
        passphrase = self.dec_pass_var.get().strip()

        if not filepath:
            messagebox.showerror("Error", "Please select a .vault file.")
            return
        if not passphrase:
            messagebox.showerror("Error", "Please enter the passphrase.")
            return

        threading.Thread(
            target=self._decrypt_thread,
            args=(filepath, passphrase),
            daemon=True
        ).start()

    def _decrypt_thread(self, filepath, passphrase):
        """Background thread for decryption."""
        try:
            self._set_status("⏳  Decrypting — please wait...")

            with open(filepath, "rb") as f:
                vault_data = f.read()

            # Decrypt
            plaintext = self.cipher.decrypt(vault_data, passphrase)

            # Output filename: strip .vault
            base     = os.path.basename(filepath)
            out_name = base[:-6] if base.endswith(".vault") else base + ".decrypted"
            out_path = os.path.join(os.path.dirname(filepath), out_name)

            with open(out_path, "wb") as f:
                f.write(plaintext)

            timestamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            self.history.insert(
                filename  = base,
                operation = "DECRYPT",
                size      = len(plaintext),
                timestamp = timestamp,
                status    = "SUCCESS"
            )

            self.root.after(0, lambda: self._on_decrypt_success(
                filepath, out_path, len(plaintext)))

        except Exception as e:
            # Log failed attempt in history
            timestamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            self.history.insert(
                filename  = os.path.basename(filepath),
                operation = "DECRYPT",
                size      = 0,
                timestamp = timestamp,
                status    = "FAILED"
            )
            self.root.after(0, lambda: self._on_operation_error("Decryption", str(e)))

    def _on_decrypt_success(self, in_path, out_path, size):
        """Called on main thread after successful decryption."""
        outname = os.path.basename(out_path)
        msg = (
            f"✅  Decrypted successfully!\n"
            f"    Output : {outname}  ({self._fmt_size(size)})\n"
            f"    Saved  : {out_path}\n"
            f"    HMAC   : ✔ Verified — file integrity confirmed"
        )
        self.dec_result_var.set(msg)
        self._set_status(f"✅  Decrypted: {outname}")
        self._update_stats()
        self._refresh_history()
        messagebox.showinfo("Success", f"File decrypted!\nSaved as: {outname}")

    def _on_operation_error(self, op, error):
        """Handle errors from both encrypt/decrypt."""
        self._set_status(f"❌  {op} failed")
        self._refresh_history()
        messagebox.showerror(f"{op} Failed", error)

    # ── FILE BROWSERS ────────────────────────────────────────

    def _browse_encrypt_file(self):
        path = filedialog.askopenfilename(title="Select file to encrypt")
        if path:
            self._enc_filepath = path
            self.enc_file_var.set(path)
            base = os.path.splitext(os.path.basename(path))[0]
            self.enc_outname_var.set(base)

    def _browse_decrypt_file(self):
        path = filedialog.askopenfilename(
            title="Select .vault file",
            filetypes=[("Vault files", "*.vault"), ("All files", "*.*")]
        )
        if path:
            self._dec_filepath = path
            self.dec_file_var.set(path)

    # ── STRENGTH METER ───────────────────────────────────────

    def _update_strength(self, event=None):
        """Update password strength bar and label."""
        result = PasswordStrengthChecker.score(self.enc_pass_var.get())
        self.strength_bar["value"] = result["score"]

        style = ttk.Style()
        style.configure("Strength.Horizontal.TProgressbar",
            background=result["color"])

        self.strength_label.config(
            text=f"{result['level']} ({result['score']})",
            fg=result["color"])

    # ── HISTORY ──────────────────────────────────────────────

    def _refresh_history(self):
        """Re-render history treeview from LinkedList."""
        for item in self.history_tree.get_children():
            self.history_tree.delete(item)

        for node in self.history.display():
            tag = "success" if node.status == "SUCCESS" else "fail"
            self.history_tree.insert("", "end", values=(
                node.timestamp,
                node.operation,
                node.filename,
                self._fmt_size(node.size),
                node.status
            ), tags=(tag,))

        self.history_tree.tag_configure("success", foreground=self.SUCCESS)
        self.history_tree.tag_configure("fail",    foreground=self.DANGER)
        self.history_size_var.set(f"Total records: {self.history.size()}")

    def _clear_history(self):
        if messagebox.askyesno("Clear History", "Clear all transfer history?"):
            self.history.clear()
            self._refresh_history()

    # ── HELPERS ──────────────────────────────────────────────

    def _update_stats(self):
        enc = sum(1 for n in self.history.display() if n.operation == "ENCRYPT" and n.status == "SUCCESS")
        dec = sum(1 for n in self.history.display() if n.operation == "DECRYPT" and n.status == "SUCCESS")
        self.stat_label.config(text=f"Encrypted: {enc}  |  Decrypted: {dec}")

    def _set_status(self, msg):
        self.status_var.set(msg)

    def _fmt_size(self, b):
        """Format bytes to human-readable string."""
        if b < 1024:            return f"{b} B"
        if b < 1024**2:         return f"{b/1024:.1f} KB"
        if b < 1024**3:         return f"{b/1024**2:.2f} MB"
        return f"{b/1024**3:.2f} GB"

    def _card(self, parent):
        return tk.Frame(parent, bg=self.SURFACE,
            highlightbackground=self.BORDER,
            highlightthickness=1)

    def _label(self, parent, text):
        return tk.Label(parent, text=text,
            font=("Segoe UI", 9, "bold"),
            bg=self.SURFACE, fg=self.MUTED)

    def _section_label(self, parent, text):
        return tk.Label(parent, text=text,
            font=("Segoe UI", 13, "bold"),
            bg=self.BG, fg=self.TEXT)

    def _btn(self, parent, text, command,
             color=None, text_color=None,
             font=None, pady=10):
        color      = color      or self.ACCENT2
        text_color = text_color or self.WHITE
        font       = font       or ("Segoe UI", 10, "bold")
        btn = tk.Button(parent, text=text, command=command,
            bg=color, fg=text_color,
            font=font, relief="flat",
            activebackground=color,
            activeforeground=text_color,
            cursor="hand2", padx=20, pady=pady)
        return btn
