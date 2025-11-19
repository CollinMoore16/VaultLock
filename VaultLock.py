import json
import os
import sys
import base64
import secrets
import string
import platform
from pathlib import Path

import ttkbootstrap as tb
from ttkbootstrap.constants import *
from tkinter import messagebox, END

from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.backends import default_backend
from cryptography.fernet import Fernet


# --------- App directory helpers ---------

def get_app_dir(app_name: str = "VaultLock") -> Path:
    """
    Return a per-user config/data directory for storing the vault and settings,
    in a cross-platform way.
    """
    home = Path.home()

    if os.name == "nt":  # Windows
        base = Path(os.getenv("APPDATA", home / "AppData" / "Roaming"))
        return base / app_name
    elif sys.platform == "darwin":  # macOS
        return home / "Library" / "Application Support" / app_name
    else:  # Linux / other
        base = Path(os.getenv("XDG_CONFIG_HOME", home / ".config"))
        return base / app_name


APP_DIR = get_app_dir()
APP_DIR.mkdir(parents=True, exist_ok=True)

VAULT_FILE = APP_DIR / "vault_secure.json"
SETTINGS_FILE = APP_DIR / "vault_settings.json"


# --------- Globals ---------

vault = {}              # decrypted data in memory: { service: {username, password} }
master_password = None  # set after unlock/create
salt_b64 = None         # base64 salt used for key derivation
settings = {}           # app settings (theme, etc.)

# UI globals (will be assigned later in main)
app = None
content = None
auth_frame = None
main_frame = None
status_var = None

entry_service = None
entry_username = None
entry_password = None
password_length_var = None
use_lower_var = None
use_upper_var = None
use_digits_var = None
use_symbols_var = None

tree = None
theme_var = None

auth_mode_create = False
auth_pw_entry = None
auth_pw_confirm_entry = None
auth_error_var = None

sec_current_entry = None
sec_new_entry = None
sec_confirm_entry = None
sec_status_var = None


# --------- Settings helpers ---------

def load_settings():
    global settings
    if SETTINGS_FILE.exists():
        try:
            with SETTINGS_FILE.open("r", encoding="utf-8") as f:
                settings = json.load(f)
        except Exception:
            settings = {}
    else:
        settings = {}
    return settings


def save_settings():
    with SETTINGS_FILE.open("w", encoding="utf-8") as f:
        json.dump(settings, f, indent=2)


# --------- Crypto helpers ---------

def derive_key(master_password: str, salt: bytes) -> bytes:
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=390000,
        backend=default_backend(),
    )
    key = kdf.derive(master_password.encode("utf-8"))
    return base64.urlsafe_b64encode(key)  # Fernet expects this form


def encrypt_new_vault(vault_data: dict, master_password: str) -> dict:
    salt = os.urandom(16)
    key = derive_key(master_password, salt)
    f = Fernet(key)

    plaintext = json.dumps(vault_data).encode("utf-8")
    token = f.encrypt(plaintext)

    return {
        "salt": base64.b64encode(salt).decode("utf-8"),
        "ciphertext": token.decode("utf-8"),
    }


def decrypt_vault(stored: dict, master_password: str) -> dict:
    try:
        salt = base64.b64decode(stored["salt"])
        ciphertext = stored["ciphertext"].encode("utf-8")
    except KeyError:
        raise ValueError("Invalid vault file format")

    key = derive_key(master_password, salt)
    f = Fernet(key)

    try:
        plaintext = f.decrypt(ciphertext)
    except Exception:
        raise ValueError("Incorrect master password or corrupted vault")

    return json.loads(plaintext.decode("utf-8"))


def reencrypt_vault(vault_data: dict, master_password: str, existing_salt_b64: str) -> dict:
    salt = base64.b64decode(existing_salt_b64)
    key = derive_key(master_password, salt)
    f = Fernet(key)

    plaintext = json.dumps(vault_data).encode("utf-8")
    token = f.encrypt(plaintext)

    return {
        "salt": existing_salt_b64,
        "ciphertext": token.decode("utf-8"),
    }


# --------- File helpers ---------

def write_stored_vault(stored: dict) -> None:
    with VAULT_FILE.open("w", encoding="utf-8") as f:
        json.dump(stored, f, indent=2)


def read_stored_vault() -> dict:
    with VAULT_FILE.open("r", encoding="utf-8") as f:
        return json.load(f)


# --------- Password generator ---------

def generate_password(length: int,
                      use_lower: bool,
                      use_upper: bool,
                      use_digits: bool,
                      use_symbols: bool) -> str:
    """
    Generate a password composed only of the selected character groups.
    Ensures at least one character from each selected group.
    """
    pools = []

    if use_lower:
        pools.append(string.ascii_lowercase)
    if use_upper:
        pools.append(string.ascii_uppercase)
    if use_digits:
        pools.append(string.digits)
    if use_symbols:
        pools.append("!@#$%^&*()-_=+[]{};:,.?/|")

    if not pools:
        raise ValueError("No character types selected")

    if length < len(pools):
        length = len(pools)

    chars = [secrets.choice(pool) for pool in pools]

    all_chars = "".join(pools)
    while len(chars) < length:
        chars.append(secrets.choice(all_chars))

    secrets.SystemRandom().shuffle(chars)
    return "".join(chars)


# --------- Vault operations ---------

def save_encrypted_vault():
    global master_password, salt_b64

    if master_password is None or salt_b64 is None:
        return

    stored = reencrypt_vault(vault, master_password, salt_b64)
    write_stored_vault(stored)


def add_password():
    global vault

    service = entry_service.get().strip()
    username = entry_username.get().strip()
    password = entry_password.get().strip()

    if not service or not username or not password:
        status_var.set("All fields are required to save a password.")
        return

    vault[service] = {"username": username, "password": password}

    entry_service.delete(0, END)
    entry_username.delete(0, END)
    entry_password.delete(0, END)

    save_encrypted_vault()
    refresh_table()
    status_var.set(f"Saved password for '{service}'.")


def refresh_table():
    for row in tree.get_children():
        tree.delete(row)

    for index, (service, data) in enumerate(vault.items()):
        username = data["username"]
        masked = "•" * len(data["password"])
        tag = "evenrow" if index % 2 == 0 else "oddrow"
        tree.insert("", END, values=(service, username, masked), tags=(tag,))

    count = len(vault)
    status_var.set(f"{count} password(s) stored")


def show_selected_details(event=None):
    """
    Toggle the password visibility for the selected row:
    - If currently masked, show the real password.
    - If currently visible, mask it again.
    No popups.
    """
    selected = tree.selection()
    if not selected:
        status_var.set("Select a row first.")
        return

    item_id = selected[0]
    service, username, displayed_pw = tree.item(item_id, "values")

    entry_data = vault.get(service)
    if not entry_data:
        status_var.set(f"No data found for '{service}'.")
        return

    real_password = entry_data["password"]
    masked = "•" * len(real_password)

    if displayed_pw == masked:
        new_pw = real_password
        status_var.set(f"Password for '{service}' is now visible.")
    else:
        new_pw = masked
        status_var.set(f"Password for '{service}' is now hidden.")

    tree.item(item_id, values=(service, username, new_pw))


def copy_selected_password():
    selected = tree.selection()
    if not selected:
        status_var.set("Select a row first.")
        return

    item_id = selected[0]
    service, username, _ = tree.item(item_id, "values")

    entry_data = vault.get(service)
    if not entry_data:
        status_var.set(f"No data found for '{service}'.")
        return

    real_password = entry_data["password"]

    app.clipboard_clear()
    app.clipboard_append(real_password)
    app.update()

    status_var.set(f"Password for '{service}' copied to clipboard.")


def delete_selected_password():
    global vault

    selected = tree.selection()
    if not selected:
        status_var.set("Select a row first.")
        return

    item_id = selected[0]
    service, username, _ = tree.item(item_id, "values")

    if service not in vault:
        status_var.set(f"No data found for '{service}'.")
        return

    confirm = messagebox.askyesno(
        "Delete",
        f"Are you sure you want to delete the password for '{service}'?"
    )
    if not confirm:
        return

    del vault[service]
    save_encrypted_vault()
    refresh_table()
    status_var.set(f"Password for '{service}' deleted.")


def on_generate_password():
    try:
        length = int(password_length_var.get())
    except ValueError:
        length = 16

    use_lower = use_lower_var.get()
    use_upper = use_upper_var.get()
    use_digits = use_digits_var.get()
    use_symbols = use_symbols_var.get()

    if not (use_lower or use_upper or use_digits or use_symbols):
        status_var.set("Choose at least one character type for generation.")
        return

    try:
        pwd = generate_password(length, use_lower, use_upper, use_digits, use_symbols)
    except ValueError as e:
        status_var.set(str(e))
        return

    entry_password.delete(0, END)
    entry_password.insert(0, pwd)
    status_var.set(f"Generated password (length {len(pwd)}).")


# --------- Settings / security operations ---------

def apply_theme():
    new_theme = theme_var.get()
    try:
        app.style.theme_use(new_theme)
        settings["theme"] = new_theme
        save_settings()
        status_var.set(f"Theme changed to '{new_theme}'.")
    except Exception as e:
        status_var.set(f"Could not apply theme: {e}")


def change_master_password():
    global master_password, salt_b64, vault

    curr = sec_current_entry.get()
    new1 = sec_new_entry.get()
    new2 = sec_confirm_entry.get()

    if not curr or not new1 or not new2:
        sec_status_var.set("All fields are required.")
        return

    if curr != master_password:
        sec_status_var.set("Current master password is incorrect.")
        return

    if new1 != new2:
        sec_status_var.set("New passwords do not match.")
        return

    if len(new1) < 8:
        sec_status_var.set("New master password must be at least 8 characters.")
        return

    stored = encrypt_new_vault(vault, new1)
    master_password = new1
    salt_b64 = stored["salt"]
    write_stored_vault(stored)

    sec_current_entry.delete(0, END)
    sec_new_entry.delete(0, END)
    sec_confirm_entry.delete(0, END)

    sec_status_var.set("Master password updated successfully.")


# --------- Auth handlers ---------

def handle_unlock():
    global vault, master_password, salt_b64

    pwd = auth_pw_entry.get().strip()
    if not pwd:
        auth_error_var.set("Please enter your master password.")
        return

    try:
        stored = read_stored_vault()
    except Exception:
        auth_error_var.set("Could not read vault file.")
        return

    try:
        decrypted = decrypt_vault(stored, pwd)
    except ValueError:
        auth_error_var.set("Incorrect master password. Try again.")
        auth_pw_entry.delete(0, END)
        return

    vault = decrypted
    master_password = pwd
    salt_b64 = stored["salt"]
    auth_error_var.set("")
    show_main_ui()
    refresh_table()
    status_var.set("Welcome back to VaultLock.")


def handle_create_master():
    global vault, master_password, salt_b64

    pwd1 = auth_pw_entry.get().strip()
    pwd2 = auth_pw_confirm_entry.get().strip()

    if not pwd1 or not pwd2:
        auth_error_var.set("Both fields are required.")
        return

    if pwd1 != pwd2:
        auth_error_var.set("Passwords do not match.")
        auth_pw_entry.delete(0, END)
        auth_pw_confirm_entry.delete(0, END)
        return

    if len(pwd1) < 8:
        auth_error_var.set("Master password must be at least 8 characters.")
        return

    master_password = pwd1
    vault = {}
    stored = encrypt_new_vault(vault, master_password)
    salt_b64 = stored["salt"]
    write_stored_vault(stored)

    auth_error_var.set("")
    show_main_ui()
    refresh_table()
    status_var.set("Vault created. Welcome to VaultLock.")


# --------- UI builders ---------

def build_auth_ui():
    global auth_frame, auth_mode_create
    global auth_pw_entry, auth_pw_confirm_entry, auth_error_var

    first_run = not VAULT_FILE.exists()
    auth_mode_create = first_run

    auth_frame = tb.Frame(content)
    auth_frame.pack(fill=BOTH, expand=True)

    card = tb.Labelframe(
        auth_frame,
        text="VaultLock Security",
        padding=20,
        bootstyle="secondary"
    )
    card.place(relx=0.5, rely=0.5, anchor="center")

    if first_run:
        title = "Create your master password"
        desc = (
            "This password will unlock your encrypted vault.\n"
            "Make sure you remember it. If you lose it, your data cannot be recovered."
        )
    else:
        title = "Unlock your vault"
        desc = "Enter your master password to unlock VaultLock."

    tb.Label(card, text=title, font=("Segoe UI", 14, "bold")).grid(
        row=0, column=0, columnspan=2, sticky=W, pady=(0, 6)
    )
    tb.Label(card, text=desc, justify=LEFT, wraplength=360).grid(
        row=1, column=0, columnspan=2, sticky=W, pady=(0, 12)
    )

    tb.Label(card, text="Master password:").grid(row=2, column=0, sticky=E, pady=4, padx=4)
    auth_pw_entry = tb.Entry(card, width=30, show="*")
    auth_pw_entry.grid(row=2, column=1, sticky=W, pady=4, padx=4)

    if first_run:
        tb.Label(card, text="Confirm password:").grid(row=3, column=0, sticky=E, pady=4, padx=4)
        auth_pw_confirm_entry = tb.Entry(card, width=30, show="*")
        auth_pw_confirm_entry.grid(row=3, column=1, sticky=W, pady=4, padx=4)

        action_btn = tb.Button(
            card,
            text="Create Vault",
            bootstyle="success",
            command=handle_create_master
        )
        action_btn.grid(row=4, column=0, columnspan=2, pady=(12, 4))
    else:
        auth_pw_confirm_entry = None
        action_btn = tb.Button(
            card,
            text="Unlock",
            bootstyle="primary",
            command=handle_unlock
        )
        action_btn.grid(row=3, column=0, columnspan=2, pady=(12, 4))

    auth_error_var = tb.StringVar(value="")
    tb.Label(
        card,
        textvariable=auth_error_var,
        bootstyle="danger",
        wraplength=360,
        justify=LEFT
    ).grid(row=5, column=0, columnspan=2, sticky=W, pady=(6, 0))

    card.columnconfigure(1, weight=1)
    auth_pw_entry.focus_set()


def build_main_ui():
    global main_frame
    global entry_service, entry_username, entry_password, password_length_var
    global use_lower_var, use_upper_var, use_digits_var, use_symbols_var
    global tree, theme_var
    global sec_current_entry, sec_new_entry, sec_confirm_entry, sec_status_var

    main_frame = tb.Frame(content)

    notebook = tb.Notebook(main_frame, bootstyle="primary")
    notebook.pack(fill=BOTH, expand=True)

    # ----- TAB 1: ADD PASSWORD -----
    tab_add = tb.Frame(notebook)
    notebook.add(tab_add, text="Add Password")

    add_card = tb.Labelframe(tab_add, text="Add / Update Entry", padding=16, bootstyle="secondary")
    add_card.pack(fill=BOTH, expand=True, padx=8, pady=8)

    tb.Label(add_card, text="Service:").grid(row=0, column=0, sticky=E, pady=4, padx=4)
    tb.Label(add_card, text="Username / Email:").grid(row=1, column=0, sticky=E, pady=4, padx=4)
    tb.Label(add_card, text="Password:").grid(row=2, column=0, sticky=E, pady=4, padx=4)

    entry_service = tb.Entry(add_card, width=32)
    entry_service.grid(row=0, column=1, sticky=W, pady=4, padx=4)

    entry_username = tb.Entry(add_card, width=32)
    entry_username.grid(row=1, column=1, sticky=W, pady=4, padx=4)

    entry_password = tb.Entry(add_card, width=32, show="*")
    entry_password.grid(row=2, column=1, sticky=W, pady=4, padx=4)

    # Generator controls
    password_length_var = tb.StringVar(value="16")
    gen_row = tb.Frame(add_card)
    gen_row.grid(row=3, column=1, sticky=W, pady=(8, 4), padx=4)

    tb.Label(gen_row, text="Length:").pack(side=LEFT)
    spin_length = tb.Spinbox(
        gen_row,
        from_=8,
        to=64,
        textvariable=password_length_var,
        width=5
    )
    spin_length.pack(side=LEFT, padx=(4, 8))

    tb.Button(
        gen_row,
        text="Generate",
        bootstyle="info-outline",
        command=on_generate_password
    ).pack(side=LEFT)

    # Character type toggles
    opts_row = tb.Frame(add_card)
    opts_row.grid(row=4, column=1, sticky=W, pady=(4, 4), padx=4)

    use_lower_var = tb.BooleanVar(value=True)
    use_upper_var = tb.BooleanVar(value=True)
    use_digits_var = tb.BooleanVar(value=True)
    use_symbols_var = tb.BooleanVar(value=True)

    tb.Checkbutton(
        opts_row,
        text="a-z",
        variable=use_lower_var,
        bootstyle="round-toggle"
    ).pack(side=LEFT, padx=(0, 6))

    tb.Checkbutton(
        opts_row,
        text="A-Z",
        variable=use_upper_var,
        bootstyle="round-toggle"
    ).pack(side=LEFT, padx=6)

    tb.Checkbutton(
        opts_row,
        text="0-9",
        variable=use_digits_var,
        bootstyle="round-toggle"
    ).pack(side=LEFT, padx=6)

    tb.Checkbutton(
        opts_row,
        text="Symbols",
        variable=use_symbols_var,
        bootstyle="round-toggle"
    ).pack(side=LEFT, padx=6)

    tb.Button(
        add_card,
        text="Save Password",
        bootstyle="success",
        command=add_password
    ).grid(row=5, column=0, columnspan=2, pady=(16, 4))

    add_card.columnconfigure(0, weight=0)
    add_card.columnconfigure(1, weight=1)

    # ----- TAB 2: VIEW / MANAGE -----
    tab_view = tb.Frame(notebook)
    notebook.add(tab_view, text="View & Manage")

    view_card = tb.Labelframe(tab_view, text="Stored Passwords", padding=10, bootstyle="secondary")
    view_card.pack(fill=BOTH, expand=True, padx=8, pady=8)

    columns = ("service", "username", "password")
    tree = tb.Treeview(
        view_card,
        columns=columns,
        show="headings"
    )

    tree.heading("service", text="Service")
    tree.heading("username", text="Username")
    tree.heading("password", text="Password")

    tree.column("service", width=180, anchor=W)
    tree.column("username", width=220, anchor=W)
    tree.column("password", width=220, anchor=W)

    tree.pack(fill=BOTH, expand=True, side=TOP)

    tree.tag_configure("evenrow", background="#1c2331")
    tree.tag_configure("oddrow", background="#222a38")

    # Double-click to toggle visibility
    tree.bind("<Double-1>", show_selected_details)

    btn_row = tb.Frame(view_card)
    btn_row.pack(pady=8, anchor=E)

    tb.Button(
        btn_row,
        text="Toggle Visible",
        bootstyle="secondary",
        command=show_selected_details
    ).pack(side=LEFT, padx=4)

    tb.Button(
        btn_row,
        text="Copy Password",
        bootstyle="info",
        command=copy_selected_password
    ).pack(side=LEFT, padx=4)

    tb.Button(
        btn_row,
        text="Delete Selected",
        bootstyle="danger-outline",
        command=delete_selected_password
    ).pack(side=LEFT, padx=4)

    # ----- TAB 3: SETTINGS -----
    tab_settings = tb.Frame(notebook)
    notebook.add(tab_settings, text="Settings")

    appearance_card = tb.Labelframe(tab_settings, text="Appearance", padding=16, bootstyle="secondary")
    appearance_card.pack(fill=X, padx=8, pady=(8, 4))

    tb.Label(appearance_card, text="Theme:").grid(row=0, column=0, sticky=E, pady=4, padx=4)

    available_themes = sorted(app.style.theme_names())
    theme_var_local = tb.StringVar(value=app.style.theme.name)

    global theme_var
    theme_var = theme_var_local

    theme_combo = tb.Combobox(
        appearance_card,
        values=available_themes,
        textvariable=theme_var,
        state="readonly",
        width=20
    )
    theme_combo.grid(row=0, column=1, sticky=W, pady=4, padx=4)

    tb.Button(
        appearance_card,
        text="Apply Theme",
        bootstyle="primary",
        command=apply_theme
    ).grid(row=0, column=2, sticky=W, pady=4, padx=4)

    appearance_card.columnconfigure(1, weight=1)

    security_card = tb.Labelframe(tab_settings, text="Security", padding=16, bootstyle="secondary")
    security_card.pack(fill=X, padx=8, pady=(4, 8))

    desc = (
        "Change your master password.\n"
        "You must know your current master password.\n"
        "If you forget it entirely, your data cannot be recovered."
    )
    tb.Label(security_card, text=desc, justify=LEFT).grid(
        row=0, column=0, columnspan=2, sticky=W, pady=(0, 8)
    )

    tb.Label(security_card, text="Current master password:").grid(row=1, column=0, sticky=E, pady=4, padx=4)
    tb.Label(security_card, text="New master password:").grid(row=2, column=0, sticky=E, pady=4, padx=4)
    tb.Label(security_card, text="Confirm new password:").grid(row=3, column=0, sticky=E, pady=4, padx=4)

    sec_curr = tb.Entry(security_card, width=30, show="*")
    sec_new = tb.Entry(security_card, width=30, show="*")
    sec_conf = tb.Entry(security_card, width=30, show="*")

    sec_curr.grid(row=1, column=1, sticky=W, pady=4, padx=4)
    sec_new.grid(row=2, column=1, sticky=W, pady=4, padx=4)
    sec_conf.grid(row=3, column=1, sticky=W, pady=4, padx=4)

    global sec_current_entry, sec_new_entry, sec_confirm_entry, sec_status_var
    sec_current_entry = sec_curr
    sec_new_entry = sec_new
    sec_confirm_entry = sec_conf

    tb.Button(
        security_card,
        text="Update Master Password",
        bootstyle="danger",
        command=change_master_password
    ).grid(row=4, column=0, columnspan=2, pady=(10, 4))

    sec_status_var = tb.StringVar(value="")
    tb.Label(
        security_card,
        textvariable=sec_status_var,
        bootstyle="info",
        justify=LEFT,
        wraplength=360
    ).grid(row=5, column=0, columnspan=2, sticky=W, pady=(6, 0))

    security_card.columnconfigure(1, weight=1)


def show_main_ui():
    global auth_frame, main_frame

    if auth_frame is not None:
        auth_frame.destroy()
        auth_frame = None

    if main_frame is None:
        build_main_ui()

    main_frame.pack(fill=BOTH, expand=True)


# --------- Entry point ---------

def main():
    global app, content, status_var

    load_settings()
    initial_theme = settings.get("theme", "darkly")

    app = tb.Window(themename=initial_theme)
    app.title("VaultLock – Password Manager")
    # Set window icon
    try:
        app.iconbitmap("icon.ico")
    except Exception:
        pass  # fallback for platforms that don't support .ico

    app.geometry("800x500")
    app.minsize(720, 420)

    header = tb.Frame(app, padding=(16, 10))
    header.pack(fill=X)

    tb.Label(
        header,
        text="VaultLock",
        font=("Segoe UI", 20, "bold")
    ).pack(anchor=W)

    tb.Label(
        header,
        text="Encrypted password vault protected by your master password.",
        font=("Segoe UI", 10)
    ).pack(anchor=W)

    content_frame = tb.Frame(app, padding=(16, 8))
    content_frame.pack(fill=BOTH, expand=True)

    global content
    content = content_frame

    status_var_local = tb.StringVar(value="Vault locked.")
    status_lbl = tb.Label(app, textvariable=status_var_local, anchor=W, padding=(10, 4))
    status_lbl.pack(fill=X, side=BOTTOM)

    global status_var
    status_var = status_var_local

    build_auth_ui()

    app.mainloop()


if __name__ == "__main__":
    main()
