# VaultLock 🔐

VaultLock is a simple encrypted password manager written in Python using Tkinter + ttkbootstrap.

It lets you:

- Protect all passwords with a **master password**
- Store service / username / password entries
- Reveal / hide passwords inline by double-clicking a row
- Copy passwords to the clipboard
- Generate strong passwords with customizable options (a–z, A–Z, digits, symbols)
- Change themes and update your master password
- Store all data in a per-user app folder:
  - **Windows:** `%APPDATA%\VaultLock\`
  - **macOS:** `~/Library/Application Support/VaultLock/`
  - **Linux:** `~/.config/VaultLock/`

---

## 🚀 Running from source

1. Clone the repo:

```bash
git clone https://github.com/<your-username>/<your-repo-name>.git
cd <your-repo-name>