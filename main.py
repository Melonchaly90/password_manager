"""
main.py
--------
Entry point for the Password Manager desktop app.

Run with:  python main.py

Flow:
  1. First run -> you set a Master Password (this becomes the only key
     to your vault; there is no recovery if you forget it -- that's what
     keeps it secure).
  2. Every future run -> you unlock the vault by entering that Master Password.
  3. Inside the app you can add, view, copy, edit, and delete saved logins,
     and generate strong random passwords.

Everything is stored locally in vault.db (SQLite) in this same folder.
Nothing ever leaves your computer.
"""

import tkinter as tk
from tkinter import ttk, messagebox, simpledialog

import crypto_utils
import db
import password_generator as pwgen


class SetupScreen(tk.Frame):
    """Shown the very first time the app runs, to create a master password."""

    def __init__(self, master, on_success):
        super().__init__(master, padx=30, pady=30)
        self.on_success = on_success

        tk.Label(self, text="Create Your Master Password", font=("Segoe UI", 16, "bold")).pack(pady=(0, 5))
        tk.Label(self, text="This password protects everything. Choose something strong\n"
                             "and memorable -- it cannot be recovered if lost.",
                 justify="center", fg="#555").pack(pady=(0, 20))

        tk.Label(self, text="Master Password:").pack(anchor="w")
        self.pw1 = tk.Entry(self, show="*", width=35)
        self.pw1.pack(pady=(0, 10))

        tk.Label(self, text="Confirm Master Password:").pack(anchor="w")
        self.pw2 = tk.Entry(self, show="*", width=35)
        self.pw2.pack(pady=(0, 20))

        tk.Button(self, text="Create Vault", command=self.create_vault,
                   bg="#2e7d32", fg="white", padx=10, pady=5).pack()

        self.pw1.focus()
        self.pw1.bind("<Return>", lambda e: self.pw2.focus())
        self.pw2.bind("<Return>", lambda e: self.create_vault())

    def create_vault(self):
        p1, p2 = self.pw1.get(), self.pw2.get()
        if len(p1) < 6:
            messagebox.showwarning("Too Short", "Master password should be at least 6 characters.")
            return
        if p1 != p2:
            messagebox.showerror("Mismatch", "Passwords do not match.")
            return

        salt = crypto_utils.generate_salt()
        key = crypto_utils.derive_key(p1, salt)
        verifier = crypto_utils.encrypt_text(db.VERIFIER_TEXT, key)
        db.create_vault(salt, verifier)
        messagebox.showinfo("Vault Created", "Your vault has been created. Keep your master password safe!")
        self.on_success(key)


class LoginScreen(tk.Frame):
    """Shown on every subsequent run to unlock the existing vault."""

    def __init__(self, master, on_success):
        super().__init__(master, padx=30, pady=30)
        self.on_success = on_success

        tk.Label(self, text="Unlock Your Vault", font=("Segoe UI", 16, "bold")).pack(pady=(0, 20))
        tk.Label(self, text="Master Password:").pack(anchor="w")
        self.pw = tk.Entry(self, show="*", width=35)
        self.pw.pack(pady=(0, 20))
        tk.Button(self, text="Unlock", command=self.attempt_login,
                   bg="#1565c0", fg="white", padx=10, pady=5).pack()

        self.pw.focus()
        self.pw.bind("<Return>", lambda e: self.attempt_login())

    def attempt_login(self):
        salt, verifier = db.get_salt_and_verifier()
        key = crypto_utils.derive_key(self.pw.get(), salt)
        if crypto_utils.verify_key(verifier, key):
            self.on_success(key)
        else:
            messagebox.showerror("Incorrect", "Incorrect master password.")
            self.pw.delete(0, tk.END)


class VaultScreen(tk.Frame):
    """Main screen: list of saved entries + actions."""

    def __init__(self, master, key, on_lock):
        super().__init__(master, padx=15, pady=15)
        self.key = key
        self.on_lock = on_lock

        top = tk.Frame(self)
        top.pack(fill="x", pady=(0, 10))
        tk.Label(top, text="Your Saved Logins", font=("Segoe UI", 14, "bold")).pack(side="left")
        tk.Button(top, text="Lock Vault", command=self.lock).pack(side="right")
        tk.Button(top, text="Change Master Password", command=self.change_master_password).pack(side="right", padx=(0, 10))

        columns = ("service", "username")
        self.tree = ttk.Treeview(self, columns=columns, show="headings", height=12)
        self.tree.heading("service", text="Service")
        self.tree.heading("username", text="Username")
        self.tree.column("service", width=200)
        self.tree.column("username", width=250)
        self.tree.pack(fill="both", expand=True, pady=(0, 10))
        self.tree.bind("<Double-1>", lambda e: self.view_selected())

        btns = tk.Frame(self)
        btns.pack(fill="x")
        tk.Button(btns, text="Add New", command=self.add_new, bg="#2e7d32", fg="white").pack(side="left", padx=(0, 5))
        tk.Button(btns, text="View / Copy", command=self.view_selected).pack(side="left", padx=5)
        tk.Button(btns, text="Delete", command=self.delete_selected, bg="#c62828", fg="white").pack(side="left", padx=5)

        self.refresh_list()

    def refresh_list(self):
        for row in self.tree.get_children():
            self.tree.delete(row)
        self.entries = db.get_all_entries()
        for entry_id, service, username, _, _ in self.entries:
            self.tree.insert("", "end", iid=str(entry_id), values=(service, username))

    def get_selected_entry(self):
        sel = self.tree.selection()
        if not sel:
            return None
        entry_id = int(sel[0])
        for e in self.entries:
            if e[0] == entry_id:
                return e
        return None

    def add_new(self):
        AddEntryDialog(self, self.key, on_saved=self.refresh_list)

    def view_selected(self):
        entry = self.get_selected_entry()
        if not entry:
            messagebox.showinfo("No Selection", "Select an entry first.")
            return
        entry_id, service, username, encrypted_password, created_at = entry
        try:
            plain = crypto_utils.decrypt_text(encrypted_password, self.key)
        except Exception:
            messagebox.showerror("Error", "Could not decrypt this entry.")
            return
        ViewEntryDialog(self, service, username, plain)

    def delete_selected(self):
        entry = self.get_selected_entry()
        if not entry:
            messagebox.showinfo("No Selection", "Select an entry first.")
            return
        if messagebox.askyesno("Confirm Delete", f"Delete saved login for '{entry[1]}'?"):
            db.delete_entry(entry[0])
            self.refresh_list()

    def change_master_password(self):
        ChangeMasterPasswordDialog(self, self.key, on_changed=self.update_key)

    def update_key(self, new_key):
        self.key = new_key

    def lock(self):
        self.on_lock()


class AddEntryDialog(tk.Toplevel):
    def __init__(self, parent, key, on_saved):
        super().__init__(parent)
        self.title("Add New Login")
        self.key = key
        self.on_saved = on_saved
        self.resizable(False, False)
        self.grab_set()

        pad = {"padx": 10, "pady": 5}
        tk.Label(self, text="Service / Website:").grid(row=0, column=0, sticky="w", **pad)
        self.service = tk.Entry(self, width=30)
        self.service.grid(row=0, column=1, **pad)

        tk.Label(self, text="Username / Email:").grid(row=1, column=0, sticky="w", **pad)
        self.username = tk.Entry(self, width=30)
        self.username.grid(row=1, column=1, **pad)

        tk.Label(self, text="Password:").grid(row=2, column=0, sticky="w", **pad)
        self.password = tk.Entry(self, width=30, show="*")
        self.password.grid(row=2, column=1, **pad)

        self.show_var = tk.BooleanVar()
        tk.Checkbutton(self, text="Show password", variable=self.show_var,
                        command=self.toggle_show).grid(row=3, column=1, sticky="w")

        tk.Button(self, text="Generate Strong Password", command=self.generate).grid(row=4, column=0, columnspan=2, pady=5)

        btn_row = tk.Frame(self)
        btn_row.grid(row=5, column=0, columnspan=2, pady=10)
        tk.Button(btn_row, text="Save", command=self.save, bg="#2e7d32", fg="white", padx=10).pack(side="left", padx=5)
        tk.Button(btn_row, text="Cancel", command=self.destroy).pack(side="left", padx=5)

        self.service.focus()

    def toggle_show(self):
        self.password.config(show="" if self.show_var.get() else "*")

    def generate(self):
        new_pw = pwgen.generate_password(16)
        self.password.delete(0, tk.END)
        self.password.insert(0, new_pw)
        self.show_var.set(True)
        self.toggle_show()

    def save(self):
        service = self.service.get().strip()
        username = self.username.get().strip()
        password = self.password.get()
        if not service or not username or not password:
            messagebox.showwarning("Missing Fields", "Please fill in all fields.")
            return
        encrypted = crypto_utils.encrypt_text(password, self.key)
        db.add_entry(service, username, encrypted)
        self.on_saved()
        self.destroy()


class ViewEntryDialog(tk.Toplevel):
    def __init__(self, parent, service, username, password):
        super().__init__(parent)
        self.title(service)
        self.resizable(False, False)
        self.grab_set()

        pad = {"padx": 10, "pady": 5}
        tk.Label(self, text=f"Service: {service}", font=("Segoe UI", 11, "bold")).grid(
            row=0, column=0, columnspan=2, sticky="w", **pad)
        tk.Label(self, text=f"Username: {username}").grid(row=1, column=0, columnspan=2, sticky="w", **pad)

        tk.Label(self, text="Password:").grid(row=2, column=0, sticky="w", **pad)
        pw_var = tk.StringVar(value=password)
        entry = tk.Entry(self, textvariable=pw_var, width=30, state="readonly")
        entry.grid(row=2, column=1, **pad)

        def copy_password():
            self.clipboard_clear()
            self.clipboard_append(password)
            messagebox.showinfo("Copied", "Password copied to clipboard.\n(It will stay there until you copy something else.)")

        tk.Button(self, text="Copy Password", command=copy_password, bg="#1565c0", fg="white").grid(
            row=3, column=0, columnspan=2, pady=10)


class ChangeMasterPasswordDialog(tk.Toplevel):
    """
    Re-encrypts every stored entry under a new key derived from a new
    master password. Requires the current master password to proceed.
    """

    def __init__(self, parent, current_key, on_changed):
        super().__init__(parent)
        self.title("Change Master Password")
        self.current_key = current_key
        self.on_changed = on_changed
        self.resizable(False, False)
        self.grab_set()

        pad = {"padx": 10, "pady": 5}
        tk.Label(self, text="Current Master Password:").grid(row=0, column=0, sticky="w", **pad)
        self.current_pw = tk.Entry(self, show="*", width=30)
        self.current_pw.grid(row=0, column=1, **pad)

        tk.Label(self, text="New Master Password:").grid(row=1, column=0, sticky="w", **pad)
        self.new_pw1 = tk.Entry(self, show="*", width=30)
        self.new_pw1.grid(row=1, column=1, **pad)

        tk.Label(self, text="Confirm New Password:").grid(row=2, column=0, sticky="w", **pad)
        self.new_pw2 = tk.Entry(self, show="*", width=30)
        self.new_pw2.grid(row=2, column=1, **pad)

        tk.Button(self, text="Update Password", command=self.update_password,
                  bg="#2e7d32", fg="white").grid(row=3, column=0, columnspan=2, pady=10)

    def update_password(self):
        salt, verifier = db.get_salt_and_verifier()
        check_key = crypto_utils.derive_key(self.current_pw.get(), salt)
        if not crypto_utils.verify_key(verifier, check_key):
            messagebox.showerror("Incorrect", "Current master password is incorrect.")
            return

        new1, new2 = self.new_pw1.get(), self.new_pw2.get()
        if len(new1) < 6:
            messagebox.showwarning("Too Short", "New password should be at least 6 characters.")
            return
        if new1 != new2:
            messagebox.showerror("Mismatch", "New passwords do not match.")
            return

        # Re-encrypt every entry under a freshly derived key
        new_salt = crypto_utils.generate_salt()
        new_key = crypto_utils.derive_key(new1, new_salt)
        new_verifier = crypto_utils.encrypt_text(db.VERIFIER_TEXT, new_key)

        re_encrypted = []
        for entry_id, service, username, encrypted_password, created_at in db.get_all_entries():
            plain = crypto_utils.decrypt_text(encrypted_password, self.current_key)
            re_encrypted.append((entry_id, crypto_utils.encrypt_text(plain, new_key)))

        db.update_verifier_and_reencrypt(new_salt, new_verifier, re_encrypted)
        self.on_changed(new_key)
        messagebox.showinfo("Success", "Master password updated successfully.")
        self.destroy()


class PasswordManagerApp(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("Password Manager")
        self.geometry("560x480")
        self.minsize(480, 420)

        db.init_db()
        self.current_frame = None
        self.show_entry_screen()

    def clear(self):
        if self.current_frame:
            self.current_frame.destroy()

    def show_entry_screen(self):
        self.clear()
        if db.vault_exists():
            self.current_frame = LoginScreen(self, on_success=self.show_vault)
        else:
            self.current_frame = SetupScreen(self, on_success=self.show_vault)
        self.current_frame.pack(fill="both", expand=True)

    def show_vault(self, key):
        self.clear()
        self.current_frame = VaultScreen(self, key, on_lock=self.show_entry_screen)
        self.current_frame.pack(fill="both", expand=True)


if __name__ == "__main__":
    app = PasswordManagerApp()
    app.mainloop()
