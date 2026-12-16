import argparse
import os
import sqlite3
import tkinter as tk
from tkinter import simpledialog, ttk

import oracledb
import qrcode

from database import DB_FILE, init_db
from lab_gui import DataLab
from service import login_user, register_user

DATABASE_ERRORS = (sqlite3.Error, oracledb.Error, ValueError)

class LoginCancelled(Exception):
    pass

def qr_image(parent, uri):
    qr = qrcode.QRCode(border=4)
    qr.add_data(uri)
    matrix = qr.get_matrix()
    pixels = " ".join(
        "{" + " ".join("#000000" if dark else "#ffffff" for dark in row) + "}"
        for row in matrix
    )
    image = tk.PhotoImage(master=parent, width=len(matrix), height=len(matrix))
    image.put(pixels)
    return image.zoom(5, 5)


class SecureLoginApp:
    def __init__(self, root, *, sqlite_file=None):
        self.root = root
        self.db_file = sqlite_file
        root.title("Secure Login System")
        root.geometry("500x500")
        root.minsize(460, 480)
        root.configure(background="#eef2f7")

        style = ttk.Style(root)
        style.configure("Title.TLabel", font=("Segoe UI", 20, "bold"))
        style.configure("Muted.TLabel", foreground="#46566c")
        style.configure("Error.TLabel", foreground="#9d2020")
        style.configure("Success.TLabel", foreground="#176140")

        self.card = ttk.Frame(root, padding=24)
        self.card.pack(fill="both", expand=True, padx=20, pady=20)
        self.card.columnconfigure(0, weight=1)

        if sqlite_file is None:
            self.show_connection()
        else:
            self.show_login()
            try:
                init_db(sqlite_file)
            except DATABASE_ERRORS as exc:
                self.show_error(exc)

    def show_page(self, title, subtitle):
        for widget in self.card.winfo_children():
            widget.destroy()

        self.root.unbind("<Return>")
        ttk.Label(self.card, text=title, style="Title.TLabel").grid(
            row=0, column=0, sticky="w"
        )
        ttk.Label(self.card, text=subtitle, style="Muted.TLabel").grid(
            row=1, column=0, sticky="w", pady=(4, 18)
        )
        self.status = ttk.Label(self.card, wraplength=365, justify="left")
        self.status.grid(row=11, column=0, sticky="ew", pady=(12, 0))

    def add_field(self, row, label, *, hidden=False, initial=""):
        ttk.Label(self.card, text=label).grid(row=row, column=0, sticky="w")
        entry = ttk.Entry(self.card, show="*" if hidden else "")
        entry.insert(0, initial)
        entry.grid(row=row + 1, column=0, sticky="ew", pady=(4, 12), ipady=3)
        return entry

    def show_status(self, message, *, success=False):
        style = "Success.TLabel" if success else "Error.TLabel"
        self.status.configure(text=message, style=style)

    def show_error(self, exc):
        code = getattr(exc.args[0], "full_code", "") if exc.args else ""
        message = "Database operation failed."
        if code:
            message += f" ({code})"
        self.show_status(message + " Check your connection settings and database permissions.")

    def add_actions(self, label, submit, alternate_label=None, alternate=None):
        actions = ttk.Frame(self.card)
        actions.grid(row=9, column=0, sticky="ew", pady=(5, 0))
        ttk.Button(actions, text=label, command=submit).pack(side="left")
        if alternate is not None:
            ttk.Button(actions, text=alternate_label, command=alternate).pack(side="right")
        self.root.bind("<Return>", lambda event: submit())

    def show_connection(self):
        self.show_page("Connect to Oracle", "Use the connection details from Oracle SQL Developer.")
        user = self.add_field(2, "Oracle username", initial=os.getenv("ORACLE_USER", ""))
        dsn = self.add_field(4, "Host:port/service name", initial=os.getenv("ORACLE_DSN", ""))
        password = self.add_field(6, "Oracle password", hidden=True)

        def submit():
            settings = {
                "ORACLE_USER": user.get().strip(),
                "ORACLE_DSN": dsn.get().strip(),
                "ORACLE_PASSWORD": password.get() or os.getenv("ORACLE_PASSWORD", ""),
            }
            if not all(settings.values()):
                self.show_status("Enter the Oracle username, connection address and password.")
                return

            previous = {name: os.getenv(name) for name in settings}
            os.environ.update(settings)
            try:
                init_db(self.db_file)
            except DATABASE_ERRORS as exc:
                for name, value in previous.items():
                    if value is None:
                        os.environ.pop(name, None)
                    else:
                        os.environ[name] = value
                self.show_error(exc)
                return
            self.show_login()

        self.add_actions("Connect", submit)
        user.focus_set()

    def show_login(self, initial_username=""):
        backend = "Oracle" if self.db_file is None else "SQLite"
        self.show_page("Sign in", f"Secure Login System")
        username = self.add_field(2, "Username", initial=initial_username)
        password = self.add_field(4, "Password", hidden=True)

        def submit():
            name, value = username.get().strip(), password.get()
            if not name or not value:
                self.show_status("Enter your username and password.")
                return
            try:
                ok, message = login_user(name, value, self.db_file, otp_prompt=self.prompt_for_otp)
            except LoginCancelled:
                self.show_status("Sign-in cancelled.")
                return
            except DATABASE_ERRORS as exc:
                self.show_error(exc)
                return
            finally:
                password.delete(0, "end")
            if ok:
                self.show_welcome(name)
            else:
                self.show_status(message)
                password.focus_set()

        self.add_actions("Sign in", submit, "Create account", self.show_registration)
        (password if initial_username else username).focus_set()

    def prompt_for_otp(self):
        code = simpledialog.askstring(
            "Authenticator verification",
            "Enter the current six-digit code from your authenticator app.",
            parent=self.root,
            show="*",
        )
        if code is None:
            raise LoginCancelled
        return code

    def show_registration(self):
        self.show_page("Create account", "Choose a username and a strong password.")
        username = self.add_field(2, "Username")
        password = self.add_field(4, "Password", hidden=True)
        confirm = self.add_field(6, "Confirm password", hidden=True)

        def submit():
            name, value = username.get().strip(), password.get()
            if value != confirm.get():
                self.show_status("Passwords do not match.")
                return
            try:
                ok, message = register_user(name, value, self.db_file, enroll=self.show_enrollment)
            except DATABASE_ERRORS as exc:
                self.show_error(exc)
                return
            if ok:
                self.show_login(name)
                self.show_status("Account created. Sign in with your authenticator.", success=True)
            else:
                self.show_status(message)

        self.add_actions("Create account", submit, "Back to sign in", self.show_login)
        username.focus_set()

    def show_enrollment(self, uri, secret):
        window = tk.Toplevel(self.root)
        window.title("Set up your authenticator")
        window.transient(self.root)
        window.resizable(False, False)
        body = ttk.Frame(window, padding=20)
        body.pack()
        ttk.Label(body, text="Scan this QR with your authenticator app.").pack()
        image = qr_image(window, uri)
        ttk.Label(body, image=image).pack(pady=10)
        ttk.Label(body, text="Manual setup key (time-based)").pack()
        key = ttk.Entry(body, justify="center", width=len(secret) + 4)
        key.insert(0, secret)
        key.configure(state="readonly")
        key.pack(pady=(3, 12))
        ttk.Button(body, text="Done", command=window.destroy).pack()
        window.bind("<Return>", lambda event: window.destroy())
        window.wait_visibility()
        window.grab_set()
        window.focus_set()
        self.root.wait_window(window)

    def show_welcome(self, username):
        self.root.unbind("<Return>")
        self.card.pack_forget()
        self.root.geometry("920x720")
        self.root.minsize(790, 670)

        def sign_out():
            lab.destroy()
            self.root.minsize(460, 480)
            self.root.geometry("500x500")
            self.card.pack(fill="both", expand=True, padx=20, pady=20)
            self.show_login()

        lab = DataLab(self.root, username, sign_out)
        lab.pack(fill="both", expand=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sqlite", action="store_true", help="use the local SQLite database")
    options = parser.parse_args()
    root = tk.Tk()
    SecureLoginApp(root, sqlite_file=DB_FILE if options.sqlite else None)
    root.mainloop()


if __name__ == "__main__":
    main()
