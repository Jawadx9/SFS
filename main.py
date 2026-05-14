import os
import json
import time
import hashlib
import qrcode
import random
import string
import tkinter as tk
from tkinter import filedialog, messagebox
from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes
from Crypto.Protocol.KDF import PBKDF2


APP_FOLDER = "secure_storage"
USERS_FILE = "users.json"
FILES_FILE = "files.json"

os.makedirs(APP_FOLDER, exist_ok=True)


def load_json(file_name):
    if os.path.exists(file_name):
        with open(file_name, "r") as f:
            return json.load(f)
    return {}


def save_json(file_name, data):
    with open(file_name, "w") as f:
        json.dump(data, f, indent=4)


users = load_json(USERS_FILE)
files_data = load_json(FILES_FILE)


def hash_password(password):
    return hashlib.sha256(password.encode()).hexdigest()


def register_user(username, password):
    if username in users:
        return False

    users[username] = hash_password(password)
    save_json(USERS_FILE, users)
    return True


def login_user(username, password):
    return users.get(username) == hash_password(password)


def generate_key(password, salt):
    return PBKDF2(password, salt, dkLen=32, count=100000)


def generate_short_token():
    while True:
        token = ''.join(random.choices(string.ascii_uppercase + string.digits, k=6))
        if token not in files_data:
            return token


def encrypt_file(file_path, password, username):
    salt = get_random_bytes(16)
    key = generate_key(password, salt)
    cipher = AES.new(key, AES.MODE_EAX)

    with open(file_path, "rb") as file:
        data = file.read()

    ciphertext, tag = cipher.encrypt_and_digest(data)

    token = generate_short_token()
    original_name = os.path.basename(file_path)
    encrypted_path = os.path.join(APP_FOLDER, token + ".enc")

    with open(encrypted_path, "wb") as file:
        file.write(salt + cipher.nonce + tag + ciphertext)

    unlock_time = time.time() + 60

    files_data[token] = {
        "owner": username,
        "encrypted_path": encrypted_path,
        "original_name": original_name,
        "unlock_time": unlock_time
    }

    save_json(FILES_FILE, files_data)

    qr = qrcode.make(token)
    qr_path = os.path.join(APP_FOLDER, token + "_qr.png")
    qr.save(qr_path)

    return token, qr_path


def decrypt_file(token, password, username):
    token = token.upper()

    if token not in files_data:
        return False, "Invalid QR token."

    file_info = files_data[token]

    if file_info["owner"] != username:
        return False, "You are not allowed to access this file."

    if time.time() < file_info["unlock_time"]:
        remaining = int(file_info["unlock_time"] - time.time())
        return False, f"File is locked. Try again after {remaining} seconds."

    encrypted_path = file_info["encrypted_path"]

    with open(encrypted_path, "rb") as file:
        salt = file.read(16)
        nonce = file.read(16)
        tag = file.read(16)
        ciphertext = file.read()

    key = generate_key(password, salt)
    cipher = AES.new(key, AES.MODE_EAX, nonce=nonce)

    try:
        data = cipher.decrypt_and_verify(ciphertext, tag)

        output_path = filedialog.asksaveasfilename(
            initialfile="decrypted_" + file_info["original_name"],
            title="Save decrypted file"
        )

        if not output_path:
            return False, "Decryption cancelled."

        with open(output_path, "wb") as file:
            file.write(data)

        return True, "File decrypted successfully."

    except Exception:
        return False, "Wrong password or corrupted file."


class SecureFileStorageApp:
    def __init__(self, root):
        self.root = root
        self.root.title("Secure File Storage")
        self.root.geometry("500x430")

        self.current_user = None
        self.selected_file = None

        self.login_screen()

    def clear_screen(self):
        for widget in self.root.winfo_children():
            widget.destroy()

    def login_screen(self):
        self.clear_screen()

        tk.Label(self.root, text="Secure File Storage", font=("Arial", 18, "bold")).pack(pady=20)

        tk.Label(self.root, text="Username").pack()
        self.username_entry = tk.Entry(self.root, width=35)
        self.username_entry.pack(pady=5)

        tk.Label(self.root, text="Password").pack()
        self.password_entry = tk.Entry(self.root, width=35, show="*")
        self.password_entry.pack(pady=5)

        tk.Button(self.root, text="Login", width=20, command=self.login).pack(pady=10)
        tk.Button(self.root, text="Register", width=20, command=self.register).pack()

    def register(self):
        username = self.username_entry.get()
        password = self.password_entry.get()

        if not username or not password:
            messagebox.showerror("Error", "Please enter username and password.")
            return

        if register_user(username, password):
            messagebox.showinfo("Success", "User registered successfully.")
        else:
            messagebox.showerror("Error", "Username already exists.")

    def login(self):
        username = self.username_entry.get()
        password = self.password_entry.get()

        if login_user(username, password):
            self.current_user = username
            self.main_screen()
        else:
            messagebox.showerror("Error", "Invalid username or password.")

    def main_screen(self):
        self.clear_screen()

        tk.Label(self.root, text=f"Welcome, {self.current_user}", font=("Arial", 16, "bold")).pack(pady=15)

        tk.Button(self.root, text="Choose File", width=25, command=self.choose_file).pack(pady=10)

        self.file_label = tk.Label(self.root, text="No file selected", wraplength=420)
        self.file_label.pack(pady=5)

        tk.Label(self.root, text="Password for Encryption/Decryption").pack(pady=5)
        self.file_password_entry = tk.Entry(self.root, width=35, show="*")
        self.file_password_entry.pack(pady=5)

        tk.Button(self.root, text="Encrypt File", width=25, command=self.encrypt_selected_file).pack(pady=10)

        tk.Label(self.root, text="Enter QR Token for Retrieval").pack(pady=5)
        self.token_entry = tk.Entry(self.root, width=45)
        self.token_entry.pack(pady=5)

        tk.Button(self.root, text="Decrypt File", width=25, command=self.decrypt_selected_file).pack(pady=10)

        tk.Button(self.root, text="Logout", width=25, command=self.logout).pack(pady=15)

    def choose_file(self):
        self.selected_file = filedialog.askopenfilename()

        if self.selected_file:
            self.file_label.config(text=self.selected_file)

    def encrypt_selected_file(self):
        if not self.selected_file:
            messagebox.showerror("Error", "Please choose a file first.")
            return

        password = self.file_password_entry.get()

        if not password:
            messagebox.showerror("Error", "Please enter a password.")
            return

        token, qr_path = encrypt_file(self.selected_file, password, self.current_user)

        messagebox.showinfo(
            "Encryption Complete",
            f"File encrypted successfully.\n\nShort QR Token:\n{token}\n\nQR saved at:\n{qr_path}\n\nFile is locked for 60 seconds."
        )

    def decrypt_selected_file(self):
        token = self.token_entry.get().strip()
        password = self.file_password_entry.get()

        if not token or not password:
            messagebox.showerror("Error", "Please enter token and password.")
            return

        success, message = decrypt_file(token, password, self.current_user)

        if success:
            messagebox.showinfo("Success", message)
        else:
            messagebox.showerror("Error", message)

    def logout(self):
        self.current_user = None
        self.selected_file = None
        self.login_screen()


root = tk.Tk()
app = SecureFileStorageApp(root)
root.mainloop()